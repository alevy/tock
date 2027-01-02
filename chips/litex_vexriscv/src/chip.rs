// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! High-level setup and interrupt mapping for the chip.

use core::fmt::Write;
use kernel::debug;
use kernel::platform::chip::{InterruptService, KernelEntry};
use rv32i::csr::{CSR, mcause, mie::mie, mstatus::mstatus};
use rv32i::pmp::{PMPUserMPU, kernel_protection::KernelProtectionPMP};
use rv32i::syscall::SysCall;
use tock_registers_v0::interfaces::{ReadWriteable, Readable, Writeable};

use crate::interrupt_controller::VexRiscvInterruptController;

// The VexRiscv "Secure" variant of
// [pythondata-cpu-vexriscv](https://github.com/litex-hub/pythondata-cpu-vexriscv)
// has 16 PMP slots
pub struct LiteXVexRiscv<I: 'static + InterruptService> {
    soc_identifier: &'static str,
    userspace_kernel_boundary: SysCall,
    pmp_mpu: PMPUserMPU<4, KernelProtectionPMP<16>>,
    interrupt_service: &'static I,
}

impl<I: 'static + InterruptService> LiteXVexRiscv<I> {
    pub unsafe fn new(
        soc_identifier: &'static str,
        interrupt_service: &'static I,
        pmp: KernelProtectionPMP<16>,
    ) -> Self {
        Self {
            soc_identifier,
            userspace_kernel_boundary: SysCall::new(),
            pmp_mpu: PMPUserMPU::new(pmp),
            interrupt_service,
        }
    }

    pub unsafe fn unmask_interrupts(&self) {
        VexRiscvInterruptController::unmask_all_interrupts();
    }
}

/// Exception code of the machine external interrupt, which is that of
/// [`VexRiscvInterruptController`].
const MACHINE_EXTERNAL: u32 = 11;

impl<I: 'static + InterruptService> kernel::platform::chip::Chip for LiteXVexRiscv<I> {
    type MPU = PMPUserMPU<4, KernelProtectionPMP<16>>;
    type UserspaceKernelBoundary = SysCall;
    type ThreadIdProvider = rv32i::thread_id::RiscvThreadIdProvider;

    fn init() {}

    fn mpu(&self) -> &Self::MPU {
        &self.pmp_mpu
    }

    fn userspace_kernel_boundary(&self) -> &SysCall {
        &self.userspace_kernel_boundary
    }

    fn service_interrupt(&self, interrupt: u32) {
        match interrupt {
            MACHINE_EXTERNAL => {
                // The interrupt remains pending until the peripheral deasserts it.
                if let Some(interrupt) = VexRiscvInterruptController::next_pending() {
                    if !self.interrupt_service.service_interrupt(interrupt as u32) {
                        debug!("Unknown interrupt: {}", interrupt);
                    }
                }
            }
            _ => debug!("unexpected interrupt {}", interrupt),
        }
    }

    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        CSR.mie
            .write(mie::mext::SET + mie::mtimer::CLEAR + mie::msoft::CLEAR);
        rv32i::direct::run::<rv32i::interrupt_controller::Clint>(kernel)
    }

    fn sleep(&self) {
        unsafe {
            rv32i::support::wfi();
        }
    }

    fn with_interrupts_disabled<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        rv32i::support::with_interrupts_disabled(f)
    }

    unsafe fn print_state(this: Option<&Self>, writer: &mut dyn Write) {
        let _ = writer.write_fmt(format_args!(
            "\r\n---| LiteX configuration for {} |---",
            this.map_or("unknown board (in trap handler thread)", |t| t
                .soc_identifier),
        ));
        rv32i::print_riscv_state(writer);
        if let Some(t) = this {
            let _ = writer.write_fmt(format_args!("{}", t.pmp_mpu.pmp));
        }
    }
}

fn handle_exception(exception: mcause::Exception) {
    match exception {
        mcause::Exception::UserEnvCall | mcause::Exception::SupervisorEnvCall => (),

        mcause::Exception::InstructionMisaligned
        | mcause::Exception::InstructionFault
        | mcause::Exception::IllegalInstruction
        | mcause::Exception::Breakpoint
        | mcause::Exception::LoadMisaligned
        | mcause::Exception::LoadFault
        | mcause::Exception::StoreMisaligned
        | mcause::Exception::StoreFault
        | mcause::Exception::MachineEnvCall
        | mcause::Exception::InstructionPageFault
        | mcause::Exception::LoadPageFault
        | mcause::Exception::StorePageFault
        | mcause::Exception::Unknown => {
            panic!("fatal exception");
        }
    }
}

/// Handle an interrupt that occurs before `Chip::run()`.
///
/// This masks interrupts, so that they remain pending until then.
fn handle_interrupt(_interrupt: mcause::Interrupt) {
    // The trap handler restores `mie` from this when it returns.
    CSR.mstatus.modify(mstatus::mpie::CLEAR);
}

/// Trap handler for board/chip specific code.
///
/// This gets called when an interrupt occurs before `Chip::run()`, or
/// when the kernel faults.
#[export_name = "start_trap_rust_from_kernel"]
pub unsafe extern "C" fn start_trap_rust() {
    match mcause::Trap::from(CSR.mcause.extract()) {
        mcause::Trap::Interrupt(interrupt) => {
            handle_interrupt(interrupt);
        }
        mcause::Trap::Exception(exception) => {
            handle_exception(exception);
        }
    }
}

/// Array used to track the "trap handler active" state per hart.
///
/// The `riscv` crate requires chip crates to allocate an array to
/// track whether any given hart is currently in a trap handler. The
/// array must be zero-initialized.
#[export_name = "_trap_handler_active"]
static mut TRAP_HANDLER_ACTIVE: [usize; 1] = [0; 1];
