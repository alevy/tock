// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.
// Copyright (c) 2024 Antmicro <www.antmicro.com>

//! High-level setup and interrupt mapping for the chip.

use crate::machine_timer::Clint;
use core::fmt::Write;
use kernel::platform::chip::{Chip, InterruptService, KernelEntry};
use kernel::utilities::StaticRef;
use rv32i::csr::{CSR, mcause, mie::mie, mstatus::mstatus};
use rv32i::pmp::{PMPUserMPU, simple::SimplePMP};
use rv32i::syscall::SysCall;
use tock_registers_v0::interfaces::{ReadWriteable, Readable, Writeable};

use crate::pic::Pic;
use crate::pic::PicRegisters;

pub const PIC_BASE: StaticRef<PicRegisters> =
    unsafe { StaticRef::new(0xf00c_0000 as *const PicRegisters) };

pub struct VeeR<'a, I: InterruptService + 'a> {
    userspace_kernel_boundary: SysCall,
    mtimer: &'static Clint<'static>,
    pic_interrupt_service: &'a I,
    pmp: PMPUserMPU<4, SimplePMP<8>>,
}

pub struct VeeRDefaultPeripherals {
    pub sim_uart: crate::uart::SimUartType,
}

impl VeeRDefaultPeripherals {
    pub fn new() -> Self {
        Self {
            sim_uart: crate::uart::SimUartType::new(),
        }
    }

    pub fn init(&'static self) {
        kernel::deferred_call::DeferredCallClient::register(&self.sim_uart);
    }
}

impl Default for VeeRDefaultPeripherals {
    fn default() -> Self {
        Self::new()
    }
}

impl InterruptService for VeeRDefaultPeripherals {
    fn service_interrupt(&self, _interrupt: u32) -> bool {
        true
    }
}

impl<'a, I: InterruptService + 'a> VeeR<'a, I> {
    /// # Safety
    /// Accesses memory-mapped registers.
    pub unsafe fn new(pic_interrupt_service: &'a I, mtimer: &'static Clint) -> Self {
        Self {
            userspace_kernel_boundary: SysCall::new(),
            mtimer,
            pic_interrupt_service,
            pmp: PMPUserMPU::new(SimplePMP::new().unwrap()),
        }
    }

    pub fn enable_pic_interrupts(&self) {
        let pic = Pic::new(PIC_BASE);
        pic.enable_all();
    }
}

/// Exception code of the machine timer interrupt.
const MACHINE_TIMER: u32 = 7;
/// Exception code of the machine external interrupt, which is that of the PIC.
const MACHINE_EXTERNAL: u32 = 11;

impl<'a, I: InterruptService + 'a> Chip for VeeR<'a, I> {
    type MPU = PMPUserMPU<4, SimplePMP<8>>;
    type UserspaceKernelBoundary = SysCall;
    type ThreadIdProvider = rv32i::thread_id::RiscvThreadIdProvider;

    fn init() {}

    fn mpu(&self) -> &Self::MPU {
        &self.pmp
    }

    fn userspace_kernel_boundary(&self) -> &SysCall {
        &self.userspace_kernel_boundary
    }

    fn service_interrupt(&self, interrupt: u32) {
        match interrupt {
            MACHINE_TIMER => self.mtimer.handle_interrupt(),
            MACHINE_EXTERNAL => {
                let pic = Pic::new(PIC_BASE);
                // Claiming the interrupt also disables it, until it is completed.
                if let Some(interrupt) = pic.next_pending() {
                    if !self.pic_interrupt_service.service_interrupt(interrupt) {
                        panic!("Unhandled interrupt {}", interrupt);
                    }
                    pic.complete(interrupt);
                }
            }
            _ => panic!("unexpected interrupt {}", interrupt),
        }
    }

    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        CSR.mie
            .write(mie::mext::SET + mie::mtimer::SET + mie::msoft::CLEAR);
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

    unsafe fn print_state(_this: Option<&Self>, writer: &mut dyn Write) {
        rv32i::print_riscv_state(writer);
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
            panic!("fatal exception: {:?}: {:#x}", exception, CSR.mtval.get());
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
/// This gets called when an interrupt occurs before
/// `Chip::run()`, or when the kernel faults.
///
/// # Safety
/// Accesses CSRs.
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
