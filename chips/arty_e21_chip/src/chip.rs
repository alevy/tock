// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

use core::fmt::Write;
use kernel::debug;
use kernel::hil::time::Freq32KHz;
use kernel::platform::chip::{InterruptService, KernelEntry};
use tock_registers_v0::interfaces::{ReadWriteable, Readable};

use crate::clint;
use crate::interrupts;
use rv32i::csr::{CSR, mcause, mstatus::mstatus};
use rv32i::interrupt_controller::{Clic, InterruptController};
use rv32i::pmp::{PMPUserMPU, simple::SimplePMP};
use rv32i::syscall::SysCall;

pub type ArtyExxClint<'a> = sifive::clint::Clint<'a, Freq32KHz>;

pub struct ArtyExx<'a, I: InterruptService + 'a> {
    pmp: PMPUserMPU<2, SimplePMP<4>>,
    userspace_kernel_boundary: SysCall<Clic>,
    clic: rv32i::clic::Clic,
    interrupt_service: &'a I,
}

pub struct ArtyExxDefaultPeripherals<'a> {
    pub machinetimer: ArtyExxClint<'a>,
    pub gpio_port: crate::gpio::Port<'a>,
    pub uart0: sifive::uart::Uart<'a>,
}

impl ArtyExxDefaultPeripherals<'_> {
    pub fn new() -> Self {
        Self {
            machinetimer: ArtyExxClint::new(&clint::CLINT_BASE),
            gpio_port: crate::gpio::Port::new(),
            uart0: sifive::uart::Uart::new(crate::uart::UART0_BASE, 32_000_000),
        }
    }

    // Resolves any circular dependencies and sets up deferred calls
    pub fn init(&'static self) {
        // By default the machine timer is enabled and will trigger interrupts. To
        // prevent that we can make the compare register very large to effectively
        // stop the interrupt from triggering, and then the machine timer can be
        // used later as needed.
        self.machinetimer.disable_machine_timer();

        kernel::deferred_call::DeferredCallClient::register(&self.uart0);
    }
}

impl InterruptService for ArtyExxDefaultPeripherals<'_> {
    fn service_interrupt(&self, interrupt: u32) -> bool {
        match interrupt {
            interrupts::MTIP => self.machinetimer.handle_interrupt(),

            interrupts::GPIO0 => self.gpio_port[0].handle_interrupt(),
            interrupts::GPIO1 => self.gpio_port[1].handle_interrupt(),
            interrupts::GPIO2 => self.gpio_port[2].handle_interrupt(),
            interrupts::GPIO3 => self.gpio_port[3].handle_interrupt(),
            interrupts::GPIO4 => self.gpio_port[4].handle_interrupt(),
            interrupts::GPIO5 => self.gpio_port[5].handle_interrupt(),
            interrupts::GPIO6 => self.gpio_port[6].handle_interrupt(),
            interrupts::GPIO7 => self.gpio_port[7].handle_interrupt(),
            interrupts::GPIO8 => self.gpio_port[8].handle_interrupt(),
            interrupts::GPIO9 => self.gpio_port[9].handle_interrupt(),
            interrupts::GPIO10 => self.gpio_port[10].handle_interrupt(),
            interrupts::GPIO11 => self.gpio_port[11].handle_interrupt(),
            interrupts::GPIO12 => self.gpio_port[12].handle_interrupt(),
            interrupts::GPIO13 => self.gpio_port[13].handle_interrupt(),
            interrupts::GPIO14 => self.gpio_port[14].handle_interrupt(),
            interrupts::GPIO15 => self.gpio_port[15].handle_interrupt(),

            interrupts::UART0 => self.uart0.handle_interrupt(),

            _ => return false,
        }
        true
    }
}

impl<'a, I: InterruptService + 'a> ArtyExx<'a, I> {
    pub unsafe fn new(interrupt_service: &'a I) -> Self {
        // Make a bit-vector of all interrupt locations that we actually intend
        // to use on this chip.
        // 0001 1111 1111 1111 1111 0000 0000 1000 0000
        let in_use_interrupts: u64 = 0x1FFFF0080;

        Self {
            pmp: PMPUserMPU::new(SimplePMP::new().unwrap()),
            userspace_kernel_boundary: SysCall::new(),
            clic: rv32i::clic::Clic::new(in_use_interrupts),
            interrupt_service,
        }
    }

    pub fn enable_all_interrupts(&self) {
        self.clic.enable_all();
    }
}

impl<'a, I: InterruptService + 'a> kernel::platform::chip::Chip for ArtyExx<'a, I> {
    type MPU = PMPUserMPU<2, SimplePMP<4>>;
    type UserspaceKernelBoundary = SysCall<Clic>;
    type ThreadIdProvider = rv32i::thread_id::RiscvThreadIdProvider;

    fn init() {
        unsafe {
            Clic::configure_trap_handler();
        }
    }

    fn mpu(&self) -> &Self::MPU {
        &self.pmp
    }

    fn userspace_kernel_boundary(&self) -> &SysCall<Clic> {
        &self.userspace_kernel_boundary
    }

    fn service_interrupt(&self, interrupt: u32) {
        if !self.interrupt_service.service_interrupt(interrupt) {
            debug!("unhandled interrupt: {:?}", interrupt);
        }

        // Mark that we are done with this interrupt and the hardware
        // can clear it.
        self.clic.complete(interrupt);
    }

    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        rv32i::direct::run::<Clic>(kernel)
    }

    fn sleep(&self) {
        unsafe {
            rv32i::clic::wfi();
        }
    }

    fn with_interrupts_disabled<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        rv32i::support::with_interrupts_disabled(f)
    }

    unsafe fn print_state(_this: Option<&Self>, write: &mut dyn Write) {
        rv32i::print_riscv_state(write);
    }
}

/// Trap handler for board/chip specific code.
///
/// For the arty-e21 this gets called when an interrupt occurs before
/// `Chip::run()`, or when the kernel faults.
#[export_name = "start_trap_rust_from_kernel"]
pub extern "C" fn start_trap_rust() {
    if CSR.mcause.is_set(mcause::mcause::is_interrupt) {
        // Mask interrupts, so that this one remains pending until `Chip::run()`.
        // The trap handler restores `mie` from this when it returns.
        CSR.mstatus.modify(mstatus::mpie::CLEAR);
    } else {
        // The kernel encountered a fault...so panic!()?
        panic!("kernel exception");
    }
}

/// Array used to track the "trap handler active" state per hart.
///
/// The `riscv` crate requires chip crates to allocate an array to
/// track whether any given hart is currently in a trap handler. The
/// array must be zero-initialized.
#[export_name = "_trap_handler_active"]
static mut TRAP_HANDLER_ACTIVE: [usize; 1] = [0; 1];
