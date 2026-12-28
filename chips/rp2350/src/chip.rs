// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright OxidOS Automotive 2025.

//! Chip trait setup.

use core::fmt::Write;
use kernel::platform::chip::{Chip, InterruptService, KernelEntry};

use crate::clocks::Clocks;
use crate::gpio::{RPPins, SIO};
use crate::interrupts;
use crate::spi;
use crate::ticks::Ticks;
use crate::timer::RPTimer;
use crate::uart::Uart;
use crate::xosc::Xosc;
use cortexm33::CortexM33;
use cortexm33::CortexMVariant;

#[repr(u8)]
pub enum Processor {
    Processor0 = 0,
    Processor1 = 1,
}

pub struct Rp2350<'a, I: InterruptService + 'a> {
    mpu: cortexm33::mpu::MPU<8>,
    userspace_kernel_boundary: cortexm33::syscall::SysCall,
    interrupt_service: &'a I,
}

impl<'a, I: InterruptService> Rp2350<'a, I> {
    pub fn new(interrupt_service: &'a I) -> Self {
        // SAFETY: All RP2350 chips are Cortex-M33 cores with valid MPU hardware.
        let mpu = unsafe { cortexm33::mpu::new() };

        Self {
            mpu,
            userspace_kernel_boundary: cortexm33::syscall::SysCall::new(),
            interrupt_service,
        }
    }
}

impl<I: InterruptService> Chip for Rp2350<'_, I> {
    type MPU = cortexm33::mpu::MPU<8>;
    type UserspaceKernelBoundary = cortexm33::syscall::SysCall;
    type ThreadIdProvider = cortexm33::thread_id::CortexMThreadIdProvider;

    fn init() {
        cortexm33::nvic::disable_all();
        cortexm33::nvic::clear_all_pending();
        let sio = crate::gpio::SIO::new();
        let processor = sio.get_processor();
        match processor {
            crate::chip::Processor::Processor0 => {}
            _ => panic!(
                "Kernel should run only using processor 0 (now processor {})",
                processor as u8
            ),
        }
    }

    fn service_interrupt(&self, interrupt: u32) {
        if !self.interrupt_service.service_interrupt(interrupt) {
            panic!("unhandled interrupt {}", interrupt);
        }
    }

    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        // Most drivers don't enable their interrupt in the NVIC.
        // Nothing handles the cross-trigger interrupts, and one of the two is for
        // the other processor.
        cortexm33::nvic::enable_all_except(
            1 << interrupts::PROC0_IRQ_CTI | 1 << interrupts::PROC1_IRQ_CTI,
        );

        cortexm33::direct::run(kernel)
    }

    fn mpu(&self) -> &Self::MPU {
        &self.mpu
    }

    fn userspace_kernel_boundary(&self) -> &Self::UserspaceKernelBoundary {
        &self.userspace_kernel_boundary
    }

    fn sleep(&self) {
        // The CPU sleeps once the handler of the kernel returned.
    }

    fn with_interrupts_disabled<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        cortexm33::support::with_interrupts_disabled(f)
    }

    unsafe fn print_state(_this: Option<&Self>, writer: &mut dyn Write) {
        CortexM33::print_cortexm_state(writer);
    }
}

pub struct Rp2350DefaultPeripherals<'a> {
    pub pins: RPPins<'a>,
    pub sio: SIO,
    pub spi0: spi::Spi<'a>,
    pub ticks: Ticks,
    pub timer0: RPTimer<'a>,
    pub uart0: Uart<'a>,
    pub uart1: Uart<'a>,
    pub xosc: Xosc,
}

impl Rp2350DefaultPeripherals<'_> {
    pub fn new(clocks: &'static Clocks) -> Self {
        Self {
            pins: RPPins::new(),
            sio: SIO::new(),
            spi0: spi::new_spi0(clocks),
            ticks: Ticks::new(),
            timer0: RPTimer::new_timer0(),
            uart0: Uart::new_uart0(clocks),
            uart1: Uart::new_uart1(clocks),
            xosc: Xosc::new(),
        }
    }

    pub fn init(&'static self) {
        self.ticks.set_timer0_generator();
        self.ticks.set_timer1_generator();
        kernel::deferred_call::DeferredCallClient::register(&self.uart0);
        kernel::deferred_call::DeferredCallClient::register(&self.uart1);
    }
}

impl InterruptService for Rp2350DefaultPeripherals<'_> {
    fn service_interrupt(&self, interrupt: u32) -> bool {
        match interrupt {
            interrupts::TIMER0_IRQ_0 => {
                self.timer0.handle_interrupt();
                true
            }
            interrupts::SIO_IRQ_FIFO => {
                self.sio.handle_proc_interrupt(self.sio.get_processor());
                true
            }
            interrupts::SPI0_IRQ => {
                self.spi0.handle_interrupt();
                true
            }
            interrupts::UART0_IRQ => {
                self.uart0.handle_interrupt();
                true
            }
            _ => false,
        }
    }
}
