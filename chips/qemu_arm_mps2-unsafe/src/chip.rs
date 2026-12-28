// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Top-level chip definition for the ARM MPS2 ANXXX FPGA images.

use core::fmt::Write;

use cortexm::CortexMVariant;
use kernel::platform::chip::{InterruptService, KernelEntry};

use crate::addresses;

pub type Mps2Mpu = cortexv7m::mpu::MPU<8, 32>;

pub struct QemuArmMps2Chip<'a, V: CortexMVariant, I: InterruptService + 'a> {
    mpu: Mps2Mpu,
    userspace_kernel_boundary: cortexm::syscall::SysCall<V>,
    interrupt_service: &'a I,
}

impl<'a, V: CortexMVariant, I: InterruptService + 'a> QemuArmMps2Chip<'a, V, I> {
    /// # Safety
    ///
    /// Must only be called once, as it takes ownership of the MPU and
    /// syscall-boundary hardware state.
    pub unsafe fn new(interrupt_service: &'a I) -> Self {
        Self {
            mpu: unsafe { Mps2Mpu::new(addresses::MPU_BASE) },
            userspace_kernel_boundary: cortexm::syscall::SysCall::new(),
            interrupt_service,
        }
    }
}

impl<'a, V: CortexMVariant, I: InterruptService + 'a> kernel::platform::chip::Chip
    for QemuArmMps2Chip<'a, V, I>
{
    type MPU = Mps2Mpu;
    type UserspaceKernelBoundary = cortexm::syscall::SysCall<V>;
    type ThreadIdProvider = cortexm::thread_id::CortexMThreadIdProvider;

    fn init() {
        // This board has no bootloader relocating the vector table, and no
        // documented errata to work around, so there is nothing to do beyond
        // unmasking interrupts at the NVIC.
        cortexm::nvic::enable_all();
    }

    fn mpu(&self) -> &Self::MPU {
        &self.mpu
    }

    fn userspace_kernel_boundary(&self) -> &Self::UserspaceKernelBoundary {
        &self.userspace_kernel_boundary
    }

    fn service_interrupt(&self, interrupt: u32) {
        if !self.interrupt_service.service_interrupt(interrupt) {
            panic!("unhandled interrupt {}", interrupt);
        }
    }

    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        cortexv7m::direct::run(kernel)
    }

    fn sleep(&self) {
        // The CPU sleeps once the handler of the kernel returned.
    }

    fn with_interrupts_disabled<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        cortexm::support::with_interrupts_disabled(f)
    }

    unsafe fn print_state(_this: Option<&Self>, write: &mut dyn Write) {
        V::print_cortexm_state(write);
    }
}
