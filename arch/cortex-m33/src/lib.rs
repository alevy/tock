// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Shared implementations for ARM Cortex-M33 MCUs.

#![no_std]

use core::fmt::Write;

pub mod mpu_v8m;

pub mod mpu {
    use crate::mpu_v8m;
    use kernel::utilities::StaticRef;

    // Note: Cortex-M33 supports up to 16 regions.
    pub type MPU<const NUM_REGIONS: usize> = mpu_v8m::MPU<NUM_REGIONS>;

    const MPU_BASE_ADDRESS: StaticRef<crate::mpu_v8m::MpuRegisters> =
        unsafe { StaticRef::new(0xE000ED90 as *const crate::mpu_v8m::MpuRegisters) };

    pub unsafe fn new<const NUM_REGIONS: usize>() -> mpu_v8m::MPU<NUM_REGIONS> {
        unsafe { mpu_v8m::MPU::new(MPU_BASE_ADDRESS) }
    }
}

pub use cortexm::CortexMVariant;
pub use cortexm::dma_fence;
pub use cortexm::initialize_ram_jump_to_main;
pub use cortexm::interrupt_mask;
pub use cortexm::nvic;
pub use cortexm::scb;
pub use cortexm::semihosting;
pub use cortexm::support;
pub use cortexm::systick;
pub use cortexm::thread_id;
pub use cortexm::unhandled_interrupt;
/// ARMv8-M can use the handlers for ARMv7-M. The bits of `EXC_RETURN` and
/// `CONTROL` that these use have the same meaning.
pub use cortexv7m::direct;

// Enum with no variants to ensure that this type is not instantiable. It is
// only used to pass architecture-specific constants and functions via the
// `CortexMVariant` trait.
pub enum CortexM33 {}

impl cortexm::CortexMVariant for CortexM33 {
    const GENERIC_ISR: unsafe extern "C" fn() = cortexv7m::direct::interrupt_handler;
    const SYSTICK_HANDLER: unsafe extern "C" fn() = cortexv7m::direct::interrupt_handler;
    const SVC_HANDLER: unsafe extern "C" fn() = cortexv7m::direct::svc_handler;
    const PENDSV_HANDLER: unsafe extern "C" fn() = cortexv7m::direct::pendsv_handler;
    const HARD_FAULT_HANDLER: unsafe extern "C" fn() = cortexv7m::direct::hard_fault_handler;

    #[inline]
    unsafe fn print_cortexm_state(writer: &mut dyn Write) {
        cortexm::print_cortexm_state(writer)
    }
}

pub mod syscall {
    pub type SysCall = cortexm::syscall::SysCall<crate::CortexM33>;
}
