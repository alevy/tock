// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Shared implementations for ARM Cortex-M0+ MCUs.

#![no_std]

use core::fmt::Write;

pub mod mpu {
    use kernel::utilities::StaticRef;

    /// The v6m MPU hardcodes the type extension field for regions to 0, so set
    /// `IMPL_TYPE_EXTENSION` to `false`.
    pub type MPU = cortexm::mpu::MPU<8, 256, false>;

    const MPU_BASE_ADDRESS: StaticRef<cortexm::mpu::MpuRegisters> =
        unsafe { StaticRef::new(0xE000ED90 as *const cortexm::mpu::MpuRegisters) };

    /// Create a new MPU for the Cortex-M0+ hardware.
    ///
    /// # Safety
    ///
    /// Callers must ensure the hardware is a valid Cortex-M0+ chip and that the
    /// MPU hardware exists to enforce memory protection.
    pub unsafe fn new() -> MPU {
        unsafe { MPU::new(MPU_BASE_ADDRESS) }
    }
}

// Re-export the base generic cortex-m functions here as they are
// valid on cortex-m0.
pub use cortexm::support;

pub use cortexm::CortexMVariant;
pub use cortexm::initialize_ram_jump_to_main;
pub use cortexm::interrupt_mask;
pub use cortexm::nvic;
pub use cortexm::scb;
pub use cortexm::semihosting;
pub use cortexm::systick;
pub use cortexm::thread_id;
pub use cortexm::unhandled_interrupt;
use cortexm0::CortexM0;
pub use cortexm0::direct;

// Enum with no variants to ensure that this type is not instantiable. It is
// only used to pass architecture-specific constants and functions via the
// `CortexMVariant` trait.
pub enum CortexM0P {}

impl cortexm::CortexMVariant for CortexM0P {
    const GENERIC_ISR: unsafe extern "C" fn() = CortexM0::GENERIC_ISR;
    const SYSTICK_HANDLER: unsafe extern "C" fn() = CortexM0::SYSTICK_HANDLER;
    const SVC_HANDLER: unsafe extern "C" fn() = CortexM0::SVC_HANDLER;
    const PENDSV_HANDLER: unsafe extern "C" fn() = CortexM0::PENDSV_HANDLER;
    const HARD_FAULT_HANDLER: unsafe extern "C" fn() = CortexM0::HARD_FAULT_HANDLER;

    #[inline]
    unsafe fn print_cortexm_state(writer: &mut dyn Write) {
        cortexm::print_cortexm_state(writer)
    }
}

pub mod syscall {
    pub type SysCall = cortexm::syscall::SysCall<crate::CortexM0P>;
}
