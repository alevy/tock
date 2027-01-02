// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Shared implementations for ARM Cortex-M0 MCUs.

#![no_std]

use core::fmt::Write;

pub mod direct;

pub use cortexm::nvic;
pub use cortexm::semihosting;
pub use cortexm::support;
pub use cortexm::syscall;
pub use cortexm::thread_id;

#[cfg(all(target_arch = "arm", target_os = "none"))]
struct HardFaultStackedRegisters {
    r0: u32,
    r1: u32,
    r2: u32,
    r3: u32,
    r12: u32,
    lr: u32,
    pc: u32,
    xpsr: u32,
}

#[cfg(all(target_arch = "arm", target_os = "none"))]
/// Handle a hard fault that occurred in the kernel. This function is invoked
/// by the naked hard_fault_handler function.
unsafe extern "C" fn hard_fault_handler_kernel(faulting_stack: *mut u32) -> ! {
    // # Safety
    //
    // The hardware pushed the register and status values to the stack so
    // we access them from the stack.
    let hardfault_stacked_registers = unsafe {
        HardFaultStackedRegisters {
            r0: *faulting_stack.add(0),
            r1: *faulting_stack.add(1),
            r2: *faulting_stack.add(2),
            r3: *faulting_stack.add(3),
            r12: *faulting_stack.add(4),
            lr: *faulting_stack.add(5),
            pc: *faulting_stack.add(6),
            xpsr: *faulting_stack.add(7),
        }
    };

    panic!(
        "Kernel HardFault.\r\n\
         \tr0  0x{:x}\r\n\
         \tr1  0x{:x}\r\n\
         \tr2  0x{:x}\r\n\
         \tr3  0x{:x}\r\n\
         \tr12  0x{:x}\r\n\
         \tlr  0x{:x}\r\n\
         \tpc  0x{:x}\r\n\
         \txpsr  0x{:x}\r\n\
         ",
        hardfault_stacked_registers.r0,
        hardfault_stacked_registers.r1,
        hardfault_stacked_registers.r2,
        hardfault_stacked_registers.r3,
        hardfault_stacked_registers.r12,
        hardfault_stacked_registers.lr,
        hardfault_stacked_registers.pc,
        hardfault_stacked_registers.xpsr
    );
}

// Enum with no variants to ensure that this type is not instantiable. It is
// only used to pass architecture-specific constants and functions via the
// `CortexMVariant` trait.
pub enum CortexM0 {}

impl cortexm::CortexMVariant for CortexM0 {
    const GENERIC_ISR: unsafe extern "C" fn() = direct::interrupt_handler;
    const SYSTICK_HANDLER: unsafe extern "C" fn() = direct::interrupt_handler;
    const SVC_HANDLER: unsafe extern "C" fn() = direct::svc_handler;
    const PENDSV_HANDLER: unsafe extern "C" fn() = direct::pendsv_handler;
    const HARD_FAULT_HANDLER: unsafe extern "C" fn() = direct::hard_fault_handler;

    #[inline]
    unsafe fn print_cortexm_state(writer: &mut dyn Write) {
        cortexm::print_cortexm_state(writer)
    }
}
