// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Helper functions for the Cortex-M architecture.

use crate::scb;
use kernel::capabilities;

/// NOP instruction
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline(always)]
pub fn nop() {
    use core::arch::asm;

    // # Safety
    //
    // - INPUTS: This does not use the existing value of any registers.
    // - OUTPUTS: This does not write any registers.
    // - Options set:
    //   - nomem: We do not read or write memory.
    //   - nostack: This does not use the stack.
    //   - preserves_flags: This does not change flags.
    // - Options not set:
    //   - pure: not required
    //   - readonly: implied by nomem
    //   - noreturn: we do fall-through
    //   - att_syntax: not on arm
    //   - raw: not required
    unsafe {
        asm!("nop", options(nomem, nostack, preserves_flags));
    }
}

/// WFI instruction
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline(always)]
pub fn wfi(_cap: &dyn capabilities::CpuStateControlCapability) {
    use core::arch::asm;

    // # Safety
    //
    // - INPUTS: This does not use the existing value of any registers.
    // - OUTPUTS: This does not write any registers.
    // - Options set:
    //   - nomem: We do not read or write memory.
    //   - nostack: This does not use the stack.
    //   - preserves_flags: This does not change flags.
    // - Options not set:
    //   - pure: not required
    //   - readonly: implied by nomem
    //   - noreturn: we do fall-through
    //   - att_syntax: not on arm
    //   - raw: not required
    unsafe {
        asm!("wfi", options(nomem, nostack, preserves_flags));
    }
}

/// Single-core critical section operation
///
/// The kernel always runs with interrupts masked, see the [crate
/// documentation](crate). Thus, this only needs to run `f`.
pub fn with_interrupts_disabled<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    f()
}

/// NOP instruction (mock)
// Mock implementations for tests on Travis-CI.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn nop() {
    unimplemented!()
}

/// WFI instruction (mock)
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn wfi(_cap: &dyn capabilities::CpuStateControlCapability) {
    unimplemented!()
}

/// Reset the chip.
pub fn reset(cap: &dyn capabilities::CpuStateControlCapability) -> ! {
    scb::reset(cap);
    loop {
        // This is required to avoid the empty loop clippy
        // warning #[warn(clippy::empty_loop)]
        nop();
    }
}

/// Check if we are executing in an interrupt handler or not.
///
/// Returns `true` if the CPU is executing in an interrupt handler. Returns
/// `false` if the chip is executing in thread mode.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn is_interrupt_context() -> bool {
    // If the exception number is 0 then we are in thread mode. Otherwise an
    // interrupt has occurred and we are in some interrupt service routine.
    exception_number() != 0
}

/// Get the number of the exception whose handler is executing, or 0 in thread
/// mode.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn exception_number() -> usize {
    use core::arch::asm;
    let mut interrupt_number: u32;

    // # Safety
    //
    // - INPUTS: This does not use the existing value of any registers.
    // - OUTPUTS: This writes `r0` which is specified as an output.
    // - Options set:
    //   - nomem: We do not read or write memory.
    //   - nostack: This does not use the stack.
    //   - preserves_flags: This does not change flags.
    // - Options not set:
    //   - pure: not required
    //   - readonly: implied by nomem
    //   - noreturn: we do fall-through
    //   - att_syntax: not on arm
    //   - raw: not required
    unsafe {
        // IPSR[8:0] holds the currently active interrupt
        asm!(
            "
    mrs r0, ipsr
            ",
            out("r0") interrupt_number,
            options(nomem, nostack, preserves_flags)
        );
    }

    // All other bits of IPSR are reserved, and read as zero.
    interrupt_number as usize
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn is_interrupt_context() -> bool {
    unimplemented!()
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn exception_number() -> usize {
    unimplemented!()
}

/// Complete all memory accesses, and make the side effects of writes to system
/// registers visible.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn dsb_isb() {
    // SAFETY: Barriers have no effect on registers, flags or the stack. `nomem`
    // is not set, so that the compiler also completes all memory accesses.
    unsafe {
        core::arch::asm!("dsb", "isb", options(nostack, preserves_flags));
    }
}

/// Mask all exceptions with configurable priority.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn mask_interrupts() {
    // SAFETY: This has no effect on registers, flags or the stack. `nomem` is not
    // set, as handlers access memory.
    unsafe {
        core::arch::asm!("cpsid i", options(nostack, preserves_flags));
    }
}

/// Unmask exceptions, and take any that are pending.
///
/// # Safety
///
/// The handlers of the kernel execute after this, so
/// [`prepare()`](crate::direct::prepare) must have returned, and the priorities
/// of all exceptions must be as [`crate::direct`] requires. The handlers are
/// masked from reset until `Chip::run()` does this.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub unsafe fn unmask_interrupts() {
    // SAFETY: This has no effect on registers, flags or the stack. `nomem` is not
    // set, as handlers access memory. The barrier ensures that pending exceptions
    // are taken before the next instruction.
    unsafe {
        core::arch::asm!("cpsie i", "isb", options(nostack, preserves_flags));
    }
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn dsb_isb() {
    unimplemented!()
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn mask_interrupts() {
    unimplemented!()
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub unsafe fn unmask_interrupts() {
    unimplemented!()
}

/// Deliberately trigger a hard fault (undefined instruction) on the chip.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn hardfault(_cap: &dyn capabilities::CpuStateControlCapability) -> ! {
    // SAFETY: This does not use any registers or memory, it just crashes.
    unsafe {
        core::arch::asm!("udf #0", options(noreturn, nomem, nostack));
    }
}

/// Deliberately trigger a hard fault (undefined instruction) on the chip
/// (mock).
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub fn hardfault(_cap: &dyn capabilities::CpuStateControlCapability) -> ! {
    unimplemented!()
}
