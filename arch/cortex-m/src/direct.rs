// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Execute the kernel from exception handlers.
//!
//! After initialization, thread mode only executes processes, and a loop that
//! sleeps. The kernel executes in these handlers:
//!
//! | Exception               | Handler                                         |
//! |-------------------------|-------------------------------------------------|
//! | HardFault               | Notes that the process faulted                  |
//! | SVCall                  | Handles a system call, or the fault of a process|
//! | SysTick, all interrupts | Services the interrupt                          |
//! | PendSV                  | Everything else: executes one deferred call, or |
//! |                         | switches processes                              |
//!
//! These handlers must not preempt each other, except between their last
//! instructions, after the kernel is done. How that is ensured differs between
//! architectures.
//!
//! # Letting interrupts execute, and sleeping
//!
//! The kernel does both by returning. PendSV has the lowest priority, so any
//! pending interrupt executes once its handler returns. If there is more to do,
//! the handler sets PendSV to pending again before that. Otherwise the CPU gets
//! back to the idle loop, which sleeps. Every interrupt sets PendSV to pending,
//! so the kernel is done with everything when the idle loop continues, and it
//! can't miss an interrupt that occurs just before it sleeps.
//!
//! The exception frame of the idle loop remains on top of the main stack while a
//! process executes. The handler of PendSV returns to either, depending on
//! whether a process is live.
//!
//! # Contexts of the kernel
//!
//! The kernel isn't `Sync`. Only these may get a reference to it, and call it:
//!
//! - The handlers of SVCall, PendSV, SysTick, and of interrupts whose priority
//!   isn't above that of SVCall.
//! - Thread mode with interrupts masked, where an architecture needs that.
//!
//! Anything that can preempt those anywhere must not: the handlers of faults
//! and NMI, and those of interrupts with a priority above the kernel's, where an
//! architecture allows them.
//!
//! The handlers themselves differ between architectures, and are in the crates of
//! those. They manage the registers, and call the functions in here.
//!
//! # Process state
//!
//! [`LIVE_PROCESS`] points to where to save the registers of the process, if they
//! are in the CPU. Each handler starts by saving them there, and clearing
//! [`LIVE_PROCESS`]. From then on the stored state is the only copy, so a handler
//! is free to modify it, such as by restarting the process.
//!
//! `KernelEntry::process_stopped()` and `KernelEntry::schedule()` set
//! [`LIVE_PROCESS`] again to continue with a process, and their handlers then load
//! its registers. The other handlers set PendSV to pending if they leave it
//! cleared, so that `schedule()` executes next rather than the process.
//!
//! # Order of handlers
//!
//! An interrupt may stop or restart a process, so a system call or fault of that
//! process must be handled first. Each architecture ensures that as well.

use core::cell::UnsafeCell;

use kernel::platform::chip::{KernelEntry, Next};

#[cfg(doc)]
use crate::syscall::LIVE_PROCESS;

/// The kernel to call from exception handlers.
struct KernelRef(UnsafeCell<Option<*const dyn KernelEntry>>);

// SAFETY: This is written once by `run()`, while interrupts are masked. After
// that it is only read.
unsafe impl Sync for KernelRef {}

static KERNEL: KernelRef = KernelRef(UnsafeCell::new(None));

/// Get the kernel.
///
/// # Safety
///
/// - [`prepare()`] must have returned. Before that there is no kernel, and
///   during it this would race with the kernel being stored.
/// - The caller must execute in a context of the kernel: see the
///   [module documentation](self). The kernel isn't `Sync`, so nothing else may
///   hold a reference to it.
unsafe fn kernel() -> &'static dyn KernelEntry {
    // SAFETY: `prepare()` returned, as the caller guarantees. So this is `Some`,
    // and nothing writes it anymore: see `KernelRef`. The pointer is valid,
    // because `run()` borrows the kernel and never returns.
    //
    // Sharing the reference is sound, as the caller guarantees that only
    // contexts of the kernel get it.
    unsafe { &*(*KERNEL.0.get()).unwrap_unchecked() }
}

/// Prepare to execute the kernel from exception handlers.
///
/// The vector table must use the handlers of `CortexMVariant`. After this, the
/// caller must set the priorities of all exceptions, set PendSV to pending,
/// unmask interrupts, and then only sleep.
pub fn prepare(kernel: &dyn KernelEntry) {
    // Interrupts are already masked, but the below relies on it.
    crate::support::mask_interrupts();

    // SAFETY: This only extends the lifetime. As callers never return,
    // and Tock doesn't unwind, the reference remains valid forever.
    let kernel = unsafe {
        core::mem::transmute::<*const (dyn KernelEntry + '_), *const (dyn KernelEntry + 'static)>(
            kernel,
        )
    };
    // SAFETY: Interrupts are masked, so no handler reads this concurrently.
    unsafe { *KERNEL.0.get() = Some(kernel) };
}

/// Called by the handler of SysTick and all interrupts.
///
/// The handler already set PendSV to pending, and saved the registers of the
/// process if one was live.
///
/// An interrupt whose priority is above the kernel's must not use that handler.
///
/// # Safety
///
/// - Must only be called by that handler, which must be a context of the
///   kernel: see the [module documentation](self).
/// - [`prepare()`] must have returned. That holds for these handlers, as they
///   are masked from reset until `run()`, and
///   [`unmask_interrupts()`](crate::support::unmask_interrupts) requires it.
/// - The handler must meet the requirements of [`KernelEntry::interrupt()`].
pub unsafe extern "C" fn interrupt() {
    // SAFETY: The caller guarantees all requirements of `kernel()` and of
    // `KernelEntry::interrupt()`.
    unsafe {
        // `None` for SysTick, which precedes the interrupts.
        kernel().interrupt(
            crate::support::exception_number()
                .checked_sub(16)
                .map(|n| n as u32),
        );
    }
}

/// Called by the handler of SVCall, after it saved the registers of a process.
///
/// If no process is live after this, the handler sets PendSV to pending.
///
/// # Safety
///
/// - Must only be called by that handler, which must be a context of the
///   kernel: see the [module documentation](self).
/// - [`prepare()`] must have returned. That holds for these handlers, as they
///   are masked from reset until `run()`, and
///   [`unmask_interrupts()`](crate::support::unmask_interrupts) requires it.
/// - The handler must meet the requirements of [`KernelEntry::process_stopped()`].
pub unsafe extern "C" fn syscall() {
    // SAFETY: The caller guarantees all requirements of `kernel()` and of
    // `KernelEntry::process_stopped()`.
    unsafe { kernel().process_stopped() };
}

/// Called by the handler of PendSV.
///
/// If no process is live after this, the handler must return to the idle loop.
///
/// # Safety
///
/// - Must only be called by that handler, which must be a context of the
///   kernel: see the [module documentation](self).
/// - [`prepare()`] must have returned. That holds for these handlers, as they
///   are masked from reset until `run()`, and
///   [`unmask_interrupts()`](crate::support::unmask_interrupts) requires it.
/// - The handler must meet the requirements of [`KernelEntry::schedule()`].
pub unsafe extern "C" fn schedule() {
    // SAFETY: The caller guarantees all requirements of `kernel()` and of
    // `KernelEntry::schedule()`.
    match unsafe { kernel().schedule() } {
        Next::Process | Next::Sleep => {}
        // Pending interrupts have a higher priority, and execute first.
        Next::Again => crate::scb::set_pendsv_pending(),
    }
}

/// Called by the handler of hard faults if a process was executing.
///
/// This only records the fault. The handler must ensure that
/// `KernelEntry::process_stopped()` is called before any other handler executes.
pub extern "C" fn process_fault() {
    crate::syscall::record_app_hard_fault();
}
