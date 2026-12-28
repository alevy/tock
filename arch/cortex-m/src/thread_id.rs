// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2025.

//! Basic implementation of a thread ID provider for Cortex-M.

use kernel::platform::chip::ThreadIdProvider;

/// Implement the [`ThreadIdProvider`] trait for Cortex-M platforms.
///
/// We assign thread IDs this way:
///
/// - 0: The kernel: initialization in thread mode, and the handlers of all
///   interrupts, SVCall, PendSV and SysTick
/// - 1: NMI and fault handlers
pub enum CortexMThreadIdProvider {}

// SAFETY: Handlers with ID 0 count as a single thread, as none preempts another
// while that executes the kernel: they either share one priority, or mask each
// other. Interrupts are masked throughout initialization. After that, the kernel
// only executes in thread mode while they are masked, to handle the fault of a
// process on ARMv6-M.
//
// ARMv7-M allows a board to give an interrupt a priority above the kernel. Its
// handler has ID 0 as well, though it preempts the kernel anywhere. That is
// part of the safety contract of `cortexv7m::direct::run_with()`: such a
// handler must not access anything that the kernel does.
unsafe impl ThreadIdProvider for CortexMThreadIdProvider {
    fn running_thread_id() -> usize {
        matches!(crate::support::exception_number(), 2..=6) as usize
    }
}
