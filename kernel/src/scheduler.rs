// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Interface for Tock kernel schedulers.

use crate::process::ProcessId;
use crate::process::StoppedExecutingReason;

use core::num::NonZeroU32;

/// Trait which any scheduler must implement.
pub trait Scheduler {
    /// Decide which process to run next.
    ///
    /// The scheduler must decide whether to run a process, and if so, which
    /// one. If the scheduler chooses not to run a process, it can request that
    /// the chip enter sleep mode.
    ///
    /// If the scheduler selects a process to run it must provide its `ProcessId`
    /// and an optional timeslice length in microseconds to provide to that
    /// process. If the timeslice is `None`, the process will be run
    /// cooperatively (i.e. without preemption). Otherwise the process will run
    /// with a timeslice set to the specified length.
    fn next(&self) -> SchedulingDecision;

    /// Inform the scheduler of why the last process stopped executing, and how
    /// long it executed for. Notably, `execution_time_us` will be `None`
    /// if the the scheduler requested this process be run cooperatively.
    fn result(&self, result: StoppedExecutingReason, execution_time_us: Option<u32>);

    /// Ask the scheduler whether to continue trying to execute a process.
    ///
    /// Once a process is scheduled the kernel will try to execute it until it
    /// has no more work to do or exhausts its timeslice. The kernel will call
    /// this function each time before the process continues, to check with the
    /// scheduler if it wants to continue trying to execute this process. If this
    /// returns `false`, then the process stops with a `KernelPreemption`, and the
    /// kernel calls [`Scheduler::next()`] once it has no other work to do.
    ///
    /// `id` is the identifier of the currently active process. `interrupted` is
    /// whether an interrupt was serviced since the process last executed, which
    /// may have made another process ready.
    ///
    /// This only decides between processes. If there are deferred calls that need
    /// to be serviced, the process stops with a `KernelPreemption` in any case.
    ///
    /// Most schedulers can use this default implementation, which causes the
    /// process to stop after an interrupt. A scheduler may ignore `interrupted`
    /// if it would choose the same process again anyway, or if it checks by
    /// itself whether another process should execute instead. The latter also
    /// allows it to notice if the current process made another one ready (such as
    /// in the case of IPC).
    fn continue_process(&self, _id: ProcessId, interrupted: bool) -> bool {
        !interrupted
    }
}

/// Enum representing the actions the scheduler can request in each call to
/// `scheduler.next()`.
#[derive(Copy, Clone)]
pub enum SchedulingDecision {
    /// Tell the kernel to run the specified process with the passed timeslice.
    /// If `None` is passed as a timeslice, the process will be run
    /// cooperatively.
    RunProcess((ProcessId, Option<NonZeroU32>)),

    /// Tell the kernel to go to sleep. Notably, if the scheduler asks the
    /// kernel to sleep when kernel tasks are ready, the kernel will not sleep,
    /// and will instead do those first and then call `next()` again.
    TrySleep,
}
