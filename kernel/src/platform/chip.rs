// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Interfaces for implementing microcontrollers in Tock.

use crate::platform::mpu;
use crate::syscall;
use crate::utilities::io_write::IoWrite;
use core::fmt::Write;
use core::panic::PanicInfo;

/// Interface for individual MCUs.
///
/// The trait defines chip-specific properties of Tock's operation. These
/// include whether and which memory protection mechanism and scheduler_timer to
/// use, how to switch between the kernel and userland applications, and how to
/// handle hardware events.
///
/// Each microcontroller should define a struct and implement this trait.
pub trait Chip {
    /// The particular Memory Protection Unit (MPU) for this chip.
    type MPU: mpu::MPU;

    /// Provider to query the currently running thread ID.
    type ThreadIdProvider: ThreadIdProvider;

    /// The implementation of the interface between userspace and the kernel for
    /// this specific chip. Likely this is architecture specific, but individual
    /// chips may have various custom requirements.
    type UserspaceKernelBoundary: syscall::UserspaceKernelBoundary;

    /// Run any necessary initialization for this chip.
    ///
    /// This should be called first by the board in its `main()` function.
    ///
    /// This should contain any necessary initialization steps, including:
    ///
    /// - Any architecture-specific setup
    /// - Any errata fixes
    /// - Any configuration needed for the chip to continue booting the kernel
    ///
    /// `init()` does not use `&self` so it can be called before the actual
    /// `Chip` is instantiated. These initializations may be needed very soon
    /// after the chip boots, and potentially much before the actual `Chip` can
    /// be created.
    ///
    /// `init()` is marked safe as the implementation must handle any safety
    /// requirements of the underlying initialization steps. As this will be
    /// called very early when the chip boots, it is not useful or reasonable
    /// for the kernel's main function to address any safety requirements.
    fn init();

    /// The kernel calls this function to tell the chip to check for all pending
    /// interrupts and to correctly dispatch them to the peripheral drivers for
    /// the chip.
    ///
    /// This function should loop internally until all interrupts have been
    /// handled. It is ok, however, if an interrupt occurs after the last check
    /// but before this function returns. The kernel will handle this edge case.
    ///
    /// Chips which execute the kernel from exception handlers don't need this.
    fn service_pending_interrupts(&self) {}

    /// Ask the chip to check if there are any pending interrupts.
    ///
    /// Chips which execute the kernel from exception handlers don't need this.
    fn has_pending_interrupts(&self) -> bool {
        false
    }

    /// Service a single interrupt.
    ///
    /// The kernel calls this from [`KernelEntry::interrupt()`]. Only chips which
    /// execute the kernel from exception handlers need this.
    fn service_interrupt(&self, _interrupt: u32) {
        // Only until all chips execute the kernel from exception handlers.
        unimplemented!()
    }

    /// Hand control to the kernel, after the board finished its setup.
    ///
    /// By default this executes the kernel as a loop, which polls for
    /// interrupts and switches to processes.
    ///
    /// A chip can instead execute the kernel from exception handlers. This
    /// function must then arrange for those to call the methods of
    /// [`KernelEntry`], and cause [`KernelEntry::schedule()`] to be called for
    /// the first time.
    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        // Only until all chips execute the kernel from exception handlers.
        loop {
            kernel.loop_operation();
        }
    }

    /// Returns a reference to the implementation for the MPU on this chip.
    fn mpu(&self) -> &Self::MPU;

    /// Returns a reference to the implementation for the interface between
    /// userspace and kernelspace.
    fn userspace_kernel_boundary(&self) -> &Self::UserspaceKernelBoundary;

    /// Called when there is nothing left for the chip to do and it should enter
    /// a low power sleep state. This low power sleep state should allow
    /// interrupts to still be active so that the next interrupt event wakes the
    /// chip and resumes the scheduler.
    ///
    /// The kernel loop calls this with interrupts masked, and expects the CPU to
    /// sleep here.
    ///
    /// [`KernelEntry::schedule()`] also calls this with interrupts masked, and then
    /// returns [`Next::Sleep`]. Depending on the architecture, the CPU then sleeps
    /// in either place:
    ///
    /// - Here. This then returns once an interrupt is pending, without servicing
    ///   it.
    /// - After the exception handler returned. This then only chooses how the CPU
    ///   sleeps.
    ///
    /// All memory that the kernel uses must keep its contents. A chip that wakes
    /// up from a deeper sleep state without them must do so with a reset.
    fn sleep(&self);

    /// Run a function in an atomic state w.r.t. to the current core. This
    /// means that interrupts are disabled so that an interrupt will not fire
    /// during the passed in function's execution, but *does not* make any
    /// guarantees about memory consistency on a multi-core system.
    fn with_interrupts_disabled<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R;

    /// Print out debug information about the current chip state (system
    /// registers, MPU configuration, etc.) to a supplied writer.
    ///
    /// This function may be called across thread boundaries (such as from a
    /// panic handler). As implementors of `Chip` do not have to be `Send` or
    /// `Sync`, `&self` may not be available in these contexts. Therefore, this
    /// function instead accepts an `Option<&Self>` parameter named `this`. In
    /// contexts where `&self` is available, callers should invoke this function
    /// by passing `Some(&self)` to `this`. Otherwise, `this` will be set to
    /// `None`. The implementation of `print_state` may not print certain
    /// information if it depends on runtime-accessible state in `Self`, but
    /// that reference is not provided.
    ///
    /// # Safety
    ///
    /// Implementations may need to access low-level chip-specific hardware that
    /// isn't safe to access during the normal operation of the chip. This
    /// function may only be called from a panic context.
    unsafe fn print_state(this: Option<&Self>, writer: &mut dyn Write);
}

/// Entry points into the kernel for exception handlers. See [`Chip::run()`].
///
/// This is a trait because handlers must get the kernel from a `static`, which
/// can't be generic, while the type of the kernel depends on the board and the
/// chip. So architectures store a `dyn KernelEntry`.
///
/// No method of this trait may be called while another one is executing. Each
/// changes state that the others rely on, such as whether the memory protection
/// is set up for a process. That is why they are `unsafe`. The kernel never
/// unmasks interrupts itself. It returns instead, and [`Next`] says what the
/// handler must do then.
///
/// The kernel isn't `Sync` either. An architecture must only let the contexts
/// that call these methods get a reference to the kernel, and not anything that
/// can preempt them, such as the handler of a fault.
///
/// A process is _live_ from when the kernel passes it to
/// [`UserspaceKernelBoundary::resume_process()`](syscall::UserspaceKernelBoundary::resume_process),
/// until the first exception after that. The handler of that exception must
/// save the registers of the process, and tell the kernel that the process
/// stopped.
///
/// If no process is live after `interrupt()` or `process_stopped()`, then
/// `schedule()` must be called once all pending interrupts are serviced.
pub trait KernelEntry {
    /// A hardware interrupt occurred.
    ///
    /// `interrupt` is `None` for an interrupt which only exists to stop the
    /// process, such as that of the scheduler timer.
    ///
    /// If a process also made a system call or faulted,
    /// [`KernelEntry::process_stopped()`] must be called first, as servicing the
    /// interrupt can restart the process.
    ///
    /// No process is live after this returns.
    ///
    /// # Safety
    ///
    /// Only an exception handler may call this, and only while no other method
    /// of this trait is executing. If a process was live, the handler must have
    /// saved its registers.
    unsafe fn interrupt(&self, interrupt: Option<u32>);

    /// The live process made a system call or faulted.
    ///
    /// If the process can continue, it is live again after this returns.
    ///
    /// # Safety
    ///
    /// Only an exception handler may call this, and only while no other method
    /// of this trait is executing. A process must have been live when the
    /// exception occurred, and the handler must have saved its registers.
    unsafe fn process_stopped(&self);

    /// Do the next thing there is to do: execute one deferred call, choose a
    /// process to execute, or prepare to sleep.
    ///
    /// # Safety
    ///
    /// Only an exception handler may call this, and only while no other method
    /// of this trait is executing, and while no process is live.
    unsafe fn schedule(&self) -> Next;

    /// Execute one iteration of the kernel's main loop.
    ///
    /// Only until all chips execute the kernel from exception handlers.
    fn loop_operation(&self);
}

/// What an exception handler must do after [`KernelEntry::schedule()`].
#[must_use]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Next {
    /// Execute the process that is now live.
    Process,
    /// Service all pending interrupts, then call the kernel again.
    Again,
    /// Sleep until there is an interrupt, service it, then call the kernel again.
    /// The kernel already called [`Chip::sleep()`].
    Sleep,
}

/// Interface for retrieving the currently executing thread.
///
/// This is used to enforce correctness with shared state that has access
/// restrictions (e.g., only a single thread can access a specific value).
///
/// Many embedded platforms are single-core and only permit a single execution
/// thread at a time. However, interrupts can typically occur at any time, and
/// the execution of an interrupt service routine (ISR) constitutes a second
/// thread. Implementations of this trait must be able to differentiate between
/// at minimum the main thread of execution and an ISR execution, but may also
/// consider multiple execution threads if available on a particular device.
///
/// # Safety
///
/// This thread is marked as `unsafe` as implementation must guarantee its
/// correctness. Users of this trait are allowed to make soundness guarantees
/// based on the implementation being correct. Failing to provide a correct
/// implementation can lead to unsound behavior. By implementing this trait,
/// providers are guaranteeing the implementations are always correct for the
/// given hardware platform.
pub unsafe trait ThreadIdProvider {
    /// Return a unique ID for the currently executing thread.
    ///
    /// The unique ID must fit in a `usize` and must be unique and consistent
    /// for the currently running thread. The actual value is opaque and there
    /// is no assumption about the meaning of the assigned IDs. Implementations
    /// are allowed to arbitrarily assign IDs to threads as long as the IDs are
    /// unique and consistent.
    fn running_thread_id() -> usize;
}

/// Interface for handling interrupts on a hardware chip.
///
/// Each board must construct an implementation of this trait to handle specific
/// interrupts. When an interrupt (identified by number) has triggered and
/// should be handled, the implementation of this trait will be called with the
/// interrupt number. The implementation can then handle the interrupt, or
/// return `false` to signify that it does not know how to handle the interrupt.
///
/// This functionality is given this `InterruptService` interface so that
/// multiple objects can be chained together to handle interrupts for a chip.
/// This is useful for code organization and removing the need for duplication
/// when multiple variations of a specific microcontroller exist. Then a shared,
/// base object can handle most interrupts, and variation-specific objects can
/// handle the variation-specific interrupts.
///
/// To simplify structuring the Rust code when using `InterruptService`, the
/// interrupt number should be passed "top-down". That is, an interrupt to be
/// handled will first be passed to the `InterruptService` object that is most
/// specific. If that object cannot handle the interrupt, then it should
/// maintain a reference to the second most specific object, and return by
/// calling to that object to handle the interrupt. This continues until the
/// base object handles the interrupt or decides that the chip does not know how
/// to handle the interrupt. For example, consider a `nRF52840` chip that
/// depends on the `nRF52` crate. If both have specific interrupts they know how
/// to handle, the flow would look like:
///
/// ```ignore
///           +---->nrf52840_peripherals
///           |        |
///           |        |
///           |        v
/// kernel-->nrf52     nrf52_peripherals
/// ```
/// where the kernel instructs the `nrf52` crate to handle interrupts, and if
/// there is an interrupt ready then that interrupt is passed through the
/// InterruptService objects until something can service it.
pub trait InterruptService {
    /// Service an interrupt, if supported by this chip. If this interrupt
    /// number is not supported, return false.
    fn service_interrupt(&self, interrupt: u32) -> bool;
}

/// A default implementation of `InterruptService` that handles nothing and returns `false`.
impl InterruptService for () {
    fn service_interrupt(&self, _interrupt: u32) -> bool {
        false
    }
}

/// Generic operations that clock-like things are expected to support.
pub trait ClockInterface {
    fn is_enabled(&self) -> bool;
    fn enable(&self);
    fn disable(&self);
}

/// Helper struct for interfaces that expect clocks, but have no clock control.
pub struct NoClockControl {}
impl ClockInterface for NoClockControl {
    fn is_enabled(&self) -> bool {
        true
    }
    fn enable(&self) {}
    fn disable(&self) {}
}

/// Instance of NoClockControl for things that need references to
/// `ClockInterface` objects.
pub const NO_CLOCK_CONTROL: NoClockControl = NoClockControl {};

/// Interface for chips to create a synchronous writer for panics.
///
/// Any mechanism that can output a panic message during a panic must implement
/// [`PanicWriter`] to enable the `panic()` functions to write the output. This
/// requires the mechanism to provide a new constructor for the writer that
/// creates a synchronous writer that implements [`IoWrite`].
///
/// This is a dedicated trait because synchronous I/O is only used for panic
/// handling. This allows chips to clearly separate synchronous implementations
/// that are a special case only for panics.
pub trait PanicWriter {
    /// The configuration data the mechanism needs to configure the writer for
    /// panic output.
    type Config;

    /// Create a new synchronous writer capable of sending panic messages.
    ///
    /// The writer must implement [`IoWrite`] (which is just `std:io::Write`
    /// implemented for no_std).
    ///
    /// This function requires a [`PanicInfo`] reference, but the implementation
    /// should not use it. This only enforces that this function is only called
    /// from a panic context and not during normal operation.
    fn create_panic_writer(
        config: Self::Config,
        _panic: &PanicInfo,
    ) -> impl IoWrite + core::fmt::Write;
}
