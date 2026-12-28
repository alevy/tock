// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Execute the kernel from interrupt handlers on x86.
//!
//! After initialization, only processes execute outside of interrupt handlers.
//! Everything that stops a process, be it an interrupt, a system call or an
//! exception, saves its registers and calls into the kernel. The kernel handles
//! that, and then everything else there is to do: it services other interrupts,
//! executes deferred calls, switches processes, or sleeps. This only returns once
//! there is a process to execute.
//!
//! Interrupts remain masked while the kernel executes, except for an instant in
//! `take_pending_interrupt()` and [`wait_for_interrupt()`]. The handler of an
//! interrupt that occurs there only makes a note of it. The kernel services it
//! once it gets to that, so other kernel code never gets interrupted.
//!
//! ## Stacks
//!
//! When something stops a process, the CPU switches to the stack in the `esp0`
//! field of the TSS. That isn't the kernel's stack, but the end of the stored
//! state of the process. The CPU and `handler_entry` save the registers by
//! pushing them there, and only then switch to the kernel's stack.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use kernel::platform::chip::{KernelEntry, Next};

use crate::boundary::UserContext;
use crate::interrupts::{IDT_RESERVED_EXCEPTIONS, SYSCALL_VECTOR};
use crate::registers::bits32::eflags::EFLAGS;
use crate::registers::irq::EXCEPTIONS;

/// The state of the process to execute once the handler returns, or null if the
/// kernel didn't choose one yet.
pub(crate) static LIVE_PROCESS: AtomicPtr<UserContext> = AtomicPtr::new(ptr::null_mut());

/// The stack pointer to use for handlers that stop a process.
static KERNEL_ESP: AtomicU32 = AtomicU32::new(0);

/// The vector of an interrupt that occurred while the kernel executes, and that it
/// still has to service, or zero.
///
/// There is never more than one, as interrupts remain masked while this is set.
/// The interrupt controller keeps track of any others.
static PENDING_INTERRUPT: AtomicU32 = AtomicU32::new(0);

/// The kernel to call from handlers.
struct KernelRef(UnsafeCell<Option<&'static dyn KernelEntry>>);

// SAFETY: This is written once by `run()`, with interrupts masked. After that it
// is only read.
unsafe impl Sync for KernelRef {}

static KERNEL: KernelRef = KernelRef(UnsafeCell::new(None));

/// Get the kernel.
///
/// # Safety
///
/// - [`run()`] must have stored the kernel. Before that there is no kernel, and
///   during it this would race with the write.
/// - The caller must be [`start`], or the handlers after a process stopped, with
///   interrupts masked. The kernel isn't `Sync`, so nothing that can preempt
///   those may hold a reference to it.
unsafe fn kernel() -> &'static dyn KernelEntry {
    // SAFETY: See `KernelRef` for the absence of concurrent writes. The caller
    // guarantees that this is `Some`, and that sharing the reference is sound.
    unsafe { (*KERNEL.0.get()).unwrap_unchecked() }
}

/// Start executing the kernel from interrupt handlers.
///
/// Chips call this from `Chip::run()`. [`crate::init()`] must have been called
/// before. `KernelEntry::interrupt()` passes the interrupt vector to
/// `Chip::service_interrupt()`, which must signal the end of the interrupt to the
/// interrupt controller.
///
/// The chip must implement `Chip::sleep()` with [`wait_for_interrupt()`].
///
/// It's fine for interrupts to be enabled before this. The first one that occurs
/// disables them, and is serviced here.
pub fn run(kernel: &dyn KernelEntry) -> ! {
    // SAFETY: This only extends the lifetime. As this function never returns,
    // and Tock doesn't unwind, the reference remains valid forever.
    let kernel = unsafe {
        core::mem::transmute::<&(dyn KernelEntry + '_), &'static (dyn KernelEntry + 'static)>(
            kernel,
        )
    };

    // SAFETY: The kernel executes in ring 0.
    #[cfg(target_arch = "x86")]
    unsafe {
        crate::registers::irq::disable();
    }

    // SAFETY: Interrupts are masked, so nothing reads this concurrently.
    unsafe { *KERNEL.0.get() = Some(kernel) };

    // SAFETY: The kernel is set up, and interrupts are masked.
    unsafe { start() }
}

/// Get [`LIVE_PROCESS`], and clear it for the next time a process stops.
///
/// This doesn't need an atomic swap, as interrupts are masked.
fn take_live_process() -> *mut UserContext {
    let state = LIVE_PROCESS.load(Ordering::Relaxed);
    LIVE_PROCESS.store(ptr::null_mut(), Ordering::Relaxed);
    state
}

/// Do everything there is to do, until there is a process to execute.
///
/// # Safety
///
/// Same as [`KernelEntry::schedule()`].
unsafe fn schedule_until_process(kernel: &dyn KernelEntry) {
    // SAFETY: Interrupts are masked, so these calls don't overlap with each other.
    // The caller guarantees the rest. `schedule()` is only called again if it
    // didn't make a process live.
    while unsafe { kernel.schedule() } != Next::Process {
        // `Chip::sleep()` waited for an interrupt, so `Next::Sleep` is no different
        // from `Next::Again`.
        while let Some(vector) = take_pending_interrupt() {
            // SAFETY: As above.
            unsafe { kernel.interrupt(Some(vector)) };
        }
    }
}

/// Called by [`start`]. Returns the process to execute.
///
/// # Safety
///
/// Must only be called by [`start`].
unsafe extern "C" fn schedule() -> *mut UserContext {
    // SAFETY: `start()` is only called once the kernel is set up, with interrupts
    // masked. No process is live yet, and nothing else calls into the kernel.
    unsafe { schedule_until_process(kernel()) };
    take_live_process()
}

/// Called by [`handler_entry`] after a process stopped. Returns the process to
/// execute.
///
/// # Safety
///
/// Must only be called by that handler, after it saved the registers of the
/// process that was live.
unsafe extern "C" fn process_trap(vector: u32) -> *mut UserContext {
    // SAFETY: Processes only execute once the kernel is set up. The caller is a
    // handler, which masks interrupts.
    let kernel = unsafe { kernel() };
    // SAFETY: Interrupts are masked in the handlers, so these calls don't overlap
    // with each other, nor with other exceptions. The caller saved the registers
    // of the process, and `schedule()` is only called if no process is live.
    unsafe {
        if vector < u32::from(IDT_RESERVED_EXCEPTIONS) || vector == u32::from(SYSCALL_VECTOR) {
            // The process faulted or made a system call.
            kernel.process_stopped();
        } else {
            kernel.interrupt(Some(vector));
        }
        if LIVE_PROCESS.load(Ordering::Relaxed).is_null() {
            schedule_until_process(kernel);
        }
    }
    take_live_process()
}

/// What is on the stack after an interrupt or exception in the kernel.
#[repr(C)]
struct KernelFrame {
    vector: u32,
    err_code: u32,
    eip: u32,
    cs: u32,
    eflags: u32,
}

/// Called by [`handler_entry`] for an interrupt or exception in the kernel.
extern "C" fn kernel_trap(frame: &mut KernelFrame) {
    if frame.vector < u32::from(IDT_RESERVED_EXCEPTIONS) {
        panic!(
            "{} (error code: {:#x}, eip: {:#x})",
            EXCEPTIONS[frame.vector as usize], frame.err_code, frame.eip
        );
    }
    // The kernel is in `take_pending_interrupt()` or `wait_for_interrupt()`, or the
    // board is still setting up. Keep interrupts masked after returning, so that any
    // others remain pending in the interrupt controller.
    PENDING_INTERRUPT.store(frame.vector, Ordering::Relaxed);
    frame.eflags &= !EFLAGS::FLAGS_IF::SET.mask();
}

/// Get the vector of an interrupt that occurred while the kernel executes.
///
/// The kernel must service this interrupt.
///
/// Asking the interrupt controller would be slow, at least with legacy ones that
/// use I/O ports. Instead, this lets the CPU take an interrupt if there is one,
/// and makes a note of that.
fn take_pending_interrupt() -> Option<u32> {
    if PENDING_INTERRUPT.load(Ordering::Relaxed) == 0 {
        // `sti` only takes effect after the instruction that follows it.
        //
        // SAFETY: The kernel executes in ring 0. `handler_entry` preserves all
        // registers, and `kernel_trap()` only writes to `PENDING_INTERRUPT`.
        // `asm!` assumes that this accesses memory and modifies the flags.
        #[cfg(target_arch = "x86")]
        unsafe {
            core::arch::asm!("sti", "nop", "cli");
        }
    }
    let vector = PENDING_INTERRUPT.load(Ordering::Relaxed);
    PENDING_INTERRUPT.store(0, Ordering::Relaxed);
    (vector != 0).then_some(vector)
}

/// Sleep until an interrupt occurs.
///
/// If an interrupt is already pending, this returns immediately.
pub fn wait_for_interrupt() {
    if PENDING_INTERRUPT.load(Ordering::Relaxed) == 0 {
        // `sti` only takes effect after `hlt`, so any interrupt wakes the CPU.
        //
        // SAFETY: See `take_pending_interrupt()`.
        #[cfg(target_arch = "x86")]
        unsafe {
            core::arch::asm!("sti", "hlt", "cli");
        }
    }
}

/// Execute the first process.
///
/// # Safety
///
/// Must only be called by [`run()`]. The caller's stack frame, and everything
/// above it, remains in use.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn start() -> ! {
    core::arch::naked_asm!(
        "
    # Each time a process stops, its handler uses the stack from here on. The
    # frames of the functions that led here remain, since the kernel is stored in
    # them.
    and     esp, -16
    mov     dword ptr [{kernel_esp}], esp

    call    {schedule}
    jmp     {resume}
        ",
        kernel_esp = sym KERNEL_ESP,
        schedule = sym schedule,
        resume = sym resume,
    );
}

/// Common handler of all interrupts and exceptions.
///
/// # Safety
///
/// Must only be jumped to by the handler stubs, which push the error code (or
/// zero) and the interrupt vector.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn handler_entry() {
    core::arch::naked_asm!(
        "
    # Current stack layout:
    #
    # [esp+24]      SS                  (only if user mode was interrupted)
    # [esp+20]      ESP                 (only if user mode was interrupted)
    # [esp+16]      EFLAGS
    # [esp+12]      CS
    # [esp+8]       EIP
    # [esp+4]       Error code          (maybe zero)
    # [esp]         Interrupt vector

    # The low bits of CS are the ring that was interrupted.
    test    byte ptr [esp+12], 3
    jz      2f

    # A process stopped. ESP points into its `UserContext`, so this saves its
    # registers there.
    pushad

    # Store these using `mov`, as the operand size of a push of a segment register
    # is ambiguous. The upper halves remain zero.
    sub     esp, 16
    mov     word ptr [esp+12], ds
    mov     word ptr [esp+8], es
    mov     word ptr [esp+4], fs
    mov     word ptr [esp], gs

    # Set up the registers that the kernel relies on. The CPU already switched SS
    # to the kernel's data segment. The kernel doesn't use FS and GS.
    # Processes control the direction flag, and compiled code relies on it being
    # clear.
    mov     ebx, dword ptr [esp+48]     # Interrupt vector
    mov     eax, ss
    mov     ds, eax
    mov     es, eax
    cld
    mov     esp, dword ptr [{kernel_esp}]

    # Keep the stack aligned to 16 bytes for the call
    sub     esp, 12
    push    ebx
    call    {process_trap}
    jmp     {resume}

2:
    # The kernel was interrupted, and ESP still points to its stack. The segment
    # registers are those of the kernel.
    push    eax
    push    ecx
    push    edx
    push    ebp
    mov     ebp, esp
    cld

    # Pass a pointer to `KernelFrame`, with the stack aligned to 16 bytes
    lea     eax, [esp+16]
    and     esp, -16
    sub     esp, 12
    push    eax
    call    {kernel_trap}

    mov     esp, ebp
    pop     ebp
    pop     edx
    pop     ecx
    pop     eax

    # Pop interrupt vector and error code
    add     esp, 8
    iretd
        ",
        kernel_esp = sym KERNEL_ESP,
        process_trap = sym process_trap,
        kernel_trap = sym kernel_trap,
        resume = sym resume,
    );
}

/// Return from the handler to a process.
///
/// `eax` points to the stored state of the process.
///
/// # Safety
///
/// Must only be jumped to, with interrupts masked, and with memory protection set
/// up for the process.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn resume() -> ! {
    core::arch::naked_asm!(
        "
    # The next handler pushes the registers here
    lea     ecx, [eax+{context_len}]
    mov     dword ptr [{tss}+{esp0}], ecx

    # Pop everything that `handler_entry` pushed
    mov     esp, eax
    mov     gs, word ptr [esp]
    mov     fs, word ptr [esp+4]
    mov     es, word ptr [esp+8]
    mov     ds, word ptr [esp+12]
    add     esp, 16
    popad

    # Pop interrupt vector and error code
    add     esp, 8
    iretd
        ",
        context_len = const core::mem::size_of::<UserContext>(),
        tss = sym crate::segmentation::TSS_INSTANCE,
        esp0 = const core::mem::offset_of!(
            crate::registers::bits32::task::TaskStateSegment,
            esp0
        ),
    );
}

///////////////////////////////////////////////////////////////////
// Mock implementations for running tests on CI.
///////////////////////////////////////////////////////////////////

#[cfg(not(target_arch = "x86"))]
unsafe extern "C" fn start() -> ! {
    let _ = (
        &KERNEL_ESP,
        schedule as unsafe extern "C" fn() -> _,
        process_trap as unsafe extern "C" fn(_) -> _,
        kernel_trap as extern "C" fn(_),
    );
    unimplemented!()
}
