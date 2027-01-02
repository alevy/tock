// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Execute the kernel from the trap handler on RISC-V.
//!
//! After initialization, only processes execute outside of the trap handler. A
//! trap saves the registers of the process, and calls into the kernel. The kernel
//! handles the trap, and then everything else there is to do: it executes deferred
//! calls, switches processes, or sleeps. This only returns once there is a process
//! to execute.
//!
//! Interrupts remain masked while the kernel executes, so traps never nest. An
//! interrupt that is pending when this returns traps before the process executes
//! anything. After each deferred call, and after sleeping, the trap handler asks the
//! interrupt controller which interrupts are pending, and has the kernel service
//! them. The one exception are faults of the kernel itself, which are left to
//! [`start_trap`](crate::start_trap).
//!
//! `mscratch` points to the stored state of the process while it executes, and is
//! zero while the kernel does.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use kernel::platform::chip::{KernelEntry, Next};
use tock_registers_v0::interfaces::{ReadWriteable, Readable};

use crate::csr::{CSR, mcause, mstatus::mstatus};
use crate::interrupt_controller::InterruptController;
use crate::syscall::RiscvStoredState;

/// The state of the process to execute once the trap handler returns, or null if
/// the kernel didn't choose one yet.
pub(crate) static LIVE_PROCESS: AtomicPtr<RiscvStoredState> = AtomicPtr::new(ptr::null_mut());

/// The stack pointer to use for the trap handler.
static KERNEL_SP: AtomicUsize = AtomicUsize::new(0);

/// The kernel to call from the trap handler.
struct KernelRef(UnsafeCell<Option<&'static dyn KernelEntry>>);

// SAFETY: This is written once by `run()`, before any process executes. The trap
// handler only reads it after that.
unsafe impl Sync for KernelRef {}

static KERNEL: KernelRef = KernelRef(UnsafeCell::new(None));

/// Get the kernel.
///
/// # Safety
///
/// - [`run()`] must have stored the kernel. Before that there is no kernel, and
///   during it this would race with the write.
/// - The caller must be [`start`], or the trap handler after a process stopped, with
///   interrupts masked. The kernel isn't `Sync`, so nothing that can preempt
///   those may hold a reference to it.
unsafe fn kernel() -> &'static dyn KernelEntry {
    // SAFETY: See `KernelRef` for the absence of concurrent writes. The caller
    // guarantees that this is `Some`, and that sharing the reference is sound.
    unsafe { (*KERNEL.0.get()).unwrap_unchecked() }
}

/// Start executing the kernel from the trap handler.
///
/// Chips call this from `Chip::run()`. The chip must have enabled the interrupts
/// it uses in the `mie` CSR, and `KernelEntry::interrupt()` passes the exception
/// code of the interrupt, as in `mcause`, to `Chip::service_interrupt()`.
///
/// `I::configure_trap_handler()` must have been called before. Chips that only
/// support a vector table must have configured [`trap_handler_vectored`] instead.
pub fn run<I: InterruptController>(kernel: &dyn KernelEntry) -> ! {
    CSR.mstatus.modify(mstatus::mie::CLEAR);

    // SAFETY: This only extends the lifetime. As this function never returns,
    // and Tock doesn't unwind, the reference remains valid forever.
    let kernel = unsafe {
        core::mem::transmute::<&(dyn KernelEntry + '_), &'static (dyn KernelEntry + 'static)>(
            kernel,
        )
    };
    // SAFETY: Interrupts are masked, and the trap handler only reads this if a
    // process was executing.
    unsafe { *KERNEL.0.get() = Some(kernel) };

    // SAFETY: The kernel and the trap handler are set up, and interrupts are
    // masked.
    unsafe { start::<I>() }
}

/// Number of bytes of [`trap_handler_vectored`].
pub const VECTOR_TABLE_LEN: usize = 32 * 4;

/// Get [`LIVE_PROCESS`], and clear it for the next trap.
///
/// Not all supported chips have an atomic swap. This doesn't need one, as
/// interrupts are masked.
fn take_live_process() -> *mut RiscvStoredState {
    let state = LIVE_PROCESS.load(Ordering::Relaxed);
    LIVE_PROCESS.store(ptr::null_mut(), Ordering::Relaxed);
    state
}

/// Do everything there is to do, until there is a process to execute.
///
/// # Safety
///
/// Same as [`KernelEntry::schedule()`].
unsafe fn schedule_until_process<I: InterruptController>(kernel: &dyn KernelEntry) {
    // SAFETY: Interrupts are masked, so these calls don't overlap with each other.
    // The caller guarantees the rest. `schedule()` is only called again if it
    // didn't make a process live.
    while unsafe { kernel.schedule() } != Next::Process {
        // `Chip::sleep()` waited for an interrupt, so `Next::Sleep` is no different
        // from `Next::Again`.
        while let Some(interrupt) = I::pending_interrupt() {
            // SAFETY: As above.
            unsafe { kernel.interrupt(Some(interrupt)) };
        }
    }
}

/// Called by [`start`]. Returns the process to execute.
///
/// # Safety
///
/// Must only be called by [`start`].
unsafe extern "C" fn schedule<I: InterruptController>() -> *mut RiscvStoredState {
    // SAFETY: `start()` is only called once the kernel is set up, with interrupts
    // masked. No process is live yet, and nothing else calls into the kernel.
    unsafe { schedule_until_process::<I>(kernel()) };
    take_live_process()
}

/// Called by [`trap_handler`]. Returns the process to execute.
///
/// # Safety
///
/// Must only be called by that handler, after it saved the registers of the
/// process that was live.
unsafe extern "C" fn trap<I: InterruptController>() -> *mut RiscvStoredState {
    // SAFETY: Processes only execute once the kernel is set up. The caller is the
    // trap handler, which masks interrupts.
    let kernel = unsafe { kernel() };
    let cause = CSR.mcause.extract();
    // SAFETY: Interrupts are masked in the trap handler, so these calls don't
    // overlap with each other, nor with other traps. The caller saved the
    // registers of the process, and `schedule()` is only called if no process is
    // live.
    unsafe {
        if cause.is_set(mcause::mcause::is_interrupt) {
            kernel.interrupt(Some(I::exccode(cause.get()) as u32));
        } else {
            // The process made a system call or faulted.
            kernel.process_stopped();
        }
        if LIVE_PROCESS.load(Ordering::Relaxed).is_null() {
            schedule_until_process::<I>(kernel);
        }
    }
    take_live_process()
}

/// Execute the first process.
///
/// # Safety
///
/// Must only be called by [`run()`]. The caller's stack frame, and everything
/// above it, remains in use.
#[cfg(riscv_bare_metal)]
#[unsafe(naked)]
unsafe extern "C" fn start<I: InterruptController>() -> ! {
    core::arch::naked_asm!(
        "
    // Each trap uses the stack from here on. The frames of the functions that led
    // here remain, since the kernel is stored in them.
    la    t0, {kernel_sp}
    .if {XLEN} == 64
    sd    sp, 0(t0)
    .else
    sw    sp, 0(t0)
    .endif

    // Set up mstatus for `mret` in `resume`. Each trap restores these values, so
    // this is only necessary once.
    li    t0, 0x1800              // MPP = 0: return to user mode
    csrc  mstatus, t0
    li    t0, 0x80                // MPIE = 1: enable interrupts when returning
    csrs  mstatus, t0

    call  {schedule}
    tail  {resume}
        ",
        kernel_sp = sym KERNEL_SP,
        schedule = sym schedule::<I>,
        resume = sym resume,
        XLEN = const crate::XLEN,
    );
}

/// Handler of all traps.
///
/// If the kernel was executing, then this leaves it to
/// [`start_trap`](crate::start_trap). That includes any trap before [`run()`].
///
/// # Safety
///
/// Must only be called by hardware, for a trap.
#[cfg(riscv_bare_metal)]
// The linker script aligns the start of this section. `mtvec` requires that this
// is aligned to 64 bytes in CLIC mode, so everything in this section must have a
// size that is a multiple of that.
#[unsafe(link_section = ".riscv.trap")]
#[unsafe(naked)]
pub unsafe extern "C" fn trap_handler<I: InterruptController>() {
    core::arch::naked_asm!(
        "
    // `.macro` is global, so use names that nothing else does.
    .macro direct_sx src, index
    .if {XLEN} == 64
        sd \\src, (\\index)*8(sp)
    .else
        sw \\src, (\\index)*4(sp)
    .endif
    .endm

    csrrw sp, mscratch, sp        // sp = stored state; mscratch = sp
    bnez  sp, 100f

    // The kernel faulted. Undo the swap, and handle this like any other trap in
    // the kernel.
    csrrw sp, mscratch, sp
    tail  {start_trap}

100:
    // Save the registers of the process to its stored state.
    direct_sx x1, 0
    // sp is in mscratch
    direct_sx x3, 2
    direct_sx x4, 3
    direct_sx x5, 4
    direct_sx x6, 5
    direct_sx x7, 6
    direct_sx x8, 7
    direct_sx x9, 8
    direct_sx x10, 9
    direct_sx x11, 10
    direct_sx x12, 11
    direct_sx x13, 12
    direct_sx x14, 13
    direct_sx x15, 14
    direct_sx x16, 15
    direct_sx x17, 16
    direct_sx x18, 17
    direct_sx x19, 18
    direct_sx x20, 19
    direct_sx x21, 20
    direct_sx x22, 21
    direct_sx x23, 22
    direct_sx x24, 23
    direct_sx x25, 24
    direct_sx x26, 25
    direct_sx x27, 26
    direct_sx x28, 27
    direct_sx x29, 28
    direct_sx x30, 29
    direct_sx x31, 30
    csrrw s0, mscratch, zero      // s0 = sp of the process; mscratch = 0
    csrr  s1, mepc
    direct_sx s0, 1
    direct_sx s1, 31
    csrr  s0, mcause
    csrr  s1, mtval
    direct_sx s0, 32
    direct_sx s1, 33

    // Set up the registers that the kernel relies on.
    .option push
    .option norelax
    la    gp, {gp}
    .option pop
    la    t0, {kernel_sp}
    .if {XLEN} == 64
    ld    sp, 0(t0)
    .else
    lw    sp, 0(t0)
    .endif

    call  {trap}
    tail  {resume}

    // What follows in this section may rely on the alignment of its start.
    .balign 64
    .purgem direct_sx
        ",
        start_trap = sym crate::start_trap,
        gp = sym crate::__global_pointer,
        kernel_sp = sym KERNEL_SP,
        trap = sym trap::<I>,
        resume = sym resume,
        XLEN = const crate::XLEN,
    );
}

/// Vector table that calls [`trap_handler`] for all exceptions and interrupts.
///
/// This is for chips that only support vectored mode for `mtvec`. Nothing else may
/// be in the same section, so that this is aligned.
///
/// # Safety
///
/// Must only be used for `mtvec`.
#[cfg(riscv_bare_metal)]
// The linker script aligns the start of this section, as required for `mtvec`.
#[unsafe(link_section = ".riscv.trap_vectored")]
#[unsafe(naked)]
pub unsafe extern "C" fn trap_handler_vectored<I: InterruptController>() {
    core::arch::naked_asm!(
        "
    // Each entry must be 4 bytes long, so neither the assembler nor the linker
    // may compress these.
    .option push
    .option norvc
    .option norelax
    .rept {entries}
    j     {trap_handler}
    .endr
    .option pop
        ",
        entries = const VECTOR_TABLE_LEN / 4,
        trap_handler = sym trap_handler::<I>,
    );
}

/// Return from the trap handler to a process.
///
/// `a0` points to the stored state of the process.
///
/// # Safety
///
/// The memory protection must be set up for the process, and `mstatus` for
/// returning to user mode with interrupts enabled. They must be masked now.
#[cfg(riscv_bare_metal)]
#[unsafe(naked)]
unsafe extern "C" fn resume() -> ! {
    core::arch::naked_asm!(
        "
    .macro direct_lx dest, index
    .if {XLEN} == 64
        ld \\dest, (\\index)*8(sp)
    .else
        lw \\dest, (\\index)*4(sp)
    .endif
    .endm

    csrw  mscratch, a0            // The next trap saves the registers here
    mv    sp, a0
    direct_lx t0, 31
    csrw  mepc, t0
    direct_lx x1, 0
    // sp last, as this uses it
    direct_lx x3, 2
    direct_lx x4, 3
    direct_lx x5, 4
    direct_lx x6, 5
    direct_lx x7, 6
    direct_lx x8, 7
    direct_lx x9, 8
    direct_lx x10, 9
    direct_lx x11, 10
    direct_lx x12, 11
    direct_lx x13, 12
    direct_lx x14, 13
    direct_lx x15, 14
    direct_lx x16, 15
    direct_lx x17, 16
    direct_lx x18, 17
    direct_lx x19, 18
    direct_lx x20, 19
    direct_lx x21, 20
    direct_lx x22, 21
    direct_lx x23, 22
    direct_lx x24, 23
    direct_lx x25, 24
    direct_lx x26, 25
    direct_lx x27, 26
    direct_lx x28, 27
    direct_lx x29, 28
    direct_lx x30, 29
    direct_lx x31, 30
    direct_lx sp, 1
    mret
    .purgem direct_lx
        ",
        XLEN = const crate::XLEN,
    );
}

///////////////////////////////////////////////////////////////////
// Mock implementations for running tests on CI.
///////////////////////////////////////////////////////////////////

#[cfg(not(riscv_bare_metal))]
unsafe extern "C" fn start<I: InterruptController>() -> ! {
    let _ = (schedule::<I> as unsafe extern "C" fn() -> _, &KERNEL_SP);
    unimplemented!()
}

#[cfg(not(riscv_bare_metal))]
pub unsafe extern "C" fn trap_handler<I: InterruptController>() {
    // SAFETY: Only the hardware calls this, as the caller guarantees.
    unsafe { trap::<I>() };
}

#[cfg(not(riscv_bare_metal))]
pub unsafe extern "C" fn trap_handler_vectored<I: InterruptController>() {
    // SAFETY: Only the hardware calls this, as the caller guarantees.
    unsafe { trap::<I>() };
}
