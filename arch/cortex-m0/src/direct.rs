// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Execute the kernel from exception handlers on ARMv6-M.
//!
//! See [`cortexm::direct`] for how this works. On ARMv6-M:
//!
//! - SVCall, SysTick and all interrupts share the highest priority, so they don't
//!   preempt each other. PendSV executes with interrupts masked.
//! - If the handler of an interrupt executes while SVCall is pending, it sets its
//!   own interrupt to pending again and returns. SVCall has the lowest number of
//!   all exceptions of its priority, so it is then taken first.
//! - Software can't set SVCall to pending. So when a process faults, the handler
//!   of hard faults returns to thread mode with interrupts masked, to
//!   `handle_process_fault()` instead of the idle loop.
//!
//! All interrupts thus have one priority, and none can preempt the kernel.

#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortexm::direct::process_fault;
use cortexm::direct::{interrupt, schedule, syscall};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortexm::syscall::LIVE_PROCESS;
use kernel::platform::chip::KernelEntry;

/// Start executing the kernel from exception handlers.
pub fn run(kernel: &dyn KernelEntry) -> ! {
    cortexm::direct::prepare(kernel);
    // The handlers rely on not preempting each other. A bootloader may have
    // changed the priorities.
    cortexm::nvic::set_priorities(0, &[]);
    cortexm::scb::set_priorities(0, 0);
    // SAFETY: Interrupts are masked, and `prepare()` was called.
    unsafe { thread_mode() }
}

/// What thread mode executes, other than processes: the idle loop.
///
/// PendSV is taken from here the first time, and returns here if there is nothing
/// to do.
///
/// # Safety
///
/// Must only be called with interrupts masked and on the main stack, after
/// [`cortexm::direct::prepare()`].
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
unsafe extern "C" fn thread_mode() -> ! {
    core::arch::naked_asm!(
        "
    ldr   r0, =0xE000ED04             // r0 = &SCB.ICSR
    movs  r1, #1
    lsls  r1, r1, #28
    str   r1, [r0]                    // ICSR = PENDSVSET
    dsb
    cpsie i
    isb
    // PendSV is taken before this.
200:
    wfi
    b     200b
        "
    );
}

/// Handle the fault of a process, before any other handler of the kernel executes.
///
/// # Safety
///
/// Must only be called by [`hard_fault_handler()`], by returning here from the
/// exception with interrupts masked, privileged and on the main stack.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
unsafe extern "C" fn handle_process_fault() -> ! {
    core::arch::naked_asm!(
        "
    bl    {process_stopped}
    // If the process continues (such as after a restart), its registers aren't in
    // the CPU, so an interrupt must not save them. `pendsv_handler` loads them.
    ldr   r0, ={live}
    movs  r1, #0
    str   r1, [r0]                    // LIVE_PROCESS = null
    ldr   r0, ={thread_mode}
    bx    r0
        ",
        live = sym LIVE_PROCESS,
        process_stopped = sym syscall,
        thread_mode = sym thread_mode,
    );
}

/// Assembly to save the registers of the live process, which is in `r0`.
///
/// Expects `r1` to be the address of `LIVE_PROCESS`, and clears that. Clobbers
/// `r1`, `r2` and `r4`-`r7`. Nothing needs the values of the latter anymore, as the
/// process only continues with its stored state.
#[cfg(all(target_arch = "arm", target_os = "none"))]
macro_rules! save_live_process {
    () => {
        "
    movs  r2, #0
    str   r2, [r1]                    // LIVE_PROCESS = null
    mrs   r2, psp
    str   r2, [r0, #{psp}]            // state.psp = PSP
    movs  r1, #{regs}
    adds  r1, r1, r0
    stmia r1!, {{r4-r7}}              // state.regs[0..4] = r4-r7
    mov   r4, r8
    mov   r5, r9
    mov   r6, r10
    mov   r7, r11
    stmia r1!, {{r4-r7}}              // state.regs[4..8] = r8-r11
        "
    };
}

/// Assembly to load the registers of the live process, which is in `r0`.
///
/// Clobbers `r1`, and flags.
#[cfg(all(target_arch = "arm", target_os = "none"))]
macro_rules! load_live_process {
    () => {
        "
    ldr   r1, [r0, #{psp}]
    msr   psp, r1                     // PSP = state.psp
    movs  r1, #({regs} + 16)
    adds  r1, r1, r0
    ldmia r1!, {{r4-r7}}
    mov   r8, r4                      // r8-r11 = state.regs[4..8]
    mov   r9, r5
    mov   r10, r6
    mov   r11, r7
    subs  r1, #32
    ldmia r1!, {{r4-r7}}              // r4-r7 = state.regs[0..4]
        "
    };
}

/// Handler of SysTick and all interrupts.
///
/// # Safety
///
/// Must only be called by hardware, as an exception handler. If a process was
/// live, then this only preserves its registers in its stored state. Otherwise,
/// `r4`-`r11` are preserved. Hardware saved all other registers.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
pub unsafe extern "C" fn interrupt_handler() {
    core::arch::naked_asm!(
        "
    // If SVCall is pending, then the process also made a system call. Handle that
    // first, and set this exception to pending again.
    ldr   r3, =0xE000ED04             // r3 = &SCB.ICSR
    ldr   r1, [r3]
    lsls  r1, r1, #11
    lsrs  r1, r1, #23                 // r1 = ICSR.VECTPENDING
    cmp   r1, #11                     // SVCall
    beq   102f

    movs  r2, #1
    lsls  r2, r2, #28
    str   r2, [r3]                    // ICSR = PENDSVSET
    ldr   r1, ={live}                 // r1 = &LIVE_PROCESS
    ldr   r0, [r1]                    // r0 = LIVE_PROCESS
    // No process is live if the CPU was idle, if PendSV was already pending, or
    // if this preempted a handler that is about to return.
    cmp   r0, #0
    beq   100f
        ",
        save_live_process!(),
        "
100:
    push  {{r3, lr}}                  // r3 only keeps the stack aligned
    bl    {interrupt}
    // Complete all writes before returning, so that a peripheral has deasserted
    // its interrupt.
    dsb
    pop   {{r3, pc}}

102:
    movs  r2, #1
    mrs   r1, ipsr
    subs  r1, r1, #16
    bmi   103f
    lsls  r2, r2, r1
    ldr   r3, =0xE000E200
    str   r2, [r3]                    // ISPR = 1 << interrupt number
    dsb
    bx    lr
103:
    lsls  r2, r2, #26
    str   r2, [r3]                    // ICSR = PENDSTSET
    dsb
    bx    lr
        ",
        live = sym LIVE_PROCESS,
        psp = const cortexm::syscall::CortexMStoredState::PSP_OFFSET,
        regs = const cortexm::syscall::CortexMStoredState::REGS_OFFSET,
        interrupt = sym interrupt,
    );
}

/// Handler of system calls.
///
/// # Safety
///
/// Must only be called by hardware, as an exception handler that was taken from
/// a process. The process's `r4`-`r11` are replaced with those in its stored
/// state.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
pub unsafe extern "C" fn svc_handler() {
    core::arch::naked_asm!(
        "
    ldr   r1, ={live}                 // r1 = &LIVE_PROCESS
    ldr   r0, [r1]                    // r0 = LIVE_PROCESS
    // No process is live if taking this exception faulted. That was handled, but
    // this exception remained pending.
    cmp   r0, #0
    beq   102f
        ",
        save_live_process!(),
        "
    push  {{r3, lr}}                  // r3 only keeps the stack aligned
    bl    {syscall}
    ldr   r0, ={live}
    ldr   r0, [r0]                    // r0 = LIVE_PROCESS
    cmp   r0, #0
    beq   101f
        ",
        load_live_process!(),
        "
    dsb                               // See interrupt_handler
    pop   {{r3, pc}}

101:
    // The process can't continue right away.
    ldr   r0, =0xE000ED04             // r0 = &SCB.ICSR
    movs  r1, #1
    lsls  r1, r1, #28
    str   r1, [r0]                    // ICSR = PENDSVSET
    dsb
    pop   {{r3, pc}}

102:
    bx    lr
        ",
        live = sym LIVE_PROCESS,
        psp = const cortexm::syscall::CortexMStoredState::PSP_OFFSET,
        regs = const cortexm::syscall::CortexMStoredState::REGS_OFFSET,
        syscall = sym syscall,
    );
}

/// Handler of PendSV, which switches to a process or to the idle loop.
///
/// # Safety
///
/// Must only be called by hardware, as an exception handler that was taken from
/// a process or from the idle loop in [`run()`]. This returns to either.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
pub unsafe extern "C" fn pendsv_handler() {
    core::arch::naked_asm!(
        "
    // No process is live, so there are no registers to save.
    cpsid i
    bl    {schedule}
    ldr   r0, ={live}
    ldr   r0, [r0]                    // r0 = LIVE_PROCESS
    cmp   r0, #0
    beq   100f
        ",
        load_live_process!(),
        "
    // Execute thread mode unprivileged. This makes a difference if this was taken
    // from the idle loop. The other bits of CONTROL are reserved, or ignore writes
    // in handler mode (ARM DDI 0419E B1.4.5).
    movs  r0, #1                      // CONTROL.nPriv = 1
    msr   CONTROL, r0
    isb

    // There is only one way to return to a process, so this doesn't need the
    // original value of lr.
    movs  r0, #2
    mvns  r0, r0                      // r0 = 0xFFFFFFFD: thread mode, using PSP

    dsb                               // See interrupt_handler

    // An interrupt can occur between unmasking and returning. As the registers
    // are those of the process, its handler can save them. It also sets PendSV
    // to pending, so that this handler executes again after returning here.
    cpsie i
    bx    r0

100:
    // Return to the idle loop, which is privileged. If anything is pending, its
    // handler executes instead.
    movs  r0, #0                      // CONTROL.nPriv = 0
    msr   CONTROL, r0
    isb
    movs  r0, #6
    mvns  r0, r0                      // r0 = 0xFFFFFFF9: thread mode, using MSP
    dsb                               // See interrupt_handler
    cpsie i
    bx    r0
        ",
        live = sym LIVE_PROCESS,
        psp = const cortexm::syscall::CortexMStoredState::PSP_OFFSET,
        regs = const cortexm::syscall::CortexMStoredState::REGS_OFFSET,
        schedule = sym schedule,
    );
}

/// Handler of hard faults.
///
/// If a process faulted, this doesn't return to it, not even to have a pending
/// exception taken right away. Its stack may be what caused the fault, and a
/// Cortex-M0+ then faults again, forever. Instead, this returns to
/// `handle_process_fault()` with interrupts masked. For that it uses the
/// exception frame of the idle loop, which is on top of the main stack whenever a
/// process executes.
///
/// # Safety
///
/// Must only be called by hardware, as an exception handler.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
pub unsafe extern "C" fn hard_fault_handler() {
    core::arch::naked_asm!(
        "
    mov   r0, lr
    movs  r1, #4
    tst   r0, r1                      // EXC_RETURN.SPSEL
    beq   200f
    ldr   r1, ={live}                 // r1 = &LIVE_PROCESS
    ldr   r0, [r1]                    // r0 = LIVE_PROCESS
        ",
        save_live_process!(),
        "
    ldr   r0, ={handle_process_fault}
    movs  r1, #1
    bics  r0, r0, r1                  // The PC in a frame has no Thumb bit
    str   r0, [sp, #24]               // frame.pc = handle_process_fault
    bl    {process_fault}
    cpsid i
    // Execute thread mode privileged, so that the CPU can access the main stack.
    // `pendsv_handler` reverts this before it returns to a process.
    movs  r0, #0                      // CONTROL.nPriv = 0
    msr   CONTROL, r0
    isb
    movs  r0, #6
    mvns  r0, r0                      // r0 = 0xFFFFFFF9: thread mode, using MSP
    dsb                               // See interrupt_handler
    bx    r0
200:
    mrs   r0, msp
    ldr   r1, ={kernel_fault}
    bx    r1                          // The kernel was executing. Never returns.
        ",
        live = sym LIVE_PROCESS,
        psp = const cortexm::syscall::CortexMStoredState::PSP_OFFSET,
        regs = const cortexm::syscall::CortexMStoredState::REGS_OFFSET,
        kernel_fault = sym crate::hard_fault_handler_kernel,
        process_fault = sym process_fault,
        handle_process_fault = sym handle_process_fault,
    );
}

///////////////////////////////////////////////////////////////////
// Mock implementations for running tests on CI.
///////////////////////////////////////////////////////////////////

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
unsafe extern "C" fn thread_mode() -> ! {
    unimplemented!()
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub unsafe extern "C" fn interrupt_handler() {
    // SAFETY: Only the hardware calls this, as the caller guarantees.
    unsafe { interrupt() }
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub unsafe extern "C" fn svc_handler() {
    // SAFETY: Only the hardware calls this, as the caller guarantees.
    unsafe { syscall() }
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub unsafe extern "C" fn pendsv_handler() {
    // SAFETY: Only the hardware calls this, as the caller guarantees.
    unsafe { schedule() }
}

#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub unsafe extern "C" fn hard_fault_handler() {
    unimplemented!()
}
