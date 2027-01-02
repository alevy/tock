// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! Execute the kernel from exception handlers on ARMv7-M.
//!
//! See [`cortexm::direct`] for how this works. This is also used on ARMv8-M
//! Mainline. Handlers are kept from preempting each other with BASEPRI rather
//! than by sharing one priority, which leaves the priorities free for ordering
//! them:
//!
//! | Exception               | Priority            |
//! |-------------------------|---------------------|
//! | Interrupts that don't   | 0, never masked     |
//! | involve the kernel      |                     |
//! | SVCall                  | [`SVCALL_PRIORITY`] |
//! | SysTick, all other      | [`INTERRUPT_PRIORITY`] or lower |
//! | interrupts              |                     |
//! | PendSV                  | lowest              |
//!
//! Each handler of the kernel first raises BASEPRI to [`SVCALL_PRIORITY`], which
//! masks all of the kernel's handlers. An exception is only taken between
//! instructions, so a handler of higher priority either executes entirely before
//! that, or not until BASEPRI is lowered again. The priorities thus only decide
//! the order in which pending handlers execute.
//!
//! SVCall has the highest priority of those, so a system call or fault of a
//! process is always handled before any interrupt.
//!
//! Interrupts of priority 0 are never masked. Their handlers can preempt the
//! kernel anywhere, and so must not use any of its state. See [`run_with()`].
//!
//! Both priorities are multiples of `0x20`, as hardware may only implement the
//! upper three bits of a priority.

use cortexm::direct::{interrupt, schedule, syscall};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortexm::syscall::LIVE_PROCESS;
use kernel::platform::chip::KernelEntry;

/// Priority of SVCall, and what handlers of the kernel set BASEPRI to.
pub const SVCALL_PRIORITY: u8 = 0x20;

/// Default priority of SysTick and interrupts.
pub const INTERRUPT_PRIORITY: u8 = 0x40;

/// Start executing the kernel from exception handlers.
pub fn run(kernel: &dyn KernelEntry) -> ! {
    // SAFETY: No interrupts are above the kernel.
    unsafe { run_with(kernel, &[]) }
}

/// Start executing the kernel from exception handlers. The handlers of the
/// interrupts in `above_kernel` can preempt the kernel.
///
/// # Safety
///
/// The vector table must have a dedicated handler for each interrupt in
/// `above_kernel`. Those handlers execute concurrently with the kernel, so
/// they must not call into it, nor access any state that it uses. To notify
/// the kernel, they can set another interrupt to pending.
pub unsafe fn run_with(kernel: &dyn KernelEntry, above_kernel: &[u32]) -> ! {
    cortexm::direct::prepare(kernel);
    // A bootloader may have changed any of these.
    cortexm::scb::reset_priority_grouping();
    cortexm::nvic::set_priorities(INTERRUPT_PRIORITY, above_kernel);
    cortexm::scb::set_priorities(SVCALL_PRIORITY, INTERRUPT_PRIORITY);
    cortexm::scb::set_pendsv_pending();
    // SAFETY: `prepare()` was called, and the priorities are as the handlers
    // expect.
    unsafe { cortexm::support::unmask_interrupts() };

    // The idle loop. PendSV is taken before this, and returns here if there is
    // nothing to do.
    loop {
        cortexm::support::wfi(&kernel::create_capability!(
            kernel::capabilities::CpuStateControlCapability
        ));
    }
}

/// Called by the handler of hard faults if a process was executing.
#[cfg(all(target_arch = "arm", target_os = "none"))]
extern "C" fn process_fault() {
    cortexm::direct::process_fault();
    // The handler of SVCall handles the fault, before that of any interrupt.
    cortexm::scb::set_svcall_pending();
}

/// Assembly to keep handlers of the kernel from preempting this one. Clobbers
/// `r0`.
///
/// One of higher priority can still execute between these two instructions. It
/// then does so entirely, and leaves all registers as they were.
#[cfg(all(target_arch = "arm", target_os = "none"))]
macro_rules! mask {
    () => {
        "
    movs  r0, #{mask}
    msr   BASEPRI, r0
        "
    };
}

/// Assembly to let other handlers of the kernel execute, before returning.
/// Clobbers `r1`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
macro_rules! unmask {
    () => {
        "
    movs  r1, #0
    msr   BASEPRI, r1
        "
    };
}

/// Assembly to save the registers of the live process, which is in `r0`.
///
/// Expects `r1` to be the address of `LIVE_PROCESS`, and clears that. Clobbers
/// `r1` and `r2`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
macro_rules! save_live_process {
    () => {
        "
    movs  r2, #0
    str   r2, [r1]                    // LIVE_PROCESS = null
    mrs   r2, psp
    str   r2, [r0, #{psp}]            // state.psp = PSP
    add   r1, r0, #{regs}
    stmia r1, {{r4-r11}}              // state.regs = r4-r11
        "
    };
}

/// Assembly to load the registers of the live process, which is in `r0`.
///
/// Clobbers `r1`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
macro_rules! load_live_process {
    () => {
        "
    ldr   r1, [r0, #{psp}]
    msr   psp, r1                     // PSP = state.psp
    add   r1, r0, #{regs}
    ldmia r1, {{r4-r11}}              // r4-r11 = state.regs
        "
    };
}

/// Handler of SysTick and all interrupts.
///
/// # Safety
///
/// Must only be called by hardware, as an exception handler. `r4`-`r11` are
/// preserved, and hardware saved all other registers.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
pub unsafe extern "C" fn interrupt_handler() {
    core::arch::naked_asm!(
        "
        ",
        mask!(),
        "
    ldr   r1, ={live}                 // r1 = &LIVE_PROCESS
    ldr   r0, [r1]                    // r0 = LIVE_PROCESS
    ldr   r3, =0xE000ED04             // r3 = &SCB.ICSR
    mov   r2, #0x10000000
    str   r2, [r3]                    // ICSR = PENDSVSET
    // No process is live if the CPU was idle, if PendSV was already pending, or
    // if this preempted a handler that is about to return.
    cbz   r0, 100f
        ",
        save_live_process!(),
        "
100:
    push  {{r3, lr}}                  // r3 only keeps the stack aligned
    bl    {interrupt}
    // Complete all writes before returning, so that a peripheral has deasserted
    // its interrupt. This is also required by erratum 838869 of the Cortex-M4.
    dsb
        ",
        unmask!(),
        "
    pop   {{r3, pc}}
        ",
        mask = const SVCALL_PRIORITY,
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
        mask!(),
        "
    // A process is always live: nothing that stops it can execute between it
    // and this handler.
    ldr   r1, ={live}                 // r1 = &LIVE_PROCESS
    ldr   r0, [r1]                    // r0 = LIVE_PROCESS
        ",
        save_live_process!(),
        "
    push  {{r3, lr}}                  // r3 only keeps the stack aligned
    bl    {syscall}
    ldr   r0, ={live}
    ldr   r0, [r0]                    // r0 = LIVE_PROCESS
    cbz   r0, 101f
        ",
        load_live_process!(),
        "
    dsb                               // See interrupt_handler
        ",
        unmask!(),
        "
    pop   {{r3, pc}}

101:
    // The process can't continue right away.
    ldr   r0, =0xE000ED04             // r0 = &SCB.ICSR
    mov   r1, #0x10000000
    str   r1, [r0]                    // ICSR = PENDSVSET
    dsb
        ",
        unmask!(),
        "
    pop   {{r3, pc}}
        ",
        mask = const SVCALL_PRIORITY,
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
        mask!(),
        "
    // No process is live, so there are no registers to save.
    push  {{r3, lr}}                  // r3 only keeps the stack aligned
    bl    {schedule}
    pop   {{r3, lr}}
    ldr   r0, ={live}
    ldr   r0, [r0]                    // r0 = LIVE_PROCESS
    cbz   r0, 100f
        ",
        load_live_process!(),
        "
    // Execute thread mode unprivileged, and on the process stack. This makes a
    // difference if this was taken from the idle loop.
    mrs   r0, CONTROL
    orr   r0, r0, #1                  // CONTROL.nPriv = 1
    msr   CONTROL, r0
    isb
    orr   lr, lr, #4                  // EXC_RETURN.SPSEL = 1

    dsb                               // See interrupt_handler

    // An interrupt can occur between unmasking and returning. As the registers
    // are those of the process, its handler can save them. It also sets PendSV
    // to pending, so that this handler executes again after returning here.
        ",
        unmask!(),
        "
    bx    lr

100:
    // Return to the idle loop. If anything is pending, its handler executes
    // instead. The idle loop is privileged, and uses the main stack but no
    // floating point.
    mrs   r0, CONTROL
    bic   r0, r0, #1                  // CONTROL.nPriv = 0
    msr   CONTROL, r0
    isb
    bic   lr, lr, #4                  // EXC_RETURN.SPSEL = 0
    orr   lr, lr, #16                 // EXC_RETURN.FType = 1
    dsb                               // See interrupt_handler
        ",
        unmask!(),
        "
    bx    lr
        ",
        mask = const SVCALL_PRIORITY,
        live = sym LIVE_PROCESS,
        psp = const cortexm::syscall::CortexMStoredState::PSP_OFFSET,
        regs = const cortexm::syscall::CortexMStoredState::REGS_OFFSET,
        schedule = sym schedule,
    );
}

/// Handler of hard faults.
///
/// # Safety
///
/// Must only be called by hardware, as an exception handler.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[unsafe(naked)]
pub unsafe extern "C" fn hard_fault_handler() {
    core::arch::naked_asm!(
        "
    tst   lr, #4                      // EXC_RETURN.SPSEL
    beq   100f
    b     {process_fault}             // Returns from the exception.

100:
    // The kernel was executing. Pass its exception frame, and whether the stack
    // overflowed.
    //
    // For the latter, look at the `LSPERR` and `STKERR` bits of the BusFault Status
    // Register (BFSR). They indicate that the hardware had trouble stacking the
    // exception frame. If so, then we cannot use this stack while handling this
    // fault or we will trigger another fault.
    mrs   r0, msp
    ldr   r1, =0xE000ED29             // r1 = &SCB.BFSR
    ldrb  r1, [r1]
    ands  r1, r1, #0x30               // r1 = BFSR & (LSPERR | STKERR)
    // To make room for a panic!() handler stack, we just re-use the kernel's
    // original stack. This should in theory leave the bottom of the stack where
    // the problem occurred untouched should one want to further debug.
    itt   ne
    ldrne r2, =_estack
    movne sp, r2
    b     {kernel_fault}              // Never returns.
        ",
        kernel_fault = sym crate::hard_fault_handler_arm_v7m_kernel,
        process_fault = sym process_fault,
    );
}

///////////////////////////////////////////////////////////////////
// Mock implementations for running tests on CI.
///////////////////////////////////////////////////////////////////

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
