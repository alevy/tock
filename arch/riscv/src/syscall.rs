// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! Kernel-userland system call interface for RISC-V architecture.

use core::fmt::Write;
use core::marker::PhantomData;
use core::mem::size_of;
use core::ops::Range;
use core::sync::atomic::Ordering;

use crate::csr::mcause;
use crate::interrupt_controller::{Clint, InterruptController};
use kernel::errorcode::ErrorCode;
use kernel::syscall::ContextSwitchReason;
use tock_registers_v0::LocalRegisterCopy;

/// This holds all of the state that the kernel must keep for the process when
/// the process is not executing.
///
/// On rv32i, this will be all `u32`s. On rv64i, these will be `u64`s.
#[derive(Default)]
#[repr(C)]
pub struct RiscvStoredState {
    /// Store all of the app registers.
    regs: [usize; 31],

    /// This holds the PC value of the app when the exception/syscall/interrupt
    /// occurred. We also use this to set the PC that the app should start
    /// executing at when it is resumed/started.
    pc: usize,

    /// We need to store the mcause CSR between when the trap occurs and after
    /// we exit the trap handler and resume the context switching code.
    mcause: usize,

    /// We need to store the mtval CSR for the process in case the mcause
    /// indicates a fault. In that case, the mtval contains useful debugging
    /// information.
    mtval: usize,
}

// Named offsets into the stored state registers. These needs to be kept in
// sync with the assembly in the `direct` module.
const R_RA: usize = 0;
const R_SP: usize = 1;
const R_A0: usize = 9;
const R_A1: usize = 10;
const R_A2: usize = 11;
const R_A3: usize = 12;
const R_A4: usize = 13;

/// Value of `mcause` which indicates an interrupt, with exception code 0.
const INTERRUPT_CAUSE: usize = 1 << (crate::XLEN - 1);

/// Values for encoding the stored state buffer in a binary slice.
const VERSION: usize = 1;
const STORED_STATE_SIZE: usize = size_of::<RiscvStoredState>();
#[cfg(target_arch = "riscv32")]
const TAG: [u8; 4] = *b"rv5i";
#[cfg(target_arch = "riscv64")]
const TAG: [u8; 8] = *b"rv64i___";
#[cfg(not(riscv))]
const TAG: [u8; 8] = *b"noopnoop";
const METADATA_LEN: usize = 3;

const VERSION_IDX: usize = 0;
const SIZE_IDX: usize = 1;
const TAG_IDX: usize = 2;
const PC_IDX: usize = 3;
const MCAUSE_IDX: usize = 4;
const MTVAL_IDX: usize = 5;
const REGS_IDX: usize = 6;
const REGS_RANGE: Range<usize> = REGS_IDX..REGS_IDX + 31;

const USIZE_SZ: usize = size_of::<usize>();
fn usize_byte_range(index: usize) -> Range<usize> {
    index * USIZE_SZ..(index + 1) * USIZE_SZ
}

fn usize_from_u8_slice(slice: &[u8], index: usize) -> Result<usize, ErrorCode> {
    let range = usize_byte_range(index);
    Ok(usize::from_le_bytes(
        slice
            .get(range)
            .ok_or(ErrorCode::SIZE)?
            .try_into()
            .or(Err(ErrorCode::FAIL))?,
    ))
}

fn write_usize_to_u8_slice(val: usize, slice: &mut [u8], index: usize) {
    let range = usize_byte_range(index);
    slice[range].copy_from_slice(&val.to_le_bytes());
}

impl core::convert::TryFrom<&[u8]> for RiscvStoredState {
    type Error = ErrorCode;
    fn try_from(ss: &[u8]) -> Result<RiscvStoredState, Self::Error> {
        if ss.len() == STORED_STATE_SIZE + METADATA_LEN * USIZE_SZ
            && usize_from_u8_slice(ss, VERSION_IDX)? == VERSION
            && usize_from_u8_slice(ss, SIZE_IDX)? == STORED_STATE_SIZE
            && usize_from_u8_slice(ss, TAG_IDX)? == usize::from_le_bytes(TAG)
        {
            let mut res = RiscvStoredState {
                regs: [0; 31],
                pc: (usize_from_u8_slice(ss, PC_IDX)?),
                mcause: usize_from_u8_slice(ss, MCAUSE_IDX)?,
                mtval: usize_from_u8_slice(ss, MTVAL_IDX)?,
            };
            for (i, v) in (REGS_RANGE).enumerate() {
                res.regs[i] = usize_from_u8_slice(ss, v)?;
            }
            Ok(res)
        } else {
            Err(ErrorCode::FAIL)
        }
    }
}

/// Helper function for encoding a syscall return into registers.
///
/// This is a helper function to wrap the differences between rv32i and rv64i.
#[cfg(target_arch = "riscv32")]
fn encode_syscall_return_helper(
    return_value: kernel::syscall::SyscallReturn,
    a0: &mut usize,
    a1: &mut usize,
    a2: &mut usize,
    a3: &mut usize,
) {
    // Convert the `&mut usize` references to `&mut u32`s.
    let a0_u32 = kernel::utilities::helpers::usize_as_native_mut(a0);
    let a1_u32 = kernel::utilities::helpers::usize_as_native_mut(a1);
    let a2_u32 = kernel::utilities::helpers::usize_as_native_mut(a2);
    let a3_u32 = kernel::utilities::helpers::usize_as_native_mut(a3);

    kernel::utilities::arch_helpers::encode_syscall_return_trd104(
        &return_value.into(),
        a0_u32,
        a1_u32,
        a2_u32,
        a3_u32,
    );
}

#[cfg(target_arch = "riscv64")]
fn encode_syscall_return_helper(
    return_value: kernel::syscall::SyscallReturn,
    a0: &mut usize,
    a1: &mut usize,
    a2: &mut usize,
    a3: &mut usize,
) {
    // Convert the `&mut usize` references to `&mut u64`s.
    let a0_u64 = kernel::utilities::helpers::usize_as_native_mut(a0);
    let a1_u64 = kernel::utilities::helpers::usize_as_native_mut(a1);
    let a2_u64 = kernel::utilities::helpers::usize_as_native_mut(a2);
    let a3_u64 = kernel::utilities::helpers::usize_as_native_mut(a3);

    kernel::utilities::arch_helpers::encode_syscall_return_trd64bit(
        &return_value.into(),
        a0_u64,
        a1_u64,
        a2_u64,
        a3_u64,
    );
}

#[cfg(not(riscv))]
fn encode_syscall_return_helper(
    _return_value: kernel::syscall::SyscallReturn,
    _a0: &mut usize,
    _a1: &mut usize,
    _a2: &mut usize,
    _a3: &mut usize,
) {
    unimplemented!()
}

/// Helper to convert registers to a [`Syscall`](kernel::syscall::Syscall).
///
/// The helper wraps both rv32i and rv64i support.
#[cfg(target_arch = "riscv32")]
fn syscall_from_register_arguments_helper(
    syscall_number: usize,
    r0: usize,
    r1: usize,
    r2: usize,
    r3: usize,
) -> Option<kernel::syscall::Syscall> {
    kernel::utilities::arch_helpers::syscall_from_register_arguments_trd104(
        syscall_number as u8,
        r0,
        r1.into(),
        r2.into(),
        r3.into(),
    )
}

#[cfg(target_arch = "riscv64")]
fn syscall_from_register_arguments_helper(
    syscall_number: usize,
    r0: usize,
    r1: usize,
    r2: usize,
    r3: usize,
) -> Option<kernel::syscall::Syscall> {
    kernel::utilities::arch_helpers::syscall_from_register_arguments_trd64bit(
        syscall_number as u8,
        r0,
        r1.into(),
        r2.into(),
        r3.into(),
    )
}

#[cfg(not(riscv))]
fn syscall_from_register_arguments_helper(
    _syscall_number: usize,
    _r0: usize,
    _r1: usize,
    _r2: usize,
    _r3: usize,
) -> Option<kernel::syscall::Syscall> {
    unimplemented!()
}

/// Helper to put upcall arguments into registers.
///
/// The helper wraps both rv32i and rv64i support.
#[cfg(target_arch = "riscv32")]
fn encode_upcall_helper(
    upcall: &kernel::process::FunctionCall,
    a0: &mut usize,
    a1: &mut usize,
    a2: &mut usize,
    a3: &mut usize,
) {
    // Convert the `&mut usize` references to `&mut u32`s.
    let a0_u32 = kernel::utilities::helpers::usize_as_native_mut(a0);
    let a1_u32 = kernel::utilities::helpers::usize_as_native_mut(a1);
    let a2_u32 = kernel::utilities::helpers::usize_as_native_mut(a2);
    let a3_u32 = kernel::utilities::helpers::usize_as_native_mut(a3);

    kernel::utilities::arch_helpers::encode_upcall_trd104(upcall, a0_u32, a1_u32, a2_u32, a3_u32);
}

#[cfg(target_arch = "riscv64")]
fn encode_upcall_helper(
    upcall: &kernel::process::FunctionCall,
    a0: &mut usize,
    a1: &mut usize,
    a2: &mut usize,
    a3: &mut usize,
) {
    // Convert the `&mut usize` references to `&mut u64`s.
    let a0_u64 = kernel::utilities::helpers::usize_as_native_mut(a0);
    let a1_u64 = kernel::utilities::helpers::usize_as_native_mut(a1);
    let a2_u64 = kernel::utilities::helpers::usize_as_native_mut(a2);
    let a3_u64 = kernel::utilities::helpers::usize_as_native_mut(a3);

    kernel::utilities::arch_helpers::encode_upcall_trd64bit(upcall, a0_u64, a1_u64, a2_u64, a3_u64);
}

#[cfg(not(riscv))]
fn encode_upcall_helper(
    _upcall: &kernel::process::FunctionCall,
    _a0: &mut usize,
    _a1: &mut usize,
    _a2: &mut usize,
    _a3: &mut usize,
) {
    unimplemented!()
}

/// Implementation of the `UserspaceKernelBoundary` for the RISC-V architecture.
pub struct SysCall<I: InterruptController = Clint>(PhantomData<I>);

impl<I: InterruptController> SysCall<I> {
    pub const fn new() -> SysCall<I> {
        SysCall(PhantomData)
    }

    /// Determine why a process stopped, once a trap saved its state.
    fn switch_reason(state: &mut RiscvStoredState) -> (ContextSwitchReason, Option<*const u8>) {
        let mut cause = LocalRegisterCopy::<usize, mcause::mcause::Register>::new(state.mcause);
        cause.modify(mcause::mcause::reason.val(I::exccode(state.mcause)));

        let ret = match mcause::Trap::from(cause) {
            mcause::Trap::Interrupt(_intr) => {
                // An interrupt occurred while the app was running.
                ContextSwitchReason::Interrupted
            }
            mcause::Trap::Exception(excp) => {
                match excp {
                    // The SiFive HiFive1 board allegedly does not support
                    // u-mode, so the m-mode ecall is handled here too.
                    mcause::Exception::UserEnvCall | mcause::Exception::MachineEnvCall => {
                        // Need to increment the PC so when we return we start at the correct
                        // instruction. The hardware does not do this for us.
                        state.pc = state.pc.wrapping_add(4);

                        let syscall = syscall_from_register_arguments_helper(
                            state.regs[R_A4],
                            state.regs[R_A0],
                            state.regs[R_A1],
                            state.regs[R_A2],
                            state.regs[R_A3],
                        );

                        match syscall {
                            Some(s) => ContextSwitchReason::SyscallFired { syscall: s },
                            None => ContextSwitchReason::Fault,
                        }
                    }
                    _ => {
                        // All other exceptions result in faulted state
                        ContextSwitchReason::Fault
                    }
                }
            }
        };
        let new_stack_pointer = state.regs[R_SP];
        (ret, Some(new_stack_pointer as *const u8))
    }
}

impl<I: InterruptController> kernel::syscall::UserspaceKernelBoundary for SysCall<I> {
    type StoredState = RiscvStoredState;

    fn initial_process_app_brk_size(&self) -> usize {
        // The UKB implementation does not use process memory for any
        // context switch state. Therefore, we do not need any process-accessible
        // memory to start with to successfully context switch to the process the
        // first time.
        0
    }

    unsafe fn initialize_process(
        &self,
        accessible_memory_start: *const u8,
        _app_brk: *const u8,
        state: &mut Self::StoredState,
    ) -> Result<(), ()> {
        // Need to clear the stored state when initializing.
        state.regs.iter_mut().for_each(|x| *x = 0);
        state.pc = 0;
        // Zero would be an exception. The kernel can restart a process between when
        // an interrupt stopped it and when it determines why the process stopped,
        // so keep that an interrupt.
        state.mcause = INTERRUPT_CAUSE;

        // The first time the process runs we need to set the initial stack
        // pointer in the sp register.
        //
        // We do not pre-allocate any stack for RISC-V processes.
        state.regs[R_SP] = accessible_memory_start as usize;

        // We do not use memory for UKB, so just return ok.
        Ok(())
    }

    unsafe fn set_syscall_return_value(
        &self,
        _accessible_memory_start: *const u8,
        _app_brk: *const u8,
        state: &mut Self::StoredState,
        return_value: kernel::syscall::SyscallReturn,
    ) -> Result<(), ()> {
        // Encode the system call return value into registers,
        // available for when the process resumes

        // We know these indexes are valid and disjoint, the error
        // case will never actually happen.
        let [a0, a1, a2, a3] = state
            .regs
            .get_disjoint_mut([R_A0, R_A1, R_A2, R_A3])
            .or(Err(()))?;

        encode_syscall_return_helper(return_value, a0, a1, a2, a3);

        // We do not use process memory, so this cannot fail.
        Ok(())
    }

    unsafe fn set_process_function(
        &self,
        _accessible_memory_start: *const u8,
        _app_brk: *const u8,
        state: &mut RiscvStoredState,
        callback: kernel::process::FunctionCall,
    ) -> Result<(), ()> {
        // Set the register state for the application when it starts
        // executing. These are the argument registers.

        // We know these indexes are valid and disjoint, the error
        // case will never actually happen.
        let [a0, a1, a2, a3] = state
            .regs
            .get_disjoint_mut([R_A0, R_A1, R_A2, R_A3])
            .or(Err(()))?;

        encode_upcall_helper(&callback, a0, a1, a2, a3);

        // We also need to set the return address (ra) register so that the new
        // function that the process is running returns to the correct location.
        // Note, however, that if this function happens to be the first time the
        // process is executing then `state.pc` is invalid/useless, but the
        // application must ignore it anyway since there is nothing logically
        // for it to return to. So this doesn't hurt anything.
        state.regs[R_RA] = state.pc;

        // Save the PC we expect to execute.
        state.pc = callback.pc.addr();

        Ok(())
    }

    unsafe fn resume_process(&self, state: &mut RiscvStoredState) {
        crate::direct::LIVE_PROCESS.store(state, Ordering::Relaxed);
    }

    unsafe fn process_stopped(
        &self,
        _accessible_memory_start: *const u8,
        _app_brk: *const u8,
        state: &mut RiscvStoredState,
    ) -> (ContextSwitchReason, Option<*const u8>) {
        Self::switch_reason(state)
    }

    unsafe fn print_context(
        &self,
        _accessible_memory_start: *const u8,
        _app_brk: *const u8,
        state: &RiscvStoredState,
        writer: &mut dyn Write,
    ) {
        let _ = writer.write_fmt(format_args!(
            "\
             \r\n R0 : {:#0width$X}    R16: {:#0width$X}\
             \r\n R1 : {:#0width$X}    R17: {:#0width$X}\
             \r\n R2 : {:#0width$X}    R18: {:#0width$X}\
             \r\n R3 : {:#0width$X}    R19: {:#0width$X}\
             \r\n R4 : {:#0width$X}    R20: {:#0width$X}\
             \r\n R5 : {:#0width$X}    R21: {:#0width$X}\
             \r\n R6 : {:#0width$X}    R22: {:#0width$X}\
             \r\n R7 : {:#0width$X}    R23: {:#0width$X}\
             \r\n R8 : {:#0width$X}    R24: {:#0width$X}\
             \r\n R9 : {:#0width$X}    R25: {:#0width$X}\
             \r\n R10: {:#0width$X}    R26: {:#0width$X}\
             \r\n R11: {:#0width$X}    R27: {:#0width$X}\
             \r\n R12: {:#0width$X}    R28: {:#0width$X}\
             \r\n R13: {:#0width$X}    R29: {:#0width$X}\
             \r\n R14: {:#0width$X}    R30: {:#0width$X}\
             \r\n R15: {:#0width$X}    R31: {:#0width$X}\
             \r\n PC : {:#0width$X}\
             \r\n\
             \r\n mcause: {:#0width$X} (",
            0,
            state.regs[15],
            state.regs[0],
            state.regs[16],
            state.regs[1],
            state.regs[17],
            state.regs[2],
            state.regs[18],
            state.regs[3],
            state.regs[19],
            state.regs[4],
            state.regs[20],
            state.regs[5],
            state.regs[21],
            state.regs[6],
            state.regs[22],
            state.regs[7],
            state.regs[23],
            state.regs[8],
            state.regs[24],
            state.regs[9],
            state.regs[25],
            state.regs[10],
            state.regs[26],
            state.regs[11],
            state.regs[27],
            state.regs[12],
            state.regs[28],
            state.regs[13],
            state.regs[29],
            state.regs[14],
            state.regs[30],
            state.pc,
            state.mcause,
            width = (crate::XLEN / 4) + 2,
        ));
        crate::print_mcause(mcause::Trap::from(state.mcause), writer);
        let _ = writer.write_fmt(format_args!(
            ")\
             \r\n mtval:  {:#0width$X}\
             \r\n\r\n",
            state.mtval,
            width = (crate::XLEN / 4) + 2,
        ));
    }

    fn store_context(&self, state: &RiscvStoredState, out: &mut [u8]) -> Result<usize, ErrorCode> {
        const U32_SZ: usize = size_of::<usize>();
        if out.len() >= STORED_STATE_SIZE + METADATA_LEN * U32_SZ {
            write_usize_to_u8_slice(VERSION, out, VERSION_IDX);
            write_usize_to_u8_slice(STORED_STATE_SIZE, out, SIZE_IDX);
            write_usize_to_u8_slice(usize::from_le_bytes(TAG), out, TAG_IDX);
            write_usize_to_u8_slice(state.pc, out, PC_IDX);
            write_usize_to_u8_slice(state.mcause, out, MCAUSE_IDX);
            write_usize_to_u8_slice(state.mtval, out, MTVAL_IDX);
            for (i, v) in state.regs.iter().enumerate() {
                write_usize_to_u8_slice(*v, out, REGS_IDX + i);
            }
            // +3 for pc, mcause, mtval
            Ok((state.regs.len() + 3 + METADATA_LEN) * USIZE_SZ)
        } else {
            Err(ErrorCode::SIZE)
        }
    }
}
