// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2026.

//! RISC-V support for configuring and decoding traps per interrupt controller.

use tock_registers_v0::LocalRegisterCopy;
use tock_registers_v0::interfaces::{Readable, Writeable};

use crate::csr;
use crate::csr::mcause::mcause;
use crate::csr::mtvec::mtvec;

/// Interrupt controller
pub trait InterruptController: Sized {
    /// Returns the interrupt or exception code contained in `mcause`.
    fn exccode(mcause: usize) -> usize {
        LocalRegisterCopy::<usize, mcause::Register>::new(mcause).read(mcause::reason)
    }

    /// Returns the exception code of an interrupt that is pending and enabled, if
    /// there is any.
    ///
    /// With interrupts unmasked, this is an interrupt that would trap.
    fn pending_interrupt() -> Option<u32> {
        let pending = csr::CSR.mip.get() & csr::CSR.mie.get();
        (pending != 0).then(|| pending.trailing_zeros())
    }

    /// Tell the MCU what address the trap handler is located at, and initialize
    /// `mscratch` to zero, indicating kernel execution.
    ///
    /// The trap handler is called on exceptions and for interrupts.
    ///
    /// # Safety
    ///
    /// Must be called before interrupts are enabled.
    unsafe fn configure_trap_handler() {
        // Indicate to the trap handler that we are executing kernel code.
        csr::CSR.mscratch.set(0);

        // Set the machine-mode trap handler. By not configuring an S-mode or U-mode
        // trap handler, this should ensure that all traps are handled by the M-mode
        // handler.
        csr::CSR.mtvec.write(
            mtvec::trap_addr.val(crate::direct::trap_handler::<Self> as *const () as usize >> 2)
                + mtvec::mode::CLEAR,
        );
    }
}

/// CLINT mode
pub enum Clint {}

impl InterruptController for Clint {}

/// CLIC mode, using a single handler for all exceptions and interrupts
pub enum Clic {}

impl InterruptController for Clic {
    fn exccode(mcause: usize) -> usize {
        // The other bits of `mcause::reason` contain the interrupt level and
        // privilege mode before the trap.
        mcause & 0xFF
    }

    fn pending_interrupt() -> Option<u32> {
        crate::clic::Clic::next_pending()
    }

    // Without this, all kernels contain `trap_handler::<Clic>`, as the linker never
    // discards the section it is in.
    #[inline]
    unsafe fn configure_trap_handler() {
        // Indicate to the trap handler that we are executing kernel code.
        csr::CSR.mscratch.set(0);

        csr::CSR.mtvec.write(
            mtvec::trap_addr.val(crate::direct::trap_handler::<Self> as *const () as usize >> 2)
                + mtvec::mode::ClicDirect,
        );
    }
}
