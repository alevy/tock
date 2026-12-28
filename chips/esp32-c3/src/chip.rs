// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

//! High-level setup and interrupt mapping for the chip.

use core::fmt::Write;

use kernel::platform::chip::{Chip, InterruptService, KernelEntry};
use kernel::utilities::StaticRef;
use tock_registers_v0::interfaces::{ReadWriteable, Readable, Writeable};

use rv32i::csr::{self, CSR, mcause, mtvec::mtvec};
use rv32i::direct::trap_handler_vectored;
use rv32i::interrupt_controller::InterruptController;
use rv32i::pmp::{PMPUserMPU, simple::SimplePMP};
use rv32i::syscall::SysCall;

use crate::i2c;
use crate::intc::{Intc, IntcRegisters};
use crate::interrupts;
use crate::rng;
use crate::spi;
use crate::sysreg;
use crate::timg;
use crate::usb_serial_jtag;

pub const I2C0_BASE: StaticRef<i2c::I2cRegisters> =
    unsafe { StaticRef::new(0x6001_3000 as *const i2c::I2cRegisters) };

pub const INTC_BASE: StaticRef<IntcRegisters> =
    unsafe { StaticRef::new(0x600C_2000 as *const IntcRegisters) };

pub const TIMG0_BASE: StaticRef<timg::TimgRegisters> =
    unsafe { StaticRef::new(0x6001_F000 as *const timg::TimgRegisters) };

pub const TIMG1_BASE: StaticRef<timg::TimgRegisters> =
    unsafe { StaticRef::new(0x6002_0000 as *const timg::TimgRegisters) };

pub const USB_SERIAL_JTAG_BASE: StaticRef<usb_serial_jtag::UsbSerialJtagRegisters> =
    unsafe { StaticRef::new(0x6004_3000 as *const usb_serial_jtag::UsbSerialJtagRegisters) };

pub const SPI2_BASE: StaticRef<spi::SpiRegisters> =
    unsafe { StaticRef::new(0x6002_4000 as *const spi::SpiRegisters) };

/// Number of PMP entries available for the "User MPU" implementation.
///
/// Tock uses TOR regions, so each region actually occupies two of these
/// entries; see [`USER_PMP_ENTRIES`].
///
/// The ESP32-C3 chip actually has 16 entries, but it's got a bug: when taking a
/// trap from user-mode, it faults. It seems like this fault only occurs if the
/// trap vector table is not accessible to user-mode in the PMP. This behavior
/// is not compliant with the RISC-V PMP spec. We configure the bottom 2 entries
/// of the PMP to grant execute-only access to user-mode, which fixes this
/// issue.
///
/// This does not provide execute permissions for the rest of the kernel text,
/// and the trap vector only contains jumps to the trap handler.
const USER_PMP_ENTRIES: usize = 14;

/// Process MPU regions, two (TOR) PMP entries each.
///
/// See [`USER_MPU_REGIONS`].
const USER_MPU_REGIONS: usize = USER_PMP_ENTRIES / 2;

/// Size of the vector table at `mtvec`.
///
/// See [`trap_handler_vectored`]. We set up one jump per trap, 32 different
/// traps in total, all non-compressed RISC-V instructions that are 4 byte long.
///
/// We use this value to work around a CPU bug in the ESP32-C3, to allow apps to
/// execute the trap vector. We don't give execute permissions to the rest of
/// kernel text, and the trap vector itself just contains jumps to a single
/// unified handler, so this should be OK.
const TRAP_VECTOR_TABLE_LEN: usize = rv32i::direct::VECTOR_TABLE_LEN;

/// Set the vector table that the last two PMP entries allow processes to execute.
///
/// See [`USER_PMP_ENTRIES`]. This must be the one that `mtvec` points to.
fn set_user_accessible_vector_table(address: usize) {
    let (bottom, top) = (USER_PMP_ENTRIES, USER_PMP_ENTRIES + 1);
    CSR.pmpaddr_set(bottom, address >> 2);
    CSR.pmpaddr_set(top, (address + TRAP_VECTOR_TABLE_LEN) >> 2);
}

pub struct Esp32C3<'a, I: InterruptService + 'a> {
    userspace_kernel_boundary: SysCall,
    pub pmp: PMPUserMPU<USER_MPU_REGIONS, SimplePMP<USER_PMP_ENTRIES>>,
    intc: Intc,
    pic_interrupt_service: &'a I,
}

pub struct Esp32C3DefaultPeripherals<'a> {
    pub uart0: esp32::uart::Uart<'a>,
    pub usb_serial_jtag: usb_serial_jtag::UsbSerialJtag<'a>,
    pub timg0: timg::TimG<'a, timg::Freq20MHz>,
    pub timg1: timg::TimG<'a, timg::Freq20MHz>,
    pub gpio: esp32::gpio::Port<'a>,
    pub rtc_cntl: esp32::rtc_cntl::RtcCntl,
    pub sysreg: sysreg::SysReg,
    pub rng: rng::Rng<'a>,
    pub i2c: i2c::I2c<'a>,
    pub spi: spi::Spi<'a>,
}

impl Esp32C3DefaultPeripherals<'_> {
    pub fn new() -> Self {
        Self {
            uart0: esp32::uart::Uart::new(esp32::uart::UART0_BASE),
            usb_serial_jtag: usb_serial_jtag::UsbSerialJtag::new(USB_SERIAL_JTAG_BASE),
            timg0: timg::TimG::new(TIMG0_BASE, timg::ClockSource::Pll),
            timg1: timg::TimG::new(TIMG1_BASE, timg::ClockSource::Pll),
            gpio: esp32::gpio::Port::new(),
            rtc_cntl: esp32::rtc_cntl::RtcCntl::new(esp32::rtc_cntl::RTC_CNTL_BASE),
            sysreg: sysreg::SysReg::new(),
            rng: rng::Rng::new(),
            i2c: i2c::I2c::new(I2C0_BASE),
            spi: spi::Spi::new(SPI2_BASE),
        }
    }

    pub fn init(&'static self) {
        kernel::deferred_call::DeferredCallClient::register(&self.rng);
        kernel::deferred_call::DeferredCallClient::register(&self.usb_serial_jtag);
    }
}

impl InterruptService for Esp32C3DefaultPeripherals<'_> {
    fn service_interrupt(&self, interrupt: u32) -> bool {
        match interrupt {
            interrupts::IRQ_UART0 => self.uart0.handle_interrupt(),
            interrupts::IRQ_USB_SERIAL_JTAG => self.usb_serial_jtag.handle_interrupt(),

            interrupts::IRQ_TIMER1 => self.timg0.handle_interrupt(),
            interrupts::IRQ_TIMER2 => self.timg1.handle_interrupt(),

            interrupts::IRQ_GPIO | interrupts::IRQ_GPIO_NMI => self.gpio.handle_interrupt(),

            interrupts::IRQ_I2C_EXT0 => self.i2c.handle_interrupt(),
            interrupts::IRQ_SPI2 => self.spi.handle_interrupt(),

            _ => return false,
        }
        true
    }
}

impl<'a, I: InterruptService + 'a> Esp32C3<'a, I> {
    /// Construct a new [`Esp32C3`] chip instance.
    ///
    /// # Safety
    ///
    /// Because this implementation expects exclusive control over the
    /// ESP32-C3's RISC-V PMP hardware used for memory protection, callers must
    /// ensure that only a single instance of this struct exists at any given
    /// time, and that no other code is accessing the PMP CSRs over the duration
    /// that this instance exists.
    pub unsafe fn new(pic_interrupt_service: &'a I) -> Self {
        // The ESP32-C3 seems to have a CPU bug where it requires the PMP to be
        // configured to give user-mode execute permissions on the trap vector;
        // otherwise it just faults. See the comment on [`USER_PMP_ENTRIES`].
        // This dedicates the last two regions (which aren't accessible through
        // `SimplePMP`) to that purpose.
        set_user_accessible_vector_table(trap_handler_vectored::<Intc> as *const () as usize);

        // Configure the last two entries' pmpcfg. Second to last will remain
        // off, as the start address of a TOR region.
        let pmpcfg = CSR.pmpconfig_get(3) & 0x0000_ffff;
        // pmpcfg[4:3] = 0b01 -> TOR
        // pmpcfg[2] = 1 -> execute
        const TOR_EXECUTE: usize = 0b01 << 3 | 1 << 2;
        CSR.pmpconfig_set(3, pmpcfg | TOR_EXECUTE << 24);

        // Let entries 0 to 14 be managed by the `SimplePMP`.
        //
        // SAFETY: we are running on a RISC-V system with a 16-entry PMP at
        // 4-byte granularity, and instantiating `SimplePMP` with
        // `AVAILABLE_ENTRIES = 14` and `GRANULARITY = 4` (to preserve the above
        // two regions working around the trap vector fetch permissions CPU
        // bug). The [`Esp32C3`] is a singleton instance, and as such there are
        // not any other concurrent PMP accessors. The ESP32-C3 deviates from
        // the privileged specs in how overlapping regions should be handled. By
        // wrapping the `SimplePMP` in a `PMPUserMPU` we ensure that we never
        // configure any overlapping regions.
        let pmp = unsafe { SimplePMP::new() }.unwrap();

        Self {
            userspace_kernel_boundary: SysCall::new(),
            pmp: PMPUserMPU::new(pmp),
            intc: Intc::new(INTC_BASE),
            pic_interrupt_service,
        }
    }

    pub fn map_pic_interrupts(&self) {
        // As per the ESP32-C3 reference manual, performing any operations on
        // the interrupt controller register may cause it to go into a
        // "transient" state where its effects on the CPU's MIP interrupt line
        // become unpredictable. It is advised that we disable CPU traps on the
        // interrupt line being asserted by setting MIE = 0, and run a fence
        // instruction after every `intc` register write (which we do in the
        // Intc driver).
        self.with_interrupts_disabled(|| self.intc.map_interrupts());
    }

    pub unsafe fn enable_pic_interrupts(&self) {
        // As per the ESP32-C3 reference manual, performing any operations on
        // the interrupt controller register may cause it to go into a
        // "transient" state where its effects on the CPU's MIP interrupt line
        // become unpredictable. It is advised that we disable CPU traps on the
        // interrupt line being asserted by setting MIE = 0, and run a fence
        // instruction after every `intc` register write (which we do in the
        // Intc driver).
        self.with_interrupts_disabled(|| self.intc.enable_all());
    }

    /// Service all pending interrupts, without unmasking them.
    ///
    /// This is for tests that a board runs before it calls [`Chip::run()`],
    /// while interrupts are still masked.
    pub fn poll_interrupts(&self) {
        while let Some(interrupt) = self.intc.next_pending() {
            self.service_interrupt(interrupt);
        }
    }
}

impl InterruptController for Intc {
    // The CPU doesn't have the `mip` and `mie` CSRs.
    fn pending_interrupt() -> Option<u32> {
        Intc::new(INTC_BASE).next_pending()
    }
}

impl<'a, I: InterruptService + 'a> Chip for Esp32C3<'a, I> {
    type MPU = PMPUserMPU<USER_MPU_REGIONS, SimplePMP<USER_PMP_ENTRIES>>;
    type UserspaceKernelBoundary = SysCall;
    type ThreadIdProvider = rv32i::thread_id::RiscvThreadIdProvider;

    fn init() {}

    // As per the ESP32-C3 reference manual, performing any operations on the
    // interrupt controller register may cause it to go into a "transient" state
    // where its effects on the CPU's MIP interrupt line become unpredictable. It
    // is advised that we disable CPU traps on the interrupt line being asserted
    // by setting `mstatus::MIE = 0`, and run a fence instruction after every
    // `intc` register write (which we do in the Intc driver). `MIE` is always
    // clear when this function is called: the kernel executes with interrupts
    // masked, and the first interrupt before `Chip::run()` masks them too.
    fn service_interrupt(&self, interrupt: u32) {
        // Clear the pending interrupt flag for this IRQ, to catch any new
        // edge-triggered ones being raised while handling this one. This is
        // a no-op for level-triggered interrupts, which need to be cleared
        // by the implementation of [`I::service_interrupt`].
        self.intc.clear_interrupt(interrupt);

        // Run the handler for this particular IRQ source:
        if !self.pic_interrupt_service.service_interrupt(interrupt) {
            panic!("Unhandled interrupt at IRQ {interrupt}");
        }
    }

    fn run(&self, kernel: &dyn KernelEntry) -> ! {
        rv32i::direct::run::<Intc>(kernel)
    }

    fn mpu(&self) -> &Self::MPU {
        &self.pmp
    }

    fn userspace_kernel_boundary(&self) -> &SysCall {
        &self.userspace_kernel_boundary
    }

    fn sleep(&self) {
        unsafe {
            rv32i::support::wfi();
        }
    }

    fn with_interrupts_disabled<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        rv32i::support::with_interrupts_disabled(f)
    }

    unsafe fn print_state(_this: Option<&Self>, writer: &mut dyn Write) {
        let mcval: csr::mcause::Trap = core::convert::From::from(csr::CSR.mcause.extract());
        let _ = writer.write_fmt(format_args!("\r\n---| RISC-V Machine State |---\r\n"));
        let _ = writer.write_fmt(format_args!("Last cause (mcause): "));
        rv32i::print_mcause(mcval, writer);
        let interrupt = csr::CSR.mcause.read(csr::mcause::mcause::is_interrupt);
        let code = csr::CSR.mcause.read(csr::mcause::mcause::reason);
        let _ = writer.write_fmt(format_args!(
            " (interrupt={}, exception code={:#010X})",
            interrupt, code
        ));
        let _ = writer.write_fmt(format_args!(
            "\r\nLast value (mtval):  {:#010X}\
         \r\n\
         \r\nSystem register dump:\
         \r\n mepc:    {:#010X}    mstatus:     {:#010X}\
         \r\n mtvec:   {:#010X}",
            csr::CSR.mtval.get(),
            csr::CSR.mepc.get(),
            csr::CSR.mstatus.get(),
            csr::CSR.mtvec.get()
        ));
        let mstatus = csr::CSR.mstatus.extract();
        let uie = mstatus.is_set(csr::mstatus::mstatus::uie);
        let sie = mstatus.is_set(csr::mstatus::mstatus::sie);
        let mie = mstatus.is_set(csr::mstatus::mstatus::mie);
        let upie = mstatus.is_set(csr::mstatus::mstatus::upie);
        let spie = mstatus.is_set(csr::mstatus::mstatus::spie);
        let mpie = mstatus.is_set(csr::mstatus::mstatus::mpie);
        let spp = mstatus.is_set(csr::mstatus::mstatus::spp);
        let _ = writer.write_fmt(format_args!(
            "\r\n mstatus: {:#010X}\
         \r\n  uie:    {:5}  upie:   {}\
         \r\n  sie:    {:5}  spie:   {}\
         \r\n  mie:    {:5}  mpie:   {}\
         \r\n  spp:    {}",
            mstatus.get(),
            uie,
            upie,
            sie,
            spie,
            mie,
            mpie,
            spp
        ));
    }
}

fn handle_exception(exception: mcause::Exception) {
    match exception {
        mcause::Exception::UserEnvCall | mcause::Exception::SupervisorEnvCall => (),

        mcause::Exception::InstructionMisaligned
        | mcause::Exception::InstructionFault
        | mcause::Exception::IllegalInstruction
        | mcause::Exception::Breakpoint
        | mcause::Exception::LoadMisaligned
        | mcause::Exception::LoadFault
        | mcause::Exception::StoreMisaligned
        | mcause::Exception::StoreFault
        | mcause::Exception::MachineEnvCall
        | mcause::Exception::InstructionPageFault
        | mcause::Exception::LoadPageFault
        | mcause::Exception::StorePageFault
        | mcause::Exception::Unknown => {
            panic!("fatal exception: {:?}: {:#x}", exception, CSR.mtval.get());
        }
    }
}

/// Trap handler for board/chip specific code.
///
/// This gets called when an interrupt occurs before [`Chip::run()`], or when the
/// kernel faults.
///
/// # Safety
///
/// This function must only be called in a trap context, when a trap has
/// occurred while the CPU was executing kernel code, once per such trap.
///
/// ## `export_name`
///
/// `export_name` allows us to choose a custom name for this symbol which could
/// collide with another symbol with the same name. We reference its name
/// `start_trap_rust_from_kernel` in the [`rv32i`] crate's generic trap
/// handler, such that it can invoke it. We must ensure that this is the only
/// definition of this symbol per build, which we ensure by only allowing one
/// top-level chip crate being included per board build.
///
/// Note: this requires a global/uniqueness guarantee.
/// See <https://github.com/tock/tock/issues/5250>.
#[unsafe(export_name = "start_trap_rust_from_kernel")]
pub unsafe extern "C" fn start_trap_rust() {
    match mcause::Trap::from(CSR.mcause.extract()) {
        mcause::Trap::Interrupt(_) => {
            // Mask interrupts, so that this one remains pending until
            // [`Chip::run()`], or until something calls
            // [`Esp32C3::poll_interrupts()`]. The trap handler restores `MIE`
            // from this flag when it returns.
            CSR.mstatus.modify(csr::mstatus::mstatus::mpie::CLEAR);
        }
        mcause::Trap::Exception(exception) => {
            handle_exception(exception);
        }
    }
}

/// The ESP32C3 should support non-vectored and vectored interrupts, but
/// vectored interrupts seem more reliable so let's use that.
pub unsafe fn configure_trap_handler() {
    CSR.mtvec.write(
        mtvec::trap_addr.val(trap_handler_vectored::<Intc> as *const () as usize >> 2)
            + mtvec::mode::Vectored,
    )
}

/// Array used to track the "trap handler active" state per hart.
///
/// The `riscv` crate requires chip crates to allocate an array to
/// track whether any given hart is currently in a trap handler. The
/// array must be zero-initialized.
///
/// # Safety
///
/// This symbol is exported under a well-known name such that the [`rv32i`]
/// crate's trap handler can reference it. It must contain as many `usize`-sized
/// elements as this chip has harts (1 hart for the ESP32-C3).
///
/// ## `export_name`
///
/// `export_name` allows us to choose a custom name for this symbol which could
/// collide with another symbol with the same name. We reference its name
/// `_trap_handler_active` in the [`rv32i`] crate to both store and determine
/// whether we're in a trap handler context. We must ensure that this is the
/// only definition of this symbol per build, which we ensure by only allowing
/// one top-level chip crate being included per board build.
///
/// Note: this requires a global/uniqueness guarantee.
/// See <https://github.com/tock/tock/issues/5250>.
#[unsafe(export_name = "_trap_handler_active")]
static mut TRAP_HANDLER_ACTIVE: [usize; 1] = [0; 1];
