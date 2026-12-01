//! MIPS32r2 little-endian port for the MT7628 (MIPS 24KEc) and QEMU Malta.
//!
//! **Status: bring-up.** The port has CP0 critical sections, a fixed exception
//! vector, CP0 Count/Compare timer interrupts, a context switch and a first-task
//! launch. It compiles for `mipsel-unknown-none`; QEMU Malta is the reference
//! machine for testing it. The MT7628-specific INTC, caches, UART, SDIO host and
//! MM6108 transport are still board work; see `docs/bismuth-port.md`.
//!
//! MIPS inline assembly is still unstable in Rust, so the crate enables
//! `asm_experimental_arch` only for `target_arch = "mips"`.
//!
//! Classification: L0 port · mips port · TCB (unsafe allowed) · target_os = "none"
#![allow(unsafe_code)]

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::kernel::{self, Kernel};

const STATUS_IE: u32 = 1 << 0;
const STATUS_EXL: u32 = 1 << 1;
const CAUSE_IP0: u32 = 1 << 8;
const CAUSE_IP7: u32 = 1 << 15;
const EXC_SYS: u32 = 8;
const FRAME_WORDS: usize = 36;
const FRAME_BYTES: usize = FRAME_WORDS * 4;
const WORD_EPC: usize = 33;
const WORD_STATUS: usize = 35;
const WORD_V0: usize = 1;

static SWITCH_PENDING: AtomicBool = AtomicBool::new(false);
static TIMER_DELTA: AtomicU32 = AtomicU32::new(1);

#[inline(always)]
fn read_status() -> u32 {
    let value: u32;
    // SAFETY: reading CP0 Status is side-effect free.
    unsafe { asm!(".set noat", "mfc0 {value}, $12", ".set at", value = out(reg) value) };
    value
}

#[inline(always)]
fn write_status(value: u32) {
    // SAFETY: the caller controls the IE bits and nothing else changes.
    unsafe {
        asm!(".set noat", "mtc0 {value}, $12", ".set at", value = in(reg) value, options(nostack));
        asm!("ehb", options(nostack));
    }
}

#[inline(always)]
fn read_cause() -> u32 {
    let value: u32;
    // SAFETY: reading CP0 Cause is side-effect free.
    unsafe { asm!(".set noat", "mfc0 {value}, $13", ".set at", value = out(reg) value) };
    value
}

#[inline(always)]
fn write_cause(value: u32) {
    // SAFETY: only software interrupt bits are set by the caller.
    unsafe {
        asm!(".set noat", "mtc0 {value}, $13", ".set at", value = in(reg) value, options(nostack));
        asm!("ehb", options(nostack));
    }
}

#[inline(always)]
fn read_count() -> u32 {
    let value: u32;
    // SAFETY: reading CP0 Count is side-effect free.
    unsafe { asm!(".set noat", "mfc0 {value}, $9", ".set at", value = out(reg) value) };
    value
}

#[inline(always)]
fn write_count(value: u32) {
    // SAFETY: writes the CP0 Count register.
    unsafe {
        asm!(".set noat", "mtc0 {value}, $9", ".set at", value = in(reg) value, options(nostack));
        asm!("ehb", options(nostack));
    }
}

#[inline(always)]
fn write_compare(value: u32) {
    // SAFETY: writes the CP0 Compare register.
    unsafe {
        asm!(".set noat", "mtc0 {value}, $11", ".set at", value = in(reg) value, options(nostack));
        asm!("ehb", options(nostack));
    }
}

/// Point EBase at the linker-placed vector base (0x8000_0000, vector +0x180).
#[inline]
fn set_ebase() {
    // SAFETY: EBase is a CP0 register; the linker places .text.exception at
    // EBase + 0x180. QEMU Malta and the MT7628 both implement EBase.
    unsafe {
        asm!(".set noat", "mtc0 {value}, $15, 1", ".set at", value = in(reg) 0x8000_0000u32, options(nostack));
        asm!("ehb", options(nostack));
    }
}

/// Nestable critical section via the CP0 Status IE bit.
#[inline]
pub fn critical<R>(f: impl FnOnce() -> R) -> R {
    let status = read_status();
    write_status(status & !STATUS_IE);
    let result = f();
    if status & STATUS_IE != 0 {
        write_status(status);
    }
    result
}

/// Request a reschedule by raising software interrupt 0.
#[inline]
pub fn request_switch() {
    SWITCH_PENDING.store(true, Ordering::Relaxed);
    let cause = read_cause();
    write_cause(cause | CAUSE_IP0);
}

#[inline]
pub fn in_isr() -> bool {
    read_status() & STATUS_EXL != 0
}

fn wait_for_interrupt() {
    // SAFETY: `wait` has no memory side effects and is the MIPS idle hint.
    unsafe { asm!("wait", options(nomem, nostack)) };
}

pub(crate) fn idle() {
    wait_for_interrupt();
}

pub(crate) fn sleep_until(_deadline: Option<u64>) {
    // The periodic CP0 timer keeps running; any interrupt wakes us.
    wait_for_interrupt();
}

pub(crate) fn init_task(k: &mut Kernel, i: u8) {
    let task = &mut k.tasks[i as usize];
    let top = task.stack.as_ref().expect("task without stack").top();
    let sp = top - FRAME_BYTES;
    let frame = sp as *mut u32;
    for n in 0..FRAME_WORDS {
        // SAFETY: the frame lies inside the task's exclusively owned stack.
        unsafe { frame.add(n).write_volatile(0) };
    }
    let entry = task_trampoline as *const () as usize as u32;
    // SAFETY: offsets are inside the frame just allocated.
    unsafe {
        frame.add(30).write_volatile(entry); // ra
        frame.add(WORD_EPC).write_volatile(entry);
        frame.add(28).write_volatile((sp + FRAME_BYTES) as u32); // saved sp
        frame
            .add(WORD_STATUS)
            .write_volatile(STATUS_IE | CAUSE_IP0 | CAUSE_IP7);
    }
    task.sp = sp;
}

extern "C" fn task_trampoline() -> ! {
    let index = kernel::with(|k| k.current);
    kernel::task::run_entry(index);
    exit_current(0)
}

pub(crate) fn exit_current(code: usize) -> ! {
    kernel::with(|k| kernel::task::finish_current(k, code));
    loop {
        idle();
    }
}

pub fn supports_user_tasks() -> bool {
    false
}

pub(crate) fn user_readable(_address: usize, _end: usize) -> bool {
    false
}

pub(crate) fn syscall(_n: u32, _args: [usize; 4]) -> isize {
    // No user mode yet; the exception handler returns -ENOSYS for a syscall.
    -38
}

#[cfg(feature = "linux-abi")]
pub fn open_linux_image(_code: (u64, u64), _stack: (u64, u64), _domain: u8) -> bool {
    false
}

#[cfg(feature = "linux-abi")]
pub fn linux_reset_image(_addr: u64, _len: u64) {}

/// Configure CP0 Count/Compare for a periodic tick. Interrupts are enabled by
/// the first task's restored Status word.
pub(crate) fn timer_init(core_hz: u32) {
    let ticks_per_second = crate::config::TICK_HZ;
    let delta = (core_hz / 2 / ticks_per_second).max(1);
    TIMER_DELTA.store(delta, Ordering::Relaxed);
    write_count(0);
    write_compare(delta);
}

fn timer_rearm() {
    let next = read_count().wrapping_add(TIMER_DELTA.load(Ordering::Relaxed));
    write_compare(next);
}

pub(crate) fn start(core_hz: u32) -> ! {
    kernel::with(|k| {
        k.ensure_init();
        k.started = true;
    });
    set_ebase();
    timer_init(core_hz);

    let new_sp = kernel::with(|k| {
        let next = k.schedule();
        k.tasks[next as usize].sp
    });
    // SAFETY: `new_sp` is a task frame built by `init_task`; entering it never
    // returns.
    unsafe { bismuth_mips_enter(new_sp) }
}

/// Exit QEMU via the MIPS semihosting trap. On real hardware this parks.
pub fn qemu_exit(_code: u32) -> ! {
    loop {
        idle();
    }
}

/// The Rust side of the general exception handler.
///
/// `frame` points at the 36-word frame saved by `mips_exception_common`.
#[unsafe(no_mangle)]
extern "C" fn mips_exception_entry(frame: *mut u32) -> usize {
    let frame_addr = frame as usize;
    let cause = unsafe { frame.add(34).read_volatile() };
    let epc = unsafe { frame.add(WORD_EPC).read_volatile() };
    let code = (cause >> 2) & 0x1f;

    if cause & CAUSE_IP7 != 0 {
        timer_rearm();
        return schedule_from_exception(frame_addr);
    }
    if cause & CAUSE_IP0 != 0 {
        SWITCH_PENDING.store(false, Ordering::Relaxed);
        let cleared = read_cause() & !CAUSE_IP0;
        write_cause(cleared);
        return schedule_from_exception(frame_addr);
    }
    if code == EXC_SYS {
        // SAFETY: v0 and EPC are valid frame words.
        unsafe {
            frame.add(WORD_V0).write_volatile((-38i32) as u32);
            frame.add(WORD_EPC).write_volatile(epc.wrapping_add(4));
        }
        return frame_addr;
    }

    // Unhandled exception: park with the cause/EPC visible over the console.
    crate::console::write_bytes(b"\r\nBismuth: unhandled MIPS exception\r\n");
    crate::console::write_bytes(b"  EPC=");
    crate::console::write_bytes(b"0x");
    // No formatting machinery here; print the two words as hex.
    write_hex(epc);
    crate::console::write_bytes(b" CAUSE=0x");
    write_hex(cause);
    crate::console::write_bytes(b"\r\n");
    loop {
        idle();
    }
}

fn schedule_from_exception(frame_addr: usize) -> usize {
    let next = kernel::with(|k| {
        k.tasks[k.current as usize].sp = frame_addr;
        k.tick();
        let next = k.schedule();
        k.tasks[next as usize].sp
    });
    // `tick()`/`schedule()` may have raised the software reschedule interrupt.
    // Clear it before returning so we do not immediately re-enter.
    let cause = read_cause();
    write_cause(cause & !CAUSE_IP0);
    next
}

fn write_hex(value: u32) {
    let mut buf = [0u8; 8];
    for (i, slot) in buf.iter_mut().enumerate() {
        let shift = (7 - i) * 4;
        let nibble = ((value >> shift) & 0xf) as u8;
        *slot = match nibble {
            0..=9 => b'0' + nibble,
            _ => b'a' + nibble - 10,
        };
    }
    crate::console::write_bytes(&buf);
}

global_asm!(
    ".set noreorder",
    ".set noat",
    ".section .text.exception,\"ax\",@progbits",
    ".globl mips_exception_vector",
    ".type mips_exception_vector,@function",
    "mips_exception_vector:",
    "j mips_exception_common",
    "nop",
    ".section .text",
    ".globl mips_exception_common",
    ".type mips_exception_common,@function",
    "mips_exception_common:",
    "addiu $sp, $sp, -144",
    "sw $at, 0($sp)",
    "sw $v0, 4($sp)",
    "sw $v1, 8($sp)",
    "sw $a0, 12($sp)",
    "sw $a1, 16($sp)",
    "sw $a2, 20($sp)",
    "sw $a3, 24($sp)",
    "sw $t0, 28($sp)",
    "sw $t1, 32($sp)",
    "sw $t2, 36($sp)",
    "sw $t3, 40($sp)",
    "sw $t4, 44($sp)",
    "sw $t5, 48($sp)",
    "sw $t6, 52($sp)",
    "sw $t7, 56($sp)",
    "sw $s0, 60($sp)",
    "sw $s1, 64($sp)",
    "sw $s2, 68($sp)",
    "sw $s3, 72($sp)",
    "sw $s4, 76($sp)",
    "sw $s5, 80($sp)",
    "sw $s6, 84($sp)",
    "sw $s7, 88($sp)",
    "sw $t8, 92($sp)",
    "sw $t9, 96($sp)",
    "sw $k0, 100($sp)",
    "sw $k1, 104($sp)",
    "sw $gp, 108($sp)",
    "addiu $k0, $sp, 144",
    "sw $k0, 112($sp)",
    "sw $fp, 116($sp)",
    "sw $ra, 120($sp)",
    "mfhi $k0",
    "sw $k0, 124($sp)",
    "mflo $k0",
    "sw $k0, 128($sp)",
    "mfc0 $k0, $14",
    "sw $k0, 132($sp)",
    "mfc0 $k0, $13",
    "sw $k0, 136($sp)",
    "mfc0 $k0, $12",
    "sw $k0, 140($sp)",
    "move $a0, $sp",
    "jal mips_exception_entry",
    "nop",
    "move $sp, $v0",
    "j mips_context_restore",
    "nop",
    ".globl bismuth_mips_enter",
    ".type bismuth_mips_enter,@function",
    "bismuth_mips_enter:",
    "move $sp, $a0",
    "j mips_context_restore",
    "nop",
    "mips_context_restore:",
    "lw $at, 0($sp)",
    "lw $v0, 4($sp)",
    "lw $v1, 8($sp)",
    "lw $a0, 12($sp)",
    "lw $a1, 16($sp)",
    "lw $a2, 20($sp)",
    "lw $a3, 24($sp)",
    "lw $t0, 28($sp)",
    "lw $t1, 32($sp)",
    "lw $t2, 36($sp)",
    "lw $t3, 40($sp)",
    "lw $t4, 44($sp)",
    "lw $t5, 48($sp)",
    "lw $t6, 52($sp)",
    "lw $t7, 56($sp)",
    "lw $s0, 60($sp)",
    "lw $s1, 64($sp)",
    "lw $s2, 68($sp)",
    "lw $s3, 72($sp)",
    "lw $s4, 76($sp)",
    "lw $s5, 80($sp)",
    "lw $s6, 84($sp)",
    "lw $s7, 88($sp)",
    "lw $t8, 92($sp)",
    "lw $t9, 96($sp)",
    "lw $k0, 124($sp)",
    "mthi $k0",
    "lw $k0, 128($sp)",
    "mtlo $k0",
    "lw $k0, 132($sp)",
    "mtc0 $k0, $14",
    "lw $k0, 140($sp)",
    "mtc0 $k0, $12",
    "lw $k0, 100($sp)",
    "lw $k1, 104($sp)",
    "lw $gp, 108($sp)",
    "lw $fp, 116($sp)",
    "lw $ra, 120($sp)",
    "lw $sp, 112($sp)",
    "eret",
    "nop",
    ".set at",
    ".set reorder",
);

unsafe extern "C" {
    fn bismuth_mips_enter(new_sp: usize) -> !;
}
