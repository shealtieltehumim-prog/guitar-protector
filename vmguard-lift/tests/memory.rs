//! P22 increment 2: differential verification of memory load/store lifting.
//!
//! The native code and the IR interpreter operate on the **same buffer
//! address**: the test allocates a real heap buffer, passes its address in
//! `rdi`, seeds the interpreter's memory with the buffer's original bytes,
//! then checks that loads reproduce the CPU's value and that stores leave the
//! interpreter's memory byte-identical to what the CPU wrote into the buffer.
//!
//! Linux x86-64 only.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use iced_x86::code_asm::*;
use vmguard_lift::*;

type Fn6 = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64) -> u64;

fn run_native(bytes: &[u8], args: [u64; 6]) -> u64 {
    #[allow(unsafe_code)]
    unsafe {
        let len = bytes.len();
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let map_len = len.div_ceil(page) * page;
        let p = libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, len);
        assert_eq!(libc::mprotect(p, map_len, libc::PROT_READ | libc::PROT_EXEC), 0);
        let f: Fn6 = std::mem::transmute(p);
        let r = f(args[0], args[1], args[2], args[3], args[4], args[5]);
        libc::munmap(p, map_len);
        r
    }
}

fn asm(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(0x1000).unwrap()
}

fn fresh_buf() -> Vec<u8> {
    (0..256u32).map(|i| (i.wrapping_mul(7).wrapping_add(1)) as u8).collect()
}

/// Load: the IR must reproduce the CPU's loaded value.
fn load_check(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>, idx_arg: u64) {
    let mut buf = fresh_buf();
    let addr = buf.as_mut_ptr() as u64;

    // Zero RAX first so narrow loads (AX/AL) have defined upper bits on both
    // the CPU and the interpreter; RAX is not an argument register.
    let bytes = asm(|a| {
        a.xor(rax, rax)?;
        build(a)?;
        a.ret()
    });

    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "must lift: {:?}", lifted.ops);
    let mut m = Machine::new();
    m.seed_mem(addr, &buf);
    m.gpr[RDI as usize] = addr;
    m.gpr[RSI as usize] = idx_arg;
    assert!(m.run(&lifted.ops));

    let native = run_native(&bytes, [addr, idx_arg, 0, 0, 0, 0]);
    assert_eq!(
        m.gpr[RAX as usize], native,
        "load mismatch: ir=0x{:X} cpu=0x{:X} ops={:?}",
        m.gpr[RAX as usize], native, lifted.ops
    );
}

/// Store: after both run, the interpreter's memory must equal the buffer the
/// CPU wrote.
fn store_check(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    src_val: u64,
    idx_arg: u64,
) {
    let mut buf = fresh_buf();
    let addr = buf.as_mut_ptr() as u64;
    let orig = buf.clone();

    let bytes = asm(|a| {
        build(a)?;
        a.ret()
    });

    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "must lift: {:?}", lifted.ops);
    let mut m = Machine::new();
    m.seed_mem(addr, &orig);
    m.gpr[RDI as usize] = addr;
    m.gpr[RSI as usize] = src_val;
    m.gpr[RDX as usize] = idx_arg;
    assert!(m.run(&lifted.ops));

    // Native mutates the real buffer.
    run_native(&bytes, [addr, src_val, idx_arg, 0, 0, 0]);

    for (i, &cpu_byte) in buf.iter().enumerate() {
        let ir_byte = m.load(addr + i as u64, Width::W8) as u8;
        assert_eq!(
            ir_byte, cpu_byte,
            "store byte {i} mismatch: ir=0x{ir_byte:02X} cpu=0x{cpu_byte:02X} ops={:?}",
            lifted.ops
        );
    }
}

#[test]
fn loads_all_widths() {
    load_check(|a| a.mov(rax, qword_ptr(rdi + 16)), 0);
    load_check(|a| a.mov(eax, dword_ptr(rdi + 20)), 0);
    load_check(|a| a.mov(ax, word_ptr(rdi + 7)), 0);
    load_check(|a| a.mov(al, byte_ptr(rdi + 3)), 0);
    // Base + index*scale + disp.
    load_check(|a| a.mov(rax, qword_ptr(rdi + rsi * 8 + 8)), 5);
    load_check(|a| a.mov(eax, dword_ptr(rdi + rsi * 4)), 9);
}

#[test]
fn stores_all_widths() {
    store_check(|a| a.mov(qword_ptr(rdi + 16), rsi), 0xDEAD_BEEF_1234_5678, 0);
    store_check(|a| a.mov(dword_ptr(rdi + 20), esi), 0xCAFE_BABE, 0);
    store_check(|a| a.mov(word_ptr(rdi + 7), si), 0xABCD, 0);
    store_check(|a| a.mov(byte_ptr(rdi + 3), sil), 0x5A, 0);
    // Store to a computed address.
    store_check(|a| a.mov(qword_ptr(rdi + rdx * 8), rsi), 0x0102_0304_0506_0708, 4);
}

#[test]
fn immediate_stores() {
    store_check(|a| a.mov(qword_ptr(rdi + 16), 0x7Fi32), 0, 0);
    store_check(|a| a.mov(dword_ptr(rdi + 20), 0x1234_5678i32), 0, 0);
    store_check(|a| a.mov(word_ptr(rdi + 8), 0x4321i32), 0, 0);
    store_check(|a| a.mov(byte_ptr(rdi + 2), 0xA5i32 - 256), 0, 0);
}

#[test]
fn load_then_store_roundtrip() {
    // Copy 8 bytes within the buffer: rax = [rdi+0]; [rdi+32] = rax.
    let mut buf = fresh_buf();
    let addr = buf.as_mut_ptr() as u64;
    let orig = buf.clone();
    let bytes = asm(|a| {
        a.mov(rax, qword_ptr(rdi)).unwrap();
        a.mov(qword_ptr(rdi + 32), rax).unwrap();
        a.ret()
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "{:?}", lifted.ops);
    let mut m = Machine::new();
    m.seed_mem(addr, &orig);
    m.gpr[RDI as usize] = addr;
    assert!(m.run(&lifted.ops));
    run_native(&bytes, [addr, 0, 0, 0, 0, 0]);
    for (i, &cpu_byte) in buf.iter().enumerate() {
        assert_eq!(m.load(addr + i as u64, Width::W8) as u8, cpu_byte, "byte {i}");
    }
}

// --- P26 inc5: ALU with a memory operand, verified against the CPU ---

#[test]
fn alu_with_memory() {
    // `op reg, [mem]`: compare RAX (result) + CF/PF/ZF/SF/OF against the CPU.
    // RAX is seeded from RSI so the start state is defined on both sides.
    fn reg_mem(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>, rsi_val: u64, cmp_of: bool) {
        let mut buf = fresh_buf();
        let addr = buf.as_mut_ptr() as u64;
        let vbytes = asm(|a| { a.mov(rax, rsi)?; build(a)?; a.ret() });
        let fbytes = asm(|a| { a.mov(rax, rsi)?; build(a)?; a.pushfq()?; a.pop(rax)?; a.ret() });
        let nv = run_native(&vbytes, [addr, rsi_val, 0, 0, 0, 0]);
        let rf = run_native(&fbytes, [addr, rsi_val, 0, 0, 0, 0]);
        let (cf, pf, zf, sf, of) =
            (rf & 1 != 0, rf >> 2 & 1 != 0, rf >> 6 & 1 != 0, rf >> 7 & 1 != 0, rf >> 11 & 1 != 0);
        let lifted = lift(&vbytes, 0x1000);
        assert!(lifted.fully_supported, "{:?}", lifted.ops);
        let mut m = Machine::new();
        m.seed_mem(addr, &buf);
        m.gpr[RDI as usize] = addr;
        m.gpr[RSI as usize] = rsi_val;
        assert!(m.run(&lifted.ops));
        assert_eq!(m.gpr[RAX as usize], nv, "value");
        assert_eq!(m.cf, cf, "CF");
        assert_eq!(m.pf, pf, "PF");
        assert_eq!(m.zf, zf, "ZF");
        assert_eq!(m.sf, sf, "SF");
        if cmp_of {
            assert_eq!(m.of, of, "OF");
        }
    }
    // `op [mem], reg`: compare the buffer + flags.
    fn mem_reg(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>, rsi_val: u64) {
        let mut buf = fresh_buf();
        let addr = buf.as_mut_ptr() as u64;
        let orig = buf.clone();
        let vbytes = asm(|a| { build(a)?; a.ret() });
        run_native(&vbytes, [addr, rsi_val, 0, 0, 0, 0]);
        let lifted = lift(&vbytes, 0x1000);
        assert!(lifted.fully_supported, "{:?}", lifted.ops);
        let mut m = Machine::new();
        m.seed_mem(addr, &orig);
        m.gpr[RDI as usize] = addr;
        m.gpr[RSI as usize] = rsi_val;
        assert!(m.run(&lifted.ops));
        for (i, &cpu) in buf.iter().enumerate() {
            assert_eq!(m.load(addr + i as u64, Width::W8) as u8, cpu, "byte {i}");
        }
    }
    for &v in &[0u64, 1, 0x7FFF_FFFF_FFFF_FFFF, 0x8000_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF] {
        reg_mem(|a| a.add(rax, qword_ptr(rdi + 16)), v, true);
        reg_mem(|a| a.sub(rax, qword_ptr(rdi + 8)), v, true);
        reg_mem(|a| a.and(rax, qword_ptr(rdi)), v, true);
        reg_mem(|a| a.cmp(rax, qword_ptr(rdi + 24)), v, true);
        reg_mem(|a| a.add(eax, dword_ptr(rdi + 20)), v, true);
        mem_reg(|a| a.add(qword_ptr(rdi + 16), rsi), v);
        mem_reg(|a| a.xor(qword_ptr(rdi + 8), rsi), v);
        mem_reg(|a| a.add(dword_ptr(rdi + 20), esi), v);
    }
}
