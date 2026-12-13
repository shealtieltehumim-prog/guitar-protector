//! P22 differential verification: lift real machine code, then prove the IR
//! interpreter agrees with a **real x86-64 CPU** on both the result value and
//! every arithmetic flag.
//!
//! For each case we assemble a short instruction sequence with iced-x86,
//! execute the actual bytes natively (mmap + mprotect R-X + call), and run
//! the lifted IR through the interpreter with the same inputs. The native
//! value comes from a `<ops>; ret` build; the native flags come from a
//! `<ops>; pushfq; pop rax; ret` build (RFLAGS captured straight from the
//! CPU). This is the "IR interpreter vs original execution" check the
//! roadmap requires — not a comparison against our own second guess.
//!
//! Linux x86-64 only (it executes native code); skipped elsewhere.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use iced_x86::code_asm::*;
use vmguard_lift::*;

type Fn6 = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64) -> u64;

/// Map SysV argument registers to GPR indices: rdi, rsi, rdx, rcx, r8, r9.
const ARG_IDX: [usize; 6] = [7, 6, 2, 1, 8, 9];

/// Execute raw machine code natively and return RAX.
fn run_native(bytes: &[u8], args: [u64; 6]) -> u64 {
    assert!(!bytes.is_empty());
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
        assert_ne!(p, libc::MAP_FAILED, "mmap failed");
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, len);
        // Flip to R-X (avoids W^X restrictions on RWX pages).
        assert_eq!(
            libc::mprotect(p, map_len, libc::PROT_READ | libc::PROT_EXEC),
            0,
            "mprotect R-X failed"
        );
        let f: Fn6 = std::mem::transmute(p);
        let r = f(args[0], args[1], args[2], args[3], args[4], args[5]);
        libc::munmap(p, map_len);
        r
    }
}

fn asm(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler");
    build(&mut a).expect("assemble ops");
    a.assemble(0x1000).expect("encode")
}

fn interp(value_bytes: &[u8], args: [u64; 6]) -> Machine {
    let lifted = lift(value_bytes, 0x1000);
    assert!(
        lifted.fully_supported,
        "every instruction in the case must lift; got {:?}",
        lifted.ops
    );
    let mut m = Machine::new();
    for (slot, &v) in ARG_IDX.iter().zip(args.iter()) {
        m.gpr[*slot] = v;
    }
    assert!(m.run(&lifted.ops), "interpreter hit unsupported op");
    m
}

/// Check that the lifted IR reproduces the CPU's RAX for `build`.
fn check_value(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>, args: [u64; 6]) {
    let value_bytes = asm(|a| {
        build(a)?;
        a.ret()
    });
    let native = run_native(&value_bytes, args);
    let m = interp(&value_bytes, args);
    assert_eq!(
        m.gpr[RAX as usize], native,
        "RAX mismatch: ir=0x{:X} cpu=0x{:X}",
        m.gpr[RAX as usize], native
    );
}

/// Check RAX **and** the flags the CPU reports in RFLAGS after `build`.
/// `check_af` is false for logic ops, where AF is architecturally undefined.
fn check_full(
    build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
    args: [u64; 6],
    check_af: bool,
) {
    let value_bytes = asm(|a| {
        build(a)?;
        a.ret()
    });
    let flag_bytes = asm(|a| {
        build(a)?;
        a.pushfq()?;
        a.pop(rax)?;
        a.ret()
    });
    let native_val = run_native(&value_bytes, args);
    let rflags = run_native(&flag_bytes, args);
    let (cf, pf, af, zf, sf, of) = (
        rflags & 1 != 0,
        rflags >> 2 & 1 != 0,
        rflags >> 4 & 1 != 0,
        rflags >> 6 & 1 != 0,
        rflags >> 7 & 1 != 0,
        rflags >> 11 & 1 != 0,
    );
    let m = interp(&value_bytes, args);
    assert_eq!(m.gpr[RAX as usize], native_val, "RAX mismatch");
    assert_eq!(m.cf, cf, "CF mismatch (rflags=0x{rflags:X})");
    assert_eq!(m.pf, pf, "PF mismatch (rflags=0x{rflags:X})");
    assert_eq!(m.zf, zf, "ZF mismatch (rflags=0x{rflags:X})");
    assert_eq!(m.sf, sf, "SF mismatch (rflags=0x{rflags:X})");
    assert_eq!(m.of, of, "OF mismatch (rflags=0x{rflags:X})");
    if check_af {
        assert_eq!(m.af, af, "AF mismatch (rflags=0x{rflags:X})");
    }
}

// Interesting value corpus: zero, small, sign-bit, boundaries, mixed.
fn corpus() -> Vec<[u64; 6]> {
    let vals: [u64; 7] = [
        0,
        1,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_FFFF,
        0x7FFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
    ];
    let mut out = Vec::new();
    for &a in &vals {
        for &b in &vals {
            out.push([a, b, 3, 4, 5, 6]);
        }
    }
    out
}

#[test]
fn map_reg_indices_are_encoding_order() {
    // The whole model assumes iced's RAX block is in x86 encoding order.
    use iced_x86::Register::*;
    assert_eq!(map_reg(RAX).unwrap().idx, 0);
    assert_eq!(map_reg(RCX).unwrap().idx, 1);
    assert_eq!(map_reg(RDX).unwrap().idx, 2);
    assert_eq!(map_reg(RBX).unwrap().idx, 3);
    assert_eq!(map_reg(RSI).unwrap().idx, 6);
    assert_eq!(map_reg(RDI).unwrap().idx, 7);
    assert_eq!(map_reg(R8).unwrap().idx, 8);
    assert_eq!(map_reg(R15).unwrap().idx, 15);
    assert_eq!(map_reg(EAX).unwrap().width, Width::W32);
    assert_eq!(map_reg(AX).unwrap().width, Width::W16);
    assert_eq!(map_reg(AL).unwrap().width, Width::W8);
    // High-byte and non-GPR are not modelled yet.
    assert!(map_reg(AH).is_none());
    assert!(map_reg(XMM0).is_none());
}

#[test]
fn mov_and_lea() {
    check_value(|a| a.mov(rax, rdi), corpus()[10]);
    check_value(|a| a.mov(eax, edi), [0xFFFF_FFFF_FFFF_FFFF, 0, 0, 0, 0, 0]);
    // LEA address arithmetic, 64-bit and with scale+disp.
    for args in corpus() {
        check_value(|a| a.lea(rax, qword_ptr(rdi + 0x20)), args);
        check_value(|a| a.lea(rax, qword_ptr(rdi + rsi * 4 + 8)), args);
        check_value(|a| a.lea(eax, dword_ptr(rdi + rsi)), args);
    }
}

// `rax` is not an argument register, so at function entry it holds whatever
// the caller left there. Each sequence therefore loads `rax` from `rdi`
// first, giving the native CPU and the interpreter the same defined start
// state before the operation under test.

#[test]
fn add_sub_64_flags() {
    for args in corpus() {
        check_full(|a| { a.mov(rax, rdi)?; a.add(rax, rsi) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.sub(rax, rsi) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.add(rax, 1i32) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.sub(rax, 0x7Fi32) }, args, true);
    }
}

#[test]
fn add_sub_32_flags_and_zero_extension() {
    for args in corpus() {
        check_full(|a| { a.mov(rax, rdi)?; a.add(eax, esi) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.sub(eax, esi) }, args, true);
    }
}

#[test]
fn logic_ops_flags() {
    for args in corpus() {
        check_full(|a| { a.mov(rax, rdi)?; a.and(rax, rsi) }, args, false);
        check_full(|a| { a.mov(rax, rdi)?; a.or(rax, rsi) }, args, false);
        check_full(|a| { a.mov(rax, rdi)?; a.xor(rax, rsi) }, args, false);
        check_full(|a| { a.mov(rax, rdi)?; a.and(eax, esi) }, args, false);
    }
}

#[test]
fn cmp_test_set_flags_without_writeback() {
    for args in corpus() {
        // CMP/TEST must not change RAX, only flags.
        check_full(|a| { a.mov(rax, rdi)?; a.cmp(rax, rsi) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.test(rax, rsi) }, args, false);
    }
}

#[test]
fn unary_ops_flags() {
    for args in corpus() {
        check_full(|a| { a.mov(rax, rdi)?; a.inc(rax) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.dec(rax) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.neg(rax) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.inc(eax) }, args, true);
        // NOT touches no flags; just check the value.
        check_value(|a| { a.mov(rax, rdi)?; a.not(rax) }, args);
    }
}

#[test]
fn a_small_real_function() {
    // secret(a,b) = a*? no mul yet — use a flag-free integer expression:
    //   rax = rdi; rax += rsi; rax -= 7; rax ^= rdi; return rax
    let build = |a: &mut CodeAssembler| -> Result<(), IcedError> {
        a.mov(rax, rdi)?;
        a.add(rax, rsi)?;
        a.sub(rax, 7i32)?;
        a.xor(rax, rdi)?;
        Ok(())
    };
    for args in corpus() {
        check_full(build, args, false); // ends in XOR → AF undefined
    }
}

// --- P22 increment 4: ADC/SBB, MOVZX/MOVSX/MOVSXD, XCHG, SETcc, CMOVcc ---

#[test]
fn adc_sbb_flags() {
    // A preceding ADD/SUB produces a carry-in that varies across the corpus,
    // so ADC/SBB are exercised with CF both 0 and 1. AF is defined here.
    for args in corpus() {
        check_full(|a| { a.mov(rax, rdi)?; a.add(rax, rsi)?; a.adc(rax, rdx) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.sub(rax, rsi)?; a.sbb(rax, rdx) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.add(eax, esi)?; a.adc(eax, edx) }, args, true);
        check_full(|a| { a.mov(rax, rdi)?; a.sub(eax, esi)?; a.sbb(eax, edx) }, args, true);
        // carry-in = 1 forced via stc-free chain that definitely carries
        check_full(|a| { a.mov(rax, rdi)?; a.cmp(rax, rax)?; a.adc(rax, rsi) }, args, true);
    }
}

#[test]
fn movzx_movsx_values() {
    for args in corpus() {
        // zero-extend
        check_value(|a| a.movzx(rax, sil), args);
        check_value(|a| a.movzx(rax, si), args);
        check_value(|a| a.movzx(eax, sil), args);
        // sign-extend
        check_value(|a| a.movsx(rax, sil), args);
        check_value(|a| a.movsx(rax, si), args);
        check_value(|a| a.movsx(eax, sil), args);
        // movsxd 32 -> 64
        check_value(|a| a.movsxd(rax, esi), args);
    }
}

#[test]
fn xchg_values() {
    for args in corpus() {
        check_value(|a| { a.mov(rax, rdi)?; a.xchg(rax, rsi) }, args);
        check_value(|a| { a.mov(rax, rdi)?; a.xchg(eax, esi) }, args);
    }
}

#[test]
fn setcc_values() {
    // Each SETcc reads flags produced by a CMP of the two varying args.
    macro_rules! set_case {
        ($build:expr) => {
            for args in corpus() {
                check_value($build, args);
            }
        };
    }
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.sete(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.setne(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.setb(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.seta(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.setl(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.setg(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.setle(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.sets(al) });
    set_case!(|a| { a.mov(rax, rdi)?; a.test(rdi, rdi)?; a.seto(al) });
}

#[test]
fn cmovcc_values() {
    for args in corpus() {
        check_value(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.cmove(rax, rsi) }, args);
        check_value(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.cmovne(rax, rsi) }, args);
        check_value(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.cmovl(rax, rsi) }, args);
        check_value(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.cmovg(rax, rsi) }, args);
        check_value(|a| { a.mov(rax, rdi)?; a.cmp(rdi, rsi)?; a.cmova(rax, rsi) }, args);
        // 32-bit CMOV must zero-extend the destination even when not taken.
        check_value(|a| { a.mov(rax, rdi)?; a.cmp(edi, esi)?; a.cmovl(eax, esi) }, args);
    }
}

// --- P26 inc1: SHL/SHR/SAR, verified against the CPU ---

#[test]
fn shifts() {
    // Compare RAX + CF + SF/ZF/PF always; OF only for a count of 1 (undefined
    // otherwise on the CPU); AF never (undefined for shifts).
    fn shift_check(
        build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
        args: [u64; 6],
        cmp_of: bool,
    ) {
        let vbytes = asm(|a| {
            build(a)?;
            a.ret()
        });
        let fbytes = asm(|a| {
            build(a)?;
            a.pushfq()?;
            a.pop(rax)?;
            a.ret()
        });
        let nv = run_native(&vbytes, args);
        let rf = run_native(&fbytes, args);
        let (cf, pf, zf, sf, of) = (
            rf & 1 != 0,
            rf >> 2 & 1 != 0,
            rf >> 6 & 1 != 0,
            rf >> 7 & 1 != 0,
            rf >> 11 & 1 != 0,
        );
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "shift value");
        assert_eq!(m.cf, cf, "shift CF (rflags={rf:#x})");
        assert_eq!(m.pf, pf, "shift PF");
        assert_eq!(m.zf, zf, "shift ZF");
        assert_eq!(m.sf, sf, "shift SF");
        if cmp_of {
            assert_eq!(m.of, of, "shift OF (count 1)");
        }
    }
    for args in corpus() {
        // 64-bit, immediate counts (1 → OF checked; others → not).
        shift_check(|a| { a.mov(rax, rdi)?; a.shl(rax, 1i32) }, args, true);
        shift_check(|a| { a.mov(rax, rdi)?; a.shl(rax, 5i32) }, args, false);
        shift_check(|a| { a.mov(rax, rdi)?; a.shl(rax, 31i32) }, args, false);
        shift_check(|a| { a.mov(rax, rdi)?; a.shr(rax, 1i32) }, args, true);
        shift_check(|a| { a.mov(rax, rdi)?; a.shr(rax, 9i32) }, args, false);
        shift_check(|a| { a.mov(rax, rdi)?; a.sar(rax, 1i32) }, args, true);
        shift_check(|a| { a.mov(rax, rdi)?; a.sar(rax, 13i32) }, args, false);
        shift_check(|a| { a.mov(rax, rdi)?; a.sar(rax, 63i32) }, args, false);
        // 32-bit (zero-extension of the result too).
        shift_check(|a| { a.mov(rax, rdi)?; a.shl(eax, 1i32) }, args, true);
        shift_check(|a| { a.mov(rax, rdi)?; a.shr(eax, 7i32) }, args, false);
        shift_check(|a| { a.mov(rax, rdi)?; a.sar(eax, 3i32) }, args, false);
        // CL count (cl = 4 from the corpus) — count > 1, OF not compared.
        shift_check(|a| { a.mov(rax, rdi)?; a.shl(rax, cl) }, args, false);
        shift_check(|a| { a.mov(rax, rdi)?; a.sar(eax, cl) }, args, false);
    }
}

// --- P26 inc2: ROL/ROR, verified against the CPU (CF + OF only) ---

#[test]
fn rotates() {
    // Rotates affect only CF and OF; SF/ZF/PF/AF are untouched (so their value
    // is the caller's leftover, which Machine does not model — not compared).
    // Value always; CF always; OF only for a count of 1.
    fn rot_check(
        build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
        args: [u64; 6],
        cmp_of: bool,
    ) {
        let vbytes = asm(|a| {
            build(a)?;
            a.ret()
        });
        let fbytes = asm(|a| {
            build(a)?;
            a.pushfq()?;
            a.pop(rax)?;
            a.ret()
        });
        let nv = run_native(&vbytes, args);
        let rf = run_native(&fbytes, args);
        let (cf, of) = (rf & 1 != 0, rf >> 11 & 1 != 0);
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "rotate value");
        assert_eq!(m.cf, cf, "rotate CF (rflags={rf:#x})");
        if cmp_of {
            assert_eq!(m.of, of, "rotate OF (count 1)");
        }
    }
    for args in corpus() {
        rot_check(|a| { a.mov(rax, rdi)?; a.rol(rax, 1i32) }, args, true);
        rot_check(|a| { a.mov(rax, rdi)?; a.rol(rax, 7i32) }, args, false);
        rot_check(|a| { a.mov(rax, rdi)?; a.ror(rax, 1i32) }, args, true);
        rot_check(|a| { a.mov(rax, rdi)?; a.ror(rax, 13i32) }, args, false);
        rot_check(|a| { a.mov(rax, rdi)?; a.rol(eax, 1i32) }, args, true);
        rot_check(|a| { a.mov(rax, rdi)?; a.ror(eax, 1i32) }, args, true);
        rot_check(|a| { a.mov(rax, rdi)?; a.rol(eax, 5i32) }, args, false);
        rot_check(|a| { a.mov(rax, rdi)?; a.ror(rax, 63i32) }, args, false);
        rot_check(|a| { a.mov(rax, rdi)?; a.rol(rax, cl) }, args, false);
    }
}

// --- P26 inc8: RCL/RCR (rotate through CF), verified against the CPU ---

#[test]
fn rotate_carry() {
    // RCL/RCR read CF as part of the rotation, so each case first forces a
    // known CF via a scratch op already proven against the CPU elsewhere (XOR
    // always clears CF; an overflowing 8-bit ADD always sets it) — using EDX,
    // which none of these cases otherwise reads, so it never disturbs the
    // actual rcl/rcr operand or (where used) the CL count.
    fn cf0(a: &mut CodeAssembler) -> Result<(), IcedError> {
        a.xor(edx, edx)
    }
    fn cf1(a: &mut CodeAssembler) -> Result<(), IcedError> {
        a.mov(dl, 0xFFi32)?;
        a.add(dl, 1i32)
    }
    fn rc_check(
        build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
        args: [u64; 6],
        cmp_of: bool,
    ) {
        let vbytes = asm(|a| { build(a)?; a.ret() });
        let fbytes = asm(|a| { build(a)?; a.pushfq()?; a.pop(rax)?; a.ret() });
        let nv = run_native(&vbytes, args);
        let rf = run_native(&fbytes, args);
        let (cf, of) = (rf & 1 != 0, rf >> 11 & 1 != 0);
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "rcl/rcr value");
        assert_eq!(m.cf, cf, "rcl/rcr CF (rflags={rf:#x})");
        if cmp_of {
            assert_eq!(m.of, of, "rcl/rcr OF (count 1)");
        }
    }
    type CfSet = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    for args in corpus() {
        for cfset in [cf0 as CfSet, cf1 as CfSet] {
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcl(rax, 1i32) }, args, true);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcl(rax, 7i32) }, args, false);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcr(rax, 1i32) }, args, true);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcr(rax, 13i32) }, args, false);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcl(eax, 1i32) }, args, true);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcr(eax, 1i32) }, args, true);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcl(eax, 5i32) }, args, false);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcr(rax, 63i32) }, args, false);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcl(eax, 31i32) }, args, false);
            // CL count: RCX is fixed at 4 by `corpus()` (args[3]), same
            // convention as the existing ROL/ROR `cl` case below.
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcl(rax, cl) }, args, false);
            rc_check(|a| { cfset(a)?; a.mov(rax, rdi)?; a.rcr(eax, cl) }, args, false);
        }
    }
}

// --- P26 inc3: 2-/3-operand IMUL, verified against the CPU (value + CF + OF) ---

#[test]
fn imul() {
    fn imul_check(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>, args: [u64; 6]) {
        let vbytes = asm(|a| { build(a)?; a.ret() });
        let fbytes = asm(|a| { build(a)?; a.pushfq()?; a.pop(rax)?; a.ret() });
        let nv = run_native(&vbytes, args);
        let rf = run_native(&fbytes, args);
        let (cf, of) = (rf & 1 != 0, rf >> 11 & 1 != 0);
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "imul value");
        assert_eq!(m.cf, cf, "imul CF (rflags={rf:#x})");
        assert_eq!(m.of, of, "imul OF (rflags={rf:#x})");
    }
    for args in corpus() {
        imul_check(|a| { a.mov(rax, rdi)?; a.imul_2(rax, rsi) }, args);
        imul_check(|a| { a.mov(rax, rdi)?; a.imul_2(eax, esi) }, args);
        imul_check(|a| a.imul_3(rax, rdi, 7i32), args);
        imul_check(|a| a.imul_3(eax, esi, 1000i32), args);
        imul_check(|a| a.imul_3(rax, rdi, -3i32), args);
    }
}

// --- P26 inc7: 1-operand MUL/IMUL (RDX:RAX), verified against the CPU ---

#[test]
fn mulwide() {
    fn mulwide_check(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>, args: [u64; 6]) {
        let vbytes = asm(|a| { build(a)?; a.ret() });
        let hbytes = asm(|a| { build(a)?; a.mov(rax, rdx)?; a.ret() });
        let fbytes = asm(|a| { build(a)?; a.pushfq()?; a.pop(rax)?; a.ret() });
        let nv = run_native(&vbytes, args);
        let nh = run_native(&hbytes, args);
        let rf = run_native(&fbytes, args);
        let (cf, of) = (rf & 1 != 0, rf >> 11 & 1 != 0);
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "mulwide RAX (low)");
        assert_eq!(m.gpr[RDX as usize], nh, "mulwide RDX (high)");
        assert_eq!(m.cf, cf, "mulwide CF (rflags={rf:#x})");
        assert_eq!(m.of, of, "mulwide OF (rflags={rf:#x})");
    }
    for args in corpus() {
        mulwide_check(|a| { a.mov(rax, rdi)?; a.mov(rbx, rsi)?; a.mul(rbx) }, args);
        mulwide_check(|a| { a.mov(rax, rdi)?; a.mov(rbx, rsi)?; a.imul(rbx) }, args);
        mulwide_check(|a| { a.mov(eax, edi)?; a.mov(ebx, esi)?; a.mul(ebx) }, args);
        mulwide_check(|a| { a.mov(eax, edi)?; a.mov(ebx, esi)?; a.imul(ebx) }, args);
    }
}

// --- P26 inc9: 1-operand DIV/IDIV (RDX:RAX), verified against the CPU ---

#[test]
fn divrem() {
    // A faulting DIV/IDIV (#DE) would SIGFPE-crash this process if run
    // natively, so each case is first probed with the interpreter — which
    // implements the exact same divide-by-zero/overflow check — and only
    // executed on the real CPU once the interpreter itself reports success.
    fn drcheck(build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>, args: [u64; 6]) {
        let vbytes = asm(|a| { build(a)?; a.ret() });
        let hbytes = asm(|a| { build(a)?; a.mov(rax, rdx)?; a.ret() });
        let lifted = lift(&vbytes, 0x1000);
        assert!(lifted.fully_supported, "div/idiv case must lift; got {:?}", lifted.ops);
        let mut probe = Machine::new();
        for (slot, &v) in ARG_IDX.iter().zip(args.iter()) {
            probe.gpr[*slot] = v;
        }
        if !probe.run(&lifted.ops) {
            return; // the interpreter predicts #DE — unsafe to run natively
        }
        let nv = run_native(&vbytes, args);
        let nh = run_native(&hbytes, args);
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "div/idiv RAX (quotient)");
        assert_eq!(m.gpr[RDX as usize], nh, "div/idiv RDX (remainder)");
    }
    for args in corpus() {
        // Unsigned DIV: zero-extend the dividend into RDX:RAX first.
        drcheck(|a| { a.mov(rax, rdi)?; a.xor(edx, edx)?; a.mov(rbx, rsi)?; a.div(rbx) }, args);
        drcheck(|a| { a.mov(eax, edi)?; a.xor(edx, edx)?; a.mov(ebx, esi)?; a.div(ebx) }, args);
        drcheck(|a| { a.mov(eax, edi)?; a.xor(edx, edx)?; a.mov(ebx, 1000i32)?; a.div(ebx) }, args);
        // Signed IDIV: sign-extend the dividend into RDX:RAX via CQO/CDQ.
        drcheck(|a| { a.mov(rax, rdi)?; a.cqo()?; a.mov(rbx, rsi)?; a.idiv(rbx) }, args);
        drcheck(|a| { a.mov(eax, edi)?; a.cdq()?; a.mov(ebx, esi)?; a.idiv(ebx) }, args);
        drcheck(|a| { a.mov(eax, edi)?; a.cdq()?; a.mov(ebx, 7i32)?; a.idiv(ebx) }, args);
        drcheck(|a| { a.mov(eax, edi)?; a.cdq()?; a.mov(ebx, -5i32)?; a.idiv(ebx) }, args);
        drcheck(|a| { a.mov(eax, edi)?; a.cdq()?; a.mov(ebx, 1000i32)?; a.idiv(ebx) }, args);
    }
}

#[test]
fn divrem_faults() {
    // The fault paths (#DE) cannot be exercised on the real CPU — an actual
    // divide-by-zero or overflow would SIGFPE-crash this process — so these
    // are checked directly against the interpreter: it must report failure
    // (never panic) and leave RAX/RDX untouched, matching the real CPU
    // aborting the instruction before any write.
    fn check(ops: &[Op], gpr: [u64; 16], msg: &str) {
        let mut m = Machine::new();
        m.gpr = gpr;
        assert!(!m.run(ops), "{msg}");
        assert_eq!(m.gpr, gpr, "{msg}: RAX/RDX (or other GPRs) were written on fault");
    }
    let src = |idx: u8, w: Width| AluSrc::Reg(Gpr { idx, width: w });

    // Unsigned divide-by-zero.
    let mut gpr = [0u64; 16];
    gpr[RAX as usize] = 100;
    check(
        &[Op::DivRem { signed: false, src: src(RCX, Width::W64), width: Width::W64 }],
        gpr,
        "unsigned divide-by-zero must fault",
    );

    // Unsigned quotient overflow (W32): a nonzero high half with divisor 1
    // always makes the quotient >= 2^32, which cannot fit back in EAX.
    let mut gpr = [0u64; 16];
    gpr[RDX as usize] = 1;
    gpr[RCX as usize] = 1;
    check(
        &[Op::DivRem { signed: false, src: src(RCX, Width::W32), width: Width::W32 }],
        gpr,
        "unsigned quotient overflow must fault",
    );

    // Signed divide-by-zero.
    let mut gpr = [0u64; 16];
    gpr[RAX as usize] = 42;
    check(
        &[Op::DivRem { signed: true, src: src(RCX, Width::W32), width: Width::W32 }],
        gpr,
        "signed divide-by-zero must fault",
    );

    // Signed quotient overflow: dividend = -2^63, divisor = -1 → quotient
    // 2^63 does not fit in a 64-bit signed result. The 128-bit division
    // itself (i128::MIN is not reached) must not panic along the way.
    let mut gpr = [0u64; 16];
    gpr[RDX as usize] = 0xFFFF_FFFF_FFFF_FFFF; // sign-extends RAX's -2^63
    gpr[RAX as usize] = 0x8000_0000_0000_0000;
    gpr[RCX as usize] = 0xFFFF_FFFF_FFFF_FFFF; // -1
    check(
        &[Op::DivRem { signed: true, src: src(RCX, Width::W64), width: Width::W64 }],
        gpr,
        "signed quotient overflow (-2^63 / -1) must fault, not panic",
    );

    // The genuine `i128::MIN / -1` case: RDX:RAX forms the most negative
    // possible 128-bit dividend. Dividing it would overflow even a 128-bit
    // result, which Rust's `/` panics on — this must be caught before ever
    // reaching the division.
    let mut gpr = [0u64; 16];
    gpr[RDX as usize] = 0x8000_0000_0000_0000;
    gpr[RAX as usize] = 0;
    gpr[RCX as usize] = 0xFFFF_FFFF_FFFF_FFFF; // -1
    check(
        &[Op::DivRem { signed: true, src: src(RCX, Width::W64), width: Width::W64 }],
        gpr,
        "i128::MIN / -1 must fault, not panic",
    );
}

// --- P26 inc4: PUSH/POP — stack-neutral round-trips verified against the CPU ---

#[test]
fn push_pop() {
    // These sequences restore RSP, so their RAX result is independent of the
    // actual stack location — letting check_value compare against the CPU even
    // though Machine models the stack in its own sparse memory.
    for args in corpus() {
        // push rdi; pop rax  → rax = rdi
        check_value(|a| { a.push(rdi)?; a.pop(rax) }, args);
        // push rsi; push rdi; pop rax; pop rcx; (rax=rdi, rcx=rsi); sub rax,rcx
        check_value(
            |a| {
                a.push(rsi)?;
                a.push(rdi)?;
                a.pop(rax)?;
                a.pop(rcx)?;
                a.sub(rax, rcx)
            },
            args,
        );
        // push imm; pop rax  → rax = sign-extended imm
        check_value(|a| { a.push(0x1234i32)?; a.pop(rax) }, args);
        check_value(|a| { a.push(-7i32)?; a.pop(rax) }, args);
    }
}

// --- P26 inc6 prep: CL-count shifts at specific counts (incl. 0), vs the CPU ---

#[test]
fn shift_cl_counts() {
    fn chk(
        build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
        args: [u64; 6],
        cmp_cf: bool,
        cmp_of: bool,
    ) {
        let vbytes = asm(|a| { build(a)?; a.ret() });
        let fbytes = asm(|a| { build(a)?; a.pushfq()?; a.pop(rax)?; a.ret() });
        let nv = run_native(&vbytes, args);
        let rf = run_native(&fbytes, args);
        let m = interp(&vbytes, args);
        assert_eq!(m.gpr[RAX as usize], nv, "cl-shift value");
        if cmp_cf {
            assert_eq!(m.cf, rf & 1 != 0, "cl-shift CF");
        }
        if cmp_of {
            assert_eq!(m.of, rf >> 11 & 1 != 0, "cl-shift OF");
        }
    }
    for args in corpus() {
        for cnt in [0u64, 1, 5, 31, 32, 63] {
            chk(|a| { a.mov(rax, rdi)?; a.mov(rcx, cnt)?; a.shl(rax, cl) }, args, cnt != 0, cnt == 1);
            chk(|a| { a.mov(rax, rdi)?; a.mov(rcx, cnt)?; a.shr(rax, cl) }, args, cnt != 0, cnt == 1);
            chk(|a| { a.mov(rax, rdi)?; a.mov(rcx, cnt)?; a.sar(rax, cl) }, args, cnt != 0, cnt == 1);
            // 32-bit — exercises the count==0 zero-extension question.
            chk(|a| { a.mov(rax, rdi)?; a.mov(rcx, cnt)?; a.shl(eax, cl) }, args, cnt != 0, cnt == 1);
            chk(|a| { a.mov(rax, rdi)?; a.mov(rcx, cnt)?; a.sar(eax, cl) }, args, cnt != 0, cnt == 1);
        }
    }
}
