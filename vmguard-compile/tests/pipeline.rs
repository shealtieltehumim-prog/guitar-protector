//! P24 verification: lift → compile → run the VM, and check the result against
//! the lifter's reference `Machine`.
//!
//! The lifter's `Machine` is itself differentially verified against a real
//! x86-64 CPU (see vmguard-lift's `tests/differential.rs`), so matching it
//! closes the chain **real CPU ≡ Machine ≡ compiled x64vm bytecode**. We run
//! every snippet from many randomized initial states (registers, flags and a
//! shared memory region) and require the final 16 GPRs, six flags and memory
//! to agree exactly.
//!
//! Style lints are relaxed for this file: hex operand/flag constants are grouped
//! to mirror instruction encodings rather than in uniform nibbles, and the
//! randomized-state loops index several parallel arrays (GPRs, flag regs, …) by
//! the same counter, which reads more clearly than zipped iterators.
#![allow(clippy::unusual_byte_groupings, clippy::needless_range_loop)]

use iced_x86::code_asm::*;

use vm_core::x64vm::{Vm, VmError};
use vmguard_compile::{compile, flag_regs, gpr_reg};
use vmguard_lift::{lift, Machine, Width, RAX, RBP, RBX, RCX, RDI, RSI, RSP};

/// Deterministic xorshift so any failure reproduces.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

const MEM_BASE: u64 = 0x20_0000;
const MEM_LEN: usize = 256;
// rbx (GPR index 3) is the pointer register for memory snippets.
const PTR_GPR: usize = 3;

fn asm(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    // A trailing ret marks the end of the straight-line region for the compiler.
    a.ret().unwrap();
    a.assemble(0x1000).unwrap()
}

struct Case {
    name: &'static str,
    bytes: Vec<u8>,
    uses_mem: bool,
}

fn run_case(case: &Case, trials: usize, seed: u64) {
    let lifted = lift(&case.bytes, 0x1000);
    assert!(
        lifted.fully_supported,
        "case `{}`: an instruction did not lift: {:?}",
        case.name, lifted.ops
    );
    let prog = compile(&lifted)
        .unwrap_or_else(|e| panic!("case `{}`: compile failed: {e}", case.name));

    let mut rng = Rng(seed);
    for trial in 0..trials {
        // Random initial architectural state.
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0, // cf
            rng.next() & 1 != 0, // pf
            rng.next() & 1 != 0, // af
            rng.next() & 1 != 0, // zf
            rng.next() & 1 != 0, // sf
            rng.next() & 1 != 0, // of
        ];
        let mut seed_bytes = [0u8; MEM_LEN];
        if case.uses_mem {
            for b in seed_bytes.iter_mut() {
                *b = rng.next() as u8;
            }
            gpr[PTR_GPR] = MEM_BASE + 64; // point into the middle of the region
        }

        let seed = if case.uses_mem { Some(&seed_bytes[..]) } else { None };
        compare_once(case.name, trial, &lifted, &prog, gpr, flags, seed);
    }
}

/// Run one `(gpr, flags, memory)` state through both the lifter `Machine` and
/// the compiled VM bytecode and assert their final states agree.
fn compare_once(
    name: &str,
    trial: usize,
    lifted: &vmguard_lift::Lifted,
    prog: &vm_core::x64vm::Program,
    gpr: [u64; 16],
    flags: [bool; 6],
    seed: Option<&[u8]>,
) {
    compare_inner(name, trial, lifted, prog, gpr, flags, [0u128; 16], seed);
}

/// Like [`compare_once`], but also seeds the 16 XMM registers and checks
/// their final state — for the SSE/FP ops.
#[allow(clippy::too_many_arguments)]
fn compare_once_xmm(
    name: &str,
    trial: usize,
    lifted: &vmguard_lift::Lifted,
    prog: &vm_core::x64vm::Program,
    gpr: [u64; 16],
    flags: [bool; 6],
    xmm: [u128; 16],
    seed: Option<&[u8]>,
) {
    compare_inner(name, trial, lifted, prog, gpr, flags, xmm, seed);
}

#[allow(clippy::needless_range_loop)]
#[allow(clippy::too_many_arguments)]
fn compare_inner(
    name: &str,
    trial: usize,
    lifted: &vmguard_lift::Lifted,
    prog: &vm_core::x64vm::Program,
    gpr: [u64; 16],
    flags: [bool; 6],
    xmm: [u128; 16],
    seed: Option<&[u8]>,
) {
    // --- reference: lifter Machine ---
    let mut m = Machine::new();
    m.gpr = gpr;
    m.xmm = xmm;
    m.cf = flags[0];
    m.pf = flags[1];
    m.af = flags[2];
    m.zf = flags[3];
    m.sf = flags[4];
    m.of = flags[5];
    if let Some(s) = seed {
        m.seed_mem(MEM_BASE, s);
    }
    assert!(m.run(&lifted.ops), "case `{name}`: Machine hit unsupported op / step limit");

    // --- compiled VM bytecode ---
    let mut vm = Vm::new(prog.n_regs);
    for i in 0..16 {
        vm.regs[gpr_reg(i) as usize] = gpr[i];
    }
    vm.xmm[..16].copy_from_slice(&xmm);
    let fr = flag_regs();
    for (k, &reg) in fr.iter().enumerate() {
        vm.regs[reg as usize] = flags[k] as u64;
    }
    if let Some(s) = seed {
        for (i, &b) in s.iter().enumerate() {
            vm.mem.insert(MEM_BASE + i as u64, b);
        }
    }
    vm.run(prog).unwrap_or_else(|e| panic!("case `{name}`: VM error: {e}"));

    // --- compare ---
    for i in 0..16 {
        assert_eq!(
            vm.regs[gpr_reg(i) as usize], m.gpr[i],
            "case `{name}` trial {trial}: GPR r{i} mismatch\n  vm     ={:#018x}\n  machine={:#018x}",
            vm.regs[gpr_reg(i) as usize], m.gpr[i]
        );
    }
    for i in 0..16 {
        assert_eq!(
            vm.xmm[i], m.xmm[i],
            "case `{name}` trial {trial}: XMM{i} mismatch\n  vm     ={:#034x}\n  machine={:#034x}",
            vm.xmm[i], m.xmm[i]
        );
    }
    let mref = [m.cf, m.pf, m.af, m.zf, m.sf, m.of];
    let fnames = ["CF", "PF", "AF", "ZF", "SF", "OF"];
    for k in 0..6 {
        assert_eq!(
            vm.regs[fr[k] as usize] != 0,
            mref[k],
            "case `{name}` trial {trial}: flag {} mismatch (vm={}, machine={})",
            fnames[k], vm.regs[fr[k] as usize], mref[k]
        );
    }
    if seed.is_some() {
        let mut keys: Vec<u64> = m.mem.keys().chain(vm.mem.keys()).copied().collect();
        keys.sort_unstable();
        keys.dedup();
        for k in keys {
            let mv = m.mem.get(&k).copied().unwrap_or(0);
            let vv = vm.mem.get(&k).copied().unwrap_or(0);
            assert_eq!(mv, vv, "case `{name}` trial {trial}: mem[{k:#x}]");
        }
    }
}

fn reg(name: &'static str, bytes: Vec<u8>) -> Case {
    Case { name, bytes, uses_mem: false }
}
fn mem(name: &'static str, bytes: Vec<u8>) -> Case {
    Case { name, bytes, uses_mem: true }
}

#[test]
fn alu_unary_mov() {
    let cases = vec![
        reg("mov r64", asm(|a| a.mov(rax, rbx))),
        reg("mov r32", asm(|a| a.mov(eax, ecx))),
        reg("mov r16", asm(|a| a.mov(ax, bx))),
        reg("mov r8", asm(|a| a.mov(al, bl))),
        reg("add r64", asm(|a| a.add(rax, rbx))),
        reg("add r32", asm(|a| a.add(eax, ecx))),
        reg("sub r64", asm(|a| a.sub(rcx, rdx))),
        reg("sub r8", asm(|a| a.sub(cl, dl))),
        reg("and r64", asm(|a| a.and(rax, rbx))),
        reg("or r64", asm(|a| a.or(rax, rbx))),
        reg("xor r32", asm(|a| a.xor(eax, ecx))),
        reg("cmp r64", asm(|a| a.cmp(rax, rbx))),
        reg("test r64", asm(|a| a.test(rax, rbx))),
        reg("add imm", asm(|a| a.add(rax, 0x1234i32))),
        reg("sub imm8", asm(|a| a.sub(rbx, -5i32))),
        reg("inc r64", asm(|a| a.inc(rax))),
        reg("dec r32", asm(|a| a.dec(eax))),
        reg("neg r64", asm(|a| a.neg(rcx))),
        reg("not r64", asm(|a| a.not(rdx))),
    ];
    for c in &cases {
        run_case(c, 300, 0xC0FFEE ^ c.name.len() as u64);
    }
}

#[test]
fn moves_extends_cc_xchg() {
    let cases = vec![
        reg("movzx r64,r8", asm(|a| a.movzx(rax, bl))),
        reg("movzx r64,r16", asm(|a| a.movzx(rax, bx))),
        reg("movsx r64,r8", asm(|a| a.movsx(rax, bl))),
        reg("movsx r64,r16", asm(|a| a.movsx(rax, bx))),
        reg("movsxd r64,r32", asm(|a| a.movsxd(rax, ebx))),
        reg("xchg r64", asm(|a| { a.mov(rax, rdi)?; a.xchg(rax, rbx) })),
        reg("setcc", asm(|a| { a.cmp(rax, rbx)?; a.sete(cl) })),
        reg("setl", asm(|a| { a.cmp(rax, rbx)?; a.setl(cl) })),
        reg("cmovcc", asm(|a| { a.test(rax, rax)?; a.cmovne(rcx, rdx) })),
        reg("cmova 32", asm(|a| { a.cmp(eax, ebx)?; a.cmova(ecx, edx) })),
    ];
    for c in &cases {
        run_case(c, 300, 0xBEEF ^ c.name.len() as u64);
    }
}

#[test]
fn lea_cases() {
    let cases = vec![
        reg("lea base+disp", asm(|a| a.lea(rax, qword_ptr(rbx + 0x20)))),
        reg("lea base+index*4+disp", asm(|a| a.lea(rax, qword_ptr(rcx + rdx * 4 + 8)))),
        reg("lea index*8", asm(|a| a.lea(rax, qword_ptr(rsi * 8)))),
        reg("lea r32 trunc", asm(|a| a.lea(eax, qword_ptr(rbx + rcx * 2 - 7)))),
    ];
    for c in &cases {
        run_case(c, 300, 0x1EA7 ^ c.name.len() as u64);
    }
}

#[test]
fn memory_cases() {
    let cases = vec![
        mem("store+load q", asm(|a| { a.mov(qword_ptr(rbx), rax)?; a.mov(rcx, qword_ptr(rbx)) })),
        mem("store d", asm(|a| a.mov(dword_ptr(rbx + 8), eax))),
        mem("store w", asm(|a| a.mov(word_ptr(rbx + 2), cx))),
        mem("store b", asm(|a| a.mov(byte_ptr(rbx + 1), dl))),
        mem("load q", asm(|a| a.mov(rax, qword_ptr(rbx + 16)))),
        mem("movzx from mem", asm(|a| a.movzx(eax, byte_ptr(rbx)))),
        mem("movsx from mem", asm(|a| a.movsx(rax, word_ptr(rbx + 4)))),
    ];
    for c in &cases {
        run_case(c, 300, 0x3EE7 ^ c.name.len() as u64);
    }
}

#[test]
fn straight_line_function() {
    // rax = rdi; rax += rsi; rax -= 7; rax ^= rdi
    let bytes = asm(|a| {
        a.mov(rax, rdi)?;
        a.add(rax, rsi)?;
        a.sub(rax, 7i32)?;
        a.xor(rax, rdi)
    });
    run_case(&reg("mixed chain", bytes), 500, 0xF00DF00D);
}

// --- P24 increment 2: control flow (Jmp / Jcc) ---

/// Assemble without the auto-appended `ret` — the snippet manages its own
/// terminators (needed for branch structures with explicit labels).
fn asm_raw(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(0x1000).unwrap()
}

#[test]
fn branch_signed_max() {
    // rax = max(rdi, rsi) (signed), via a forward Jcc + Jmp.
    let bytes = asm_raw(|a| {
        let mut l = a.create_label();
        let mut e = a.create_label();
        a.cmp(rdi, rsi)?;
        a.jg(l)?;
        a.mov(rax, rsi)?;
        a.jmp(e)?;
        a.set_label(&mut l)?;
        a.mov(rax, rdi)?;
        a.set_label(&mut e)?;
        a.ret()
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "{:?}", lifted.ops);
    let prog = compile(&lifted).unwrap();
    let mut rng = Rng(0x5A5A_1234);
    for trial in 0..400 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        // occasionally force equal / boundary operands
        if trial % 7 == 0 {
            gpr[7] = gpr[6]; // rdi = rsi
        }
        compare_once("signed_max", trial, &lifted, &prog, gpr, [false; 6], None);
    }
}

#[test]
fn branch_loop_sum() {
    // acc(rax) = sum(1..=rcx) via a backward Jcc loop:
    //   xor eax,eax; L: add rax,rcx; dec rcx; jnz L; ret
    let bytes = asm_raw(|a| {
        let mut l = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut l)?;
        a.add(rax, rcx)?;
        a.dec(rcx)?;
        a.jnz(l)?;
        a.ret()
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "{:?}", lifted.ops);
    let prog = compile(&lifted).unwrap();
    for (trial, count) in [1u64, 2, 5, 10, 37, 100, 1000].into_iter().enumerate() {
        let mut gpr = [0u64; 16];
        gpr[1] = count; // rcx
        compare_once("loop_sum", trial, &lifted, &prog, gpr, [false; 6], None);
    }
}

#[test]
fn branch_all_conditions() {
    // For each Jcc condition, cmp two varying operands then branch to set
    // rax = 1 (taken) or 0 (not taken). Verifies every condition lowers right.
    use iced_x86::code_asm::CodeAssembler;
    type Build = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("je", |a, l| a.je(l)),
        ("jne", |a, l| a.jne(l)),
        ("jb", |a, l| a.jb(l)),
        ("jae", |a, l| a.jae(l)),
        ("jbe", |a, l| a.jbe(l)),
        ("ja", |a, l| a.ja(l)),
        ("jl", |a, l| a.jl(l)),
        ("jge", |a, l| a.jge(l)),
        ("jle", |a, l| a.jle(l)),
        ("jg", |a, l| a.jg(l)),
        ("js", |a, l| a.js(l)),
        ("jns", |a, l| a.jns(l)),
        ("jo", |a, l| a.jo(l)),
        ("jno", |a, l| a.jno(l)),
        ("jp", |a, l| a.jp(l)),
        ("jnp", |a, l| a.jnp(l)),
    ];
    for (name, jcc) in variants {
        let bytes = asm_raw(|a| {
            let mut taken = a.create_label();
            let mut end = a.create_label();
            a.cmp(rdi, rsi)?;
            jcc(a, taken)?;
            a.mov(eax, 0u32)?;
            a.jmp(end)?;
            a.set_label(&mut taken)?;
            a.mov(eax, 1u32)?;
            a.set_label(&mut end)?;
            a.ret()
        });
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name}: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap();
        let mut rng = Rng(0x1111 ^ name.len() as u64);
        for trial in 0..200 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = rng.next();
            }
            if trial % 5 == 0 {
                gpr[7] = gpr[6];
            }
            compare_once(name, trial, &lifted, &prog, gpr, [false; 6], None);
        }
    }
}

// --- P24 increment 3: ADC / SBB (carry-in) ---

#[test]
fn adc_sbb() {
    // The incoming CF is seeded randomly into both Machine and VM, so each
    // trial exercises carry-in 0 and 1.
    let cases = vec![
        reg("adc r64", asm(|a| a.adc(rax, rbx))),
        reg("adc r32", asm(|a| a.adc(eax, ecx))),
        reg("adc r8", asm(|a| a.adc(al, bl))),
        reg("sbb r64", asm(|a| a.sbb(rcx, rdx))),
        reg("sbb r32", asm(|a| a.sbb(ecx, edx))),
        reg("sbb imm", asm(|a| a.sbb(rax, 0x100i32))),
        // multi-precision: add low then adc high (classic 128-bit add)
        reg("add+adc chain", asm(|a| { a.add(rax, rcx)?; a.adc(rbx, rdx) })),
        reg("sub+sbb chain", asm(|a| { a.sub(rax, rcx)?; a.sbb(rbx, rdx) })),
    ];
    for c in &cases {
        run_case(c, 400, 0xAD0B ^ c.name.len() as u64);
    }
}

#[test]
fn shifts() {
    // run_case compares all six flags against Machine; the compiler mirrors
    // Machine exactly (incl. leaving OF/AF unchanged when a shift count != 1),
    // and both start from the same seeded flags, so full comparison is valid.
    let cases = vec![
        reg("shl r64,1", asm(|a| a.shl(rax, 1i32))),
        reg("shl r64,5", asm(|a| a.shl(rax, 5i32))),
        reg("shl r64,31", asm(|a| a.shl(rax, 31i32))),
        reg("shr r64,1", asm(|a| a.shr(rbx, 1i32))),
        reg("shr r64,9", asm(|a| a.shr(rbx, 9i32))),
        reg("sar r64,1", asm(|a| a.sar(rcx, 1i32))),
        reg("sar r64,13", asm(|a| a.sar(rcx, 13i32))),
        reg("sar r64,63", asm(|a| a.sar(rcx, 63i32))),
        reg("shl r32,1", asm(|a| a.shl(eax, 1i32))),
        reg("shr r32,7", asm(|a| a.shr(eax, 7i32))),
        reg("sar r32,3", asm(|a| a.sar(edx, 3i32))),
        reg("shl r32,31", asm(|a| a.shl(eax, 31i32))),
    ];
    for c in &cases {
        run_case(c, 400, 0x5417 ^ c.name.len() as u64);
    }
}

#[test]
fn rotates() {
    // Rotates leave SF/ZF/PF/AF unchanged in both Machine and the compiler, and
    // both start from the same seeded flags, so run_case's full comparison is
    // valid.
    let cases = vec![
        reg("rol r64,1", asm(|a| a.rol(rax, 1i32))),
        reg("rol r64,7", asm(|a| a.rol(rax, 7i32))),
        reg("ror r64,1", asm(|a| a.ror(rbx, 1i32))),
        reg("ror r64,13", asm(|a| a.ror(rbx, 13i32))),
        reg("rol r32,1", asm(|a| a.rol(eax, 1i32))),
        reg("ror r32,1", asm(|a| a.ror(ecx, 1i32))),
        reg("rol r32,5", asm(|a| a.rol(eax, 5i32))),
        reg("ror r64,63", asm(|a| a.ror(rdx, 63i32))),
    ];
    for c in &cases {
        run_case(c, 400, 0xC0FE ^ c.name.len() as u64);
    }
}

#[test]
fn imul() {
    // IMUL leaves SF/ZF/PF/AF undefined (unchanged); both Machine and compiler
    // leave them from the seeded state, so run_case's full comparison is valid.
    let cases = vec![
        reg("imul2 r64", asm(|a| a.imul_2(rax, rbx))),
        reg("imul2 r32", asm(|a| a.imul_2(eax, ecx))),
        reg("imul3 r64,imm", asm(|a| a.imul_3(rax, rbx, 7i32))),
        reg("imul3 r64,negimm", asm(|a| a.imul_3(rax, rbx, -5i32))),
        reg("imul3 r32,imm", asm(|a| a.imul_3(eax, ecx, 1000i32))),
    ];
    for c in &cases {
        run_case(c, 400, 0x1303 ^ c.name.len() as u64);
    }

    // Memory-source forms: dst=rax/eax, src=[rbx]. (dst must not be rbx, the
    // harness pointer register.)
    let memcases = vec![
        mem("imul2 r64,[rbx]", asm(|a| a.imul_2(rax, qword_ptr(rbx)))),
        mem("imul2 r32,[rbx]", asm(|a| a.imul_2(eax, dword_ptr(rbx)))),
        mem("imul3 r64,[rbx],imm", asm(|a| a.imul_3(rax, qword_ptr(rbx), 7i32))),
        mem("imul3 r64,[rbx],negimm", asm(|a| a.imul_3(rax, qword_ptr(rbx), -5i32))),
        mem("imul3 r32,[rbx],imm", asm(|a| a.imul_3(eax, dword_ptr(rbx), 1000i32))),
    ];
    for c in &memcases {
        run_case(c, 400, 0x1303_AE ^ (c.name.len() as u64 * 17));
    }

    // Ground-truth: IMUL eax,[rbx] with 0x10000 * 0x10000 → low32 = 0, overflow.
    let l = lift(&asm(|a| a.imul_2(eax, dword_ptr(rbx))), 0x1000);
    assert!(l.fully_supported, "imul eax,[rbx] should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.gpr[0] = 0x1_0000; // eax
    m.seed_mem(MEM_BASE, &0x1_0000u32.to_le_bytes());
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "imul eax,[rbx]: 0x10000^2 low32 = 0");
    assert!(m.cf && m.of, "imul overflow → CF=OF=1");
}

#[test]
fn rotates_carry() {
    // RCL/RCR read CF, which run_case seeds randomly, so this exercises both
    // CF=0 and CF=1 entry states alongside random operand/count values.
    let cases = vec![
        reg("rcl r64,1", asm(|a| a.rcl(rax, 1i32))),
        reg("rcl r64,imm", asm(|a| a.rcl(rbx, 7i32))),
        reg("rcr r64,1", asm(|a| a.rcr(rdx, 1i32))),
        reg("rcr r64,imm", asm(|a| a.rcr(rsi, 13i32))),
        reg("rcl r32,1", asm(|a| a.rcl(eax, 1i32))),
        reg("rcr r32,1", asm(|a| a.rcr(ebx, 1i32))),
        reg("rcl r32,imm", asm(|a| a.rcl(ecx, 5i32))),
        reg("rcr r64,imm63", asm(|a| a.rcr(rax, 63i32))),
        reg("rcl r32,imm31", asm(|a| a.rcl(eax, 31i32))),
        reg("rcl r64,cl", asm(|a| a.rcl(rax, cl))),
        reg("rcr r32,cl", asm(|a| a.rcr(ebx, cl))),
    ];
    for c in &cases {
        run_case(c, 500, 0x6C1 ^ c.name.len() as u64);
    }
}

#[test]
fn mulwide() {
    // 1-operand MUL/IMUL: RDX:RAX = RAX * src. Leaves SF/ZF/PF/AF undefined
    // (unchanged on both sides), so run_case's full comparison is valid.
    let cases = vec![
        reg("mul r64", asm(|a| a.mul(rbx))),
        reg("mul r32", asm(|a| a.mul(ecx))),
        reg("imul1 r64", asm(|a| a.imul(rbx))),
        reg("imul1 r32", asm(|a| a.imul(ecx))),
        mem("mul [rbx]", asm(|a| a.mul(qword_ptr(rbx)))),
        mem("imul1 [rbx]", asm(|a| a.imul(dword_ptr(rbx)))),
    ];
    for c in &cases {
        run_case(c, 400, 0x4D55 ^ c.name.len() as u64);
    }
}

#[test]
fn divrem() {
    // DIV/IDIV requires carefully constructed (dividend, divisor) inputs
    // that provably cannot fault — a genuine #DE aborts the VM run with an
    // error, which `compare_once`'s `unwrap_or_else(panic)` would turn into
    // a spurious test failure — so this test builds its own safe trials
    // instead of reusing `run_case`'s fully-random GPRs.
    let mut seed: u64 = 0x5EED_1234;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    struct Case {
        name: &'static str,
        bytes: Vec<u8>,
        mask: u64,
        signed: bool,
    }
    let cases = vec![
        Case { name: "div r64", bytes: asm(|a| { a.mov(rax, rdi)?; a.xor(edx, edx)?; a.div(rbx) }), mask: u64::MAX, signed: false },
        Case { name: "div r32", bytes: asm(|a| { a.mov(eax, edi)?; a.xor(edx, edx)?; a.div(ebx) }), mask: 0xFFFF_FFFF, signed: false },
        Case { name: "idiv r64", bytes: asm(|a| { a.mov(rax, rdi)?; a.cqo()?; a.idiv(rbx) }), mask: u64::MAX, signed: true },
        Case { name: "idiv r32", bytes: asm(|a| { a.mov(eax, edi)?; a.cdq()?; a.idiv(ebx) }), mask: 0xFFFF_FFFF, signed: true },
    ];
    for c in &cases {
        let lifted = lift(&c.bytes, 0x1000);
        assert!(lifted.fully_supported, "case `{}`: an instruction did not lift: {:?}", c.name, lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("case `{}`: compile failed: {e}", c.name));
        for trial in 0..300 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = next();
            }
            let lo = next() & c.mask;
            let mut divisor = next() & c.mask;
            if divisor == 0 {
                divisor = 1;
            }
            if c.signed {
                // The only overflow case this zero/sign-extended setup can
                // hit: dividend == width-minimum and divisor == -1.
                let sign_bit = (c.mask >> 1) + 1;
                if lo == sign_bit && divisor == c.mask {
                    divisor ^= 2; // no longer -1, still nonzero
                }
            }
            gpr[RDI as usize] = lo;
            gpr[RBX as usize] = divisor;
            let flags = [
                next() & 1 != 0,
                next() & 1 != 0,
                next() & 1 != 0,
                next() & 1 != 0,
                next() & 1 != 0,
                next() & 1 != 0,
            ];
            compare_once(c.name, trial, &lifted, &prog, gpr, flags, None);
        }
    }
}

#[test]
fn push_pop() {
    // VM vs Machine, both using sparse memory at the (random) RSP, so the full
    // register + memory comparison is valid. No flags involved.
    let cases = vec![
        mem("push rax; pop rcx", asm(|a| { a.push(rax)?; a.pop(rcx) })),
        mem("push/push/pop/pop", asm(|a| { a.push(rax)?; a.push(rbx)?; a.pop(rcx)?; a.pop(rdx) })),
        mem("push imm; pop rax", asm(|a| { a.push(0x5678i32)?; a.pop(rax) })),
        mem("push rsp; pop rax", asm(|a| { a.push(rsp)?; a.pop(rax) })),
    ];
    for c in &cases {
        run_case(c, 300, 0x9009 ^ c.name.len() as u64);
    }
}

#[test]
fn pushfq_popfq() {
    // Both layers use the same (random) RSP, so the sparse-memory + flag compare
    // is valid. PUSHFQ reads the modeled flags into the RFLAGS image; POPFQ
    // restores them. Round-trip and value-inspection cases.
    let cases = vec![
        mem("pushfq; popfq", asm(|a| { a.pushfq()?; a.popfq() })),
        mem("pushfq; pop rax", asm(|a| { a.pushfq()?; a.pop(rax) })),
        mem("push imm; popfq", asm(|a| { a.push(0x8D5i32)?; a.popfq() })),
        mem("pushfq;pushfq;popfq;popfq", asm(|a| { a.pushfq()?; a.pushfq()?; a.popfq()?; a.popfq() })),
    ];
    for c in &cases {
        run_case(c, 300, 0xF1A6 ^ (c.name.len() as u64 * 29));
    }

    // Ground-truth: CF=ZF=OF=1 (others 0) → RFLAGS image = 1 | 1<<1 | 1<<6 |
    // 1<<11 = 0x843. PUSHFQ then read the pushed qword.
    let lp = lift(&asm(|a| a.pushfq()), 0x1000);
    assert!(lp.fully_supported, "pushfq should lift: {:?}", lp.ops);
    let mut m = Machine::new();
    m.gpr[4] = MEM_BASE + 128; // rsp
    m.cf = true;
    m.zf = true;
    m.of = true;
    assert!(m.run(&lp.ops));
    assert_eq!(m.gpr[4], MEM_BASE + 120, "pushfq: rsp -= 8");
    assert_eq!(mem_read(&m, MEM_BASE + 120, 8), 0x843, "pushfq RFLAGS image");

    // POPFQ ground-truth: a qword with SF and PF set → only those flags become 1.
    let lpop = lift(&asm(|a| a.popfq()), 0x1000);
    let mut m = Machine::new();
    m.gpr[4] = MEM_BASE + 64;
    // bits: PF(1<<2)=4, SF(1<<7)=0x80, plus some unmodeled bits (1<<9) ignored.
    m.seed_mem(MEM_BASE + 64, &(0x84u64 | (1 << 9)).to_le_bytes());
    assert!(m.run(&lpop.ops));
    assert_eq!(m.gpr[4], MEM_BASE + 72, "popfq: rsp += 8");
    assert!(m.pf && m.sf, "popfq set PF,SF");
    assert!(!m.cf && !m.af && !m.zf && !m.of, "popfq cleared the rest");
}

#[test]
fn byte_shift_dq() {
    // PSLLDQ/PSRLDQ: whole-register byte shift (count saturated to 16), zero
    // fill. Confirmed bit-for-bit against _mm_slli/srli_si128.
    // KAT: value << 8 (shift left 1 byte) and >> 8 (right 1 byte).
    let v = 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100u128;
    let ll = lift(&asm(|a| a.pslldq(xmm0, 1i32)), 0x1000);
    assert!(ll.fully_supported, "pslldq should lift: {:?}", ll.ops);
    let mut m = Machine::new();
    m.xmm[0] = v;
    assert!(m.run(&ll.ops));
    assert_eq!(m.xmm[0], v << 8, "pslldq 1 → <<8");
    let lr = lift(&asm(|a| a.psrldq(xmm0, 1i32)), 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = v;
    assert!(m.run(&lr.ops));
    assert_eq!(m.xmm[0], v >> 8, "psrldq 1 → >>8");
    // Count ≥ 16 → zero.
    let l16 = lift(&asm(|a| a.pslldq(xmm0, 16i32)), 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = v;
    assert!(m.run(&l16.ops));
    assert_eq!(m.xmm[0], 0, "pslldq 16 → 0");

    // Differential over counts and both directions, random xmm0.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pslldq0", |a| a.pslldq(xmm0, 0i32).map(|_| ())),
        ("pslldq3", |a| a.pslldq(xmm0, 3i32).map(|_| ())),
        ("pslldq8", |a| a.pslldq(xmm0, 8i32).map(|_| ())),
        ("pslldq15", |a| a.pslldq(xmm0, 15i32).map(|_| ())),
        ("pslldq17", |a| a.pslldq(xmm0, 17i32).map(|_| ())),
        ("psrldq1", |a| a.psrldq(xmm0, 1i32).map(|_| ())),
        ("psrldq7", |a| a.psrldq(xmm0, 7i32).map(|_| ())),
        ("psrldq16", |a| a.psrldq(xmm0, 16i32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0xB5_0000 ^ (name.len() as u64 * 37));
        for trial in 0..32 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn maskmovdqu() {
    // Byte-granular masked store of xmm1 to [rdi], selected by the MSB of each
    // byte of xmm2. Semantics confirmed bit-for-bit against _mm_maskmoveu_si128.
    let l = lift(&asm(|a| a.maskmovdqu(xmm1, xmm2)), 0x1000);
    assert!(l.fully_supported, "maskmovdqu should lift: {:?}", l.ops);

    // Ground-truth: write bytes 0x10..0x1F, mask selects even byte indices
    // (0x80 in those lanes); the destination starts all 0xEE.
    let mut data = 0u128;
    let mut mask = 0u128;
    for i in 0..16u128 {
        data |= (0x10 + i) << (8 * i);
        if i.is_multiple_of(2) {
            mask |= 0x80u128 << (8 * i);
        }
    }
    let mut m = Machine::new();
    m.gpr[7] = MEM_BASE; // rdi
    m.xmm[1] = data;
    m.xmm[2] = mask;
    m.seed_mem(MEM_BASE, &[0xEE; 16]);
    assert!(m.run(&l.ops));
    for i in 0..16u64 {
        let got = mem_read(&m, MEM_BASE + i, 1) as u8;
        let want = if i.is_multiple_of(2) { (0x10 + i) as u8 } else { 0xEE };
        assert_eq!(got, want, "maskmovdqu byte {i}");
    }

    // Differential: random data/mask xmm into a seeded region at rdi.
    let prog = compile(&l).unwrap();
    let mut rng = Rng(0x3A5C_0001);
    for trial in 0..200 {
        let mut xmm = [0u128; 16];
        let mut d = 0u128;
        let mut mk = 0u128;
        for i in 0..16u128 {
            d |= ((rng.next() & 0xFF) as u128) << (8 * i);
            mk |= ((rng.next() & 0xFF) as u128) << (8 * i);
        }
        xmm[1] = d;
        xmm[2] = mk;
        let mut gpr = [0u64; 16];
        gpr[7] = MEM_BASE + 64; // rdi into the seeded buffer
        let mut seed = [0u8; MEM_LEN];
        for b in seed.iter_mut() {
            *b = rng.next() as u8;
        }
        compare_once_xmm("maskmovdqu", trial, &l, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn xlatb() {
    // AL = [RBX + AL]. run_case sets rbx into the seeded buffer and randomises
    // AL via rax; both layers read the same byte so the compare holds.
    run_case(&mem("xlatb", asm(|a| a.xlatb())), 400, 0x7A1B);

    // Ground-truth: table [10,20,30,40,50,...] at rbx, AL=3 → AL=40; upper RAX
    // bits are preserved.
    let l = lift(&asm(|a| a.xlatb()), 0x1000);
    assert!(l.fully_supported, "xlatb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE; // rbx
    m.gpr[0] = 0xDEAD_BEEF_0000_0003; // rax: AL=3, dirty upper bits
    m.seed_mem(MEM_BASE, &[10, 20, 30, 40, 50, 60, 70, 80]);
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xDEAD_BEEF_0000_0028, "xlatb AL=table[3]=40, upper preserved");
}

#[test]
fn alu_with_memory() {
    // rbx (PTR_GPR) points into the seeded buffer; mem operands stay in range.
    let cases = vec![
        mem("add rax,[rbx]", asm(|a| a.add(rax, qword_ptr(rbx)))),
        mem("sub rcx,[rbx+8]", asm(|a| a.sub(rcx, qword_ptr(rbx + 8)))),
        mem("and rax,[rbx]", asm(|a| a.and(rax, qword_ptr(rbx)))),
        mem("or rdx,[rbx+16]", asm(|a| a.or(rdx, qword_ptr(rbx + 16)))),
        mem("xor rax,[rbx]", asm(|a| a.xor(rax, qword_ptr(rbx)))),
        mem("cmp rax,[rbx]", asm(|a| a.cmp(rax, qword_ptr(rbx)))),
        mem("add eax,[rbx]", asm(|a| a.add(eax, dword_ptr(rbx)))),
        mem("add [rbx],rsi", asm(|a| a.add(qword_ptr(rbx), rsi))),
        mem("sub [rbx+8],rcx", asm(|a| a.sub(qword_ptr(rbx + 8), rcx))),
        mem("and [rbx],rdx", asm(|a| a.and(qword_ptr(rbx), rdx))),
        mem("xor [rbx],rax", asm(|a| a.xor(qword_ptr(rbx), rax))),
        mem("add [rbx],imm", asm(|a| a.add(qword_ptr(rbx), 0x55i32))),
        mem("cmp [rbx],rsi", asm(|a| a.cmp(qword_ptr(rbx), rsi))),
        mem("add dword[rbx],ecx", asm(|a| a.add(dword_ptr(rbx), ecx))),
        mem("adc rax,[rbx]", asm(|a| a.adc(rax, qword_ptr(rbx)))),
    ];
    for c in &cases {
        run_case(c, 300, 0xA1E0 ^ c.name.len() as u64);
    }
}

#[test]
fn xadd_ground_truth() {
    // XADD eax, ecx: eax=10, ecx=3 → eax=13 (sum), ecx=10 (old dst). ADD flags.
    let b = asm(|a| a.xadd(eax, ecx));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "xadd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 10;
    m.gpr[1] = 3;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 13, "xadd dst = sum");
    assert_eq!(m.gpr[1], 10, "xadd src = old dst");
    assert!(!m.cf && !m.of && !m.zf && !m.sf && !m.af, "xadd 10+3 flags clear");

    // Aliased destination: XADD eax, eax → eax ends as the sum (dst write wins).
    let b = asm(|a| a.xadd(eax, eax));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 5;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 10, "xadd eax,eax → 2*eax");

    // 32-bit wrap: 0xFFFFFFFF + 1 = 0 → CF, ZF, AF set; OF clear; src = old dst.
    let b = asm(|a| a.xadd(eax, ecx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0xFFFF_FFFF;
    m.gpr[1] = 1;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "xadd wrap → 0");
    assert_eq!(m.gpr[1], 0xFFFF_FFFF, "xadd src = old dst");
    assert!(m.cf && m.zf && m.af && !m.of && !m.sf, "xadd wrap flags");

    // 64-bit signed overflow: i64::MAX + 1 → OF set, SF set, CF clear.
    let b = asm(|a| a.xadd(rax, rcx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0x7FFF_FFFF_FFFF_FFFF;
    m.gpr[1] = 1;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x8000_0000_0000_0000, "xadd r64 overflow value");
    assert!(m.of && m.sf && !m.cf, "xadd r64 signed overflow flags");
}

#[test]
fn xadd_pipeline() {
    // run_case randomizes GPRs + all six flags + seeded memory, so the swap,
    // the full ADD flags, and the memory writeback are all differentially
    // checked. rbx (PTR_GPR) points into the buffer for the memory cases.
    let cases = vec![
        reg("xadd r64", asm(|a| a.xadd(rax, rcx))),
        reg("xadd r32", asm(|a| a.xadd(ecx, edx))),
        reg("xadd r16", asm(|a| a.xadd(cx, dx))),
        reg("xadd r8", asm(|a| a.xadd(cl, dl))),
        reg("xadd r64 aliased", asm(|a| a.xadd(rax, rax))),
        reg("xadd r32 aliased", asm(|a| a.xadd(eax, eax))),
        mem("xadd [rbx],rsi q", asm(|a| a.xadd(qword_ptr(rbx), rsi))),
        mem("xadd [rbx],ecx d", asm(|a| a.xadd(dword_ptr(rbx), ecx))),
        mem("xadd [rbx+2],dx w", asm(|a| a.xadd(word_ptr(rbx + 2), dx))),
        mem("xadd [rbx+1],al b", asm(|a| a.xadd(byte_ptr(rbx + 1), al))),
        // src is the address base: store uses the original rbx, then rbx := old [rbx].
        mem("xadd [rbx],rbx q", asm(|a| a.xadd(qword_ptr(rbx), rbx))),
    ];
    for c in &cases {
        run_case(c, 300, 0x0ADD_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn cmpxchg_ground_truth() {
    // Not equal: CMPXCHG ecx, edx with eax=5, ecx=7 → acc loaded with dst (eax=7),
    // ecx unchanged, edx unchanged; flags = CMP(5, 7).
    let b = asm(|a| a.cmpxchg(ecx, edx));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "cmpxchg should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 5; // eax (accumulator)
    m.gpr[1] = 7; // ecx (dst)
    m.gpr[2] = 9; // edx (src)
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 7, "cmpxchg !=: acc = dst");
    assert_eq!(m.gpr[1], 7, "cmpxchg !=: dst unchanged");
    assert_eq!(m.gpr[2], 9, "cmpxchg !=: src unchanged");
    assert!(!m.zf && m.cf && m.sf && m.af && !m.of, "cmpxchg CMP(5,7) flags");

    // Equal: eax=5, ecx=5 → ZF=1, dst=src (ecx=9), acc unchanged.
    let mut m = Machine::new();
    m.gpr[0] = 5;
    m.gpr[1] = 5;
    m.gpr[2] = 9;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 9, "cmpxchg ==: dst = src");
    assert_eq!(m.gpr[0], 5, "cmpxchg ==: acc unchanged");
    assert!(m.zf && !m.cf && !m.sf && !m.af && !m.of, "cmpxchg CMP(5,5) flags");

    // Aliased dst == accumulator: CMPXCHG eax, ecx is always the equal branch
    // (acc == dst trivially), so eax takes src.
    let b = asm(|a| a.cmpxchg(eax, ecx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 5;
    m.gpr[1] = 9;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 9, "cmpxchg eax,ecx (aliased) → eax = src");
    assert!(m.zf, "cmpxchg aliased is always equal");

    // 64-bit equal.
    let b = asm(|a| a.cmpxchg(rcx, rdx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0x1111_2222_3333_4444;
    m.gpr[1] = 0x1111_2222_3333_4444;
    m.gpr[2] = 0xDEAD_BEEF_CAFE_F00D;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 0xDEAD_BEEF_CAFE_F00D, "cmpxchg r64 ==: dst = src");
    assert!(m.zf, "cmpxchg r64 == sets ZF");
}

#[test]
fn cmpxchg_pipeline() {
    // Random run_case sweeps mostly hit the not-equal branch; the two aliased
    // forms (dst == accumulator) always hit the equal branch, and the crafted
    // block below pins the equal branch for a non-aliased register dst and for
    // memory (both outcomes), so the VM is checked against the Machine on both
    // paths and all six flags.
    let cases = vec![
        reg("cmpxchg r64", asm(|a| a.cmpxchg(rcx, rdx))),
        reg("cmpxchg r32", asm(|a| a.cmpxchg(ecx, edx))),
        reg("cmpxchg r16", asm(|a| a.cmpxchg(cx, dx))),
        reg("cmpxchg r8", asm(|a| a.cmpxchg(cl, dl))),
        reg("cmpxchg eax,ecx aliased", asm(|a| a.cmpxchg(eax, ecx))),
        reg("cmpxchg rax,rbx aliased", asm(|a| a.cmpxchg(rax, rbx))),
        mem("cmpxchg [rbx],rsi q", asm(|a| a.cmpxchg(qword_ptr(rbx), rsi))),
        mem("cmpxchg [rbx],ecx d", asm(|a| a.cmpxchg(dword_ptr(rbx), ecx))),
    ];
    for c in &cases {
        run_case(c, 300, 0x0C3C_9A7 ^ c.name.len() as u64);
    }

    // Crafted equal/not-equal states to exercise the memory writeback in both
    // branches and a non-aliased register equal.
    let flags = [true, true, true, true, true, true];
    let memb = asm(|a| a.cmpxchg(dword_ptr(rbx), ecx));
    let meml = lift(&memb, 0x1000);
    assert!(meml.fully_supported);
    let memp = compile(&meml).unwrap();
    for (tag, acc) in [("mem equal", 0x1234_5678u64), ("mem !=", 0x1111_1111u64)] {
        let mut gpr = [0u64; 16];
        gpr[3] = MEM_BASE + 64; // rbx
        gpr[0] = acc; // eax
        gpr[1] = 0xAABB_CCDD; // ecx (src)
        let mut seed = [0u8; MEM_LEN];
        seed[64..68].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // [rbx] dword
        compare_once(tag, 0, &meml, &memp, gpr, flags, Some(&seed));
    }
    // Register equal, non-aliased: CMPXCHG ecx, edx with eax == ecx.
    let regb = asm(|a| a.cmpxchg(ecx, edx));
    let regl = lift(&regb, 0x1000);
    let regp = compile(&regl).unwrap();
    let mut gpr = [0u64; 16];
    gpr[0] = 0x55; // eax
    gpr[1] = 0x55; // ecx (dst == acc → equal)
    gpr[2] = 0x99; // edx (src)
    compare_once("reg equal non-aliased", 0, &regl, &regp, gpr, flags, None);
}

// Read `n` little-endian bytes from a Machine's memory into a u128.
fn mem_read(m: &Machine, addr: u64, n: u64) -> u128 {
    let mut v = 0u128;
    for i in 0..n {
        v |= (*m.mem.get(&(addr + i)).unwrap_or(&0) as u128) << (8 * i);
    }
    v
}

#[test]
fn fp_cmp_predicate() {
    // CMPPS/CMPPD/CMPSS/CMPSD predicate compares → lane masks. The 8-predicate
    // per-lane model (incl. NaN handling) was matched bit-for-bit to the real
    // _mm_cmp{eq,lt,le,unord,neq,nlt,nle,ord}_ps/pd over 30k cases.
    let pf32 = |v: [f32; 4]| -> u128 {
        let mut x = 0u128;
        for (i, f) in v.iter().enumerate() {
            x |= (f.to_bits() as u128) << (32 * i);
        }
        x
    };
    // KAT: CMPPS EQ (imm 0) of [1,2,NaN,3] vs [1,9,NaN,3] → lanes 0,3 all-ones.
    let l = lift(&asm(|a| a.cmpps(xmm0, xmm1, 0u32)), 0x1000);
    assert!(l.fully_supported, "cmpps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = pf32([1.0, 2.0, f32::NAN, 3.0]);
    m.xmm[1] = pf32([1.0, 9.0, f32::NAN, 3.0]);
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0],
        0xFFFF_FFFF_0000_0000_0000_0000_FFFF_FFFFu128,
        "cmpps EQ: lanes 0 and 3 match"
    );
    // KAT: CMPPS UNORD (imm 3) → only the NaN lane (2) is all-ones.
    let l3 = lift(&asm(|a| a.cmpps(xmm0, xmm1, 3u32)), 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = pf32([1.0, 2.0, f32::NAN, 3.0]);
    m.xmm[1] = pf32([1.0, 9.0, 4.0, 3.0]);
    assert!(m.run(&l3.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_FFFF_FFFF_0000_0000_0000_0000u128, "cmpps UNORD: lane 2");

    let pool32: [u32; 6] = [
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        1.5f32.to_bits(),
        f32::NAN.to_bits(),
        f32::INFINITY.to_bits(),
        2.0f32.to_bits(),
    ];
    let pool64: [u64; 6] = [
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.5f64.to_bits(),
        f64::NAN.to_bits(),
        f64::INFINITY.to_bits(),
        2.0f64.to_bits(),
    ];
    // Differential across all 8 predicates for ps/pd/ss/sd.
    for pred in 0u32..8 {
        let forms: &[(&str, Vec<u8>, bool)] = &[
            ("cmpps", asm(|a| a.cmpps(xmm0, xmm1, pred)), false),
            ("cmppd", asm(|a| a.cmppd(xmm0, xmm1, pred)), true),
            ("cmpss", asm(|a| a.cmpss(xmm0, xmm1, pred)), false),
            // iced's typed `cmpsd()` is the string op; emit SSE CMPSD xmm0,xmm1,imm
            // directly: F2 0F C2 /r ib (ModRM C1 = xmm0,xmm1) + ret.
            ("cmpsd", vec![0xF2, 0x0F, 0xC2, 0xC1, pred as u8, 0xC3], true),
        ];
        for (name, bytes, dbl) in forms {
            let lifted = lift(bytes, 0x1000);
            assert!(lifted.fully_supported, "{name}/{pred} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}/{pred}: {e:?}"));
            let mut rng = Rng(0xCADC_0000u64 ^ (name.len() as u64 * 131) ^ (pred as u64 * 7));
            for trial in 0..24 {
                let mut xmm = [0u128; 16];
                for lane in [0usize, 1] {
                    let mut v = 0u128;
                    if *dbl {
                        for k in 0..2 {
                            v |= (pool64[(rng.next() % 6) as usize] as u128) << (64 * k);
                        }
                    } else {
                        for k in 0..4 {
                            v |= (pool32[(rng.next() % 6) as usize] as u128) << (32 * k);
                        }
                    }
                    xmm[lane] = v;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }

    // Memory-source form: CMPPS xmm0,[rbx],imm=1 (LT).
    let memb = asm(|a| a.cmpps(xmm0, xmmword_ptr(rbx), 1u32));
    let meml = lift(&memb, 0x1000);
    assert!(meml.fully_supported);
    let memp = compile(&meml).unwrap();
    let mut xmm = [0u128; 16];
    xmm[0] = pf32([1.0, 9.0, f32::NAN, 2.0]);
    let mut gpr = [0u64; 16];
    gpr[3] = MEM_BASE + 64;
    let mut seed = [0u8; MEM_LEN];
    seed[64..80].copy_from_slice(&pf32([5.0, 2.0, 1.0, 2.0]).to_le_bytes());
    compare_once_xmm("cmpps [rbx] lt", 0, &meml, &memp, gpr, [false; 6], xmm, Some(&seed));
}

#[test]
fn packed_fp_minmax_sqrt() {
    // Interesting f32/f64 lane patterns (incl. NaN / ±0 / ±Inf / negatives): the
    // per-lane model was matched bit-for-bit to real MIN/MAX/SQRT PS/PD on this
    // host over 20k cases; here we pin the reference Machine == compiled VM.
    let pool32: [u32; 8] = [
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        1.5f32.to_bits(),
        (-2.5f32).to_bits(),
        f32::NAN.to_bits(),
        f32::INFINITY.to_bits(),
        (-1.0f32).to_bits(),
        9.0f32.to_bits(),
    ];
    let pool64: [u64; 8] = [
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.5f64.to_bits(),
        (-2.5f64).to_bits(),
        f64::NAN.to_bits(),
        f64::INFINITY.to_bits(),
        (-1.0f64).to_bits(),
        16.0f64.to_bits(),
    ];

    // SQRTPS numeric KAT on the reference Machine: [4,9,16,25] → [2,3,4,5].
    let packf32 = |v: [f32; 4]| -> u128 {
        let mut x = 0u128;
        for (i, f) in v.iter().enumerate() {
            x |= (f.to_bits() as u128) << (32 * i);
        }
        x
    };
    let l = lift(&asm(|a| a.sqrtps(xmm0, xmm1)), 0x1000);
    assert!(l.fully_supported, "sqrtps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = packf32([4.0, 9.0, 16.0, 25.0]);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], packf32([2.0, 3.0, 4.0, 5.0]), "sqrtps [4,9,16,25]");

    // RR differential across the six ops with random interesting lanes.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build, bool)] = &[
        ("sqrtps", |a| a.sqrtps(xmm0, xmm1).map(|_| ()), false),
        ("sqrtpd", |a| a.sqrtpd(xmm0, xmm1).map(|_| ()), true),
        ("minps", |a| a.minps(xmm0, xmm1).map(|_| ()), false),
        ("maxps", |a| a.maxps(xmm0, xmm1).map(|_| ()), false),
        ("minpd", |a| a.minpd(xmm0, xmm1).map(|_| ()), true),
        ("maxpd", |a| a.maxpd(xmm0, xmm1).map(|_| ()), true),
    ];
    for (name, build, dbl) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0xF9_0000 ^ (name.len() as u64 * 97));
        for trial in 0..96 {
            let mut xmm = [0u128; 16];
            for lane in [0usize, 1] {
                let mut v = 0u128;
                if *dbl {
                    for k in 0..2 {
                        v |= (pool64[(rng.next() % 8) as usize] as u128) << (64 * k);
                    }
                } else {
                    for k in 0..4 {
                        v |= (pool32[(rng.next() % 8) as usize] as u128) << (32 * k);
                    }
                }
                xmm[lane] = v;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }

    // Memory-source form (src2 from [rbx]): seed the operand and check once.
    let memb = asm(|a| a.minps(xmm0, xmmword_ptr(rbx)));
    let meml = lift(&memb, 0x1000);
    assert!(meml.fully_supported);
    let memp = compile(&meml).unwrap();
    let mut xmm = [0u128; 16];
    xmm[0] = packf32([1.0, 5.0, f32::NAN, -0.0]);
    let mut gpr = [0u64; 16];
    gpr[3] = MEM_BASE + 64; // rbx
    let mut seed = [0u8; MEM_LEN];
    seed[64..80].copy_from_slice(&packf32([2.0, 3.0, 7.0, 0.0]).to_le_bytes());
    compare_once_xmm("minps [rbx]", 0, &meml, &memp, gpr, [false; 6], xmm, Some(&seed));
}

#[test]
fn unary_mem() {
    // INC/DEC/NEG/NOT with a memory operand, all widths. Register forms already
    // exist; these exercise the memory load/compute/store path with identical
    // flag semantics (INC/DEC preserve CF; NEG sets all like 0-a; NOT no flags).
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let cases: &[(&str, Build)] = &[
        ("inc q", |a| a.inc(qword_ptr(rbx)).map(|_| ())),
        ("inc d", |a| a.inc(dword_ptr(rbx)).map(|_| ())),
        ("inc w", |a| a.inc(word_ptr(rbx)).map(|_| ())),
        ("inc b", |a| a.inc(byte_ptr(rbx)).map(|_| ())),
        ("dec q", |a| a.dec(qword_ptr(rbx)).map(|_| ())),
        ("dec d", |a| a.dec(dword_ptr(rbx)).map(|_| ())),
        ("dec w", |a| a.dec(word_ptr(rbx)).map(|_| ())),
        ("dec b", |a| a.dec(byte_ptr(rbx)).map(|_| ())),
        ("neg q", |a| a.neg(qword_ptr(rbx)).map(|_| ())),
        ("neg d", |a| a.neg(dword_ptr(rbx)).map(|_| ())),
        ("neg w", |a| a.neg(word_ptr(rbx)).map(|_| ())),
        ("neg b", |a| a.neg(byte_ptr(rbx)).map(|_| ())),
        ("not q", |a| a.not(qword_ptr(rbx)).map(|_| ())),
        ("not d", |a| a.not(dword_ptr(rbx)).map(|_| ())),
        ("not w", |a| a.not(word_ptr(rbx)).map(|_| ())),
        ("not b", |a| a.not(byte_ptr(rbx)).map(|_| ())),
    ];
    for (name, build) in cases {
        let c = mem(name, asm(*build));
        run_case(&c, 200, 0x11_AC_0000 ^ (name.len() as u64 * 131));
    }

    // Ground-truth: INC byte wrap 0xFF→0x00 with CF left as it was (set here),
    // ZF=1, OF=0 (0x7F→0x80 would be the OF case, checked next).
    let l = lift(&asm(|a| a.inc(byte_ptr(rbx))), 0x1000);
    assert!(l.fully_supported, "inc byte should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.seed_mem(MEM_BASE, &[0xFF]);
    m.cf = true;
    assert!(m.run(&l.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 1), 0x00, "inc 0xFF → 0x00");
    assert!(m.zf && !m.of && m.cf, "inc wrap: ZF=1, OF=0, CF preserved (set)");
    // INC byte 0x7F → 0x80: OF=1 (signed overflow), CF still preserved (clear).
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.seed_mem(MEM_BASE, &[0x7F]);
    m.cf = false;
    assert!(m.run(&l.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 1), 0x80);
    assert!(m.of && !m.cf && m.sf && !m.zf, "inc 0x7F→0x80: OF=1, CF preserved, SF=1");

    // NEG dword 0 → 0, CF=0; NEG of nonzero sets CF=1.
    let ln = lift(&asm(|a| a.neg(dword_ptr(rbx))), 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.seed_mem(MEM_BASE, &0u32.to_le_bytes());
    assert!(m.run(&ln.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 4), 0, "neg 0 → 0");
    assert!(!m.cf && m.zf, "neg 0: CF=0, ZF=1");
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.seed_mem(MEM_BASE, &5u32.to_le_bytes());
    assert!(m.run(&ln.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 4) as u32, 0u32.wrapping_sub(5), "neg 5 → -5");
    assert!(m.cf, "neg nonzero: CF=1");
}

#[test]
fn cmpxchg8b_kat() {
    // CMPXCHG8B [rsi]: compare EDX:EAX with the 64-bit memory operand. Semantics
    // (and the fact that ONLY ZF changes) were confirmed against the real
    // `lock cmpxchg8b` on this x86-64 host.
    let b = asm(|a| a.cmpxchg8b(qword_ptr(rsi)));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "cmpxchg8b should lift: {:?}", l.ops);

    // Equal: [mem] == EDX:EAX → ZF=1, [mem] ← ECX:EBX, EAX/EDX unchanged, the
    // other five flags preserved.
    let mut m = Machine::new();
    m.gpr[6] = MEM_BASE; // rsi
    m.seed_mem(MEM_BASE, &0x1111_2222_3333_4444u64.to_le_bytes());
    m.gpr[0] = 0x3333_4444; // eax (low of expected)
    m.gpr[2] = 0x1111_2222; // edx (high of expected)
    m.gpr[3] = 0xCCCC_DDDD; // ebx (new low)
    m.gpr[1] = 0xAAAA_BBBB; // ecx (new high)
    m.cf = true;
    m.pf = true;
    m.af = true;
    m.sf = true;
    m.of = true;
    m.zf = false;
    assert!(m.run(&l.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 8), 0xAAAA_BBBB_CCCC_DDDD, "8B equal store ECX:EBX");
    assert!(m.zf, "8B equal → ZF=1");
    assert!(m.cf && m.pf && m.af && m.sf && m.of, "8B other flags preserved");
    assert_eq!(m.gpr[0], 0x3333_4444, "8B equal → EAX unchanged");
    assert_eq!(m.gpr[2], 0x1111_2222, "8B equal → EDX unchanged");

    // Not equal: ZF=0, EDX:EAX ← [mem] (32-bit writes zero-extend RAX/RDX), mem
    // untouched, other flags preserved (here starting all-clear).
    let mut m = Machine::new();
    m.gpr[6] = MEM_BASE;
    m.seed_mem(MEM_BASE, &0xDEAD_BEEF_F00D_CAFEu64.to_le_bytes());
    m.gpr[0] = 0x1; // eax ≠ mem low
    m.gpr[2] = 0x2;
    m.gpr[0] |= 0xFFFF_FFFF_0000_0000; // dirty upper bits to prove zero-extension
    m.gpr[2] |= 0xFFFF_FFFF_0000_0000;
    assert!(m.run(&l.ops));
    assert!(!m.zf, "8B neq → ZF=0");
    assert_eq!(m.gpr[0], 0xF00D_CAFE, "8B neq → EAX = mem low, zero-extended");
    assert_eq!(m.gpr[2], 0xDEAD_BEEF, "8B neq → EDX = mem high, zero-extended");
    assert_eq!(mem_read(&m, MEM_BASE, 8), 0xDEAD_BEEF_F00D_CAFE, "8B neq → mem untouched");

    // Pipeline differential: random sweep (dominated by the not-equal path:
    // exercises the load + zero-extension + flag preservation) via [rbx].
    run_case(&mem("cmpxchg8b [rbx]", asm(|a| a.cmpxchg8b(qword_ptr(rbx)))), 400, 0x8B_C0DE);

    // Crafted equal state through the compiled VM (pins the equal store path).
    let ep = compile(&l).unwrap();
    let flags = [true, true, false, false, true, false];
    let mut gpr = [0u64; 16];
    gpr[6] = MEM_BASE + 64; // rsi
    gpr[0] = 0x3333_4444;
    gpr[2] = 0x1111_2222;
    gpr[3] = 0x0C0C_0D0D;
    gpr[1] = 0x0A0A_0B0B;
    let mut seed = [0u8; MEM_LEN];
    seed[64..72].copy_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes());
    compare_once("cmpxchg8b equal", 0, &l, &ep, gpr, flags, Some(&seed));
}

#[test]
fn cmpxchg16b_kat() {
    // CMPXCHG16B [rsi]: the 128-bit form, RDX:RAX vs m128, RCX:RBX written back.
    // Hardware-confirmed (only ZF changes).
    let b = asm(|a| a.cmpxchg16b(xmmword_ptr(rsi)));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "cmpxchg16b should lift: {:?}", l.ops);

    // Equal.
    let mut m = Machine::new();
    m.gpr[6] = MEM_BASE;
    m.seed_mem(MEM_BASE, &0x1111_2222_3333_4444_5555_6666_7777_8888u128.to_le_bytes());
    m.gpr[0] = 0x5555_6666_7777_8888; // rax (low qword)
    m.gpr[2] = 0x1111_2222_3333_4444; // rdx (high qword)
    m.gpr[3] = 0xCAFE_F00D_DEAD_BEEF; // rbx (new low)
    m.gpr[1] = 0x0123_4567_89AB_CDEF; // rcx (new high)
    m.cf = true;
    m.pf = true;
    m.af = true;
    m.sf = true;
    m.of = true;
    m.zf = false;
    assert!(m.run(&l.ops));
    assert_eq!(
        mem_read(&m, MEM_BASE, 16),
        0x0123_4567_89AB_CDEF_CAFE_F00D_DEAD_BEEF,
        "16B equal store RCX:RBX"
    );
    assert!(m.zf && m.cf && m.pf && m.af && m.sf && m.of, "16B equal flags");
    assert_eq!(m.gpr[0], 0x5555_6666_7777_8888, "16B equal → RAX unchanged");
    assert_eq!(m.gpr[2], 0x1111_2222_3333_4444, "16B equal → RDX unchanged");

    // Not equal.
    let mut m = Machine::new();
    m.gpr[6] = MEM_BASE;
    m.seed_mem(MEM_BASE, &0xAAAA_BBBB_CCCC_DDDD_EEEE_FFFF_0000_1111u128.to_le_bytes());
    m.gpr[0] = 0x1; // ≠ mem low qword
    m.gpr[2] = 0x2;
    assert!(m.run(&l.ops));
    assert!(!m.zf, "16B neq → ZF=0");
    assert_eq!(m.gpr[0], 0xEEEE_FFFF_0000_1111, "16B neq → RAX = mem low qword");
    assert_eq!(m.gpr[2], 0xAAAA_BBBB_CCCC_DDDD, "16B neq → RDX = mem high qword");
    assert_eq!(
        mem_read(&m, MEM_BASE, 16),
        0xAAAA_BBBB_CCCC_DDDD_EEEE_FFFF_0000_1111,
        "16B neq → mem untouched"
    );

    // Pipeline differential (not-equal path) via [rbx].
    run_case(&mem("cmpxchg16b [rbx]", asm(|a| a.cmpxchg16b(xmmword_ptr(rbx)))), 400, 0x16_C0DE);

    // Crafted equal state through the compiled VM.
    let ep = compile(&l).unwrap();
    let flags = [false, true, false, false, false, true];
    let mut gpr = [0u64; 16];
    gpr[6] = MEM_BASE + 64; // rsi
    gpr[0] = 0x5555_6666_7777_8888;
    gpr[2] = 0x1111_2222_3333_4444;
    gpr[3] = 0x0C0C_0C0C_0D0D_0D0D;
    gpr[1] = 0x0A0A_0A0A_0B0B_0B0B;
    let mut seed = [0u8; MEM_LEN];
    seed[64..80].copy_from_slice(&0x1111_2222_3333_4444_5555_6666_7777_8888u128.to_le_bytes());
    compare_once("cmpxchg16b equal", 0, &l, &ep, gpr, flags, Some(&seed));
}

#[test]
fn xchg_mem_ground_truth() {
    // XCHG [rbx], ecx: [rbx]=0x1111, ecx=0x2222 → [rbx]=0x2222, ecx=0x1111. No flags.
    let b = asm(|a| a.xchg(dword_ptr(rbx), ecx));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "xchg mem should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64; // rbx
    m.gpr[1] = 0x2222; // ecx
    let mut seed = [0u8; MEM_LEN];
    seed[64..68].copy_from_slice(&0x1111u32.to_le_bytes());
    m.seed_mem(MEM_BASE, &seed);
    m.cf = true; // flags must be untouched
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 0x1111, "xchg: reg gets old mem");
    assert_eq!(m.load(MEM_BASE + 64, Width::W32), 0x2222, "xchg: mem gets old reg");
    assert!(m.cf, "xchg sets no flags");
    // Upper 32 bits of rcx are cleared by the 32-bit write (zero-extend).
    assert_eq!(m.gpr[1] >> 32, 0, "xchg r32 zero-extends reg");
}

#[test]
fn xchg_mem_pipeline() {
    // run_case randomizes GPRs, flags and seeded memory; XCHG touches neither
    // flags nor anything but the register and the memory cell.
    let cases = vec![
        mem("xchg [rbx],rsi q", asm(|a| a.xchg(qword_ptr(rbx), rsi))),
        mem("xchg [rbx],ecx d", asm(|a| a.xchg(dword_ptr(rbx), ecx))),
        mem("xchg [rbx+2],dx w", asm(|a| a.xchg(word_ptr(rbx + 2), dx))),
        mem("xchg [rbx+1],al b", asm(|a| a.xchg(byte_ptr(rbx + 1), al))),
        // reg is the address base: store uses the original rbx, then rbx := old mem.
        mem("xchg [rbx],rbx q", asm(|a| a.xchg(qword_ptr(rbx), rbx))),
    ];
    for c in &cases {
        run_case(c, 300, 0x0C86_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn movbe_ground_truth() {
    // MOVBE eax, [rbx]: memory bytes 11 22 33 44 → eax = 0x11223344 (big-endian load).
    let b = asm(|a| a.movbe(eax, dword_ptr(rbx)));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "movbe load should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    let mut seed = [0u8; MEM_LEN];
    seed[64..68].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    m.seed_mem(MEM_BASE, &seed);
    m.cf = true; // no flags touched
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x1122_3344, "movbe load reverses bytes");
    assert!(m.cf, "movbe sets no flags");

    // MOVBE [rbx], ecx: ecx=0x11223344 → memory bytes 11 22 33 44 (MSB first).
    let b = asm(|a| a.movbe(dword_ptr(rbx), ecx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    m.gpr[1] = 0x1122_3344;
    assert!(m.run(&l.ops));
    assert_eq!(m.load(MEM_BASE + 64, Width::W8), 0x11, "movbe store MSB first");
    assert_eq!(m.load(MEM_BASE + 67, Width::W8), 0x44, "movbe store LSB last");

    // MOVBE ax, [rbx]: 16-bit reversal; the upper bits of eax are preserved.
    let b = asm(|a| a.movbe(ax, word_ptr(rbx)));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    m.gpr[0] = 0xFFFF_0000;
    let mut seed = [0u8; MEM_LEN];
    seed[64..66].copy_from_slice(&[0xAA, 0xBB]);
    m.seed_mem(MEM_BASE, &seed);
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFFF_AABB, "movbe r16 reverses low 2 bytes, preserves upper");
}

#[test]
fn movbe_pipeline() {
    let cases = vec![
        mem("movbe eax,[rbx] d", asm(|a| a.movbe(eax, dword_ptr(rbx)))),
        mem("movbe [rbx],ecx d", asm(|a| a.movbe(dword_ptr(rbx), ecx))),
        mem("movbe rax,[rbx] q", asm(|a| a.movbe(rax, qword_ptr(rbx)))),
        mem("movbe [rbx],rsi q", asm(|a| a.movbe(qword_ptr(rbx), rsi))),
        mem("movbe ax,[rbx] w", asm(|a| a.movbe(ax, word_ptr(rbx)))),
        mem("movbe [rbx+2],dx w", asm(|a| a.movbe(word_ptr(rbx + 2), dx))),
    ];
    for c in &cases {
        run_case(c, 300, 0x0B3E_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn carry_flag_ops() {
    // STC → CF=1, CLC → CF=0, CMC → CF=!CF; no other flag touched.
    let stc = asm(|a| a.stc());
    let l = lift(&stc, 0x1000);
    assert!(l.fully_supported, "stc should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.cf = false;
    assert!(m.run(&l.ops));
    assert!(m.cf, "stc sets CF");

    let clc = asm(|a| a.clc());
    let l = lift(&clc, 0x1000);
    let mut m = Machine::new();
    m.cf = true;
    assert!(m.run(&l.ops));
    assert!(!m.cf, "clc clears CF");

    let cmc = asm(|a| a.cmc());
    let l = lift(&cmc, 0x1000);
    let mut m = Machine::new();
    m.cf = true;
    m.of = true;
    m.sf = true;
    assert!(m.run(&l.ops));
    assert!(!m.cf && m.of && m.sf, "cmc complements CF, leaves others");

    // Differential across random flag states (run_case seeds all six flags).
    let cases = vec![
        reg("stc", asm(|a| a.stc())),
        reg("clc", asm(|a| a.clc())),
        reg("cmc", asm(|a| a.cmc())),
    ];
    for c in &cases {
        run_case(c, 64, 0x0CF0_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn setcc_mem() {
    // SETE [rbx]: writes byte 1 when ZF=1, byte 0 when ZF=0 (no flags touched).
    let b = asm(|a| a.sete(byte_ptr(rbx)));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "setcc mem should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    m.zf = true;
    m.seed_mem(MEM_BASE, &[0u8; MEM_LEN]);
    assert!(m.run(&l.ops));
    assert_eq!(m.load(MEM_BASE + 64, Width::W8), 1, "sete mem ZF=1 → 1");

    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    m.zf = false;
    let mut seed = [0u8; MEM_LEN];
    seed[64] = 0xFF; // proves SETcc writes a 0, not leaves the old byte
    m.seed_mem(MEM_BASE, &seed);
    assert!(m.run(&l.ops));
    assert_eq!(m.load(MEM_BASE + 64, Width::W8), 0, "sete mem ZF=0 → 0");

    // Differential across random flag states for several conditions.
    let cases = vec![
        mem("sete [rbx]", asm(|a| a.sete(byte_ptr(rbx)))),
        mem("setne [rbx]", asm(|a| a.setne(byte_ptr(rbx)))),
        mem("setb [rbx]", asm(|a| a.setb(byte_ptr(rbx)))),
        mem("setl [rbx]", asm(|a| a.setl(byte_ptr(rbx)))),
        mem("setg [rbx+3]", asm(|a| a.setg(byte_ptr(rbx + 3)))),
        mem("setle [rbx]", asm(|a| a.setle(byte_ptr(rbx)))),
    ];
    for c in &cases {
        run_case(c, 64, 0x05E7_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn bitdeposit_ground_truth() {
    // PDEP eax, ecx, edx: deposit low bits of src through the mask (no flags).
    // src=0xB (1011) through mask=0xB4 (10110100) → bits at positions 2,4,7 → 0x94.
    let b = asm(|a| a.pdep(eax, ecx, edx));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pdep should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[1] = 0xB; // ecx (src)
    m.gpr[2] = 0xB4; // edx (mask)
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x94, "pdep 0xB through 0xB4");

    // PEXT eax, ecx, edx: gather src bits at mask positions into the low bits.
    // src=0x12345678, mask=0x0F0F0F0F (each byte's low nibble) → 0x2468.
    let b = asm(|a| a.pext(eax, ecx, edx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[1] = 0x1234_5678;
    m.gpr[2] = 0x0F0F_0F0F;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x2468, "pext low nibbles");

    // PDEP is the inverse scatter of that gather.
    let b = asm(|a| a.pdep(eax, ecx, edx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[1] = 0x2468;
    m.gpr[2] = 0x0F0F_0F0F;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x0204_0608, "pdep scatter to low nibbles");

    // r64 edges: mask 0 → 0; mask all-ones → identity.
    let b = asm(|a| a.pext(rax, rcx, rdx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[1] = 0xDEAD_BEEF_CAFE_F00D;
    m.gpr[2] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "pext mask 0 → 0");
    let mut m = Machine::new();
    m.gpr[1] = 0xDEAD_BEEF_CAFE_F00D;
    m.gpr[2] = u64::MAX;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xDEAD_BEEF_CAFE_F00D, "pext mask all-ones → src");
}

#[test]
fn bitdeposit_pipeline() {
    // run_case feeds fully-random GPRs (arbitrary scatter/gather patterns) and
    // seeded memory for the r/m mask forms; PDEP/PEXT set no flags.
    let cases = vec![
        reg("pdep r32", asm(|a| a.pdep(eax, ebx, ecx))),
        reg("pext r32", asm(|a| a.pext(edx, esi, edi))),
        reg("pdep r64", asm(|a| a.pdep(rax, rcx, rdx))),
        reg("pext r64", asm(|a| a.pext(rax, rcx, rdx))),
        mem("pdep r64,[rbx]", asm(|a| a.pdep(rax, rcx, qword_ptr(rbx)))),
        mem("pext r32,[rbx]", asm(|a| a.pext(eax, ecx, dword_ptr(rbx)))),
    ];
    for c in &cases {
        run_case(c, 200, 0x0DEB_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn addcarryx_ground_truth() {
    // ADCX eax, ecx: unsigned add + CF carry; updates ONLY CF, preserving the
    // rest even when the result is zero (ZF must stay as it was).
    let b = asm(|a| a.adcx(eax, ecx));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "adcx should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 0xFFFF_FFFF;
    m.gpr[1] = 1;
    m.cf = false;
    m.of = true;
    m.sf = true;
    m.zf = false;
    m.af = true;
    m.pf = true;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "adcx 0xFFFFFFFF+1 → 0");
    assert!(m.cf, "adcx carry-out → CF");
    assert!(m.of && m.sf && !m.zf && m.af && m.pf, "adcx preserves OF/SF/ZF/AF/PF");

    // Carry-in from CF is consumed.
    let mut m = Machine::new();
    m.gpr[0] = 0xFFFF_FFFE;
    m.gpr[1] = 1;
    m.cf = true;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "adcx uses CF carry-in");
    assert!(m.cf, "adcx carry-out set");

    // ADOX eax, ecx: OF is the carry; CF is left untouched.
    let b = asm(|a| a.adox(eax, ecx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0xFFFF_FFFF;
    m.gpr[1] = 1;
    m.of = false;
    m.cf = true;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "adox wrap → 0");
    assert!(m.of, "adox carry-out → OF");
    assert!(m.cf, "adox leaves CF untouched");

    // ADOX ignores CF as carry-in (OF=0 here → no carry-in).
    let mut m = Machine::new();
    m.gpr[0] = 5;
    m.gpr[1] = 5;
    m.of = false;
    m.cf = true;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 10, "adox ignores CF carry-in");
    assert!(!m.of && m.cf, "adox: no carry-out, CF preserved");

    // 64-bit carry-out.
    let b = asm(|a| a.adcx(rax, rcx));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0xFFFF_FFFF_FFFF_FFFF;
    m.gpr[1] = 1;
    m.cf = false;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "adcx r64 wrap");
    assert!(m.cf, "adcx r64 carry-out");
}

#[test]
fn addcarryx_pipeline() {
    // run_case randomizes all six flags (so CF/OF carry-in both vary) and
    // compares all six after, verifying ADCX touches only CF, ADOX only OF.
    let cases = vec![
        reg("adcx r32", asm(|a| a.adcx(eax, ecx))),
        reg("adox r32", asm(|a| a.adox(edx, esi))),
        reg("adcx r64", asm(|a| a.adcx(rax, rcx))),
        reg("adox r64", asm(|a| a.adox(rdx, rsi))),
        mem("adcx r64,[rbx]", asm(|a| a.adcx(rax, qword_ptr(rbx)))),
        mem("adox r32,[rbx]", asm(|a| a.adox(eax, dword_ptr(rbx)))),
    ];
    for c in &cases {
        run_case(c, 200, 0x0ADC_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn lahf_sahf() {
    // LAHF: AH = SF<<7 | ZF<<6 | AF<<4 | PF<<2 | (1<<1) | CF; AL and the rest of
    // RAX are preserved; no flags change.
    let b = asm(|a| a.lahf());
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "lahf should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 0xDEAD_BEEF_1234_0000;
    m.sf = true;
    m.zf = false;
    m.af = true;
    m.pf = false;
    m.cf = true;
    assert!(m.run(&l.ops));
    assert_eq!((m.gpr[0] >> 8) & 0xFF, 0x93, "lahf AH byte (0x80|0x10|0x02|0x01)");
    assert_eq!(m.gpr[0] & 0xFF, 0x00, "lahf preserves AL");
    assert_eq!(m.gpr[0] >> 16, 0xDEAD_BEEF_1234, "lahf preserves the rest of rax");

    // SAHF: set CF/PF/AF/ZF/SF from AH=0xC5 (1100_0101); OF must survive.
    let b = asm(|a| a.sahf());
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0x0000_C500;
    m.of = true;
    assert!(m.run(&l.ops));
    assert!(m.sf && m.zf && !m.af && m.pf && m.cf, "sahf flags from AH=0xC5");
    assert!(m.of, "sahf leaves OF untouched");

    // Differential across random states.
    let cases = vec![
        reg("lahf", asm(|a| a.lahf())),
        reg("sahf", asm(|a| a.sahf())),
    ];
    for c in &cases {
        run_case(c, 128, 0x0A5F_9A7 ^ c.name.len() as u64);
    }
}

#[test]
fn cwd_sign_extend() {
    // CWD: DX = sign-fill of AX; the upper bits of (R)DX are preserved.
    let b = asm(|a| a.cwd());
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "cwd should lift: {:?}", l.ops);
    // Negative AX (0x8000) → DX = 0xFFFF, rest of rdx untouched.
    let mut m = Machine::new();
    m.gpr[0] = 0x1234_8000; // AX = 0x8000
    m.gpr[2] = 0xDEAD_BEEF_AAAA_1111;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[2] & 0xFFFF, 0xFFFF, "cwd negative → DX = 0xFFFF");
    assert_eq!(m.gpr[2] >> 16, 0xDEAD_BEEF_AAAA, "cwd preserves the rest of rdx");

    // Positive AX (0x7FFF) → DX = 0x0000.
    let mut m = Machine::new();
    m.gpr[0] = 0x1234_7FFF;
    m.gpr[2] = 0xDEAD_BEEF_AAAA_1111;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[2] & 0xFFFF, 0x0000, "cwd positive → DX = 0");
    assert_eq!(m.gpr[2] >> 16, 0xDEAD_BEEF_AAAA, "cwd preserves the rest of rdx");

    // Differential across random states.
    let case = reg("cwd", asm(|a| a.cwd()));
    run_case(&case, 128, 0x0C_D16u64);
}

#[test]
fn nop_class_instructions() {
    // CET landing pads, memory fences, and prefetch hints are architectural
    // no-ops in the sequential VM: they must lift (fully_supported), compile,
    // and leave every register/flag/memory byte unchanged. run_case asserts the
    // lift and compile; the differential confirms the no-change semantics.
    let cases = vec![
        reg("endbr64", asm(|a| a.endbr64())),
        reg("sfence", asm(|a| a.sfence())),
        reg("lfence", asm(|a| a.lfence())),
        reg("mfence", asm(|a| a.mfence())),
        mem("prefetcht0 [rbx]", asm(|a| a.prefetcht0(byte_ptr(rbx)))),
        mem("prefetchnta [rbx]", asm(|a| a.prefetchnta(byte_ptr(rbx)))),
        mem("clflush [rbx]", asm(|a| a.clflush(byte_ptr(rbx)))),
        mem("clflushopt [rbx]", asm(|a| a.clflushopt(byte_ptr(rbx)))),
        mem("clwb [rbx]", asm(|a| a.clwb(byte_ptr(rbx)))),
    ];
    for c in &cases {
        run_case(c, 32, 0x000F_1E00 ^ c.name.len() as u64);
    }
}

#[test]
fn shifts_cl() {
    // CL-count shifts: run_case's random RCX exercises counts 0, 1 and >1.
    // Compared against Machine on all six flags (AF unchanged on both).
    let cases = vec![
        reg("shl r64,cl", asm(|a| a.shl(rax, cl))),
        reg("shr r64,cl", asm(|a| a.shr(rbx, cl))),
        reg("sar r64,cl", asm(|a| a.sar(rdx, cl))),
        reg("shl r32,cl", asm(|a| a.shl(eax, cl))),
        reg("shr r32,cl", asm(|a| a.shr(ebx, cl))),
        reg("sar r32,cl", asm(|a| a.sar(edx, cl))),
    ];
    for c in &cases {
        run_case(c, 500, 0xC1_5417 ^ c.name.len() as u64);
    }
}

#[test]
fn rotates_cl() {
    let cases = vec![
        reg("rol r64,cl", asm(|a| a.rol(rax, cl))),
        reg("ror r64,cl", asm(|a| a.ror(rbx, cl))),
        reg("rol r32,cl", asm(|a| a.rol(eax, cl))),
        reg("ror r32,cl", asm(|a| a.ror(ebx, cl))),
    ];
    for c in &cases {
        run_case(c, 500, 0xC0_FE01 ^ c.name.len() as u64);
    }
}

#[test]
fn rip_relative() {
    // --- LEA rax, [rip+disp] ---
    // Forward label gives genuine RIP-relative encoding.
    let lea_bytes = {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut lbl = a.create_label();
        a.lea(rax, qword_ptr(lbl)).unwrap();
        a.ret().unwrap();
        a.set_label(&mut lbl).unwrap();
        a.db(&[0u8; 8]).unwrap();
        a.assemble(0x1000).unwrap()
    };
    // lea (7 bytes) + ret (1 byte); label is at 0x1008.
    let lea_code = &lea_bytes[..8];
    let target: u64 = 0x1008;

    let lifted = lift(lea_code, 0x1000);
    assert!(lifted.fully_supported, "LEA rip-rel did not lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile LEA rip-rel");

    let mut rng = Rng(0xCA_FE_01_F0);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("lea [rip+disp]", trial, &lifted, &prog, gpr, flags, None);
    }

    // Also verify the actual value: rax must be the absolute target address.
    let mut m = Machine::new();
    assert!(m.run(&lifted.ops));
    assert_eq!(m.gpr[0], target, "LEA rip-rel should produce absolute addr {target:#x}");

    // --- MOV rax, [rip+disp] (load) ---
    let mov_bytes = {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut lbl = a.create_label();
        a.mov(rax, qword_ptr(lbl)).unwrap();
        a.ret().unwrap();
        a.set_label(&mut lbl).unwrap();
        a.db(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]).unwrap();
        a.assemble(0x1000).unwrap()
    };
    let mov_code = &mov_bytes[..8];

    let lifted_mov = lift(mov_code, 0x1000);
    assert!(lifted_mov.fully_supported, "MOV rip-rel did not lift: {:?}", lifted_mov.ops);
    let prog_mov = compile(&lifted_mov).expect("compile MOV rip-rel");

    let data = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];

        let mut m = Machine::new();
        m.gpr = gpr;
        m.cf = flags[0];
        m.pf = flags[1];
        m.af = flags[2];
        m.zf = flags[3];
        m.sf = flags[4];
        m.of = flags[5];
        m.seed_mem(target, &data);
        assert!(m.run(&lifted_mov.ops), "MOV rip-rel: Machine hit unsupported op");

        let mut vm = Vm::new(prog_mov.n_regs);
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        let fr = flag_regs();
        for (k, &reg) in fr.iter().enumerate() {
            vm.regs[reg as usize] = flags[k] as u64;
        }
        for (i, &b) in data.iter().enumerate() {
            vm.mem.insert(target + i as u64, b);
        }
        vm.run(&prog_mov).unwrap_or_else(|e| panic!("MOV rip-rel: VM error: {e}"));

        assert_eq!(
            vm.regs[gpr_reg(0) as usize], m.gpr[0],
            "MOV rip-rel trial {trial}: rax mismatch"
        );
    }

    // --- MOV [rip+disp], rbx (store) ---
    let store_bytes = {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut lbl = a.create_label();
        a.mov(qword_ptr(lbl), rbx).unwrap();
        a.ret().unwrap();
        a.set_label(&mut lbl).unwrap();
        a.db(&[0u8; 8]).unwrap();
        a.assemble(0x1000).unwrap()
    };
    let store_code = &store_bytes[..8];

    let lifted_st = lift(store_code, 0x1000);
    assert!(lifted_st.fully_supported, "STORE rip-rel did not lift: {:?}", lifted_st.ops);
    let prog_st = compile(&lifted_st).expect("compile STORE rip-rel");

    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];

        let mut m = Machine::new();
        m.gpr = gpr;
        m.cf = flags[0];
        m.pf = flags[1];
        m.af = flags[2];
        m.zf = flags[3];
        m.sf = flags[4];
        m.of = flags[5];
        assert!(m.run(&lifted_st.ops), "STORE rip-rel: Machine hit unsupported op");

        let mut vm = Vm::new(prog_st.n_regs);
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        let fr = flag_regs();
        for (k, &reg) in fr.iter().enumerate() {
            vm.regs[reg as usize] = flags[k] as u64;
        }
        vm.run(&prog_st).unwrap_or_else(|e| panic!("STORE rip-rel: VM error: {e}"));

        // Compare stored memory at target.
        for off in 0..8u64 {
            let mv = m.mem.get(&(target + off)).copied().unwrap_or(0);
            let vv = vm.mem.get(&(target + off)).copied().unwrap_or(0);
            assert_eq!(mv, vv, "STORE rip-rel trial {trial}: mem[{:#x}]", target + off);
        }
    }
}

// ---------------------------------------------------------------------------
// CALL (VM-exit via CallExt / CALL_NATIVE)
// ---------------------------------------------------------------------------

#[test]
fn call_indirect_rip() {
    // `call [rip+disp]` — the IAT call pattern. The 8-byte memory at the
    // target address holds the function pointer; the VM should halt with
    // VmError::CallNative carrying that pointer.
    let base: u64 = 0x1000;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut iat_label = a.create_label();
    // call [rip+iat_label]  — 6-byte FF 15 xx xx xx xx
    a.call(qword_ptr(iat_label)).unwrap();
    // After the call: a ret so that lift sees a terminator.
    a.ret().unwrap();
    a.set_label(&mut iat_label).unwrap();
    a.db(&[0u8; 8]).unwrap(); // placeholder IAT slot
    let bytes = a.assemble(base).unwrap();

    // The call instruction is 6 bytes, ret is 1 byte → IAT slot at base+7.
    let iat_addr = base + 7;
    // We pass only the call instruction to lift (not the ret or IAT data).
    let call_bytes = &bytes[..6];
    let lifted = lift(call_bytes, base);

    let prog = compile(&lifted).expect("compile call [rip+disp]");

    let mut rng = Rng(0xCA11_0001);
    for trial in 0..100 {
        let fn_ptr = rng.next() | 1; // random non-zero target
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }

        // --- Machine ---
        let mut m = Machine::new();
        m.gpr = gpr;
        // Seed the IAT slot with fn_ptr.
        for (i, b) in fn_ptr.to_le_bytes().iter().enumerate() {
            m.mem.insert(iat_addr + i as u64, *b);
        }
        let finished = m.run(&lifted.ops);
        assert!(!finished, "trial {trial}: Machine should halt on CallExt");
        assert_eq!(
            m.call_ext_target,
            Some(fn_ptr),
            "trial {trial}: Machine.call_ext_target"
        );

        // --- VM ---
        let mut vm = Vm::new(prog.n_regs);
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        for (i, b) in fn_ptr.to_le_bytes().iter().enumerate() {
            vm.mem.insert(iat_addr + i as u64, *b);
        }
        let res = vm.run(&prog);
        assert_eq!(
            res,
            Err(VmError::CallNative(fn_ptr)),
            "trial {trial}: VM should halt with CallNative"
        );
    }
}

#[test]
fn call_indirect_reg() {
    // `call rax` — the register-indirect call.
    let base: u64 = 0x1000;
    let mut a = CodeAssembler::new(64).unwrap();
    a.call(rax).unwrap(); // FF D0 — 2 bytes
    let bytes = a.assemble(base).unwrap();

    let call_bytes = &bytes[..2];
    let lifted = lift(call_bytes, base);

    let prog = compile(&lifted).expect("compile call rax");

    let mut rng = Rng(0xCA11_0002);
    for trial in 0..100 {
        let fn_ptr = rng.next() | 1;
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[0] = fn_ptr; // RAX = fn_ptr

        // --- Machine ---
        let mut m = Machine::new();
        m.gpr = gpr;
        let finished = m.run(&lifted.ops);
        assert!(!finished, "trial {trial}: Machine should halt on CallExt");
        assert_eq!(
            m.call_ext_target,
            Some(fn_ptr),
            "trial {trial}: Machine.call_ext_target"
        );

        // --- VM ---
        let mut vm = Vm::new(prog.n_regs);
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        let res = vm.run(&prog);
        assert_eq!(
            res,
            Err(VmError::CallNative(fn_ptr)),
            "trial {trial}: VM should halt with CallNative"
        );
    }
}

#[test]
fn call_direct_near() {
    // `call rel32` — lifts to CallExt { target: Imm(absolute) }.
    let base: u64 = 0x1000;
    let target: u64 = 0x2000;
    let mut a = CodeAssembler::new(64).unwrap();
    a.call(target).unwrap(); // E8 xx xx xx xx — 5 bytes
    let bytes = a.assemble(base).unwrap();

    let call_bytes = &bytes[..5];
    let lifted = lift(call_bytes, base);

    let prog = compile(&lifted).expect("compile call rel32");

    // --- Machine ---
    let mut m = Machine::new();
    let finished = m.run(&lifted.ops);
    assert!(!finished, "Machine should halt on CallExt");
    assert_eq!(m.call_ext_target, Some(target), "Machine.call_ext_target");

    // --- VM ---
    let mut vm = Vm::new(prog.n_regs);
    let res = vm.run(&prog);
    assert_eq!(res, Err(VmError::CallNative(target)), "VM CallNative");
}

// ---------------------------------------------------------------------------
// Indirect JMP (VM-exit via JmpExt / JMP_NATIVE)
// ---------------------------------------------------------------------------

#[test]
fn jmp_indirect_rip() {
    // `jmp [rip+disp]` — tail-call through IAT-style slot.
    let base: u64 = 0x1000;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut iat_label = a.create_label();
    a.jmp(qword_ptr(iat_label)).unwrap(); // FF 25 xx xx xx xx — 6 bytes
    a.set_label(&mut iat_label).unwrap();
    a.db(&[0u8; 8]).unwrap();
    let bytes = a.assemble(base).unwrap();

    let iat_addr = base + 6; // 6-byte jmp instruction
    let jmp_bytes = &bytes[..6];
    let lifted = lift(jmp_bytes, base);

    let prog = compile(&lifted).expect("compile jmp [rip+disp]");

    let mut rng = Rng(0xDEAD_0001);
    for trial in 0..100 {
        let fn_ptr = rng.next() | 1;
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }

        // --- Machine ---
        let mut m = Machine::new();
        m.gpr = gpr;
        for (i, b) in fn_ptr.to_le_bytes().iter().enumerate() {
            m.mem.insert(iat_addr + i as u64, *b);
        }
        let finished = m.run(&lifted.ops);
        assert!(!finished, "trial {trial}: Machine should halt on JmpExt");
        assert_eq!(m.jmp_ext_target, Some(fn_ptr), "trial {trial}: Machine.jmp_ext_target");

        // --- VM ---
        let mut vm = Vm::new(prog.n_regs);
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        for (i, b) in fn_ptr.to_le_bytes().iter().enumerate() {
            vm.mem.insert(iat_addr + i as u64, *b);
        }
        let res = vm.run(&prog);
        assert_eq!(res, Err(VmError::JmpNative(fn_ptr)), "trial {trial}: VM JmpNative");
    }
}

#[test]
fn jmp_indirect_reg() {
    // `jmp rax` — register-indirect jump.
    let base: u64 = 0x1000;
    let mut a = CodeAssembler::new(64).unwrap();
    a.jmp(rax).unwrap(); // FF E0 — 2 bytes
    let bytes = a.assemble(base).unwrap();

    let jmp_bytes = &bytes[..2];
    let lifted = lift(jmp_bytes, base);

    let prog = compile(&lifted).expect("compile jmp rax");

    let mut rng = Rng(0xDEAD_0002);
    for trial in 0..100 {
        let fn_ptr = rng.next() | 1;
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[0] = fn_ptr; // RAX

        // --- Machine ---
        let mut m = Machine::new();
        m.gpr = gpr;
        let finished = m.run(&lifted.ops);
        assert!(!finished, "trial {trial}: Machine should halt on JmpExt");
        assert_eq!(m.jmp_ext_target, Some(fn_ptr), "trial {trial}: Machine.jmp_ext_target");

        // --- VM ---
        let mut vm = Vm::new(prog.n_regs);
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        let res = vm.run(&prog);
        assert_eq!(res, Err(VmError::JmpNative(fn_ptr)), "trial {trial}: VM JmpNative");
    }
}

// ---------------------------------------------------------------------------
// LEAVE (mov rsp,rbp; pop rbp)
// ---------------------------------------------------------------------------

#[test]
fn leave() {
    let bytes = asm(|a| {
        a.leave()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LEAVE should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile leave");

    let mut rng = Rng(0x1EA7_0001);
    for trial in 0..100 {
        let saved_bp = rng.next();
        let frame_base = MEM_BASE + 128;
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSP as usize] = rng.next();
        gpr[RBP as usize] = frame_base;

        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];

        let mut seed_bytes = [0u8; MEM_LEN];
        for b in seed_bytes.iter_mut() {
            *b = rng.next() as u8;
        }
        let off = (frame_base - MEM_BASE) as usize;
        seed_bytes[off..off + 8].copy_from_slice(&saved_bp.to_le_bytes());

        compare_once(
            "leave",
            trial,
            &lifted,
            &prog,
            gpr,
            flags,
            Some(&seed_bytes),
        );
    }
}

// ---------------------------------------------------------------------------
// BSF (bit scan forward)
// ---------------------------------------------------------------------------

#[test]
fn bsf_reg() {
    let bytes = asm(|a| {
        a.bsf(ecx, edx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BSF should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bsf");

    let mut rng = Rng(0xB5F0_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        // half the trials: src=0 (ZF=1, dst unchanged)
        if trial % 2 == 0 {
            gpr[2] = 0; // EDX = 0
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bsf", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn bsf_reg64() {
    let bytes = asm(|a| {
        a.bsf(rcx, rdx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BSF64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bsf64");

    let mut rng = Rng(0xB5F0_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 2 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bsf64", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ---------------------------------------------------------------------------
// BSR (bit scan reverse)
// ---------------------------------------------------------------------------

#[test]
fn bsr_reg() {
    let bytes = asm(|a| {
        a.bsr(ecx, edx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BSR should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bsr");

    let mut rng = Rng(0xB5E0_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 2 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bsr", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn bsr_reg64() {
    let bytes = asm(|a| {
        a.bsr(rcx, rdx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BSR64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bsr64");

    let mut rng = Rng(0xB5E0_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 2 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bsr64", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ── BT / BTS / BTR / BTC ─────────────────────────────────────────

#[test]
fn bt_reg() {
    let bytes = asm(|a| {
        a.bt(edx, ecx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BT should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bt");

    let mut rng = Rng(0xBEEF_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bt", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn bt_imm() {
    let bytes = asm(|a| {
        a.bt(edx, 7i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BT imm should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bt_imm");

    let mut rng = Rng(0xBEEF_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bt_imm", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn bt_mem_imm() {
    // BT/BTS/BTR/BTC on a memory bit-base with an immediate index (taken mod
    // operand size). CF ← old bit; BTS/BTR/BTC write back. Other flags undefined
    // (both sides leave them unchanged), so run_case's full compare holds.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let cases: &[(&str, Build)] = &[
        ("bt q,5", |a| a.bt(qword_ptr(rbx), 5i32).map(|_| ())),
        ("bt d,40", |a| a.bt(dword_ptr(rbx), 40i32).map(|_| ())), // 40 % 32 = 8
        ("bt w,70", |a| a.bt(word_ptr(rbx), 70i32).map(|_| ())),  // 70 % 16 = 6
        ("bts q,63", |a| a.bts(qword_ptr(rbx), 63i32).map(|_| ())),
        ("bts d,0", |a| a.bts(dword_ptr(rbx), 0i32).map(|_| ())),
        ("btr q,17", |a| a.btr(qword_ptr(rbx), 17i32).map(|_| ())),
        ("btr w,15", |a| a.btr(word_ptr(rbx), 15i32).map(|_| ())),
        ("btc q,31", |a| a.btc(qword_ptr(rbx), 31i32).map(|_| ())),
        ("btc d,33", |a| a.btc(dword_ptr(rbx), 33i32).map(|_| ())), // 33 % 32 = 1
    ];
    for (name, build) in cases {
        let c = mem(name, asm(*build));
        run_case(&c, 200, 0xB7_0000 ^ (name.len() as u64 * 101));
    }

    // Ground-truth: BTS dword [rbx],5 on a zeroed dword → bit5 set (0x20), CF=0;
    // then BTR the same bit → cleared, CF=1.
    let ls = lift(&asm(|a| a.bts(dword_ptr(rbx), 5i32)), 0x1000);
    assert!(ls.fully_supported, "bts mem should lift: {:?}", ls.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.seed_mem(MEM_BASE, &0u32.to_le_bytes());
    assert!(m.run(&ls.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 4), 0x20, "bts bit5 → 0x20");
    assert!(!m.cf, "bts old bit was 0 → CF=0");
    let lr = lift(&asm(|a| a.btr(dword_ptr(rbx), 5i32)), 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE;
    m.seed_mem(MEM_BASE, &0x20u32.to_le_bytes());
    assert!(m.run(&lr.ops));
    assert_eq!(mem_read(&m, MEM_BASE, 4), 0, "btr bit5 → 0");
    assert!(m.cf, "btr old bit was 1 → CF=1");
}

#[test]
fn bt_mem_reg() {
    // Register-index BT/BTS/BTR/BTC on a memory bit-base (signed bit-string
    // addressing): byte = [rbx] + floor(idx/8), bit = idx mod 8. The byte/bit
    // math was confirmed against real `bts [mem],reg` (incl. negative idx).
    // run_case's random index exercises the signed offset (positive & negative)
    // and the VM opcode vs the reference Machine agree on the touched byte + CF.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let cases: &[(&str, Build)] = &[
        ("bt q,rcx", |a| a.bt(qword_ptr(rbx), rcx).map(|_| ())),
        ("bts q,rcx", |a| a.bts(qword_ptr(rbx), rcx).map(|_| ())),
        ("btr q,rcx", |a| a.btr(qword_ptr(rbx), rcx).map(|_| ())),
        ("btc q,rcx", |a| a.btc(qword_ptr(rbx), rcx).map(|_| ())),
        ("bt d,ecx", |a| a.bt(dword_ptr(rbx), ecx).map(|_| ())),
        ("bts d,ecx", |a| a.bts(dword_ptr(rbx), ecx).map(|_| ())),
        ("bts w,cx", |a| a.bts(word_ptr(rbx), cx).map(|_| ())),
    ];
    for (name, build) in cases {
        let c = mem(name, asm(*build));
        run_case(&c, 300, 0xB7_7E60 ^ (name.len() as u64 * 211));
    }

    // Ground-truth: BTS [rbx],rcx with rcx=5 on a zeroed region → byte 64 bit 5.
    let lbts = lift(&asm(|a| a.bts(qword_ptr(rbx), rcx)), 0x1000);
    assert!(lbts.fully_supported, "bts mem,reg should lift: {:?}", lbts.ops);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64; // rbx = bit base
    m.gpr[1] = 5; // rcx
    assert!(m.run(&lbts.ops));
    assert_eq!(mem_read(&m, MEM_BASE + 64, 1), 0x20, "bts idx 5 → byte64 bit5");
    assert!(!m.cf, "bts old bit 0 → CF=0");

    // Negative index: rcx = -1 → byte (base-1) bit 7.
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    m.gpr[1] = (-1i64) as u64;
    assert!(m.run(&lbts.ops));
    assert_eq!(mem_read(&m, MEM_BASE + 63, 1), 0x80, "bts idx -1 → byte63 bit7");
    assert!(!m.cf);

    // BTC flips, and CF reports the old bit: pre-set byte 63 bit 7, idx -1.
    let lbtc = lift(&asm(|a| a.btc(qword_ptr(rbx), rcx)), 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = MEM_BASE + 64;
    m.gpr[1] = (-1i64) as u64;
    m.seed_mem(MEM_BASE + 63, &[0x80]);
    assert!(m.run(&lbtc.ops));
    assert_eq!(mem_read(&m, MEM_BASE + 63, 1), 0x00, "btc idx -1 flips bit7 → 0");
    assert!(m.cf, "btc old bit was 1 → CF=1");
}

#[test]
fn bts_reg() {
    let bytes = asm(|a| {
        a.bts(edx, ecx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BTS should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile bts");

    let mut rng = Rng(0xBEEF_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("bts", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn btr_reg() {
    let bytes = asm(|a| {
        a.btr(edx, ecx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BTR should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile btr");

    let mut rng = Rng(0xBEEF_0004);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("btr", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn btc_reg() {
    let bytes = asm(|a| {
        a.btc(edx, ecx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "BTC should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile btc");

    let mut rng = Rng(0xBEEF_0005);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("btc", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ── POPCNT / LZCNT / TZCNT ───────────────────────────────────────

#[test]
fn popcnt_reg() {
    let bytes = asm(|a| {
        a.popcnt(ecx, edx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "POPCNT should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile popcnt");

    let mut rng = Rng(0xC0DE_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 5 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("popcnt", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn popcnt_reg64() {
    let bytes = asm(|a| {
        a.popcnt(rcx, rdx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "POPCNT64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile popcnt64");

    let mut rng = Rng(0xC0DE_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 5 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("popcnt64", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn lzcnt_reg() {
    let bytes = asm(|a| {
        a.lzcnt(ecx, edx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LZCNT should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile lzcnt");

    let mut rng = Rng(0xC0DE_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 5 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("lzcnt", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn lzcnt_reg64() {
    let bytes = asm(|a| {
        a.lzcnt(rcx, rdx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LZCNT64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile lzcnt64");

    let mut rng = Rng(0xC0DE_0004);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 5 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("lzcnt64", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn tzcnt_reg() {
    let bytes = asm(|a| {
        a.tzcnt(ecx, edx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "TZCNT should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile tzcnt");

    let mut rng = Rng(0xC0DE_0005);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 5 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("tzcnt", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn tzcnt_reg64() {
    let bytes = asm(|a| {
        a.tzcnt(rcx, rdx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "TZCNT64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile tzcnt64");

    let mut rng = Rng(0xC0DE_0006);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 5 == 0 {
            gpr[2] = 0;
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("tzcnt64", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ── SHLD / SHRD ──────────────────────────────────────────────────

#[test]
fn shld_imm() {
    let bytes = asm(|a| {
        a.shld(edx, ecx, 7i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SHLD imm should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile shld_imm");

    let mut rng = Rng(0xD0D0_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("shld_imm", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn shld_cl() {
    let bytes = asm(|a| {
        a.shld(edx, ebx, cl)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SHLD CL should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile shld_cl");

    let mut rng = Rng(0xD0D0_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        // Ensure a range of counts including 0
        gpr[1] = rng.next() % 40;
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("shld_cl", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn shrd_imm() {
    let bytes = asm(|a| {
        a.shrd(edx, ecx, 7i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SHRD imm should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile shrd_imm");

    let mut rng = Rng(0xD0D0_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("shrd_imm", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn shrd_cl() {
    let bytes = asm(|a| {
        a.shrd(edx, ebx, cl)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SHRD CL should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile shrd_cl");

    let mut rng = Rng(0xD0D0_0004);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[1] = rng.next() % 40;
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("shrd_cl", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn shld_reg64() {
    let bytes = asm(|a| {
        a.shld(rdx, rcx, 15i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SHLD64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile shld64");

    let mut rng = Rng(0xD0D0_0005);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("shld64", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn shrd_reg64() {
    let bytes = asm(|a| {
        a.shrd(rdx, rcx, 15i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SHRD64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile shrd64");

    let mut rng = Rng(0xD0D0_0006);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("shrd64", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ---------------------------------------------------------------------------
// ENTER instruction (stack frame)
// ---------------------------------------------------------------------------

#[test]
fn enter_size0() {
    let bytes = asm(|a| {
        a.enter(0i32, 0i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "ENTER 0,0 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile enter_size0");

    let mut rng = Rng(0xE0E0_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSP as usize] = MEM_BASE + 0x800;
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("enter0", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn enter_size32() {
    let bytes = asm(|a| {
        a.enter(0x20i32, 0i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "ENTER 32,0 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile enter_size32");

    let mut rng = Rng(0xE0E0_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSP as usize] = MEM_BASE + 0x800;
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("enter32", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn enter_size256() {
    let bytes = asm(|a| {
        a.enter(0x100i32, 0i32)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "ENTER 256,0 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile enter_size256");

    let mut rng = Rng(0xE0E0_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSP as usize] = MEM_BASE + 0x800;
        let flags = [
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
            rng.next() & 1 != 0,
        ];
        compare_once("enter256", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ---------------------------------------------------------------------------
// String ops (MOVS/STOS/LODS + REP)
// ---------------------------------------------------------------------------

#[test]
fn movsb_single() {
    let bytes = asm(|a| {
        a.movsb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movsb");

    let mut rng = Rng(0xF0F0_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        gpr[RDI as usize] = MEM_BASE + 0x200;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("movsb", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn stosb_single() {
    let bytes = asm(|a| {
        a.stosb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "STOSB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile stosb");

    let mut rng = Rng(0xF0F0_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RDI as usize] = MEM_BASE + 0x200;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("stosb", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn lodsb_single() {
    let bytes = asm(|a| {
        a.lodsb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LODSB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile lodsb");

    let mut rng = Rng(0xF0F0_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("lodsb", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn rep_movsb() {
    // REP MOVSB: copy RCX bytes from [RSI] to [RDI]
    let bytes = asm(|a| {
        a.rep().movsb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "REP MOVSB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile rep_movsb");

    let mut rng = Rng(0xF0F0_0004);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        gpr[RDI as usize] = MEM_BASE + 0x400;
        // Count 0..32 bytes — small to avoid OOB in our limited memory
        gpr[RCX as usize] = rng.next() % 33;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("rep_movsb", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn rep_stosq() {
    // REP STOSQ: fill RCX qwords at [RDI] with RAX
    let bytes = asm(|a| {
        a.rep().stosq()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "REP STOSQ should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile rep_stosq");

    let mut rng = Rng(0xF0F0_0005);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RDI as usize] = MEM_BASE + 0x400;
        // Count 0..8 qwords (0..64 bytes)
        gpr[RCX as usize] = rng.next() % 9;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("rep_stosq", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn rep_movsq() {
    let bytes = asm(|a| {
        a.rep().movsq()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "REP MOVSQ should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile rep_movsq");

    let mut rng = Rng(0xF0F0_0006);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        gpr[RDI as usize] = MEM_BASE + 0x400;
        gpr[RCX as usize] = rng.next() % 9;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("rep_movsq", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ---------------------------------------------------------------------------
// Misc simple instructions (NOP, CLD, CBW/CWDE/CDQE)
// ---------------------------------------------------------------------------

#[test]
fn nop_passthrough() {
    let bytes = asm(|a| {
        a.nop()?;
        a.nop()?;
        a.add(eax, ebx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "NOP+ADD should lift");
    let prog = compile(&lifted).expect("compile nop");

    let mut rng = Rng(0xAAAA_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next() & 0xFFFF_FFFF;
        }
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("nop", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn cdqe_sign_extend() {
    // CDQE: sign-extend EAX → RAX
    let bytes = asm(|a| {
        a.cdqe()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CDQE should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cdqe");

    let mut rng = Rng(0xAAAA_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        // 50% chance of negative EAX (high bit set in lower 32)
        if trial % 2 == 0 {
            gpr[RAX as usize] = (gpr[RAX as usize] & 0xFFFF_FFFF) | 0x8000_0000;
        }
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("cdqe", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn cwde_sign_extend() {
    // CWDE: sign-extend AX → EAX (zero-extends to RAX)
    let bytes = asm(|a| {
        a.cwde()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CWDE should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cwde");

    let mut rng = Rng(0xAAAA_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        if trial % 2 == 0 {
            gpr[RAX as usize] = (gpr[RAX as usize] & 0xFFFF) | 0x8000;
        }
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("cwde", trial, &lifted, &prog, gpr, flags, None);
    }
}

// ---------------------------------------------------------------------------
// PAUSE, CPUID, RDTSC/RDTSCP
// ---------------------------------------------------------------------------

#[test]
fn pause_passthrough() {
    let bytes = asm(|a| {
        a.pause()?;
        a.add(eax, ebx)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "PAUSE+ADD should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile pause");

    let mut rng = Rng(0xF00D_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next() & 0xFFFF_FFFF;
        }
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        compare_once("pause", trial, &lifted, &prog, gpr, flags, None);
    }
}

#[test]
fn cpuid_halts_for_native() {
    // CPUID cannot be computed inside the pure bytecode VM — it must halt
    // for the native stub to execute the real instruction and inject
    // EAX/EBX/ECX/EDX, then re-enter. Verify both the Machine and the VM
    // halt with the matching signal.
    let bytes = asm(|a| {
        a.cpuid()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CPUID should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cpuid");

    let mut m = Machine::new();
    let finished = m.run(&lifted.ops);
    assert!(!finished, "Machine should halt on Cpuid");
    assert!(m.cpuid_exit, "Machine.cpuid_exit");

    let mut vm = Vm::new(prog.n_regs);
    let res = vm.run(&prog);
    assert_eq!(res, Err(VmError::CpuidNative), "VM should halt with CpuidNative");
}

#[test]
fn rdtsc_halts_for_native() {
    let bytes = asm(|a| {
        a.rdtsc()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "RDTSC should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile rdtsc");

    let mut m = Machine::new();
    let finished = m.run(&lifted.ops);
    assert!(!finished, "Machine should halt on Rdtsc");
    assert_eq!(m.rdtsc_exit, Some(false), "Machine.rdtsc_exit");

    let mut vm = Vm::new(prog.n_regs);
    let res = vm.run(&prog);
    assert_eq!(res, Err(VmError::RdtscNative(false)), "VM should halt with RdtscNative(false)");
}

#[test]
fn rdtscp_halts_for_native() {
    let bytes = asm(|a| {
        a.rdtscp()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "RDTSCP should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile rdtscp");

    let mut m = Machine::new();
    let finished = m.run(&lifted.ops);
    assert!(!finished, "Machine should halt on Rdtsc (RDTSCP)");
    assert_eq!(m.rdtsc_exit, Some(true), "Machine.rdtsc_exit");

    let mut vm = Vm::new(prog.n_regs);
    let res = vm.run(&prog);
    assert_eq!(res, Err(VmError::RdtscNative(true)), "VM should halt with RdtscNative(true)");
}

#[test]
fn xgetbv_halts_for_native() {
    let bytes = asm(|a| {
        a.xgetbv()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "XGETBV should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile xgetbv");

    let mut m = Machine::new();
    let finished = m.run(&lifted.ops);
    assert!(!finished, "Machine should halt on Xgetbv");
    assert!(m.xgetbv_exit, "Machine.xgetbv_exit");

    let mut vm = Vm::new(prog.n_regs);
    let res = vm.run(&prog);
    assert_eq!(res, Err(VmError::XgetbvNative), "VM should halt with XgetbvNative");
}

// ---------------------------------------------------------------------------
// LOOP / LOOPE / LOOPNE
// ---------------------------------------------------------------------------

#[test]
fn loop_sum() {
    // acc(rax) = sum(1..=rcx) via LOOP instead of DEC+JNZ:
    //   xor eax,eax; L: add rax,rcx; loop L; ret
    let bytes = asm_raw(|a| {
        let mut l = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut l)?;
        a.add(rax, rcx)?;
        a.loop_(l)?;
        a.ret()
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LOOP should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap();
    // Note: RCX==0 on entry to a real LOOP wraps to u64::MAX and keeps
    // going for 2^64-1 more iterations (no pre-check, unlike REP) — not
    // something a differential test can exercise, so it is excluded here.
    for (trial, count) in [1u64, 2, 5, 10, 37, 100, 1000].into_iter().enumerate() {
        let mut gpr = [0u64; 16];
        gpr[RCX as usize] = count;
        compare_once("loop", trial, &lifted, &prog, gpr, [false; 6], None);
    }
}

#[test]
fn loope_stops_on_mismatch() {
    // LOOPE: decrement RCX, loop while RCX != 0 AND ZF == 1. Walk two
    // buffers byte-by-byte with CMPSB, counting matched bytes into RAX.
    //   xor eax,eax
    //   L: cmpsb; jne end; inc eax; loope L
    //   end: ret
    let bytes = asm_raw(|a| {
        let mut l = a.create_label();
        let mut end = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut l)?;
        a.cmpsb()?;
        a.jne(end)?;
        a.inc(eax)?;
        a.loope(l)?;
        a.set_label(&mut end)?;
        a.ret()
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LOOPE should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap();

    let mut rng = Rng(0x100F_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        gpr[RDI as usize] = MEM_BASE + 0x200;
        gpr[RCX as usize] = rng.next() % 17; // 0..16
        // Source: ascending bytes. Dest: equal up to index 8, then a
        // deliberate mismatch, so LOOPE must stop early for counts > 8.
        let mut seed = vec![0u8; 0x220];
        for i in 0..16u8 {
            seed[0x100 + i as usize] = i + 1;
            seed[0x200 + i as usize] = if i < 8 { i + 1 } else { 0xFF };
        }
        compare_once("loope", trial, &lifted, &prog, gpr, [false; 6], Some(&seed));
    }
}

#[test]
fn loopne_stops_on_match() {
    // LOOPNE: decrement RCX, loop while RCX != 0 AND ZF == 0. Scan a
    // buffer with SCASB for AL, counting steps into RDX until a match.
    // (RDX, not RAX, is the step counter — RAX holds the fixed byte
    // SCASB compares against, and must not change between iterations.)
    //   xor edx,edx
    //   L: inc edx; scasb; loopne L
    //   ret
    let bytes = asm_raw(|a| {
        let mut l = a.create_label();
        a.xor(edx, edx)?;
        a.set_label(&mut l)?;
        a.inc(edx)?;
        a.scasb()?;
        a.loopne(l)?;
        a.ret()
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "LOOPNE should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap();

    let mut rng = Rng(0x100F_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RDI as usize] = MEM_BASE + 0x200;
        gpr[RCX as usize] = rng.next() % 17; // 0..16
        gpr[RAX as usize] = (gpr[RAX as usize] & !0xFFu64) | 0x5A; // AL to search for
        let mut seed = vec![0u8; 0x220];
        for i in 0..16u8 {
            seed[0x200 + i as usize] = if i == 8 { 0x5A } else { i + 1 };
        }
        compare_once("loopne", trial, &lifted, &prog, gpr, [false; 6], Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// String compare/scan (CMPS/SCAS, REPE/REPNE)
// ---------------------------------------------------------------------------

#[test]
fn cmpsb_single() {
    let bytes = asm(|a| {
        a.cmpsb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CMPSB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cmpsb");

    let mut rng = Rng(0xCADE_0001);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        gpr[RDI as usize] = MEM_BASE + 0x200;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        // One byte each side, equal half the time.
        let a_byte = (rng.next() & 0xFF) as u8;
        let b_byte = if trial % 2 == 0 { a_byte } else { (rng.next() & 0xFF) as u8 };
        let mut seed = vec![0u8; 0x201];
        seed[0x100] = a_byte;
        seed[0x200] = b_byte;
        compare_once("cmpsb", trial, &lifted, &prog, gpr, flags, Some(&seed));
    }
}

#[test]
fn scasb_single() {
    let bytes = asm(|a| {
        a.scasb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SCASB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile scasb");

    let mut rng = Rng(0xCADE_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RDI as usize] = MEM_BASE + 0x200;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        let al_val = (rng.next() & 0xFF) as u8;
        gpr[RAX as usize] = (gpr[RAX as usize] & !0xFFu64) | al_val as u64;
        let b_byte = if trial % 2 == 0 { al_val } else { (rng.next() & 0xFF) as u8 };
        let mut seed = vec![0u8; 0x201];
        seed[0x200] = b_byte;
        compare_once("scasb", trial, &lifted, &prog, gpr, flags, Some(&seed));
    }
}

#[test]
fn repe_cmpsb() {
    // REPE CMPSB: compare up to RCX bytes, stop early on first mismatch.
    let bytes = asm(|a| {
        a.repe().cmpsb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "REPE CMPSB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile repe_cmpsb");

    let mut rng = Rng(0xCADE_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RSI as usize] = MEM_BASE + 0x100;
        gpr[RDI as usize] = MEM_BASE + 0x200;
        gpr[RCX as usize] = rng.next() % 21; // 0..20
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        // Source: distinct ascending bytes. Dest: equal to source up to
        // index 8, then a deliberate mismatch, so REPE must exit early for
        // counts > 8 and run to completion for counts <= 8.
        let mut seed = vec![0u8; 0x220];
        for i in 0..16u8 {
            seed[0x100 + i as usize] = i + 1;
            seed[0x200 + i as usize] = if i < 8 { i + 1 } else { 0xFF };
        }
        compare_once("repe_cmpsb", trial, &lifted, &prog, gpr, flags, Some(&seed));
    }
}

#[test]
fn repne_scasb() {
    // REPNE SCASB: scan up to RCX bytes for AL, stop early on first match.
    let bytes = asm(|a| {
        a.repne().scasb()?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "REPNE SCASB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile repne_scasb");

    let mut rng = Rng(0xCADE_0004);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[RDI as usize] = MEM_BASE + 0x200;
        gpr[RCX as usize] = rng.next() % 21; // 0..20
        // Search for the byte 0x5A, placed at dest index 8; every other
        // index holds a different value, so REPNE exits early for counts
        // > 8 and runs to completion (no match) for counts <= 8.
        gpr[RAX as usize] = (gpr[RAX as usize] & !0xFFu64) | 0x5A;
        let flags = [
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
            rng.next() & 1 != 0, rng.next() & 1 != 0, rng.next() & 1 != 0,
        ];
        let mut seed = vec![0u8; 0x220];
        for i in 0..16u8 {
            seed[0x200 + i as usize] = if i == 8 { 0x5A } else { i + 1 };
        }
        compare_once("repne_scasb", trial, &lifted, &prog, gpr, flags, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// SSE/scalar-FP data moves (MOVSS/MOVSD + MOVAPS/MOVUPS/MOVAPD/MOVUPD/
// MOVDQA/MOVDQU). Semantics are verified bit-exactly against the Machine.
// ---------------------------------------------------------------------------

fn rand_xmm(rng: &mut Rng) -> [u128; 16] {
    let mut x = [0u128; 16];
    for v in x.iter_mut() {
        *v = ((rng.next() as u128) << 64) | rng.next() as u128;
    }
    x
}

#[test]
fn movsd_rr_preserves_upper() {
    // movsd xmm0, xmm1 — copy low 64 bits, preserve upper 64 of xmm0.
    let bytes = asm(|a| a.movsd_2(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSD rr should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movsd rr");

    let mut rng = Rng(0x55E0_0001);
    for trial in 0..100 {
        let gpr = [0u64; 16];
        let xmm = rand_xmm(&mut rng);
        compare_once_xmm("movsd_rr", trial, &lifted, &prog, gpr, [false; 6], xmm, None);
    }
}

#[test]
fn movsd_load_zeroes_upper() {
    // movsd xmm0, [rax] — load 8 bytes, zero upper 64 of xmm0.
    let bytes = asm(|a| a.movsd_2(xmm0, qword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSD load should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movsd load");

    let mut rng = Rng(0x55E0_0002);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let xmm = rand_xmm(&mut rng);
        let mut seed = vec![0u8; 0x60];
        for i in 0..8 {
            seed[0x40 + i] = (rng.next() & 0xFF) as u8;
        }
        compare_once_xmm("movsd_load", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn movsd_store() {
    // movsd [rax], xmm0 — store low 64 bits.
    let bytes = asm(|a| a.movsd_2(qword_ptr(rax), xmm0).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSD store should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movsd store");

    let mut rng = Rng(0x55E0_0003);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x80;
        let xmm = rand_xmm(&mut rng);
        let seed = vec![0u8; 0xA0];
        compare_once_xmm("movsd_store", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn movss_rr_preserves_upper() {
    // movss xmm2, xmm3 — copy low 32 bits, preserve upper 96 of xmm2.
    let bytes = asm(|a| a.movss(xmm2, xmm3).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSS rr should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movss rr");

    let mut rng = Rng(0x55E0_0004);
    for trial in 0..100 {
        let gpr = [0u64; 16];
        let xmm = rand_xmm(&mut rng);
        compare_once_xmm("movss_rr", trial, &lifted, &prog, gpr, [false; 6], xmm, None);
    }
}

#[test]
fn movss_load_zeroes_upper() {
    // movss xmm0, [rax] — load 4 bytes, zero upper 96 of xmm0.
    let bytes = asm(|a| a.movss(xmm0, dword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSS load should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movss load");

    let mut rng = Rng(0x55E0_0005);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let xmm = rand_xmm(&mut rng);
        let mut seed = vec![0u8; 0x60];
        for i in 0..4 {
            seed[0x40 + i] = (rng.next() & 0xFF) as u8;
        }
        compare_once_xmm("movss_load", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn movss_store() {
    // movss [rax], xmm0 — store low 32 bits.
    let bytes = asm(|a| a.movss(dword_ptr(rax), xmm0).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVSS store should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movss store");

    let mut rng = Rng(0x55E0_0006);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x80;
        let xmm = rand_xmm(&mut rng);
        let seed = vec![0u8; 0xA0];
        compare_once_xmm("movss_store", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn movaps_rr_full_copy() {
    // movaps xmm0, xmm1 — copy all 128 bits.
    let bytes = asm(|a| a.movaps(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MOVAPS rr should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movaps rr");

    let mut rng = Rng(0x55E0_0007);
    for trial in 0..100 {
        let gpr = [0u64; 16];
        let xmm = rand_xmm(&mut rng);
        compare_once_xmm("movaps_rr", trial, &lifted, &prog, gpr, [false; 6], xmm, None);
    }
}

#[test]
fn movaps_load_store() {
    // movaps xmm0, [rax] (load 128) and movaps [rax], xmm0 (store 128).
    let load = asm(|a| a.movaps(xmm0, xmmword_ptr(rax)).map(|_| ()));
    let store = asm(|a| a.movaps(xmmword_ptr(rax), xmm0).map(|_| ()));
    let lifted_l = lift(&load, 0x1000);
    let lifted_s = lift(&store, 0x1000);
    assert!(lifted_l.fully_supported, "MOVAPS load should lift: {:?}", lifted_l.ops);
    assert!(lifted_s.fully_supported, "MOVAPS store should lift: {:?}", lifted_s.ops);
    let prog_l = compile(&lifted_l).expect("compile movaps load");
    let prog_s = compile(&lifted_s).expect("compile movaps store");

    let mut rng = Rng(0x55E0_0008);
    for trial in 0..100 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x100;
        let xmm = rand_xmm(&mut rng);
        let mut seed = vec![0u8; 0x120];
        for i in 0..16 {
            seed[0x100 + i] = (rng.next() & 0xFF) as u8;
        }
        compare_once_xmm("movaps_load", trial, &lifted_l, &prog_l, gpr, [false; 6], xmm, Some(&seed));
        compare_once_xmm("movaps_store", trial, &lifted_s, &prog_s, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn movups_movapd_movupd_movdqa_movdqu_rr() {
    // All five remaining 128-bit reg-reg moves must lift and copy all 128 bits.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("movups", |a| a.movups(xmm0, xmm1).map(|_| ())),
        ("movapd", |a| a.movapd(xmm0, xmm1).map(|_| ())),
        ("movupd", |a| a.movupd(xmm0, xmm1).map(|_| ())),
        ("movdqa", |a| a.movdqa(xmm0, xmm1).map(|_| ())),
        ("movdqu", |a| a.movdqu(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} rr should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x55E0_0100 + name.len() as u64);
        for trial in 0..50 {
            let gpr = [0u64; 16];
            let xmm = rand_xmm(&mut rng);
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, None);
        }
    }
}

// ---------------------------------------------------------------------------
// SSE2 scalar arithmetic (ADDSD/SUBSD/MULSD/DIVSD + SS variants). Verified
// bit-exactly against the Machine; both use Rust's f64/f32 ops, which lower
// to the identical SSE scalar instructions on x86-64.
// ---------------------------------------------------------------------------

/// A finite (non-NaN, non-inf) double built from the RNG, with a random sign.
fn rand_f64(rng: &mut Rng) -> f64 {
    let sign = if rng.next() & 1 == 0 { 1.0 } else { -1.0 };
    let int = (rng.next() % 1_000_000) as f64;
    let frac = (rng.next() % 1_000_000) as f64 / 1_000_000.0;
    sign * (int + frac)
}

/// Build an XMM value from a 64-bit low payload and a random upper 64 bits
/// (so tests can confirm the upper bits are preserved).
fn xmm_with_low(low: u64, rng: &mut Rng) -> u128 {
    ((rng.next() as u128) << 64) | low as u128
}

#[test]
fn sse_double_arith_rr() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("addsd", |a| a.addsd(xmm0, xmm1).map(|_| ())),
        ("subsd", |a| a.subsd(xmm0, xmm1).map(|_| ())),
        ("mulsd", |a| a.mulsd(xmm0, xmm1).map(|_| ())),
        ("divsd", |a| a.divsd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0xF64A_0000 + name.len() as u64);
        for trial in 0..100 {
            let a = rand_f64(&mut rng);
            let b = rand_f64(&mut rng);
            let mut xmm = [0u128; 16];
            xmm[0] = xmm_with_low(a.to_bits(), &mut rng);
            xmm[1] = xmm_with_low(b.to_bits(), &mut rng);
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn sse_single_arith_rr() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("addss", |a| a.addss(xmm0, xmm1).map(|_| ())),
        ("subss", |a| a.subss(xmm0, xmm1).map(|_| ())),
        ("mulss", |a| a.mulss(xmm0, xmm1).map(|_| ())),
        ("divss", |a| a.divss(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0xF325_0000 + name.len() as u64);
        for trial in 0..100 {
            let a = rand_f64(&mut rng) as f32;
            let b = rand_f64(&mut rng) as f32;
            let mut xmm = [0u128; 16];
            xmm[0] = xmm_with_low(a.to_bits() as u64, &mut rng);
            xmm[1] = xmm_with_low(b.to_bits() as u64, &mut rng);
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn addsd_mem_operand() {
    // addsd xmm0, [rax] — the memory-source (RM) path.
    let bytes = asm(|a| a.addsd(xmm0, qword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "ADDSD mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile addsd mem");

    let mut rng = Rng(0xF64A_7E57);
    for trial in 0..100 {
        let a = rand_f64(&mut rng);
        let b = rand_f64(&mut rng);
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(a.to_bits(), &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&b.to_bits().to_le_bytes());
        compare_once_xmm("addsd_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn mulss_mem_operand() {
    // mulss xmm0, [rax] — the 32-bit memory-source (RM) path.
    let bytes = asm(|a| a.mulss(xmm0, dword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "MULSS mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile mulss mem");

    let mut rng = Rng(0xF325_7E57);
    for trial in 0..100 {
        let a = rand_f64(&mut rng) as f32;
        let b = rand_f64(&mut rng) as f32;
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(a.to_bits() as u64, &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x44].copy_from_slice(&b.to_bits().to_le_bytes());
        compare_once_xmm("mulss_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn sse_arith_special_values() {
    // Exercise 0.0, -0.0, +inf, -inf, NaN, and a denormal through ADDSD,
    // MULSD, DIVSD, SUBSD. Machine and VM both use Rust ops, so results
    // (including NaN bit patterns and signed zeros) must match exactly.
    let specials: [f64; 7] = [
        0.0,
        -0.0,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        f64::from_bits(1), // smallest positive denormal
        1.5,
    ];
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let ops: &[(&str, Build)] = &[
        ("addsd", |a| a.addsd(xmm0, xmm1).map(|_| ())),
        ("subsd", |a| a.subsd(xmm0, xmm1).map(|_| ())),
        ("mulsd", |a| a.mulsd(xmm0, xmm1).map(|_| ())),
        ("divsd", |a| a.divsd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in ops {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut trial = 0;
        for &a in &specials {
            for &b in &specials {
                let mut xmm = [0u128; 16];
                xmm[0] = a.to_bits() as u128;
                xmm[1] = b.to_bits() as u128;
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
                trial += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SSE scalar compares (UCOMISD/UCOMISS/COMISD/COMISS → EFLAGS)
// ---------------------------------------------------------------------------

#[test]
fn sse_double_compare() {
    // Sweep the full special-value cross plus ordered finite pairs through
    // UCOMISD and COMISD (identical in our no-MXCSR model). The harness
    // compares all six flags Machine-vs-VM.
    let vals: [f64; 9] = [
        0.0, -0.0, 1.0, -1.0, 2.5, f64::INFINITY, f64::NEG_INFINITY, f64::NAN, 1.0000001,
    ];
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let ops: &[(&str, Build)] = &[
        ("ucomisd", |a| a.ucomisd(xmm0, xmm1).map(|_| ())),
        ("comisd", |a| a.comisd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in ops {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut trial = 0;
        for &a in &vals {
            for &b in &vals {
                let mut xmm = [0u128; 16];
                // Random upper halves must not affect the low-64 comparison.
                xmm[0] = ((0xDEAD_BEEFu128) << 64) | a.to_bits() as u128;
                xmm[1] = ((0xFEED_FACEu128) << 64) | b.to_bits() as u128;
                // Start with all flags set, to prove the op drives every one.
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [true; 6], xmm, None);
                trial += 1;
            }
        }
    }
}

#[test]
fn sse_single_compare() {
    let vals: [f32; 8] = [
        0.0, -0.0, 1.0, -1.0, 3.25, f32::INFINITY, f32::NEG_INFINITY, f32::NAN,
    ];
    let bytes = asm(|a| a.ucomiss(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "UCOMISS should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile ucomiss");
    let mut trial = 0;
    for &a in &vals {
        for &b in &vals {
            let mut xmm = [0u128; 16];
            xmm[0] = ((0xAAAA_BBBBu128) << 64) | a.to_bits() as u128;
            xmm[1] = ((0xCCCC_DDDDu128) << 64) | b.to_bits() as u128;
            compare_once_xmm("ucomiss", trial, &lifted, &prog, [0u64; 16], [true; 6], xmm, None);
            trial += 1;
        }
    }
}

#[test]
fn ucomisd_mem_operand() {
    // ucomisd xmm0, [rax] — the memory-source path. Branch on the result to
    // also prove the flags drive control flow end-to-end:
    //   ucomisd xmm0, [rax]; seta al? -> instead keep it simple: set rax=1 if
    //   below via a jb. We just check flags here.
    let bytes = asm(|a| a.ucomisd(xmm0, qword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "UCOMISD mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile ucomisd mem");

    let mut rng = Rng(0x00C0_319D);
    let vals = [0.0f64, 1.0, -1.0, 2.5, f64::NAN, f64::INFINITY];
    for (trial, &a) in vals.iter().enumerate() {
        let b = rand_f64(&mut rng);
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = a.to_bits() as u128;
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&b.to_bits().to_le_bytes());
        compare_once_xmm("ucomisd_mem", trial, &lifted, &prog, gpr, [true; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// SSE2 conversions without the float→int hazard: CVTSI2SD/SS (int→fp) and
// CVTSD2SS/CVTSS2SD (fp→fp).
// ---------------------------------------------------------------------------

const INT64_CASES: [i64; 12] = [
    0, 1, -1, 2, -2, 1000, -1000, i32::MAX as i64, i32::MIN as i64,
    i64::MAX, i64::MIN, 9_007_199_254_740_993, // 2^53+1: needs rounding in f64
];

#[test]
fn cvtsi2sd_r64() {
    let bytes = asm(|a| a.cvtsi2sd(xmm0, rax).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTSI2SD r64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cvtsi2sd r64");
    let mut rng = Rng(0xC071_0001);
    for (trial, &v) in INT64_CASES.iter().enumerate() {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = v as u64;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(0xAAAA_BBBB_CCCC_DDDD, &mut rng); // upper must survive
        compare_once_xmm("cvtsi2sd_r64", trial, &lifted, &prog, gpr, [false; 6], xmm, None);
    }
}

#[test]
fn cvtsi2ss_r64() {
    let bytes = asm(|a| a.cvtsi2ss(xmm0, rax).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTSI2SS r64 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cvtsi2ss r64");
    let mut rng = Rng(0xC071_0002);
    for (trial, &v) in INT64_CASES.iter().enumerate() {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = v as u64;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(0x1122_3344_5566_7788, &mut rng);
        compare_once_xmm("cvtsi2ss_r64", trial, &lifted, &prog, gpr, [false; 6], xmm, None);
    }
}

#[test]
fn cvtsi2sd_r32() {
    // cvtsi2sd xmm0, eax — eax is interpreted as a signed 32-bit integer.
    let bytes = asm(|a| a.cvtsi2sd(xmm0, eax).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTSI2SD r32 should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cvtsi2sd r32");
    let cases: [i32; 8] = [0, 1, -1, 1234, -1234, i32::MAX, i32::MIN, -7];
    let mut rng = Rng(0xC071_0003);
    for (trial, &v) in cases.iter().enumerate() {
        let mut gpr = [0u64; 16];
        // Upper 32 bits of RAX are irrelevant (EAX reads low 32); set some.
        gpr[RAX as usize] = 0xDEAD_0000_0000_0000 | (v as u32 as u64);
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(0x9999_8888_7777_6666, &mut rng);
        compare_once_xmm("cvtsi2sd_r32", trial, &lifted, &prog, gpr, [false; 6], xmm, None);
    }
}

#[test]
fn cvtsi2sd_mem() {
    // cvtsi2sd xmm0, qword [rax].
    let bytes = asm(|a| a.cvtsi2sd(xmm0, qword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTSI2SD mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cvtsi2sd mem");
    let mut rng = Rng(0xC071_0004);
    for (trial, &v) in INT64_CASES.iter().enumerate() {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(0x0102_0304_0506_0708, &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&(v as u64).to_le_bytes());
        compare_once_xmm("cvtsi2sd_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

#[test]
fn cvt_fp_to_fp() {
    // cvtsd2ss (double→single) and cvtss2sd (single→double), reg and mem.
    let sd2ss_rr = asm(|a| a.cvtsd2ss(xmm0, xmm1).map(|_| ()));
    let ss2sd_rr = asm(|a| a.cvtss2sd(xmm0, xmm1).map(|_| ()));
    let sd2ss_m = asm(|a| a.cvtsd2ss(xmm0, qword_ptr(rax)).map(|_| ()));
    let ss2sd_m = asm(|a| a.cvtss2sd(xmm0, dword_ptr(rax)).map(|_| ()));
    let l_sd2ss_rr = lift(&sd2ss_rr, 0x1000);
    let l_ss2sd_rr = lift(&ss2sd_rr, 0x1000);
    let l_sd2ss_m = lift(&sd2ss_m, 0x1000);
    let l_ss2sd_m = lift(&ss2sd_m, 0x1000);
    for (n, l) in [
        ("sd2ss_rr", &l_sd2ss_rr), ("ss2sd_rr", &l_ss2sd_rr),
        ("sd2ss_m", &l_sd2ss_m), ("ss2sd_m", &l_ss2sd_m),
    ] {
        assert!(l.fully_supported, "{n} should lift: {:?}", l.ops);
    }
    let p_sd2ss_rr = compile(&l_sd2ss_rr).unwrap();
    let p_ss2sd_rr = compile(&l_ss2sd_rr).unwrap();
    let p_sd2ss_m = compile(&l_sd2ss_m).unwrap();
    let p_ss2sd_m = compile(&l_ss2sd_m).unwrap();

    let mut rng = Rng(0xC0F2_F000);
    for trial in 0..100 {
        let d = rand_f64(&mut rng);
        let s = rand_f64(&mut rng) as f32;

        // double→single, reg
        let mut xmm = [0u128; 16];
        xmm[1] = xmm_with_low(d.to_bits(), &mut rng);
        xmm[0] = xmm_with_low(0x5A5A_5A5A_5A5A_5A5A, &mut rng); // upper must survive
        compare_once_xmm("sd2ss_rr", trial, &l_sd2ss_rr, &p_sd2ss_rr, [0u64; 16], [false; 6], xmm, None);

        // single→double, reg
        let mut xmm = [0u128; 16];
        xmm[1] = xmm_with_low(s.to_bits() as u64, &mut rng);
        xmm[0] = xmm_with_low(0x3C3C_3C3C_3C3C_3C3C, &mut rng);
        compare_once_xmm("ss2sd_rr", trial, &l_ss2sd_rr, &p_ss2sd_rr, [0u64; 16], [false; 6], xmm, None);

        // double→single, mem
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(0x1111_2222_3333_4444, &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&d.to_bits().to_le_bytes());
        compare_once_xmm("sd2ss_m", trial, &l_sd2ss_m, &p_sd2ss_m, gpr, [false; 6], xmm, Some(&seed));

        // single→double, mem
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(0x5555_6666_7777_8888, &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x44].copy_from_slice(&s.to_bits().to_le_bytes());
        compare_once_xmm("ss2sd_m", trial, &l_ss2sd_m, &p_ss2sd_m, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// SSE2 conversions, part 2: float→int (CVTTSD2SI/CVTTSS2SI + rounding
// CVTSD2SI/CVTSS2SI), including x86 "integer indefinite" edge cases.
// ---------------------------------------------------------------------------

/// Run only the reference Machine on a single-double-in-xmm1→rax conversion
/// and return RAX, for asserting exact x86 ground-truth results.
fn run_machine_f2i_double(lifted: &vmguard_lift::Lifted, input: f64) -> u64 {
    let mut m = Machine::new();
    m.xmm[1] = input.to_bits() as u128;
    assert!(m.run(&lifted.ops), "machine should finish");
    m.gpr[RAX as usize]
}

#[test]
fn cvttsd2si_ground_truth() {
    // cvttsd2si rax, xmm1 — truncating double→i64, exact x86 values.
    let bytes = asm(|a| a.cvttsd2si(rax, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTTSD2SI should lift: {:?}", lifted.ops);
    let indef = 0x8000_0000_0000_0000u64;
    let cases: [(f64, u64); 10] = [
        (3.9, 3),
        (-3.9, (-3i64) as u64),
        (5.0, 5),
        (0.0, 0),
        (-0.0, 0),
        (f64::NAN, indef),
        (f64::INFINITY, indef),
        (f64::NEG_INFINITY, indef),
        (1e300, indef),                               // overflow
        (-9_223_372_036_854_775_808.0, indef),        // -2^63 == i64::MIN bits
    ];
    for (input, expect) in cases {
        let got = run_machine_f2i_double(&lifted, input);
        assert_eq!(got, expect, "cvttsd2si({input}) = {got:#x}, want {expect:#x}");
    }
}

#[test]
fn cvtsd2si_rounds_ties_even() {
    // cvtsd2si rax, xmm1 — rounding (not truncating) double→i64.
    let bytes = asm(|a| a.cvtsd2si(rax, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTSD2SI should lift: {:?}", lifted.ops);
    let cases: [(f64, u64); 6] = [
        (2.5, 2), // ties to even → 2
        (3.5, 4), // ties to even → 4
        (2.4, 2),
        (2.6, 3),
        (-2.5, (-2i64) as u64),
        (-3.5, (-4i64) as u64),
    ];
    for (input, expect) in cases {
        let got = run_machine_f2i_double(&lifted, input);
        assert_eq!(got, expect, "cvtsd2si({input}) = {got:#x}, want {expect:#x}");
    }
}

#[test]
fn cvttss2si_r32_ground_truth() {
    // cvttss2si eax, xmm1 — truncating single→i32; eax zero-extends to rax.
    let bytes = asm(|a| a.cvttss2si(eax, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTTSS2SI should lift: {:?}", lifted.ops);
    let indef32 = 0x8000_0000u64; // zero-extended into the 64-bit reg
    let cases: [(f32, u64); 7] = [
        (3.9, 3),
        (-3.9, (-3i32) as u32 as u64),
        (100.0, 100),
        (f32::NAN, indef32),
        (f32::INFINITY, indef32),
        (1e30, indef32),  // overflow for i32
        (-1e30, indef32),
    ];
    for (input, expect) in cases {
        let mut m = Machine::new();
        m.xmm[1] = input.to_bits() as u128;
        assert!(m.run(&lifted.ops));
        assert_eq!(m.gpr[RAX as usize], expect, "cvttss2si({input})");
    }
}

#[test]
fn f2i_pipeline_agreement() {
    // Machine-vs-VM agreement across all four float→int ops, reg and mem,
    // over a mix of finite, fractional, out-of-range and NaN/inf inputs.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let reg_ops: &[(&str, Build, bool)] = &[
        ("cvttsd2si_r64", |a| a.cvttsd2si(rax, xmm1).map(|_| ()), true),
        ("cvttss2si_r64", |a| a.cvttss2si(rax, xmm1).map(|_| ()), false),
        ("cvtsd2si_r64", |a| a.cvtsd2si(rax, xmm1).map(|_| ()), true),
        ("cvttsd2si_r32", |a| a.cvttsd2si(eax, xmm1).map(|_| ()), true),
    ];
    let inputs: [f64; 12] = [
        0.0, -0.0, 1.5, -1.5, 2.5, 3.5, 42.0, -42.0, 1e300, -1e300, f64::NAN, f64::INFINITY,
    ];
    for (name, build, _dbl) in reg_ops {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        for (trial, &inp) in inputs.iter().enumerate() {
            let mut xmm = [0u128; 16];
            // Put the value in both interpretations; the op reads the width it needs.
            xmm[1] = inp.to_bits() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }

    // Memory operand path: cvttsd2si rax, [rax].
    let bytes = asm(|a| a.cvttsd2si(rax, qword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "CVTTSD2SI mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile cvttsd2si mem");
    for (trial, &inp) in inputs.iter().enumerate() {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&inp.to_bits().to_le_bytes());
        compare_once_xmm("cvttsd2si_mem", trial, &lifted, &prog, gpr, [false; 6], [0u128; 16], Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// SSE2 scalar square root (SQRTSD/SQRTSS)
// ---------------------------------------------------------------------------

#[test]
fn sqrtsd_rr() {
    // sqrtsd xmm0, xmm1 — dst = sqrt(src), upper of xmm0 preserved.
    let bytes = asm(|a| a.sqrtsd(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "SQRTSD should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile sqrtsd");
    let mut rng = Rng(0x5027_0001);
    // Finite non-negative values, plus a few specials (incl. negative → NaN).
    let specials = [0.0f64, 1.0, 2.0, 4.0, 2.25, -1.0, f64::INFINITY, f64::NAN, -0.0];
    for (trial, &v) in specials.iter().enumerate() {
        let mut xmm = [0u128; 16];
        xmm[1] = xmm_with_low(v.to_bits(), &mut rng);
        xmm[0] = xmm_with_low(0xABCD_1234_5678_9ABC, &mut rng); // upper must survive
        compare_once_xmm("sqrtsd_rr_special", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
    for trial in 0..100 {
        let v = (rng.next() % 1_000_000) as f64 + (rng.next() % 1000) as f64 / 1000.0;
        let mut xmm = [0u128; 16];
        xmm[1] = xmm_with_low(v.to_bits(), &mut rng);
        xmm[0] = xmm_with_low(rng.next(), &mut rng);
        compare_once_xmm("sqrtsd_rr", 100 + trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn sqrtss_rr_and_mem() {
    // sqrtss xmm0, xmm1 (reg) and sqrtsd xmm0, [rax] (mem).
    let ss_rr = asm(|a| a.sqrtss(xmm0, xmm1).map(|_| ()));
    let sd_mem = asm(|a| a.sqrtsd(xmm0, qword_ptr(rax)).map(|_| ()));
    let l_ss = lift(&ss_rr, 0x1000);
    let l_sd = lift(&sd_mem, 0x1000);
    assert!(l_ss.fully_supported, "SQRTSS should lift: {:?}", l_ss.ops);
    assert!(l_sd.fully_supported, "SQRTSD mem should lift: {:?}", l_sd.ops);
    let p_ss = compile(&l_ss).unwrap();
    let p_sd = compile(&l_sd).unwrap();
    let mut rng = Rng(0x5027_0002);
    for trial in 0..100 {
        // SQRTSS reg
        let fv = ((rng.next() % 100_000) as f32) + 0.5;
        let mut xmm = [0u128; 16];
        xmm[1] = xmm_with_low(fv.to_bits() as u64, &mut rng);
        xmm[0] = xmm_with_low(rng.next(), &mut rng);
        compare_once_xmm("sqrtss_rr", trial, &l_ss, &p_ss, [0u64; 16], [false; 6], xmm, None);

        // SQRTSD mem
        let dv = (rng.next() % 1_000_000) as f64 + 0.25;
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(rng.next(), &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&dv.to_bits().to_le_bytes());
        compare_once_xmm("sqrtsd_mem", trial, &l_sd, &p_sd, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// SSE2 scalar min/max (MINSD/MAXSD/MINSS/MAXSS) — Intel (a OP b)?a:b
// semantics, NOT IEEE minNum/maxNum.
// ---------------------------------------------------------------------------

/// Run only the Machine on `op xmm0, xmm1` with given dst(xmm0)/src(xmm1)
/// low-64 payloads, and return xmm0's low 64 bits.
fn run_machine_minmax(lifted: &vmguard_lift::Lifted, dst: f64, src: f64) -> u64 {
    let mut m = Machine::new();
    m.xmm[0] = dst.to_bits() as u128;
    m.xmm[1] = src.to_bits() as u128;
    assert!(m.run(&lifted.ops));
    (m.xmm[0] & 0xFFFF_FFFF_FFFF_FFFF) as u64
}

#[test]
fn minsd_maxsd_x86_semantics() {
    // Ground-truth: x86 MIN/MAXSD return SRC on NaN-either-operand and on
    // equal (incl. +0/-0), diverging from IEEE minNum.
    let lmin = {
        let b = asm(|a| a.minsd(xmm0, xmm1).map(|_| ()));
        lift(&b, 0x1000)
    };
    let lmax = {
        let b = asm(|a| a.maxsd(xmm0, xmm1).map(|_| ()));
        lift(&b, 0x1000)
    };
    assert!(lmin.fully_supported && lmax.fully_supported);

    // normal ordered: min(2,5)=2, max(2,5)=5
    assert_eq!(run_machine_minmax(&lmin, 2.0, 5.0), 2.0f64.to_bits());
    assert_eq!(run_machine_minmax(&lmax, 2.0, 5.0), 5.0f64.to_bits());
    assert_eq!(run_machine_minmax(&lmin, 5.0, 2.0), 2.0f64.to_bits());
    assert_eq!(run_machine_minmax(&lmax, 5.0, 2.0), 5.0f64.to_bits());

    // dst is NaN -> result is src (the comparison is false).
    assert_eq!(run_machine_minmax(&lmin, f64::NAN, 3.0), 3.0f64.to_bits());
    assert_eq!(run_machine_minmax(&lmax, f64::NAN, 3.0), 3.0f64.to_bits());
    // src is NaN -> result is src (NaN), since the comparison is also false.
    assert_eq!(run_machine_minmax(&lmin, 3.0, f64::NAN), f64::NAN.to_bits());
    assert_eq!(run_machine_minmax(&lmax, 3.0, f64::NAN), f64::NAN.to_bits());

    // equal but different-signed zeros: +0 vs -0 -> src (because !(a<b)).
    // minsd(+0,-0): a<b is false (0<0) -> src = -0.
    assert_eq!(run_machine_minmax(&lmin, 0.0, -0.0), (-0.0f64).to_bits());
    // minsd(-0,+0): -0<+0 false -> src = +0.
    assert_eq!(run_machine_minmax(&lmin, -0.0, 0.0), (0.0f64).to_bits());
}

#[test]
fn minmax_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let reg_ops: &[(&str, Build)] = &[
        ("minsd", |a| a.minsd(xmm0, xmm1).map(|_| ())),
        ("maxsd", |a| a.maxsd(xmm0, xmm1).map(|_| ())),
        ("minss", |a| a.minss(xmm0, xmm1).map(|_| ())),
        ("maxss", |a| a.maxss(xmm0, xmm1).map(|_| ())),
    ];
    let vals = [0.0f64, -0.0, 1.0, -1.0, 2.5, -2.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY];
    for (name, build) in reg_ops {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let is_single = name.ends_with("ss");
        let mut rng = Rng(0x3131_0000 + name.len() as u64);
        let mut trial = 0;
        for &a in &vals {
            for &b in &vals {
                let mut xmm = [0u128; 16];
                if is_single {
                    xmm[0] = xmm_with_low((a as f32).to_bits() as u64, &mut rng);
                    xmm[1] = xmm_with_low((b as f32).to_bits() as u64, &mut rng);
                } else {
                    xmm[0] = xmm_with_low(a.to_bits(), &mut rng);
                    xmm[1] = xmm_with_low(b.to_bits(), &mut rng);
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
                trial += 1;
            }
        }
    }

    // Memory operand path: maxsd xmm0, [rax].
    let bytes = asm(|a| a.maxsd(xmm0, qword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported);
    let prog = compile(&lifted).unwrap();
    let mut rng = Rng(0x3131_FFFF);
    for (trial, &a) in vals.iter().enumerate() {
        let b = vals[(trial + 3) % vals.len()];
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x40;
        let mut xmm = [0u128; 16];
        xmm[0] = xmm_with_low(a.to_bits(), &mut rng);
        let mut seed = vec![0u8; 0x60];
        seed[0x40..0x48].copy_from_slice(&b.to_bits().to_le_bytes());
        compare_once_xmm("maxsd_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// Packed 128-bit bitwise logic (PXOR/PAND/POR/PANDN + XORPS/ANDPS/... aliases)
// ---------------------------------------------------------------------------

#[test]
fn packed_bitwise_rr() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // Every mnemonic that maps to one of the four 128-bit bitwise ops.
    let variants: &[(&str, Build)] = &[
        ("pand", |a| a.pand(xmm0, xmm1).map(|_| ())),
        ("pandn", |a| a.pandn(xmm0, xmm1).map(|_| ())),
        ("por", |a| a.por(xmm0, xmm1).map(|_| ())),
        ("pxor", |a| a.pxor(xmm0, xmm1).map(|_| ())),
        ("andps", |a| a.andps(xmm0, xmm1).map(|_| ())),
        ("andpd", |a| a.andpd(xmm0, xmm1).map(|_| ())),
        ("andnps", |a| a.andnps(xmm0, xmm1).map(|_| ())),
        ("andnpd", |a| a.andnpd(xmm0, xmm1).map(|_| ())),
        ("orps", |a| a.orps(xmm0, xmm1).map(|_| ())),
        ("orpd", |a| a.orpd(xmm0, xmm1).map(|_| ())),
        ("xorps", |a| a.xorps(xmm0, xmm1).map(|_| ())),
        ("xorpd", |a| a.xorpd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0xB17B_0000 + name.len() as u64);
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pxor_self_zeroes() {
    // The ubiquitous `pxor xmm0, xmm0` idiom must zero the whole register.
    let bytes = asm(|a| a.pxor(xmm0, xmm0).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pxor self should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile pxor self");
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_CAFE_F00D_0123_4567_89AB_CDEFu128;
    assert!(m.run(&lifted.ops));
    assert_eq!(m.xmm[0], 0, "pxor xmm0,xmm0 must zero xmm0");
    // And agreement with the VM.
    let mut xmm = [0u128; 16];
    xmm[0] = 0xDEAD_BEEF_CAFE_F00D_0123_4567_89AB_CDEFu128;
    compare_once_xmm("pxor_self", 0, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
}

#[test]
fn pand_mem_operand() {
    // pand xmm0, [rax] — 128-bit memory source.
    let bytes = asm(|a| a.pand(xmm0, xmmword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pand mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile pand mem");
    let mut rng = Rng(0xB17B_7E57);
    for trial in 0..60 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x80;
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        let b = ((rng.next() as u128) << 64) | rng.next() as u128;
        let mut seed = vec![0u8; 0xA0];
        seed[0x80..0x90].copy_from_slice(&b.to_le_bytes());
        compare_once_xmm("pand_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// Packed integer add/sub (PADDB/W/D/Q, PSUBB/W/D/Q), lane-wise wraparound
// ---------------------------------------------------------------------------

#[test]
fn packed_add_sub_rr() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("paddb", |a| a.paddb(xmm0, xmm1).map(|_| ())),
        ("paddw", |a| a.paddw(xmm0, xmm1).map(|_| ())),
        ("paddd", |a| a.paddd(xmm0, xmm1).map(|_| ())),
        ("paddq", |a| a.paddq(xmm0, xmm1).map(|_| ())),
        ("psubb", |a| a.psubb(xmm0, xmm1).map(|_| ())),
        ("psubw", |a| a.psubw(xmm0, xmm1).map(|_| ())),
        ("psubd", |a| a.psubd(xmm0, xmm1).map(|_| ())),
        ("psubq", |a| a.psubq(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x9ADD_0000 + name.len() as u64);
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn paddb_lane_wraparound_ground_truth() {
    // PADDB adds each byte lane mod 256. 0xFF + 0x02 = 0x01 per byte, with no
    // carry crossing lane boundaries.
    let bytes = asm(|a| a.paddb(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128;
    m.xmm[1] = 0x0202_0202_0202_0202_0202_0202_0202_0202u128;
    assert!(m.run(&lifted.ops));
    assert_eq!(
        m.xmm[0], 0x0101_0101_0101_0101_0101_0101_0101_0101u128,
        "PADDB must wrap per byte without inter-lane carry"
    );

    // PADDW: 0xFFFF + 1 = 0x0000 per word (no carry into the next word).
    let bytes = asm(|a| a.paddw(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128;
    m.xmm[1] = 0x0001_0001_0001_0001_0001_0001_0001_0001u128;
    assert!(m.run(&lifted.ops));
    assert_eq!(m.xmm[0], 0, "PADDW must wrap per word");
}

#[test]
fn paddq_mem_operand() {
    // paddq xmm0, [rax] — two 64-bit lanes from memory.
    let bytes = asm(|a| a.paddq(xmm0, xmmword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "paddq mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile paddq mem");
    let mut rng = Rng(0x9ADD_7E57);
    for trial in 0..60 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x80;
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        let b = ((rng.next() as u128) << 64) | rng.next() as u128;
        let mut seed = vec![0u8; 0xA0];
        seed[0x80..0x90].copy_from_slice(&b.to_le_bytes());
        compare_once_xmm("paddq_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// Packed integer compare (PCMPEQB/W/D, PCMPGTB/W/D)
// ---------------------------------------------------------------------------

#[test]
fn packed_cmp_rr() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pcmpeqb", |a| a.pcmpeqb(xmm0, xmm1).map(|_| ())),
        ("pcmpeqw", |a| a.pcmpeqw(xmm0, xmm1).map(|_| ())),
        ("pcmpeqd", |a| a.pcmpeqd(xmm0, xmm1).map(|_| ())),
        ("pcmpgtb", |a| a.pcmpgtb(xmm0, xmm1).map(|_| ())),
        ("pcmpgtw", |a| a.pcmpgtw(xmm0, xmm1).map(|_| ())),
        ("pcmpgtd", |a| a.pcmpgtd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0xC117_0000 + name.len() as u64);
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            // Bias toward collisions so equal/gt lanes actually occur: reuse
            // some bytes between the two operands.
            let base = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[0] = base;
            xmm[1] = if trial % 3 == 0 {
                base // all lanes equal
            } else {
                base ^ (((rng.next() as u128) << 64) | rng.next() as u128)
            };
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pcmpeqb_pcmpgtb_ground_truth() {
    // PCMPEQB: equal bytes -> 0xFF, unequal -> 0x00.
    let beq = asm(|a| a.pcmpeqb(xmm0, xmm1).map(|_| ()));
    let leq = lift(&beq, 0x1000);
    assert!(leq.fully_supported);
    let mut m = Machine::new();
    m.xmm[0] = 0x00112233_44556677_8899AABB_CCDDEEFFu128;
    m.xmm[1] = 0x00112233_44556677_8899AABB_CCDD0000u128; // low 2 bytes differ
    assert!(m.run(&leq.ops));
    assert_eq!(
        m.xmm[0], 0xFFFFFFFF_FFFFFFFF_FFFFFFFF_FFFF0000u128,
        "PCMPEQB: matching bytes 0xFF, differing bytes 0x00"
    );

    // PCMPGTB signed: lane 0x02 > 0x01 -> 0xFF; 0x80(-128) > 0x7F(127) is
    // false (signed) -> 0x00.
    let bgt = asm(|a| a.pcmpgtb(xmm0, xmm1).map(|_| ()));
    let lgt = lift(&bgt, 0x1000);
    let mut m = Machine::new();
    // byte 0: 0x02 vs 0x01 -> gt true. byte 1: 0x80 vs 0x7F -> signed false.
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_8002u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_7F01u128;
    assert!(m.run(&lgt.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x00FF, "byte0 gt -> 0xFF, byte1 signed-not-gt -> 0x00");
}

#[test]
fn pcmpeqd_mem_operand() {
    let bytes = asm(|a| a.pcmpeqd(xmm0, xmmword_ptr(rax)).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pcmpeqd mem should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile pcmpeqd mem");
    let mut rng = Rng(0xC117_7E57);
    for trial in 0..60 {
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x80;
        let base = ((rng.next() as u128) << 64) | rng.next() as u128;
        let mut xmm = [0u128; 16];
        xmm[0] = base;
        let b = if trial % 2 == 0 { base } else { base ^ (rng.next() as u128) };
        let mut seed = vec![0u8; 0xA0];
        seed[0x80..0x90].copy_from_slice(&b.to_le_bytes());
        compare_once_xmm("pcmpeqd_mem", trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// Sign-mask extraction (PMOVMSKB / MOVMSKPS / MOVMSKPD) -> GPR
// ---------------------------------------------------------------------------

#[test]
fn pmovmskb_ground_truth() {
    // pmovmskb eax, xmm1 — bit i = MSB of byte i.
    let bytes = asm(|a| a.pmovmskb(eax, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "PMOVMSKB should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile pmovmskb");

    // All high bits set -> 0xFFFF; alternate -> 0x... ; none -> 0.
    let cases: [(u128, u64); 4] = [
        (0u128, 0),
        (!0u128, 0xFFFF),
        // byte i = 0x80 for even i, 0x00 for odd -> bits 0,2,4,... set = 0x5555
        (0x0080_0080_0080_0080_0080_0080_0080_0080u128, 0x5555),
        // only the top byte's MSB set -> bit 15 = 0x8000
        (0x8000_0000_0000_0000_0000_0000_0000_0000u128, 0x8000),
    ];
    for (trial, (v, expect)) in cases.into_iter().enumerate() {
        let mut m = Machine::new();
        m.xmm[1] = v;
        assert!(m.run(&lifted.ops));
        assert_eq!(m.gpr[RAX as usize], expect, "pmovmskb({v:#034x})");
        let mut xmm = [0u128; 16];
        xmm[1] = v;
        compare_once_xmm("pmovmskb", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn movmskps_movmskpd_ground_truth() {
    // movmskps eax, xmm1 — 4 bits, one per 32-bit lane sign.
    let bps = asm(|a| a.movmskps(eax, xmm1).map(|_| ()));
    let lps = lift(&bps, 0x1000);
    assert!(lps.fully_supported);
    let mut m = Machine::new();
    // lane signs: lane0=1 (bit31), lane1=0, lane2=1 (bit95), lane3=0 -> 0b0101=5
    m.xmm[1] = 0x0000_0000_8000_0000_0000_0000_8000_0000u128;
    assert!(m.run(&lps.ops));
    assert_eq!(m.gpr[RAX as usize], 0b0101, "movmskps lane-sign mask");

    // movmskpd eax, xmm1 — 2 bits, one per 64-bit lane sign.
    let bpd = asm(|a| a.movmskpd(eax, xmm1).map(|_| ()));
    let lpd = lift(&bpd, 0x1000);
    assert!(lpd.fully_supported);
    let mut m = Machine::new();
    // lane0 sign (bit63)=1, lane1 sign (bit127)=1 -> 0b11 = 3
    m.xmm[1] = 0x8000_0000_0000_0000_8000_0000_0000_0000u128;
    assert!(m.run(&lpd.ops));
    assert_eq!(m.gpr[RAX as usize], 0b11, "movmskpd lane-sign mask");

    // VM agreement over random inputs for both.
    let pps = compile(&lps).unwrap();
    let ppd = compile(&lpd).unwrap();
    let mut rng = Rng(0x535A_0001);
    for trial in 0..100 {
        let v = ((rng.next() as u128) << 64) | rng.next() as u128;
        let mut xmm = [0u128; 16];
        xmm[1] = v;
        compare_once_xmm("movmskps", trial, &lps, &pps, [0u64; 16], [false; 6], xmm, None);
        compare_once_xmm("movmskpd", trial, &lpd, &ppd, [0u64; 16], [false; 6], xmm, None);
    }
}

// ---------------------------------------------------------------------------
// Packed integer shifts (PSLLW/D/Q, PSRLW/D/Q, PSRAW/D) by imm / xmm / mem
// ---------------------------------------------------------------------------

#[test]
fn packed_shift_imm() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("psllw", |a| a.psllw(xmm0, 3u32).map(|_| ())),
        ("pslld", |a| a.pslld(xmm0, 5u32).map(|_| ())),
        ("psllq", |a| a.psllq(xmm0, 10u32).map(|_| ())),
        ("psrlw", |a| a.psrlw(xmm0, 3u32).map(|_| ())),
        ("psrld", |a| a.psrld(xmm0, 5u32).map(|_| ())),
        ("psrlq", |a| a.psrlq(xmm0, 10u32).map(|_| ())),
        ("psraw", |a| a.psraw(xmm0, 3u32).map(|_| ())),
        ("psrad", |a| a.psrad(xmm0, 5u32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x58F7_0000 + name.len() as u64);
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn psrad_arithmetic_and_overshift_ground_truth() {
    // psrad xmm0, 4 — arithmetic (sign-replicating) right shift of 32-bit lanes.
    let bytes = asm(|a| a.psrad(xmm0, 4u32).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported);
    let mut m = Machine::new();
    // lane0 = 0x80000000 (-2^31) >>a 4 = 0xF8000000; lane1 = 0x00000010 >>a 4 = 1
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0010_8000_0000u128;
    assert!(m.run(&lifted.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0xF800_0000, "arith shift sign-fills");
    assert_eq!((m.xmm[0] >> 32) & 0xFFFF_FFFF, 0x0000_0001, "positive lane");

    // Over-shift: psrld xmm0, 40 (>= 32) zeroes each 32-bit lane.
    let bytes = asm(|a| a.psrld(xmm0, 40u32).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = !0u128;
    assert!(m.run(&lifted.ops));
    assert_eq!(m.xmm[0], 0, "logical over-shift zeroes lanes");

    // Over-shift arithmetic: psrad xmm0, 40 fills each lane with its sign.
    let bytes = asm(|a| a.psrad(xmm0, 40u32).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x7FFFFFFF_80000000_00000001_FFFFFFFFu128;
    assert!(m.run(&lifted.ops));
    // lanes: 0xFFFFFFFF(neg)->all ones; 0x00000001(pos)->0; 0x80000000(neg)->all
    // ones; 0x7FFFFFFF(pos)->0.
    assert_eq!(m.xmm[0], 0x00000000_FFFFFFFF_00000000_FFFFFFFFu128, "arith over-shift sign-fills per lane");
}

#[test]
fn packed_shift_xmm_and_mem_count() {
    // pslld xmm0, xmm1 (count from xmm1 low 64) and psrlq xmm0, [rax].
    let rr = asm(|a| a.pslld(xmm0, xmm1).map(|_| ()));
    let rm = asm(|a| a.psrlq(xmm0, xmmword_ptr(rax)).map(|_| ()));
    let lrr = lift(&rr, 0x1000);
    let lrm = lift(&rm, 0x1000);
    assert!(lrr.fully_supported, "pslld xmm should lift: {:?}", lrr.ops);
    assert!(lrm.fully_supported, "psrlq mem should lift: {:?}", lrm.ops);
    let prr = compile(&lrr).unwrap();
    let prm = compile(&lrm).unwrap();
    let mut rng = Rng(0x58F7_C001);
    for trial in 0..60 {
        // xmm-count form; vary the count including over-shift values.
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = (rng.next() % 40) as u128; // 0..39, exercises >= 32 over-shift
        compare_once_xmm("pslld_xmm", trial, &lrr, &prr, [0u64; 16], [false; 6], xmm, None);

        // mem-count form.
        let mut gpr = [0u64; 16];
        gpr[RAX as usize] = MEM_BASE + 0x80;
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        let count = rng.next() % 80; // exercises >= 64 over-shift
        let mut seed = vec![0u8; 0xA0];
        seed[0x80..0x88].copy_from_slice(&count.to_le_bytes());
        compare_once_xmm("psrlq_mem", trial, &lrm, &prm, gpr, [false; 6], xmm, Some(&seed));
    }
}

// ---------------------------------------------------------------------------
// MOVD / MOVQ : the GPR<->XMM bridge
// ---------------------------------------------------------------------------

#[test]
fn movd_movq_gpr_to_xmm_ground_truth() {
    // movd xmm0, eax — low 32 = eax, upper 96 zeroed.
    let bd = asm(|a| a.movd(xmm0, eax).map(|_| ()));
    let ld = lift(&bd, 0x1000);
    assert!(ld.fully_supported, "movd xmm,eax should lift: {:?}", ld.ops);
    let mut m = Machine::new();
    m.gpr[RAX as usize] = 0xDEAD_BEEF_1234_5678;
    m.xmm[0] = !0u128; // garbage that must be cleared
    assert!(m.run(&ld.ops));
    assert_eq!(m.xmm[0], 0x1234_5678u128, "movd zero-extends to 128");

    // movq xmm0, rax — low 64 = rax, upper 64 zeroed.
    let bq = asm(|a| a.movq(xmm0, rax).map(|_| ()));
    let lq = lift(&bq, 0x1000);
    assert!(lq.fully_supported, "movq xmm,rax should lift: {:?}", lq.ops);
    let mut m = Machine::new();
    m.gpr[RAX as usize] = 0xDEAD_BEEF_1234_5678;
    m.xmm[0] = !0u128;
    assert!(m.run(&lq.ops));
    assert_eq!(m.xmm[0], 0xDEAD_BEEF_1234_5678u128, "movq zero-extends to 128");
}

#[test]
fn movd_movq_xmm_to_gpr_ground_truth() {
    // movd eax, xmm0 — eax = xmm0[31:0]; rax upper 32 zeroed.
    let bd = asm(|a| a.movd(eax, xmm0).map(|_| ()));
    let ld = lift(&bd, 0x1000);
    assert!(ld.fully_supported);
    let mut m = Machine::new();
    m.gpr[RAX as usize] = 0xFFFF_FFFF_FFFF_FFFF;
    m.xmm[0] = 0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128;
    assert!(m.run(&ld.ops));
    assert_eq!(m.gpr[RAX as usize], 0x3333_4444, "movd extracts low 32, zero-extends rax");

    // movq rax, xmm0 — rax = xmm0[63:0].
    let bq = asm(|a| a.movq(rax, xmm0).map(|_| ()));
    let lq = lift(&bq, 0x1000);
    assert!(lq.fully_supported);
    let mut m = Machine::new();
    m.xmm[0] = 0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128;
    assert!(m.run(&lq.ops));
    assert_eq!(m.gpr[RAX as usize], 0x1111_2222_3333_4444, "movq extracts low 64");
}

#[test]
fn movd_movq_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let cases: &[(&str, Build, bool)] = &[
        ("movd_to", |a| a.movd(xmm0, ecx).map(|_| ()), false),
        ("movq_to", |a| a.movq(xmm0, rcx).map(|_| ()), false),
        ("movd_from", |a| a.movd(ecx, xmm0).map(|_| ()), true),
        ("movq_from", |a| a.movq(rcx, xmm0).map(|_| ()), true),
        ("movd_to_mem", |a| a.movd(xmm0, dword_ptr(rax)).map(|_| ()), false),
        ("movq_from_mem", |a| a.movq(qword_ptr(rax), xmm0).map(|_| ()), true),
    ];
    for (name, build, _from) in cases {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x30D0_0000 + name.len() as u64);
        for trial in 0..60 {
            let mut gpr = [0u64; 16];
            gpr[RCX as usize] = rng.next();
            gpr[RAX as usize] = MEM_BASE + 0x80;
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            let mut seed = vec![0u8; 0xA0];
            let m = rng.next();
            seed[0x80..0x88].copy_from_slice(&m.to_le_bytes());
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
        }
    }
}

// ---------------------------------------------------------------------------
// imm8 lane shuffles (PSHUFD / SHUFPS / SHUFPD)
// ---------------------------------------------------------------------------

#[test]
fn pshufd_ground_truth() {
    // pshufd xmm0, xmm1, 0b00_01_10_11 — out lanes 0..3 select src 3,2,1,0.
    let bytes = asm(|a| a.pshufd(xmm0, xmm1, 0b00_01_10_11u32).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pshufd should lift: {:?}", lifted.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0xDDDD_DDDD_CCCC_CCCC_BBBB_BBBB_AAAA_AAAAu128;
    assert!(m.run(&lifted.ops));
    assert_eq!(
        m.xmm[0], 0xAAAA_AAAA_BBBB_BBBB_CCCC_CCCC_DDDD_DDDDu128,
        "pshufd reverses the four dwords"
    );
}

#[test]
fn shuffle_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let ops: &[(&str, Build)] = &[
        ("pshufd", |a, imm| a.pshufd(xmm0, xmm1, imm).map(|_| ())),
        ("shufps", |a, imm| a.shufps(xmm0, xmm1, imm).map(|_| ())),
        ("shufpd", |a, imm| a.shufpd(xmm0, xmm1, imm).map(|_| ())),
    ];
    for (name, build) in ops {
        let is_pd = *name == "shufpd";
        let mut rng = Rng(0x58FF_0000 + name.len() as u64);
        for imm_trial in 0..8u32 {
            let imm = if is_pd { imm_trial & 3 } else { rng.next() as u32 & 0xFF };
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            for trial in 0..20 {
                let mut xmm = [0u128; 16];
                xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
                xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Lane interleave (PUNPCKL/H*, UNPCKL/HPS, UNPCKL/HPD)
// ---------------------------------------------------------------------------

#[test]
fn punpcklbw_ground_truth() {
    // punpcklbw xmm0, xmm1 — interleave the low 8 bytes of each:
    // out = d0,s0,d1,s1,...,d7,s7.
    let bytes = asm(|a| a.punpcklbw(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "punpcklbw should lift: {:?}", lifted.ops);
    let mut m = Machine::new();
    // d bytes (low->high): 00,01,...,0F ; s bytes: 10,11,...,1F
    m.xmm[0] = 0x0F0E0D0C_0B0A0908_07060504_03020100u128;
    m.xmm[1] = 0x1F1E1D1C_1B1A1918_17161514_13121110u128;
    assert!(m.run(&lifted.ops));
    // out bytes: 00,10,01,11,02,12,...,07,17
    assert_eq!(
        m.xmm[0], 0x17_07_16_06_15_05_14_04_13_03_12_02_11_01_10_00u128,
        "punpcklbw interleaves the low bytes"
    );
}

#[test]
fn punpckhqdq_ground_truth() {
    // punpckhqdq xmm0, xmm1 — out = d_high64, s_high64.
    let bytes = asm(|a| a.punpckhqdq(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported);
    let mut m = Machine::new();
    m.xmm[0] = 0xDDDD_DDDD_DDDD_DDDD_1111_1111_1111_1111u128;
    m.xmm[1] = 0xEEEE_EEEE_EEEE_EEEE_2222_2222_2222_2222u128;
    assert!(m.run(&lifted.ops));
    assert_eq!(
        m.xmm[0], 0xEEEE_EEEE_EEEE_EEEE_DDDD_DDDD_DDDD_DDDDu128,
        "punpckhqdq takes the high qword of each"
    );
}

#[test]
fn unpack_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("punpcklbw", |a| a.punpcklbw(xmm0, xmm1).map(|_| ())),
        ("punpcklwd", |a| a.punpcklwd(xmm0, xmm1).map(|_| ())),
        ("punpckldq", |a| a.punpckldq(xmm0, xmm1).map(|_| ())),
        ("punpcklqdq", |a| a.punpcklqdq(xmm0, xmm1).map(|_| ())),
        ("punpckhbw", |a| a.punpckhbw(xmm0, xmm1).map(|_| ())),
        ("punpckhwd", |a| a.punpckhwd(xmm0, xmm1).map(|_| ())),
        ("punpckhdq", |a| a.punpckhdq(xmm0, xmm1).map(|_| ())),
        ("punpckhqdq", |a| a.punpckhqdq(xmm0, xmm1).map(|_| ())),
        ("unpcklps", |a| a.unpcklps(xmm0, xmm1).map(|_| ())),
        ("unpckhps", |a| a.unpckhps(xmm0, xmm1).map(|_| ())),
        ("unpcklpd", |a| a.unpcklpd(xmm0, xmm1).map(|_| ())),
        ("unpckhpd", |a| a.unpckhpd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x0097_0000 + name.len() as u64);
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

// ---------------------------------------------------------------------------
// 64-bit lane moves: MOVQ (zero-extend), MOVLHPS, MOVHLPS
// ---------------------------------------------------------------------------

#[test]
fn movq_xmm_xmm_zero_extends() {
    // movq xmm0, xmm1 — low 64 = xmm1 low, upper 64 cleared.
    let bytes = asm(|a| a.movq(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "movq xmm,xmm should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).expect("compile movq xmm,xmm");
    let mut m = Machine::new();
    m.xmm[0] = !0u128; // garbage to be cleared in the upper half
    m.xmm[1] = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
    assert!(m.run(&lifted.ops));
    assert_eq!(m.xmm[0], 0x5555_6666_7777_8888u128, "movq zero-extends low 64");
    let mut rng = Rng(0x3700_0001u64.wrapping_mul(3));
    for trial in 0..60 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("movq_xx", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn movlhps_movhlps_ground_truth() {
    // movlhps xmm0, xmm1 — dst high 64 = src low 64; dst low unchanged.
    let blh = asm(|a| a.movlhps(xmm0, xmm1).map(|_| ()));
    let llh = lift(&blh, 0x1000);
    assert!(llh.fully_supported, "movlhps should lift: {:?}", llh.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDDDD_DDDD_DDDD_DDDD_1111_1111_1111_1111u128;
    m.xmm[1] = 0xEEEE_EEEE_EEEE_EEEE_2222_2222_2222_2222u128;
    assert!(m.run(&llh.ops));
    assert_eq!(
        m.xmm[0], 0x2222_2222_2222_2222_1111_1111_1111_1111u128,
        "movlhps sets high = src low, keeps dst low"
    );

    // movhlps xmm0, xmm1 — dst low 64 = src high 64; dst high unchanged.
    let bhl = asm(|a| a.movhlps(xmm0, xmm1).map(|_| ()));
    let lhl = lift(&bhl, 0x1000);
    assert!(lhl.fully_supported, "movhlps should lift: {:?}", lhl.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDDDD_DDDD_DDDD_DDDD_1111_1111_1111_1111u128;
    m.xmm[1] = 0xEEEE_EEEE_EEEE_EEEE_2222_2222_2222_2222u128;
    assert!(m.run(&lhl.ops));
    assert_eq!(
        m.xmm[0], 0xDDDD_DDDD_DDDD_DDDD_EEEE_EEEE_EEEE_EEEEu128,
        "movhlps sets low = src high, keeps dst high"
    );

    // VM agreement over random inputs.
    let plh = compile(&llh).unwrap();
    let phl = compile(&lhl).unwrap();
    let mut rng = Rng(0x1_0147_0002);
    for trial in 0..60 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("movlhps", trial, &llh, &plh, [0u64; 16], [false; 6], xmm, None);
        compare_once_xmm("movhlps", trial, &lhl, &phl, [0u64; 16], [false; 6], xmm, None);
    }
}

// ---------------------------------------------------------------------------
// Saturating packed add/sub (PADDS/US, PSUBS/US) — B/W lanes
// ---------------------------------------------------------------------------

#[test]
fn saturating_ground_truth() {
    // paddusb: unsigned byte add with saturation to 0xFF.
    let b = asm(|a| a.paddusb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "paddusb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // byte0: 0xF0 + 0x20 = 0x110 -> sat 0xFF; byte1: 0x10 + 0x20 = 0x30.
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_10F0u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_2020u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x30FF, "paddusb saturates byte0 to 0xFF");

    // paddsb: signed byte add with saturation to [-128,127].
    let b = asm(|a| a.paddsb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    // byte0: 0x7F(127) + 0x01 = 128 -> sat 0x7F; byte1: 0x80(-128)+0xFF(-1)= -129 -> sat 0x80.
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_807Fu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_FF01u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x807F, "paddsb saturates both bytes");

    // psubusb: unsigned byte sub with saturation to 0.
    let b = asm(|a| a.psubusb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    // byte0: 0x10 - 0x20 -> sat 0; byte1: 0x50 - 0x20 = 0x30.
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_5010u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_2020u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x3000, "psubusb saturates byte0 to 0");
}

#[test]
fn saturating_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("paddsb", |a| a.paddsb(xmm0, xmm1).map(|_| ())),
        ("paddsw", |a| a.paddsw(xmm0, xmm1).map(|_| ())),
        ("paddusb", |a| a.paddusb(xmm0, xmm1).map(|_| ())),
        ("paddusw", |a| a.paddusw(xmm0, xmm1).map(|_| ())),
        ("psubsb", |a| a.psubsb(xmm0, xmm1).map(|_| ())),
        ("psubsw", |a| a.psubsw(xmm0, xmm1).map(|_| ())),
        ("psubusb", |a| a.psubusb(xmm0, xmm1).map(|_| ())),
        ("psubusw", |a| a.psubusw(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x5A70_0000 + name.len() as u64);
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            // Bias toward extreme lane values so saturation actually triggers.
            let fill = |rng: &mut Rng| -> u128 {
                let mut v = 0u128;
                for k in 0..16 {
                    let byte = match rng.next() % 4 {
                        0 => 0x00,
                        1 => 0x7F,
                        2 => 0x80,
                        _ => (rng.next() & 0xFF) as u128,
                    };
                    v |= byte << (k * 8);
                }
                v
            };
            xmm[0] = fill(&mut rng);
            xmm[1] = fill(&mut rng);
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

// ---------------------------------------------------------------------------
// Packed integer multiply (PMULLW / PMULLD / PMULHW / PMULHUW)
// ---------------------------------------------------------------------------

#[test]
fn packed_mul_ground_truth() {
    // pmullw: low 16 of each 16-bit product. 0x0003 * 0x0005 = 0x000F (word0);
    // 0x1000 * 0x0010 = 0x10000 -> low16 = 0x0000 (word1).
    let b = asm(|a| a.pmullw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmullw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_1000_0003u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0010_0005u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0000_000F, "pmullw low words");

    // pmulhw: signed high 16. (-1) * (-1) = 1 -> high16 = 0.
    // 0x4000(16384) * 0x0004 = 0x10000 -> high16 = 0x0001.
    let b = asm(|a| a.pmulhw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_4000_FFFFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0004_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0001_0000, "pmulhw signed high words");

    // pmulhuw: unsigned high 16. 0xFFFF * 0xFFFF = 0xFFFE0001 -> high16 = 0xFFFE.
    let b = asm(|a| a.pmulhuw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0xFFFE, "pmulhuw unsigned high word");
}

#[test]
fn packed_mul_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pmullw", |a| a.pmullw(xmm0, xmm1).map(|_| ())),
        ("pmulld", |a| a.pmulld(xmm0, xmm1).map(|_| ())),
        ("pmulhw", |a| a.pmulhw(xmm0, xmm1).map(|_| ())),
        ("pmulhuw", |a| a.pmulhuw(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pminmax_ground_truth() {
    // PMINUB: unsigned byte min, per lane. 0xFF vs 0x01 -> 0x01; 0x80 vs 0x7F -> 0x7F.
    let b = asm(|a| a.pminub(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pminub should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_80FFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_7F01u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x7F01, "pminub bytes");

    // PMAXSW: signed word max. 0x7FFF(32767) vs 0x8000(-32768) -> 0x7FFF;
    // 0xFFFF(-1) vs 0x0001(1) -> 0x0001.
    let b = asm(|a| a.pmaxsw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_FFFF_7FFFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0001_8000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0001_7FFF, "pmaxsw words");

    // PMINSD: signed dword min. 0x8000_0000(INT_MIN) vs 0x7FFF_FFFF -> INT_MIN.
    let b = asm(|a| a.pminsd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_8000_0000u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_7FFF_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x8000_0000, "pminsd dword");

    // PMAXUD: unsigned dword max. 0x8000_0000 vs 0x7FFF_FFFF -> 0x8000_0000.
    let b = asm(|a| a.pmaxud(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_8000_0000u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_7FFF_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x8000_0000, "pmaxud dword");
}

#[test]
fn pminmax_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pminub", |a| a.pminub(xmm0, xmm1).map(|_| ())),
        ("pmaxub", |a| a.pmaxub(xmm0, xmm1).map(|_| ())),
        ("pminsw", |a| a.pminsw(xmm0, xmm1).map(|_| ())),
        ("pmaxsw", |a| a.pmaxsw(xmm0, xmm1).map(|_| ())),
        ("pminsb", |a| a.pminsb(xmm0, xmm1).map(|_| ())),
        ("pmaxsb", |a| a.pmaxsb(xmm0, xmm1).map(|_| ())),
        ("pminuw", |a| a.pminuw(xmm0, xmm1).map(|_| ())),
        ("pmaxuw", |a| a.pmaxuw(xmm0, xmm1).map(|_| ())),
        ("pminsd", |a| a.pminsd(xmm0, xmm1).map(|_| ())),
        ("pmaxsd", |a| a.pmaxsd(xmm0, xmm1).map(|_| ())),
        ("pminud", |a| a.pminud(xmm0, xmm1).map(|_| ())),
        ("pmaxud", |a| a.pmaxud(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64));
        for trial in 0..50 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn dpps_ground_truth() {
    // DPPS imm=0xFF: all 4 products summed, broadcast to all 4 lanes.
    // a=[1,2,3,4], b=[5,6,7,8]: 5+12+21+32 = 70.
    let b = asm(|a| a.dpps(xmm0, xmm1, 0xFFu32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "dpps should lift: {:?}", l.ops);
    let packf = |a: f32, b: f32, c: f32, d: f32| -> u128 {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    let mut m = Machine::new();
    m.xmm[0] = packf(1.0, 2.0, 3.0, 4.0);
    m.xmm[1] = packf(5.0, 6.0, 7.0, 8.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], packf(70.0, 70.0, 70.0, 70.0), "dpps 0xFF all lanes = 70");

    // DPPS imm=0x31: products of lanes 0,1 only (bits4,5); result to lane 0 only (bit0).
    // 1*5 + 2*6 = 17 -> lane0; lanes1-3 = 0.
    let b = asm(|a| a.dpps(xmm0, xmm1, 0x31u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = packf(1.0, 2.0, 3.0, 4.0);
    m.xmm[1] = packf(5.0, 6.0, 7.0, 8.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], packf(17.0, 0.0, 0.0, 0.0), "dpps 0x31 masked");

    // DPPD imm=0x31: products of both lanes (bits4,5); result to lane0 (bit0).
    // 2.0*3.0 + 4.0*5.0 = 26.0 -> lane0.
    let b = asm(|a| a.dppd(xmm0, xmm1, 0x31u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = ((f64::to_bits(4.0) as u128) << 64) | f64::to_bits(2.0) as u128;
    m.xmm[1] = ((f64::to_bits(5.0) as u128) << 64) | f64::to_bits(3.0) as u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] as u64, f64::to_bits(26.0), "dppd lane0 = 26");
    assert_eq!((m.xmm[0] >> 64) as u64, 0, "dppd lane1 masked to 0");
}

#[test]
fn dpps_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("dpps_ff", |a| a.dpps(xmm0, xmm1, 0xFFu32).map(|_| ())),
        ("dpps_71", |a| a.dpps(xmm0, xmm1, 0x71u32).map(|_| ())),
        ("dppd_33", |a| a.dppd(xmm0, xmm1, 0x33u32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 41));
        for trial in 0..50 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn round_ground_truth() {
    // ROUNDPD mode 1 (floor): [2.7, -2.7] -> [2.0, -3.0].
    let b = asm(|a| a.roundpd(xmm0, xmm1, 1u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "roundpd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = ((f64::to_bits(-2.7) as u128) << 64) | f64::to_bits(2.7) as u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] as u64, f64::to_bits(2.0), "floor(2.7)=2");
    assert_eq!((m.xmm[0] >> 64) as u64, f64::to_bits(-3.0), "floor(-2.7)=-3");

    // ROUNDPD mode 2 (ceil): [2.1, -2.1] -> [3.0, -2.0].
    let b = asm(|a| a.roundpd(xmm0, xmm1, 2u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = ((f64::to_bits(-2.1) as u128) << 64) | f64::to_bits(2.1) as u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] as u64, f64::to_bits(3.0), "ceil(2.1)=3");
    assert_eq!((m.xmm[0] >> 64) as u64, f64::to_bits(-2.0), "ceil(-2.1)=-2");

    // ROUNDPS mode 0 (nearest-even): [2.5, 3.5, -2.5, 0.5] -> [2, 4, -2, 0].
    let b = asm(|a| a.roundps(xmm0, xmm1, 0u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    let pack = |a: f32, b: f32, c: f32, d: f32| -> u128 {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    m.xmm[1] = pack(2.5, 3.5, -2.5, 0.5);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], pack(2.0, 4.0, -2.0, 0.0), "roundps nearest-even ties");

    // ROUNDSD mode 3 (trunc): rounds only the low double, keeps dst upper half.
    let b = asm(|a| a.roundsd(xmm0, xmm1, 3u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128; // upper half must survive
    m.xmm[1] = f64::to_bits(-3.9) as u128; // upper double (src) is 0
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] as u64, f64::to_bits(-3.0), "trunc(-3.9)=-3");
    assert_eq!((m.xmm[0] >> 64) as u64, 0xAAAA_BBBB_CCCC_DDDD, "roundsd keeps dst upper");
}

#[test]
fn round_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("roundps0", |a| a.roundps(xmm0, xmm1, 0u32).map(|_| ())),
        ("roundps1", |a| a.roundps(xmm0, xmm1, 1u32).map(|_| ())),
        ("roundps2", |a| a.roundps(xmm0, xmm1, 2u32).map(|_| ())),
        ("roundps3", |a| a.roundps(xmm0, xmm1, 3u32).map(|_| ())),
        ("roundpd0", |a| a.roundpd(xmm0, xmm1, 0u32).map(|_| ())),
        ("roundpd3", |a| a.roundpd(xmm0, xmm1, 3u32).map(|_| ())),
        ("roundss2", |a| a.roundss(xmm0, xmm1, 2u32).map(|_| ())),
        ("roundsd1", |a| a.roundsd(xmm0, xmm1, 1u32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 37));
        for trial in 0..50 {
            let mut xmm = [0u128; 16];
            // Random finite-ish FP bit patterns in dst and src.
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn packusdw_ground_truth() {
    // PACKUSDW: signed dwords -> unsigned words, clamp to [0, 65535].
    // dst dwords (low->high): 0x0001_0000(65536->65535), 0xFFFF_FFFF(-1->0),
    //                         0x0000_1234(0x1234), 0x0001_0001(65537->65535).
    let b = asm(|a| a.packusdw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "packusdw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0001_0001_0000_1234_FFFF_FFFF_0001_0000u128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    // low 4 words from dst: [0xFFFF, 0x0000, 0x1234, 0xFFFF]; high 4 from src(0).
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_1234_0000_FFFF, "packusdw low words");
    assert_eq!(m.xmm[0] >> 64, 0, "packusdw high (src=0)");
}

#[test]
fn packusdw_pipeline_agreement() {
    let bytes = asm(|a| a.packusdw(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "packusdw should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile packusdw: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x7573_6477u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("packusdw", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn blendvar_ground_truth() {
    // PBLENDVB xmm1, xmm2 with implicit mask XMM0: per byte, mask MSB picks src.
    let b = asm(|a| a.pblendvb(xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pblendvb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0xDDDD_DDDD_DDDD_DDDD_DDDD_DDDD_DDDD_DDDDu128; // dst = D bytes
    m.xmm[2] = 0x5555_5555_5555_5555_5555_5555_5555_5555u128; // src = 5 bytes
    // mask XMM0: alternating 0x80 (src) / 0x00 (dst) per byte, byte0 = 0x80.
    m.xmm[0] = 0x0080_0080_0080_0080_0080_0080_0080_0080u128;
    assert!(m.run(&l.ops));
    // even bytes (mask 0x80) -> src 0x55; odd bytes (mask 0x00) -> dst 0xDD.
    assert_eq!(m.xmm[1], 0xDD55_DD55_DD55_DD55_DD55_DD55_DD55_DD55u128, "pblendvb mask");

    // BLENDVPD xmm1, xmm2: per qword, mask MSB (bit 63) picks src.
    let b = asm(|a| a.blendvpd(xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x1111_1111_1111_1111_2222_2222_2222_2222u128;
    m.xmm[2] = 0xAAAA_AAAA_AAAA_AAAA_BBBB_BBBB_BBBB_BBBBu128;
    // qword0 mask MSB clear -> dst; qword1 mask MSB set -> src.
    m.xmm[0] = 0x8000_0000_0000_0000_0000_0000_0000_0000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[1], 0xAAAA_AAAA_AAAA_AAAA_2222_2222_2222_2222u128, "blendvpd qword1=src");
}

#[test]
fn blendvar_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pblendvb", |a| a.pblendvb(xmm1, xmm2).map(|_| ())),
        ("blendvps", |a| a.blendvps(xmm1, xmm2).map(|_| ())),
        ("blendvpd", |a| a.blendvpd(xmm1, xmm2).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 31));
        for trial in 0..50 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128; // mask
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128; // dst
            xmm[2] = ((rng.next() as u128) << 64) | rng.next() as u128; // src
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn blendimm_ground_truth() {
    // PBLENDW imm=0b10100101: words 0,2,5,7 from src; others from dst.
    let b = asm(|a| a.pblendw(xmm0, xmm1, 0b1010_0101u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pblendw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDDDD_DDDD_DDDD_DDDD_DDDD_DDDD_DDDD_DDDDu128; // dst = all D
    m.xmm[1] = 0x5555_5555_5555_5555_5555_5555_5555_5555u128; // src = all 5
    assert!(m.run(&l.ops));
    // bit set (src=5) for word lanes 0,2,5,7; dst(D) for 1,3,4,6.
    // words high->low (7..0): 5 D 5 D D 5 D 5
    assert_eq!(m.xmm[0], 0x5555_DDDD_5555_DDDD_DDDD_5555_DDDD_5555u128, "pblendw mask");

    // BLENDPD imm=0b10: qword1 from src, qword0 from dst.
    let b = asm(|a| a.blendpd(xmm0, xmm1, 0b10u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x1111_1111_1111_1111_2222_2222_2222_2222u128;
    m.xmm[1] = 0xAAAA_AAAA_AAAA_AAAA_BBBB_BBBB_BBBB_BBBBu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xAAAA_AAAA_AAAA_AAAA_2222_2222_2222_2222u128, "blendpd qword1=src");
}

#[test]
fn blendimm_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pblendw", |a| a.pblendw(xmm0, xmm1, 0b1101_0010u32).map(|_| ())),
        ("blendps", |a| a.blendps(xmm0, xmm1, 0b1010u32).map(|_| ())),
        ("blendpd", |a| a.blendpd(xmm0, xmm1, 0b01u32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 29));
        for trial in 0..50 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pmulhrsw_ground_truth() {
    // PMULHRSW: ((a*b >> 14) + 1) >> 1 per signed word.
    let b = asm(|a| a.pmulhrsw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmulhrsw should lift: {:?}", l.ops);
    // word0: 0x4000(16384) * 0x4000(16384) = 0x1000_0000; >>14 = 0x4000; +1=0x4001; >>1=0x2000.
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_4000u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_4000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x2000, "pmulhrsw 0.5*0.5=0.25 in Q15");

    // Edge: 0x8000 * 0x8000 (-1 * -1 in Q15) -> 0x8000 (the documented wrap).
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_8000u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_8000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x8000, "pmulhrsw 0x8000*0x8000 edge");
}

#[test]
fn pmulhrsw_pipeline_agreement() {
    let bytes = asm(|a| a.pmulhrsw(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pmulhrsw should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile pmulhrsw: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x6872_7377u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("pmulhrsw", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn vpshufd_ground_truth() {
    // VPSHUFD xmm0, xmm1, 0b00_01_10_11: reverse the 4 dwords of src1 into dst.
    let b = asm(|a| a.vpshufd(xmm0, xmm1, 0b00_01_10_11u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpshufd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x0000_0004_0000_0003_0000_0002_0000_0001u128; // dwords (low->high) 1,2,3,4
    assert!(m.run(&l.ops));
    // imm=0b00_01_10_11: result dword i <- src dword (imm>>2i)&3.
    // i0<-3 (=4), i1<-2 (=3), i2<-1 (=2), i3<-0 (=1) -> low->high [4,3,2,1].
    assert_eq!(m.xmm[0], 0x0000_0001_0000_0002_0000_0003_0000_0004u128, "vpshufd reversed");
    assert_eq!(m.xmm[1], 0x0000_0004_0000_0003_0000_0002_0000_0001u128, "vpshufd src intact");
}

#[test]
fn vpshufd_pipeline_agreement() {
    for imm in [0u32, 0b00_01_10_11, 0b11_11_00_00, 0b10_11_00_01, 0xE4, 0xFF] {
        let bytes = asm(move |a| a.vpshufd(xmm0, xmm1, imm).map(|_| ()));
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "vpshufd {imm} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile vpshufd {imm}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64 ^ (0x76_7073_75u64.wrapping_add(imm as u64)));
        for trial in 0..30 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm("vpshufd", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_pshufb_ground_truth() {
    // VPSHUFB xmm0, xmm1 (data), xmm2 (control): result to xmm0, src1/src2 intact.
    let b = asm(|a| a.vpshufb(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpshufb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x1F1E_1D1C_1B1A_1918_1716_1514_1312_1110u128; // data: byte j = 0x10+j
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_8580_0F00u128; // ctrl: 0x00,0x0F,0x80,0x85
    assert!(m.run(&l.ops));
    // bytes: data[0]=0x10, data[15]=0x1F, 0x80->0, 0x85->0.
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0000_1F10, "vpshufb low 4 bytes");
    // src1/src2 untouched (non-destructive).
    assert_eq!(m.xmm[1], 0x1F1E_1D1C_1B1A_1918_1716_1514_1312_1110u128, "vpshufb src1 intact");
}

#[test]
fn vex_pshufb_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpshufb_distinct", |a| a.vpshufb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpshufb_d_eq_ctrl", |a| a.vpshufb(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpshufb_d_eq_data", |a| a.vpshufb(xmm0, xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 73));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_psat_ground_truth() {
    // VPADDSB xmm0, xmm1, xmm2 (distinct): signed byte saturating add.
    // 0x7F(127) + 0x01 = 128 saturates to +127 = 0x7F.
    let b = asm(|a| a.vpaddsb(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpaddsb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_007Fu128; // byte0 = 127
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0000_0001u128; // byte0 = 1
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFF, 0x7F, "vpaddsb saturates to +127");

    // VPSUBUSW xmm0, xmm1, xmm0 (dst==src2): unsigned word saturating sub.
    // 0x0001 - 0x0005 underflows -> saturates to 0.
    let b = asm(|a| a.vpsubusw(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_0001u128; // src1 word0 = 1
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_0005u128; // src2 word0 = 5
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x0000, "vpsubusw saturates to 0");
}

#[test]
fn vex_psat_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpaddsb", |a| a.vpaddsb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpaddsw_d_s2", |a| a.vpaddsw(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpaddusb", |a| a.vpaddusb(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpaddusw", |a| a.vpaddusw(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpsubsb_d_s1", |a| a.vpsubsb(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpsubsw", |a| a.vpsubsw(xmm8, xmm9, xmm10).map(|_| ())),
        ("vpsubusb", |a| a.vpsubusb(xmm11, xmm12, xmm13).map(|_| ())),
        ("vpsubusw", |a| a.vpsubusw(xmm0, xmm1, xmm2).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 79));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_pminmax_ground_truth() {
    // VPMINUB xmm0, xmm1, xmm2 (distinct): unsigned byte min per lane.
    let b = asm(|a| a.vpminub(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpminub should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_80FFu128; // bytes 0xFF,0x80
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0000_7F01u128; // bytes 0x01,0x7F
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x7F01, "vpminub min(FF,01)=01 min(80,7F)=7F");

    // VPMAXSD xmm0, xmm1, xmm0 (dst==src2): signed dword max; INT_MIN vs +1.
    let b = asm(|a| a.vpmaxsd(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_8000_0000u128; // src1 dword0 = INT_MIN
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_0001u128; // src2 dword0 = 1
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0000_0001, "vpmaxsd signed max(INT_MIN,1)=1");
}

#[test]
fn vex_pminmax_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpminub", |a| a.vpminub(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpmaxub_d_s2", |a| a.vpmaxub(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpminsw", |a| a.vpminsw(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpmaxsw", |a| a.vpmaxsw(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpminsb", |a| a.vpminsb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpmaxuw", |a| a.vpmaxuw(xmm8, xmm9, xmm10).map(|_| ())),
        ("vpminsd_d_s1", |a| a.vpminsd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpmaxud", |a| a.vpmaxud(xmm11, xmm12, xmm13).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_pavg_ground_truth() {
    // VPAVGB xmm0, xmm1, xmm2 (distinct): unsigned rounding average (a+b+1)>>1 per byte.
    let b = asm(|a| a.vpavgb(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpavgb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_10FFu128; // byte0=0xFF, byte1=0x10
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0000_2001u128; // byte0=0x01, byte1=0x20
    assert!(m.run(&l.ops));
    // (0xFF+0x01+1)>>1=0x80 ; (0x10+0x20+1)>>1=0x18
    assert_eq!(m.xmm[0] & 0xFFFF, 0x1880, "vpavgb rounding average bytes");

    // VPAVGW xmm0, xmm1, xmm0 (dst==src2): word rounding average; saturate-free carry.
    let b = asm(|a| a.vpavgw(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128; // src1 word0 = 0xFFFF
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128; // src2 word0 = 0xFFFF
    assert!(m.run(&l.ops));
    // (0xFFFF+0xFFFF+1)>>1 = 0xFFFF
    assert_eq!(m.xmm[0] & 0xFFFF, 0xFFFF, "vpavgw rounding average word, dst==src2");
}

#[test]
fn vex_pavg_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpavgb", |a| a.vpavgb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpavgb_d_s1", |a| a.vpavgb(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpavgw", |a| a.vpavgw(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpavgw_d_s2", |a| a.vpavgw(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpavgb_same", |a| a.vpavgb(xmm8, xmm8, xmm8).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0A76u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn nontemporal_move_aliases() {
    // LDDQU / MOVNTDQA are 128-bit loads; MOVNTDQ/PS/PD are 128-bit stores — all
    // architecturally identical to the ordinary aligned/unaligned moves. VLDDQU
    // and the VMOVNT* VEX forms share the semantics. Each verified through the
    // same memory differential harness as movaps_load_store.
    type B = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let loads: &[(&str, B)] = &[
        ("lddqu", |a| a.lddqu(xmm0, xmmword_ptr(rax)).map(|_| ())),
        ("movntdqa", |a| a.movntdqa(xmm0, xmmword_ptr(rax)).map(|_| ())),
        ("vlddqu", |a| a.vlddqu(xmm0, xmmword_ptr(rax)).map(|_| ())),
        ("vmovntdqa", |a| a.vmovntdqa(xmm0, xmmword_ptr(rax)).map(|_| ())),
    ];
    let stores: &[(&str, B)] = &[
        ("movntdq", |a| a.movntdq(xmmword_ptr(rax), xmm0).map(|_| ())),
        ("movntps", |a| a.movntps(xmmword_ptr(rax), xmm0).map(|_| ())),
        ("movntpd", |a| a.movntpd(xmmword_ptr(rax), xmm0).map(|_| ())),
        ("vmovntdq", |a| a.vmovntdq(xmmword_ptr(rax), xmm0).map(|_| ())),
        ("vmovntps", |a| a.vmovntps(xmmword_ptr(rax), xmm0).map(|_| ())),
        ("vmovntpd", |a| a.vmovntpd(xmmword_ptr(rax), xmm0).map(|_| ())),
    ];
    for (name, build) in loads.iter().chain(stores.iter()) {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x55E0_0A17u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut gpr = [0u64; 16];
            gpr[RAX as usize] = MEM_BASE + 0x100;
            let xmm = rand_xmm(&mut rng);
            let mut seed = vec![0u8; 0x120];
            for i in 0..16 {
                seed[0x100 + i] = (rng.next() & 0xFF) as u8;
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, Some(&seed));
        }
    }
}

#[test]
fn mulx_ground_truth() {
    // MULX eax, ecx, ebx: hi=eax, lo=ecx, src=ebx, implicit multiplicand edx.
    // edx=0xFFFFFFFF * ebx=0xFFFFFFFF = 0xFFFFFFFE00000001 → lo=1, hi=0xFFFFFFFE.
    let b = asm(|a| a.mulx(eax, ecx, ebx).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "mulx should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[2] = 0xFFFF_FFFF; // edx (implicit)
    m.gpr[3] = 0xFFFF_FFFF; // ebx (src)
    m.cf = true; // must be preserved (MULX sets no flags)
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 0x0000_0001, "mulx lo (ecx)");
    assert_eq!(m.gpr[0], 0xFFFF_FFFE, "mulx hi (eax)");
    assert!(m.cf, "mulx leaves flags untouched");

    // 64-bit: MULX rax, rcx, rbx. rdx=0xFFFF.. * rbx=2 = 0x1_FFFFFFFFFFFFFFFE.
    let b = asm(|a| a.mulx(rax, rcx, rbx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[2] = 0xFFFF_FFFF_FFFF_FFFF; // rdx
    m.gpr[3] = 2; // rbx
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 0xFFFF_FFFF_FFFF_FFFE, "mulx64 lo (rcx)");
    assert_eq!(m.gpr[0], 0x1, "mulx64 hi (rax)");

    // dst_hi == dst_lo: the high half wins.
    let b = asm(|a| a.mulx(eax, eax, ebx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[2] = 0xFFFF_FFFF;
    m.gpr[3] = 0xFFFF_FFFF;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFFF_FFFE, "mulx same dst → high half");
}

#[test]
fn mulx_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("mulx_r32", |a| a.mulx(eax, ecx, ebx).map(|_| ())),
        ("mulx_r32_ext", |a| a.mulx(r8d, r9d, r10d).map(|_| ())),
        ("mulx_r64", |a| a.mulx(rax, rcx, rbx).map(|_| ())),
        ("mulx_r64_ext", |a| a.mulx(r8, r9, r11).map(|_| ())),
        ("mulx_same_dst", |a| a.mulx(eax, eax, ebx).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_3017u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [true, true, true, true, true, true], [0u128; 16], None);
        }
    }
}

#[test]
fn rorx_ground_truth() {
    // RORX eax, ebx, 4: ror32(0x12345678, 4) = 0x81234567. No flags.
    let b = asm(|a| a.rorx(eax, ebx, 4u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "rorx should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = 0x1234_5678;
    m.zf = true; // must be preserved
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x8123_4567, "rorx r32 by 4");
    assert!(m.zf, "rorx leaves flags untouched");

    // RORX rax, rbx, 8: ror64(0x1122334455667788, 8) = 0x8811223344556677.
    let b = asm(|a| a.rorx(rax, rbx, 8u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0x1122_3344_5566_7788;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x8811_2233_4455_6677, "rorx r64 by 8");

    // imm masked: RORX eax, ebx, 36 → 36 & 31 = 4 (same as above).
    let b = asm(|a| a.rorx(eax, ebx, 36u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0x1234_5678;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x8123_4567, "rorx imm masked to 4");
}

#[test]
fn rorx_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("rorx_r32", |a, i| a.rorx(eax, ebx, i).map(|_| ())),
        ("rorx_r32_ext", |a, i| a.rorx(r8d, r9d, i).map(|_| ())),
        ("rorx_r64", |a, i| a.rorx(rax, rbx, i).map(|_| ())),
        ("rorx_r64_ext", |a, i| a.rorx(r10, r11, i).map(|_| ())),
    ];
    for (name, build) in variants {
        for imm in [0u32, 1, 7, 31, 32, 33, 63, 255] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_50A7u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..10 {
                let mut gpr = [0u64; 16];
                for g in gpr.iter_mut() {
                    *g = (rng.next() << 32) | rng.next();
                }
                compare_once_xmm(name, trial, &lifted, &prog, gpr, [true, false, true, false, true, false], [0u128; 16], None);
            }
        }
    }
}

#[test]
fn shiftx_ground_truth() {
    // SHLX/SHRX/SARX: flag-free shifts; count masked to width-1; flags untouched.
    // SHLX eax, ebx, ecx: 0x12345678 << 4 = 0x23456780.
    let b = asm(|a| a.shlx(eax, ebx, ecx).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "shlx should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = 0x1234_5678; // ebx (src)
    m.gpr[1] = 4; // ecx (count)
    m.sf = true; // a leftover flag that must be preserved (SHLX sets no flags)
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x2345_6780, "shlx <<4");
    assert!(m.sf, "shlx leaves flags untouched");

    // SARX rax, rbx, rcx: arithmetic right shift of a negative value.
    let b = asm(|a| a.sarx(rax, rbx, rcx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF_FFFF_FF00; // rbx = -256
    m.gpr[1] = 4;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFFF_FFFF_FFFF_FFF0, "sarx -256 >> 4 = -16 (sign-filled)");

    // SHRX with a count >= width-masked: ecx=36 → 36 & 31 = 4 for r32.
    let b = asm(|a| a.shrx(eax, ebx, ecx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0x8000_0000;
    m.gpr[1] = 36; // masked to 4
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x0800_0000, "shrx count masked to 4");
}

#[test]
fn shiftx_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("shlx_r32", |a| a.shlx(eax, ebx, ecx).map(|_| ())),
        ("shrx_r32", |a| a.shrx(edx, esi, edi).map(|_| ())),
        ("sarx_r32", |a| a.sarx(r8d, r9d, r10d).map(|_| ())),
        ("shlx_r64", |a| a.shlx(rax, rbx, rcx).map(|_| ())),
        ("shrx_r64", |a| a.shrx(rdx, rsi, rdi).map(|_| ())),
        ("sarx_r64", |a| a.sarx(r8, r9, r10).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_58D7u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            // Pre-set all flags to a known pattern; SHLX/SHRX/SARX must preserve them.
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [true, true, true, true, true, true], [0u128; 16], None);
        }
    }
}

#[test]
fn bextr_ground_truth() {
    // BEXTR eax, ebx, ecx: start=ctl[7:0], len=ctl[15:8].
    // ebx=0x12345678, ctl: start=4, len=8 → (0x12345678>>4)&0xFF = 0x67.
    let b = asm(|a| a.bextr(eax, ebx, ecx).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "bextr should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = 0x1234_5678; // ebx (src)
    m.gpr[1] = (8 << 8) | 4; // ecx: len=8, start=4
    m.cf = true;
    m.of = true;
    m.sf = true; // all must be cleared
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x67, "bextr [4..12) of 0x12345678");
    assert!(!m.zf && !m.cf && !m.of && !m.sf, "bextr: ZF=0, CF/OF/SF cleared");

    // start past operand size → 0, ZF set.
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF;
    m.gpr[1] = (8 << 8) | 40; // start=40 >= 32
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "bextr start>=opsize → 0");
    assert!(m.zf && !m.cf && !m.of, "bextr zero result: ZF set, CF/OF cleared");

    // len = 0 → 0, ZF set.
    let mut m = Machine::new();
    m.gpr[3] = 0xDEAD_BEEF;
    m.gpr[1] = 4; // len=0, start=4
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "bextr len=0 → 0");
    assert!(m.zf, "bextr len=0 sets ZF");

    // r64: len >= operand size keeps all remaining bits from `start`.
    let b = asm(|a| a.bextr(rax, rbx, rcx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0xDEAD_BEEF_CAFE_F00D;
    m.gpr[1] = (200 << 8) | 16; // start=16, len=200 (>=64)
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x0000_DEAD_BEEF_CAFE, "bextr r64 >>16, len saturated");
    assert!(!m.zf, "bextr nonzero result clears ZF");

    // r64: len caps the window below the operand size.
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF_FFFF_FFFF;
    m.gpr[1] = (12 << 8) | 8; // start=8, len=12 → 12 ones
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFF, "bextr 12-bit window of all-ones");
}

#[test]
fn bextr_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // (name, build, control-reg gpr index, operand bits) — the index lets us
    // craft in-range start/len so the extraction window itself is exercised,
    // not only the start>=opsize path that random 64-bit controls mostly hit.
    let variants: &[(&str, Build, usize, u64)] = &[
        ("bextr_r32", |a| a.bextr(eax, ebx, ecx).map(|_| ()), 1, 32),
        ("bextr_r64", |a| a.bextr(rdx, rsi, rdi).map(|_| ()), 7, 64),
    ];
    for (name, build, ctl_idx, width_bits) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_B3E7u64.wrapping_add(name.len() as u64 * 59));
        for trial in 0..48 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            if trial % 2 == 0 {
                let start = rng.next() % *width_bits;
                let len = rng.next() % (*width_bits + 1);
                gpr[*ctl_idx] = (len << 8) | start;
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [true, true, true, true, true, true], [0u128; 16], None);
        }
    }
}

#[test]
fn bzhi_ground_truth() {
    // BZHI eax, ebx, ecx: zero bits [N..) of src; N = ecx[7:0].
    let b = asm(|a| a.bzhi(eax, ebx, ecx).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "bzhi should lift: {:?}", l.ops);

    // N=8 < 32: keep low 8 bits; CF cleared.
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF;
    m.gpr[1] = 8;
    m.cf = true; // must be cleared (N < opsize)
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFF, "bzhi keep low 8");
    assert!(!m.cf && !m.zf && !m.sf, "bzhi N<opsize: CF=0, nonzero, bit31 clear");

    // N >= opsize: src unchanged, CF set, SF from bit 31.
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF;
    m.gpr[1] = 40;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFFF_FFFF, "bzhi N>=opsize unchanged");
    assert!(m.cf && m.sf && !m.zf, "bzhi N>=opsize: CF=1, SF from bit31");

    // N == opsize boundary (32): CF set (N > opsize-1), src unchanged.
    let mut m = Machine::new();
    m.gpr[3] = 0x1234_5678;
    m.gpr[1] = 32;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x1234_5678, "bzhi N==opsize unchanged");
    assert!(m.cf, "bzhi N==opsize sets CF");

    // N=0 → 0, ZF set, CF clear.
    let mut m = Machine::new();
    m.gpr[3] = 0xDEAD_BEEF;
    m.gpr[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "bzhi N=0 → 0");
    assert!(m.zf && !m.cf, "bzhi N=0: ZF set, CF clear");

    // r64: keep low 12, then the full-width boundary.
    let b = asm(|a| a.bzhi(rax, rbx, rcx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF_FFFF_FFFF;
    m.gpr[1] = 12;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFF, "bzhi r64 keep low 12");
    assert!(!m.cf, "bzhi r64 N<64: CF clear");

    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF_FFFF_FFFF;
    m.gpr[1] = 64;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xFFFF_FFFF_FFFF_FFFF, "bzhi r64 N==64 unchanged");
    assert!(m.cf && m.sf, "bzhi r64 N==64: CF set, SF from bit63");
}

#[test]
fn bzhi_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // (name, build, index-reg gpr index, operand bits) — craft N in [0, width]
    // on half the trials so the in-range and boundary paths are exercised, not
    // only the N >= opsize path that random 64-bit indices mostly land on.
    let variants: &[(&str, Build, usize, u64)] = &[
        ("bzhi_r32", |a| a.bzhi(eax, ebx, ecx).map(|_| ()), 1, 32),
        ("bzhi_r64", |a| a.bzhi(rdx, rsi, rdi).map(|_| ()), 7, 64),
    ];
    for (name, build, idx_reg, width_bits) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_B21Du64.wrapping_add(name.len() as u64 * 67));
        for trial in 0..48 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            if trial % 2 == 0 {
                gpr[*idx_reg] = rng.next() % (*width_bits + 1);
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [true, true, true, true, true, true], [0u128; 16], None);
        }
    }
}

#[test]
fn bls_ground_truth() {
    // src = 0x58 = 0b1011000 (lowest set bit at position 3).
    // BLSI → 0x08 (CF=src!=0=1), BLSR → 0x50 (CF=src==0=0), BLSMSK → 0x0F (CF=0).
    let run1 = |build: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let b = asm(build);
        let l = lift(&b, 0x1000);
        assert!(l.fully_supported, "bls should lift: {:?}", l.ops);
        let mut m = Machine::new();
        m.gpr[3] = 0x58; // ebx
        assert!(m.run(&l.ops));
        (m.gpr[0], m.cf)
    };
    assert_eq!(run1(|a| a.blsi(eax, ebx).map(|_| ())), (0x08, true), "blsi");
    assert_eq!(run1(|a| a.blsr(eax, ebx).map(|_| ())), (0x50, false), "blsr");
    assert_eq!(run1(|a| a.blsmsk(eax, ebx).map(|_| ())), (0x0F, false), "blsmsk");

    // src = 0 edges: BLSI → 0 (CF=0, ZF=1); BLSR → 0 (CF=1); BLSMSK → all-ones (CF=1).
    let b = asm(|a| a.blsmsk(rax, rbx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0; // rbx = 0
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], u64::MAX, "blsmsk(0) = all ones");
    assert!(m.cf && !m.zf, "blsmsk(0): CF set, ZF clear");
}

#[test]
fn bls_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("blsi_r32", |a| a.blsi(eax, ebx).map(|_| ())),
        ("blsr_r32", |a| a.blsr(ecx, edx).map(|_| ())),
        ("blsmsk_r32", |a| a.blsmsk(esi, edi).map(|_| ())),
        ("blsi_r64", |a| a.blsi(rax, rbx).map(|_| ())),
        ("blsr_r64", |a| a.blsr(r8, r9).map(|_| ())),
        ("blsmsk_r64", |a| a.blsmsk(r10, r11).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_B15Du64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                // Mix in some sparse/zero values to exercise the edge cases too.
                *g = if rng.next().is_multiple_of(5) { 0 } else { (rng.next() << 32) | rng.next() };
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], [0u128; 16], None);
        }
    }
}

#[test]
fn andn_ground_truth() {
    // ANDN eax, ebx, ecx: eax = (~ebx) & ecx.
    let b = asm(|a| a.andn(eax, ebx, ecx).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "andn should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[3] = 0x0F0F_0F0F; // ebx
    m.gpr[1] = 0xFFFF_FFFF; // ecx
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0xF0F0_F0F0, "andn = ~ebx & ecx");
    assert!(m.sf, "andn SF set (MSB=1)");
    assert!(!m.zf && !m.cf && !m.of, "andn ZF/CF/OF clear");

    // Result zero → ZF set.
    let b = asm(|a| a.andn(eax, ebx, ecx).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[3] = 0xFFFF_FFFF; // ~ebx = 0
    m.gpr[1] = 0x1234_5678;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "andn zero result");
    assert!(m.zf && !m.sf, "andn ZF set, SF clear");
}

#[test]
fn andn_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("andn_r32", |a| a.andn(eax, ebx, ecx).map(|_| ())),
        ("andn_r64", |a| a.andn(rax, rbx, rcx).map(|_| ())),
        ("andn_r64_ext", |a| a.andn(r8, r9, r10).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_A4D7u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], [0u128; 16], None);
        }
    }
}

#[test]
fn bswap_ground_truth() {
    // BSWAP r32: reverse the 4 low bytes.
    let b = asm(|a| a.bswap(eax).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "bswap r32 should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 0xDEAD_BEEF_1122_3344; // only low 32 matter; upper must be cleared
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x0000_0000_4433_2211, "bswap eax reverses 4 bytes, clears upper");

    // BSWAP r64: reverse all 8 bytes.
    let b = asm(|a| a.bswap(rax).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0x0011_2233_4455_6677;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x7766_5544_3322_1100, "bswap rax reverses 8 bytes");
}

#[test]
fn bswap_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("bswap_eax", |a| a.bswap(eax).map(|_| ())),
        ("bswap_r11d", |a| a.bswap(r11d).map(|_| ())),
        ("bswap_rax", |a| a.bswap(rax).map(|_| ())),
        ("bswap_rbx", |a| a.bswap(rbx).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_B5A7u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], [0u128; 16], None);
        }
    }
}

#[test]
fn crc32_ground_truth() {
    // Anchor the exact reflected Castagnoli polynomial: crc32 eax, bl with
    // eax=0 and bl=0x80 produces exactly the poly 0x82F63B78 (a single XOR at
    // the final round), pinning correctness against an external constant rather
    // than self-consistency.
    let b = asm(|a| a.crc32(eax, bl).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "crc32 r32,r8 should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 0; // eax = input CRC 0
    m.gpr[3] = 0x80; // bl = 0x80
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x82F6_3B78, "crc32(0, 0x80) = reflected Castagnoli poly");

    // Zero byte into a zero CRC stays zero.
    let b = asm(|a| a.crc32(eax, bl).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0;
    m.gpr[3] = 0x00;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0, "crc32(0, 0x00) = 0");

    // crc32 r64 zero-extends the 32-bit CRC into the full 64-bit register.
    let b = asm(|a| a.crc32(rax, bl).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 0xFFFF_FFFF_0000_0000; // input CRC (low 32) = 0; upper 32 must be cleared
    m.gpr[3] = 0x80;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x0000_0000_82F6_3B78, "crc32 r64 zero-extends; low32 from CRC");
}

#[test]
fn crc32_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("crc32_r32_r8", |a| a.crc32(eax, bl).map(|_| ())),
        ("crc32_r32_r16", |a| a.crc32(eax, bx).map(|_| ())),
        ("crc32_r32_r32", |a| a.crc32(eax, ebx).map(|_| ())),
        ("crc32_r64_r8", |a| a.crc32(rax, bl).map(|_| ())),
        ("crc32_r64_r64", |a| a.crc32(rax, rbx).map(|_| ())),
        ("crc32_r32_r32_other", |a| a.crc32(ecx, edx).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_C32Cu64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() << 32) | rng.next();
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], [0u128; 16], None);
        }
    }
}

#[test]
fn mpsadbw_ground_truth() {
    // MPSADBW xmm0, xmm1, 0: a_off=0, b_off=0. dst bytes 10,20,..,110; src block 10,20,30,40.
    // result word i = sum_{k<4} |dst[i+k] - src[k]| = [0,40,80,120,160,200,240,280].
    let b = asm(|a| a.mpsadbw(xmm0, xmm1, 0u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "mpsadbw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_006E_645A_5046_3C32_281E_140Au128; // bytes 0x0A,0x14,..,0x6E
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_281E_140Au128; // ref block 10,20,30,40
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0118_00F0_00C8_00A0_0078_0050_0028_0000u128,
        "mpsadbw imm=0: [0,40,80,120,160,200,240,280]"
    );

    // VMPSADBW xmm0, xmm1, xmm0, 0 (dst==src2): ref block from src2(=old dst), slid over src1.
    let b = asm(|a| a.vmpsadbw(xmm0, xmm1, xmm0, 0u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vmpsadbw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_006E_645A_5046_3C32_281E_140Au128; // src1 = the slid vector
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_281E_140Au128; // src2(=dst) ref block
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0118_00F0_00C8_00A0_0078_0050_0028_0000u128,
        "vmpsadbw dst==src2: same result as the SSE form"
    );
}

#[test]
fn mpsadbw_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("mpsadbw", |a, i| a.mpsadbw(xmm0, xmm1, i).map(|_| ())),
        ("mpsadbw_d_eq_s", |a, i| a.mpsadbw(xmm0, xmm0, i).map(|_| ())),
        ("vmpsadbw", |a, i| a.vmpsadbw(xmm2, xmm3, xmm4, i).map(|_| ())),
        ("vmpsadbw_d_s1", |a, i| a.vmpsadbw(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vmpsadbw_d_s2", |a, i| a.vmpsadbw(xmm5, xmm6, xmm5, i).map(|_| ())),
    ];
    for (name, build) in variants {
        for imm in [0u32, 1, 2, 3, 4, 5, 6, 7] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_5AD7u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..10 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn phminposuw_ground_truth() {
    // PHMINPOSUW xmm0, xmm1: min unsigned word in word0, its (lowest) index in word1.
    let b = asm(|a| a.phminposuw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "phminposuw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    // words w0..w7 = [0x40,0x30,0x50,0x10,0x80,0x10,0x70,0x90]; min 0x10 first at index 3.
    m.xmm[1] = 0x0090_0070_0010_0080_0010_0050_0030_0040u128;
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0000_0000_0000_0003_0010u128,
        "phminposuw: value 0x10, index 3 (lowest on tie)"
    );

    // VPHMINPOSUW xmm0, xmm1 (VEX): word0 is the min, at index 0.
    let b = asm(|a| a.vphminposuw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vphminposuw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_0001u128; // w0 = 1 is the min
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0000_0000_0000_0000_0001u128,
        "vphminposuw: value 1, index 0"
    );
}

#[test]
fn phminposuw_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("phminposuw", |a| a.phminposuw(xmm0, xmm1).map(|_| ())),
        ("vphminposuw", |a| a.vphminposuw(xmm2, xmm3).map(|_| ())),
        ("phminposuw_d_eq_s", |a| a.phminposuw(xmm0, xmm0).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_B111u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..48 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                // Narrow the word range so ties occur and the index tiebreak is exercised.
                let mut v = 0u128;
                for w in 0..8u32 {
                    v |= ((rng.next() % 8) as u128) << (w * 16);
                }
                *lane = v;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn clmul_ground_truth() {
    // PCLMULQDQ xmm0, xmm1, 0x00: clmul(dst.q0, src.q0). clmul(3,3) = 0b11 ^ 0b110 = 5.
    let b = asm(|a| a.pclmulqdq(xmm0, xmm1, 0x00u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pclmulqdq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xAAAA_AAAA_AAAA_AAAA_0000_0000_0000_0003u128; // q0 = 3 (q1 ignored by imm)
    m.xmm[1] = 0xBBBB_BBBB_BBBB_BBBB_0000_0000_0000_0003u128; // q0 = 3
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x00000000000000000000000000000005u128, "pclmulqdq 0x00: clmul(3,3)=5");

    // PCLMULQDQ xmm0, xmm1, 0x11: clmul(dst.q1, src.q1). clmul(0xF,0xF) = 0x55.
    let b = asm(|a| a.pclmulqdq(xmm0, xmm1, 0x11u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_000F_1234_5678_9ABC_DEF0u128; // q1 = 0xF (q0 ignored)
    m.xmm[1] = 0x0000_0000_0000_000F_FEDC_BA98_7654_3210u128; // q1 = 0xF
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x00000000000000000000000000000055u128, "pclmulqdq 0x11: clmul(0xF,0xF)=0x55");

    // VPCLMULQDQ xmm0, xmm1, xmm0, 0x10 (dst==src2): clmul(src1.q0, src2.q1).
    let b = asm(|a| a.vpclmulqdq(xmm0, xmm1, xmm0, 0x10u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpclmulqdq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0x9999_9999_9999_9999_0000_0000_0000_0003u128; // src1.q0 = 3
    m.xmm[0] = 0x0000_0000_0000_0003_7777_7777_7777_7777u128; // src2(=dst).q1 = 3
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x00000000000000000000000000000005u128, "vpclmulqdq 0x10 dst==src2");
}

#[test]
fn clmul_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pclmulqdq", |a, i| a.pclmulqdq(xmm0, xmm1, i).map(|_| ())),
        ("pclmulqdq_d_eq_s", |a, i| a.pclmulqdq(xmm0, xmm0, i).map(|_| ())),
        ("vpclmulqdq", |a, i| a.vpclmulqdq(xmm2, xmm3, xmm4, i).map(|_| ())),
        ("vpclmulqdq_d_s1", |a, i| a.vpclmulqdq(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vpclmulqdq_d_s2", |a, i| a.vpclmulqdq(xmm5, xmm6, xmm5, i).map(|_| ())),
    ];
    // Only imm bits 0 and 4 are honored; include reserved bits set to confirm masking.
    for (name, build) in variants {
        for imm in [0x00u32, 0x01, 0x10, 0x11, 0xFF, 0x1E] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm:#x} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_C1AEu64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..12 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn packed_cvt_width_ground_truth() {
    let pd = |a: f64, b: f64| (f64::to_bits(a) as u128) | ((f64::to_bits(b) as u128) << 64);

    // CVTPS2PD xmm0, xmm1: low 2 f32 → 2 f64.
    let b = asm(|a| a.cvtps2pd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "cvtps2pd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0xDEAD_BEEF_DEAD_BEEF_0000_0000_0000_0000u128
        | (f32::to_bits(1.5) as u128)
        | ((f32::to_bits(-2.25) as u128) << 32); // low f32 lanes 1.5, -2.25; upper ignored
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], pd(1.5, -2.25), "cvtps2pd widen");

    // CVTPD2DQ xmm0, xmm1: 2 f64 → 2 i32 (round ties-even), upper 64 zeroed.
    let b = asm(|a| a.cvtpd2dq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = pd(2.5, 3.5); // ties-even → 2, 4
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0000_0000_0004_0000_0002u128, "cvtpd2dq");

    // VCVTDQ2PD xmm0, xmm1: low 2 i32 → 2 f64.
    let b = asm(|a| a.vcvtdq2pd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vcvtdq2pd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_FFFF_FFF9_0000_0005u128; // low dwords 5, -7
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], pd(5.0, -7.0), "vcvtdq2pd");

    // CVTPD2PS xmm0, xmm1: 2 f64 → 2 f32 in low 64, upper 64 zeroed.
    let b = asm(|a| a.cvtpd2ps(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = pd(3.5, -4.0);
    assert!(m.run(&l.ops));
    let expect = (f32::to_bits(3.5) as u128) | ((f32::to_bits(-4.0) as u128) << 32);
    assert_eq!(m.xmm[0], expect, "cvtpd2ps narrow, upper zeroed");
}

#[test]
fn packed_cvt_width_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // (name, build, src_is_f64_pair, src_is_f32_low2, src_is_i32_low2)
    let variants: &[(&str, Build, u8)] = &[
        ("cvtps2pd", |a| a.cvtps2pd(xmm0, xmm1).map(|_| ()), 1),
        ("cvtpd2ps", |a| a.cvtpd2ps(xmm2, xmm3).map(|_| ()), 0),
        ("cvtdq2pd", |a| a.cvtdq2pd(xmm4, xmm5).map(|_| ()), 2),
        ("cvtpd2dq", |a| a.cvtpd2dq(xmm6, xmm7).map(|_| ()), 0),
        ("cvttpd2dq", |a| a.cvttpd2dq(xmm8, xmm9).map(|_| ()), 0),
        ("vcvtps2pd", |a| a.vcvtps2pd(xmm0, xmm1).map(|_| ()), 1),
        ("vcvtpd2ps", |a| a.vcvtpd2ps(xmm2, xmm3).map(|_| ()), 0),
        ("vcvtdq2pd", |a| a.vcvtdq2pd(xmm4, xmm5).map(|_| ()), 2),
        ("vcvtpd2dq", |a| a.vcvtpd2dq(xmm6, xmm7).map(|_| ()), 0),
        ("vcvttpd2dq", |a| a.vcvttpd2dq(xmm8, xmm9).map(|_| ()), 0),
        ("cvtps2pd_d_eq_s", |a| a.cvtps2pd(xmm0, xmm0).map(|_| ()), 1),
    ];
    for (name, build, srckind) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_CD74u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = match srckind {
                    // two finite f64 lanes
                    0 => {
                        let a = (rng.next() % 2_000_000) as f64 / 1000.0 - 1000.0;
                        let b = (rng.next() % 2_000_000) as f64 / 1000.0 - 1000.0;
                        (f64::to_bits(a) as u128) | ((f64::to_bits(b) as u128) << 64)
                    }
                    // two finite f32 lanes in low 64, rest random
                    1 => {
                        let a = f32::to_bits((rng.next() % 200_000) as f32 / 100.0 - 1000.0);
                        let b = f32::to_bits((rng.next() % 200_000) as f32 / 100.0 - 1000.0);
                        (a as u128) | ((b as u128) << 32) | ((rng.next() as u128) << 64)
                    }
                    // two i32 lanes in low 64, rest random
                    _ => {
                        (rng.next() as u32 as u128)
                            | (((rng.next() as u32) as u128) << 32)
                            | ((rng.next() as u128) << 64)
                    }
                };
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn packed_cvt_ground_truth() {
    let f4 = |a: f32, b: f32, c: f32, d: f32| {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    // CVTDQ2PS xmm0, xmm1: 4 i32 lanes → 4 f32.
    let b = asm(|a| a.cvtdq2ps(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "cvtdq2ps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0007_0000_0064_FFFF_FFFE_0000_0001u128; // dwords 1, -2, 100, 7
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], f4(1.0, -2.0, 100.0, 7.0), "cvtdq2ps");

    // CVTTPS2DQ xmm0, xmm1: 4 f32 → 4 i32 truncate.
    let b = asm(|a| a.cvttps2dq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = f4(1.9, -1.9, 2.5, -3.5);
    assert!(m.run(&l.ops));
    // trunc: 1, -1, 2, -3
    assert_eq!(m.xmm[0], 0xFFFF_FFFD_0000_0002_FFFF_FFFF_0000_0001u128, "cvttps2dq");

    // VCVTPS2DQ xmm0, xmm1 (VEX, round-ties-even): [0.5,1.5,2.5,-0.5] → [0,2,2,0].
    let b = asm(|a| a.vcvtps2dq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vcvtps2dq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = f4(0.5, 1.5, 2.5, -0.5);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0002_0000_0002_0000_0000u128, "vcvtps2dq ties-even");
}

#[test]
fn packed_cvt_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build, bool)] = &[
        ("cvtdq2ps", |a| a.cvtdq2ps(xmm0, xmm1).map(|_| ()), false),
        ("cvtps2dq", |a| a.cvtps2dq(xmm2, xmm3).map(|_| ()), true),
        ("cvttps2dq", |a| a.cvttps2dq(xmm4, xmm5).map(|_| ()), true),
        ("vcvtdq2ps", |a| a.vcvtdq2ps(xmm0, xmm1).map(|_| ()), false),
        ("vcvtps2dq", |a| a.vcvtps2dq(xmm6, xmm7).map(|_| ()), true),
        ("vcvttps2dq", |a| a.vcvttps2dq(xmm8, xmm9).map(|_| ()), true),
        ("cvtdq2ps_d_eq_s", |a| a.cvtdq2ps(xmm0, xmm0).map(|_| ()), false),
    ];
    for (name, build, float_src) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_C274u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                if *float_src {
                    // Four finite f32 lanes so f32→i32 exercises real rounding.
                    let mk = |x: u64| f32::to_bits(((x % 20_000) as f32) / 100.0 - 100.0);
                    let (a, b, c, d) = (rng.next(), rng.next(), rng.next(), rng.next());
                    *lane = (mk(a) as u128)
                        | ((mk(b) as u128) << 32)
                        | ((mk(c) as u128) << 64)
                        | ((mk(d) as u128) << 96);
                } else {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_cvt_ground_truth() {
    // VCVTSS2SD xmm0, xmm1, xmm2: low f64 = (f64)(src2 low f32); upper 64 from src1.
    let b = asm(|a| a.vcvtss2sd(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vcvtss2sd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0xDEAD_BEEF_CAFE_BABE_0000_0000_0000_0000u128; // src1 upper marker
    m.xmm[2] = f32::to_bits(2.5) as u128; // src2 low f32 = 2.5
    assert!(m.run(&l.ops));
    let expect = (0xDEAD_BEEF_CAFE_BABEu128 << 64) | (f64::to_bits(2.5) as u128);
    assert_eq!(m.xmm[0], expect, "vcvtss2sd: low=2.5 f64, upper 64 from src1");

    // VCVTSD2SS xmm0, xmm1, xmm0 (dst==src2): low f32 = (f32)(src2 low f64), upper from src1.
    let b = asm(|a| a.vcvtsd2ss(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x1111_1111_2222_2222_3333_3333_4444_4444u128; // src1 upper 96 markers
    m.xmm[0] = f64::to_bits(-6.25) as u128; // src2(=dst) low f64 = -6.25
    assert!(m.run(&l.ops));
    let expect = (0x1111_1111_2222_2222_3333_3333u128 << 32) | (f32::to_bits(-6.25) as u128);
    assert_eq!(m.xmm[0], expect, "vcvtsd2ss dst==src2: low=-6.25 f32, upper 96 from src1");
}

#[test]
fn vex_cvt_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // float -> int (GPR dst), pure-frontend:
    let f2i: &[(&str, Build)] = &[
        ("vcvtss2si", |a| a.vcvtss2si(eax, xmm1).map(|_| ())),
        ("vcvtsd2si", |a| a.vcvtsd2si(ecx, xmm2).map(|_| ())),
        ("vcvttss2si", |a| a.vcvttss2si(rdx, xmm3).map(|_| ())),
        ("vcvttsd2si", |a| a.vcvttsd2si(r8, xmm4).map(|_| ())),
    ];
    for (name, build) in f2i {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_C271u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..24 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                // Finite seed: low 32 bits an f32, low 64 bits an f64, upper random.
                let v = (rng.next() as f64 / 1e7) - 300.0;
                let f32bits = f32::to_bits(v as f32) as u128;
                let f64bits = f64::to_bits(v) as u128;
                // Low dword drives the f32 path; the full low qword drives the f64 path.
                *lane = (f64bits & !0xFFFF_FFFFu128) | f32bits | ((rng.next() as u128) << 64);
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }

    // 3-operand VEX converts (write XMM):
    let three: &[(&str, Build)] = &[
        ("vcvtss2sd", |a| a.vcvtss2sd(xmm0, xmm1, xmm2).map(|_| ())),
        ("vcvtsd2ss_d_s1", |a| a.vcvtsd2ss(xmm0, xmm0, xmm1).map(|_| ())),
        ("vcvtss2sd_d_s2", |a| a.vcvtss2sd(xmm3, xmm4, xmm3).map(|_| ())),
        ("vcvtsi2sd", |a| a.vcvtsi2sd(xmm5, xmm6, ecx).map(|_| ())),
        ("vcvtsi2ss", |a| a.vcvtsi2ss(xmm7, xmm8, rdx).map(|_| ())),
    ];
    for (name, build) in three {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_C3F2u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..24 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                let v = (rng.next() as f64 / 1e7) - 300.0;
                *lane = (f64::to_bits(v) as u128) | ((rng.next() as u128) << 64);
            }
            let mut gpr = [0u64; 16];
            for g in gpr.iter_mut() {
                *g = (rng.next() % 2_000_000).wrapping_sub(1_000_000);
            }
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, None);
        }
    }
}

#[test]
fn dup_moves_ground_truth() {
    let src = 0xDDDD_3333_CCCC_2222_BBBB_1111_AAAA_0000u128; // dwords d0..d3

    // MOVDDUP xmm0, xmm1: duplicate qword0 → [q0, q0].
    let b = asm(|a| a.movddup(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "movddup should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = src;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xBBBB_1111_AAAA_0000_BBBB_1111_AAAA_0000u128, "movddup");

    // MOVSLDUP xmm0, xmm1: duplicate even dwords → [d0,d0,d2,d2].
    let b = asm(|a| a.movsldup(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = src;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xCCCC_2222_CCCC_2222_AAAA_0000_AAAA_0000u128, "movsldup");

    // VMOVSHDUP xmm0, xmm1 (VEX): duplicate odd dwords → [d1,d1,d3,d3].
    let b = asm(|a| a.vmovshdup(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vmovshdup should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = src;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xDDDD_3333_DDDD_3333_BBBB_1111_BBBB_1111u128, "vmovshdup");
}

#[test]
fn dup_moves_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("movddup", |a| a.movddup(xmm0, xmm1).map(|_| ())),
        ("movsldup", |a| a.movsldup(xmm2, xmm3).map(|_| ())),
        ("movshdup", |a| a.movshdup(xmm4, xmm5).map(|_| ())),
        ("vmovddup", |a| a.vmovddup(xmm0, xmm1).map(|_| ())),
        ("vmovsldup", |a| a.vmovsldup(xmm6, xmm7).map(|_| ())),
        ("vmovshdup", |a| a.vmovshdup(xmm8, xmm9).map(|_| ())),
        ("movddup_d_eq_s", |a| a.movddup(xmm0, xmm0).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_D0D0u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn fp_haddsub_ground_truth() {
    let mk4 = |a: f32, b: f32, c: f32, d: f32| {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    let mk2 = |a: f64, b: f64| (f64::to_bits(a) as u128) | ((f64::to_bits(b) as u128) << 64);

    // HADDPS xmm0, xmm1 (SSE): low from dst pairs, high from src pairs.
    let b = asm(|a| a.haddps(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "haddps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = mk4(1.0, 2.0, 3.0, 4.0);
    m.xmm[1] = mk4(10.0, 20.0, 30.0, 40.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], mk4(3.0, 7.0, 30.0, 70.0), "haddps");

    // HSUBPD xmm0, xmm1 (SSE): [dst.d0-dst.d1, src.d0-src.d1].
    let b = asm(|a| a.hsubpd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = mk2(5.0, 2.0);
    m.xmm[1] = mk2(100.0, 30.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], mk2(3.0, 70.0), "hsubpd");

    // VHADDPS xmm0, xmm1, xmm2 (VEX, distinct): low from src1, high from src2.
    let b = asm(|a| a.vhaddps(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vhaddps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128;
    m.xmm[1] = mk4(1.0, 2.0, 3.0, 4.0);
    m.xmm[2] = mk4(10.0, 20.0, 30.0, 40.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], mk4(3.0, 7.0, 30.0, 70.0), "vhaddps");

    // VHSUBPD xmm0, xmm1, xmm0 (VEX, dst==src2): [src1.d0-src1.d1, src2.d0-src2.d1].
    let b = asm(|a| a.vhsubpd(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = mk2(5.0, 2.0); // src1
    m.xmm[0] = mk2(100.0, 30.0); // src2(=dst)
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], mk2(3.0, 70.0), "vhsubpd dst==src2");
}

#[test]
fn fp_haddsub_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("haddps", |a| a.haddps(xmm0, xmm1).map(|_| ())),
        ("haddpd", |a| a.haddpd(xmm2, xmm3).map(|_| ())),
        ("hsubps", |a| a.hsubps(xmm4, xmm5).map(|_| ())),
        ("hsubpd", |a| a.hsubpd(xmm6, xmm7).map(|_| ())),
        ("vhaddps", |a| a.vhaddps(xmm0, xmm1, xmm2).map(|_| ())),
        ("vhaddpd_d_s1", |a| a.vhaddpd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vhsubps", |a| a.vhsubps(xmm3, xmm4, xmm5).map(|_| ())),
        ("vhsubpd_d_s2", |a| a.vhsubpd(xmm6, xmm7, xmm6).map(|_| ())),
        ("vhaddps_same", |a| a.vhaddps(xmm8, xmm8, xmm8).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_4ADFu64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                let a = (rng.next() as f64 / 1e9) - 2.0;
                let bb = (rng.next() as f64 / 1e9) - 2.0;
                *lane = (f64::to_bits(a) as u128) | ((f64::to_bits(bb) as u128) << 64);
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_blendvar_ground_truth() {
    // VPBLENDVB xmm0, xmm1, xmm2, xmm3: per byte, mask high bit → src2 else src1.
    let b = asm(|a| a.vpblendvb(xmm0, xmm1, xmm2, xmm3).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpblendvb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x1111_1111_1111_1111_1111_1111_1111_1111u128; // src1 bytes 0x11
    m.xmm[2] = 0x2222_2222_2222_2222_2222_2222_2222_2222u128; // src2 bytes 0x22
    m.xmm[3] = 0x0000_0000_0000_0000_0000_0000_7FFF_0080u128; // mask bytes 0x80,0,0xFF,0x7F
    assert!(m.run(&l.ops));
    // byte0(0x80→src2=22), byte1(0→src1=11), byte2(0xFF→22), byte3(0x7F→11), rest src1=11
    assert_eq!(
        m.xmm[0], 0x1111_1111_1111_1111_1111_1111_1122_1122u128,
        "vpblendvb per-byte mask"
    );

    // VBLENDVPD xmm0, xmm1, xmm2, xmm3: per qword, mask bit63 → src2 else src1.
    let b = asm(|a| a.vblendvpd(xmm0, xmm1, xmm2, xmm3).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x1111_1111_1111_1111_AAAA_AAAA_AAAA_AAAAu128; // src1 qw0=AA.., qw1=11..
    m.xmm[2] = 0x2222_2222_2222_2222_BBBB_BBBB_BBBB_BBBBu128; // src2 qw0=BB.., qw1=22..
    m.xmm[3] = 0x0000_0000_0000_0000_8000_0000_0000_0000u128; // mask qw0 set, qw1 clear
    assert!(m.run(&l.ops));
    // qw0 → src2 (BB..), qw1 → src1 (11..)
    assert_eq!(
        m.xmm[0], 0x1111_1111_1111_1111_BBBB_BBBB_BBBB_BBBBu128,
        "vblendvpd per-qword mask"
    );
}

#[test]
fn vex_blendvar_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpblendvb", |a| a.vpblendvb(xmm0, xmm1, xmm2, xmm3).map(|_| ())),
        ("vblendvps", |a| a.vblendvps(xmm4, xmm5, xmm6, xmm7).map(|_| ())),
        ("vblendvpd", |a| a.vblendvpd(xmm8, xmm9, xmm10, xmm11).map(|_| ())),
        ("vpblendvb_d_s1", |a| a.vpblendvb(xmm0, xmm0, xmm1, xmm2).map(|_| ())),
        ("vpblendvb_d_s2", |a| a.vpblendvb(xmm0, xmm1, xmm0, xmm2).map(|_| ())),
        ("vblendvps_d_mask", |a| a.vblendvps(xmm3, xmm4, xmm5, xmm3).map(|_| ())),
        ("vpblendvb_same", |a| a.vpblendvb(xmm6, xmm6, xmm6, xmm6).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_B1A4u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_dp_ground_truth() {
    let mk4 = |a: f32, b: f32, c: f32, d: f32| {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    // VDPPS xmm0, xmm1, xmm2, 0xF1: all 4 products summed, broadcast to lane 0 only.
    let b = asm(|a| a.vdpps(xmm0, xmm1, xmm2, 0xF1u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vdpps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = mk4(1.0, 2.0, 3.0, 4.0);
    m.xmm[2] = mk4(1.0, 1.0, 1.0, 1.0);
    assert!(m.run(&l.ops));
    // sum = 1+2+3+4 = 10, only lane0
    assert_eq!(m.xmm[0], mk4(10.0, 0.0, 0.0, 0.0), "vdpps 0xF1");

    // VDPPD xmm0, xmm1, xmm0, 0x31 (dst==src2): both products summed to qword0.
    let b = asm(|a| a.vdppd(xmm0, xmm1, xmm0, 0x31u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = (f64::to_bits(2.0) as u128) | ((f64::to_bits(3.0) as u128) << 64); // src1
    m.xmm[0] = (f64::to_bits(5.0) as u128) | ((f64::to_bits(7.0) as u128) << 64); // src2(=dst)
    assert!(m.run(&l.ops));
    // 2*5 + 3*7 = 31 in qword0, 0 in qword1
    assert_eq!(m.xmm[0], f64::to_bits(31.0) as u128, "vdppd 0x31 dst==src2");
}

#[test]
fn vex_dp_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vdpps", |a, i| a.vdpps(xmm0, xmm1, xmm2, i).map(|_| ())),
        ("vdpps_d_s1", |a, i| a.vdpps(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vdppd_d_s2", |a, i| a.vdppd(xmm3, xmm4, xmm3, i).map(|_| ())),
        ("vdppd", |a, i| a.vdppd(xmm5, xmm6, xmm7, i).map(|_| ())),
    ];
    for (name, build) in variants {
        let is_pd = name.contains("vdppd");
        let imms: &[u32] = if is_pd {
            &[0x00, 0x11, 0x31, 0x33, 0x13]
        } else {
            &[0x00, 0xF1, 0xFF, 0x71, 0x3C, 0xAA]
        };
        for &imm in imms {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm:#x} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_D977u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..14 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    let a = (rng.next() as f64 / 1e9) - 2.0;
                    let bb = (rng.next() as f64 / 1e9) - 2.0;
                    *lane = (f64::to_bits(a) as u128) | ((f64::to_bits(bb) as u128) << 64);
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn vex_round_ground_truth() {
    let mk4 = |a: f32, b: f32, c: f32, d: f32| {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    // VROUNDPS xmm0, xmm1, 1 (floor): pure-frontend packed round, all 4 lanes.
    let b = asm(|a| a.vroundps(xmm0, xmm1, 1u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vroundps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = mk4(1.5, -1.5, 2.9, -2.1);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], mk4(1.0, -2.0, 2.0, -3.0), "vroundps floor");

    // VROUNDSS xmm0, xmm1, xmm2, 2 (ceil): low = ceil(src2.low); upper 96 from src1.
    let b = asm(|a| a.vroundss(xmm0, xmm1, xmm2, 2u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x1111_1111_2222_2222_3333_3333_0000_0000u128; // src1 upper markers
    m.xmm[2] = f32::to_bits(2.1) as u128; // src2 low = 2.1
    assert!(m.run(&l.ops));
    let expect = (0x1111_1111_2222_2222_3333_3333u128 << 32) | (f32::to_bits(3.0) as u128);
    assert_eq!(m.xmm[0], expect, "vroundss ceil: low=3.0, upper 96 from src1");
}

#[test]
fn vex_round_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vroundps", |a, i| a.vroundps(xmm0, xmm1, i).map(|_| ())),
        ("vroundpd", |a, i| a.vroundpd(xmm2, xmm3, i).map(|_| ())),
        ("vroundss", |a, i| a.vroundss(xmm0, xmm1, xmm2, i).map(|_| ())),
        ("vroundss_d_s1", |a, i| a.vroundss(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vroundsd", |a, i| a.vroundsd(xmm3, xmm4, xmm5, i).map(|_| ())),
        ("vroundsd_d_s2", |a, i| a.vroundsd(xmm6, xmm7, xmm6, i).map(|_| ())),
    ];
    for (name, build) in variants {
        for imm in [0u32, 1, 2, 3] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_5024u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..16 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    // Seed with real finite doubles/floats so rounding exercises normals.
                    let a = (rng.next() as f64 / 1e9) - 2.0;
                    let bb = (rng.next() as f64 / 1e9) - 2.0;
                    *lane = (f64::to_bits(a) as u128) | ((f64::to_bits(bb) as u128) << 64);
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn vex_blendimm_ground_truth() {
    // VPBLENDW xmm0, xmm1, xmm2, 0xAA: odd words from src2, even words from src1.
    let b = asm(|a| a.vpblendw(xmm0, xmm1, xmm2, 0xAAu32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpblendw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x1111_1111_1111_1111_1111_1111_1111_1111u128; // src1 words all 0x1111
    m.xmm[2] = 0x2222_2222_2222_2222_2222_2222_2222_2222u128; // src2 words all 0x2222
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x2222_1111_2222_1111_2222_1111_2222_1111u128,
        "vpblendw 0xAA: even words src1, odd words src2"
    );

    // VBLENDPD xmm0, xmm1, xmm0, 2 (dst==src2): qword0 from src1, qword1 from src2.
    let b = asm(|a| a.vblendpd(xmm0, xmm1, xmm0, 2u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0xAAAA_AAAA_AAAA_AAAA_1111_1111_1111_1111u128; // src1 qw0=0x11.., qw1=0xAA..
    m.xmm[0] = 0xBBBB_BBBB_BBBB_BBBB_2222_2222_2222_2222u128; // src2(=dst)
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0xBBBB_BBBB_BBBB_BBBB_1111_1111_1111_1111u128,
        "vblendpd imm=2 dst==src2: qw0 from src1, qw1 from old-dst"
    );
}

#[test]
fn vex_blendimm_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpblendw", |a, i| a.vpblendw(xmm0, xmm1, xmm2, i).map(|_| ())),
        ("vpblendw_d_s1", |a, i| a.vpblendw(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vblendps", |a, i| a.vblendps(xmm3, xmm4, xmm5, i).map(|_| ())),
        ("vblendpd_d_s2", |a, i| a.vblendpd(xmm6, xmm7, xmm6, i & 3).map(|_| ())),
        ("vblendps_same", |a, i| a.vblendps(xmm8, xmm8, xmm8, i & 0xF).map(|_| ())),
    ];
    for (name, build) in variants {
        for imm in [0x00u32, 0x01, 0x55, 0xAA, 0x0F, 0xF0, 0xFF, 0x3C] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm:#x} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_B1E4u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..12 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn vex_abs_movx_ground_truth() {
    // VPABSB xmm0, xmm1: absolute value per signed byte (|-128| stays 0x80).
    let b = asm(|a| a.vpabsb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpabsb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_017F_FF80u128; // bytes 0x80,0xFF,0x7F,0x01
    assert!(m.run(&l.ops));
    // |−128|=0x80, |−1|=1, |127|=0x7F, |1|=1
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x017F_0180, "vpabsb");

    // VPMOVSXBW xmm0, xmm1: sign-extend low 8 bytes to 8 words.
    let b = asm(|a| a.vpmovsxbw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0080_7FFFu128; // bytes b0=0xFF,b1=0x7F,b2=0x80
    assert!(m.run(&l.ops));
    // words: 0xFF→0xFFFF, 0x7F→0x007F, 0x80→0xFF80, rest 0
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0000_0000_FF80_007F_FFFFu128,
        "vpmovsxbw sign-extend"
    );

    // VPMOVZXWD xmm0, xmm1: zero-extend low 4 words to 4 dwords.
    let b = asm(|a| a.vpmovzxwd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_4444_3333_2222_FFFFu128; // words FFFF,2222,3333,4444
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0000_4444_0000_3333_0000_2222_0000_FFFFu128,
        "vpmovzxwd zero-extend (0xFFFF → 0x0000FFFF)"
    );
}

#[test]
fn vex_abs_movx_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpabsb", |a| a.vpabsb(xmm0, xmm1).map(|_| ())),
        ("vpabsw", |a| a.vpabsw(xmm2, xmm3).map(|_| ())),
        ("vpabsd", |a| a.vpabsd(xmm4, xmm5).map(|_| ())),
        ("vpmovsxbw", |a| a.vpmovsxbw(xmm0, xmm1).map(|_| ())),
        ("vpmovsxbd", |a| a.vpmovsxbd(xmm2, xmm3).map(|_| ())),
        ("vpmovsxbq", |a| a.vpmovsxbq(xmm4, xmm5).map(|_| ())),
        ("vpmovsxwd", |a| a.vpmovsxwd(xmm6, xmm7).map(|_| ())),
        ("vpmovsxwq", |a| a.vpmovsxwq(xmm8, xmm9).map(|_| ())),
        ("vpmovsxdq", |a| a.vpmovsxdq(xmm10, xmm11).map(|_| ())),
        ("vpmovzxbw", |a| a.vpmovzxbw(xmm0, xmm1).map(|_| ())),
        ("vpmovzxbd", |a| a.vpmovzxbd(xmm2, xmm3).map(|_| ())),
        ("vpmovzxbq", |a| a.vpmovzxbq(xmm4, xmm5).map(|_| ())),
        ("vpmovzxwd", |a| a.vpmovzxwd(xmm6, xmm7).map(|_| ())),
        ("vpmovzxwq", |a| a.vpmovzxwq(xmm8, xmm9).map(|_| ())),
        ("vpmovzxdq", |a| a.vpmovzxdq(xmm10, xmm11).map(|_| ())),
        ("vpabsd_d_eq_s", |a| a.vpabsd(xmm0, xmm0).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_AB54u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..32 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_hadd_ground_truth() {
    // VPHADDW xmm0, xmm1, xmm2: low 4 words = horizontal sums of src1, high 4 = of src2.
    let b = asm(|a| a.vphaddw(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vphaddw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0008_0007_0006_0005_0004_0003_0002_0001u128; // words 1..8
    m.xmm[2] = 0x0050_0046_003C_0032_0028_001E_0014_000Au128; // words 10,20,..,80
    assert!(m.run(&l.ops));
    // src1 sums [3,7,11,15]; src2 sums [30,70,110,150]
    assert_eq!(
        m.xmm[0], 0x0096_006E_0046_001E_000F_000B_0007_0003u128,
        "vphaddw: low from src1 sums, high from src2 sums"
    );

    // VPHSUBD xmm0, xmm1, xmm0 (dst==src2): horizontal dword subtract.
    let b = asm(|a| a.vphsubd(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0028_0000_0064_0000_0003_0000_000Au128; // src1 dwords 10,3,100,40
    m.xmm[0] = 0x0000_0009_0000_0001_0000_0008_0000_0005u128; // src2(=dst) dwords 5,8,1,9
    assert!(m.run(&l.ops));
    // src1: [10-3=7, 100-40=60]; src2: [5-8=-3, 1-9=-8]
    assert_eq!(
        m.xmm[0], 0xFFFF_FFF8_FFFF_FFFD_0000_003C_0000_0007u128,
        "vphsubd dst==src2"
    );
}

#[test]
fn vex_hadd_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vphaddw", |a| a.vphaddw(xmm0, xmm1, xmm2).map(|_| ())),
        ("vphaddd_d_s1", |a| a.vphaddd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vphsubw", |a| a.vphsubw(xmm3, xmm4, xmm5).map(|_| ())),
        ("vphsubd_d_s2", |a| a.vphsubd(xmm6, xmm7, xmm6).map(|_| ())),
        ("vphaddsw", |a| a.vphaddsw(xmm8, xmm9, xmm10).map(|_| ())),
        ("vphsubsw", |a| a.vphsubsw(xmm11, xmm12, xmm13).map(|_| ())),
        ("vphaddw_same", |a| a.vphaddw(xmm0, xmm0, xmm0).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_4ADDu64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_sign_madd_mulhrsw_ground_truth() {
    // VPSIGND xmm0, xmm1, xmm2: per dword, src2<0 negates src1, src2==0 zeros, src2>0 keeps.
    let b = asm(|a| a.vpsignd(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpsignd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0064_0000_0064_0000_0064u128; // src1 dwords 100,100,100,0
    m.xmm[2] = 0x0000_0000_0000_0005_0000_0000_FFFF_FFFFu128; // src2 dwords -1,0,5,0
    assert!(m.run(&l.ops));
    // [-100=0xFFFFFF9C, 0, 100, 0]
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0064_0000_0000_FFFF_FF9Cu128,
        "vpsignd negate/zero/keep"
    );

    // VPMADDUBSW xmm0, xmm1, xmm2 (non-commutative: src1 unsigned, src2 signed).
    // word0 = sat_i16(200*(-1) + 2*3) = sat(-194) = 0xFF3E.
    let b = asm(|a| a.vpmaddubsw(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_02C8u128; // src1 bytes b0=200,b1=2
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0000_03FFu128; // src2 bytes s0=-1,s1=3
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0] & 0xFFFF, 0xFF3E,
        "vpmaddubsw word0 = sat(200*-1 + 2*3) = -194"
    );
}

#[test]
fn vex_sign_madd_mulhrsw_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpsignb", |a| a.vpsignb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpsignw_d_s1", |a| a.vpsignw(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpsignd", |a| a.vpsignd(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpmaddubsw", |a| a.vpmaddubsw(xmm6, xmm7, xmm8).map(|_| ())),
        ("vpmaddubsw_d_s2", |a| a.vpmaddubsw(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpmulhrsw", |a| a.vpmulhrsw(xmm9, xmm10, xmm11).map(|_| ())),
        ("vpmulhrsw_same", |a| a.vpmulhrsw(xmm2, xmm2, xmm2).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_515Du64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_madd_mul_sad_ground_truth() {
    // VPMADDWD xmm0, xmm1, xmm2: dword0 = a.w0*b.w0 + a.w1*b.w1 (signed).
    let b = asm(|a| a.vpmaddwd(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpmaddwd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0003_0002u128; // words w0=2,w1=3
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0007_0005u128; // words w0=5,w1=7
    assert!(m.run(&l.ops));
    // 2*5 + 3*7 = 31 = 0x1F
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0000_0000_0000_0000_001Fu128, "vpmaddwd dword0");

    // VPMULUDQ xmm0, xmm1, xmm0 (dst==src2): qword0 = d0*d0, qword1 = d2*d2 (unsigned).
    let b = asm(|a| a.vpmuludq(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0002_0000_0000_FFFF_FFFFu128; // src1 d0=0xFFFFFFFF, d2=2
    m.xmm[0] = 0x0000_0000_0000_0002_0000_0000_FFFF_FFFFu128; // src2(=dst) same
    assert!(m.run(&l.ops));
    // 0xFFFFFFFF^2 = 0xFFFFFFFE00000001 ; 2*2 = 4
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0004_FFFF_FFFE_0000_0001u128,
        "vpmuludq dst==src2"
    );

    // VPSADBW xmm0, xmm1, xmm2: low qword = sum|a-b| over bytes 0..7.
    let b = asm(|a| a.vpsadbw(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0A0A_0A0A_0A0A_0A0Au128; // low 8 bytes = 10
    m.xmm[2] = 0x0000_0000_0000_0000_0303_0303_0303_0303u128; // low 8 bytes = 3
    assert!(m.run(&l.ops));
    // |10-3|=7, x8 = 56 = 0x38 in low qword; high qword 0.
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0000_0000_0000_0000_0038u128, "vpsadbw low qword");
}

#[test]
fn vex_madd_mul_sad_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpmaddwd", |a| a.vpmaddwd(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpmaddwd_d_s1", |a| a.vpmaddwd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpmuludq", |a| a.vpmuludq(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpmuludq_d_s2", |a| a.vpmuludq(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpmuldq", |a| a.vpmuldq(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpmuldq_d_s2", |a| a.vpmuldq(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpsadbw", |a| a.vpsadbw(xmm8, xmm9, xmm10).map(|_| ())),
        ("vpsadbw_same", |a| a.vpsadbw(xmm0, xmm0, xmm0).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_3D54u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_palignr_ground_truth() {
    // VPALIGNR xmm0, xmm1, xmm2, 4: concat(src1:src2), src1 high / src2 low, >> 4 bytes.
    let b = asm(|a| a.vpalignr(xmm0, xmm1, xmm2, 4u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpalignr should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x1F1E_1D1C_1B1A_1918_1716_1514_1312_1110u128; // src1 (high): bytes 0x10..0x1F
    m.xmm[2] = 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100u128; // src2 (low):  bytes 0x00..0x0F
    assert!(m.run(&l.ops));
    // result bytes = src2[4..15] then src1[0..3] = 04..0F,10,11,12,13
    assert_eq!(
        m.xmm[0], 0x1312_1110_0F0E_0D0C_0B0A_0908_0706_0504u128,
        "vpalignr shift=4"
    );

    // VPALIGNR xmm0, xmm1, xmm0, 8 (dst==src2): low64 = src2 high64, high64 = src1 low64.
    let b = asm(|a| a.vpalignr(xmm0, xmm1, xmm0, 8u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0xAAAA_AAAA_AAAA_AAAA_1111_1111_1111_1111u128; // src1: low64=0x11.., high64=0xAA..
    m.xmm[0] = 0xBBBB_BBBB_BBBB_BBBB_2222_2222_2222_2222u128; // src2(=dst): high64=0xBB..
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x1111_1111_1111_1111_BBBB_BBBB_BBBB_BBBBu128,
        "vpalignr shift=8 dst==src2: low from src2.hi, high from src1.lo"
    );
}

#[test]
fn vex_palignr_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpalignr", |a, i| a.vpalignr(xmm0, xmm1, xmm2, i).map(|_| ())),
        ("vpalignr_d_s1", |a, i| a.vpalignr(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vpalignr_d_s2", |a, i| a.vpalignr(xmm3, xmm4, xmm3, i).map(|_| ())),
        ("vpalignr_same", |a, i| a.vpalignr(xmm5, xmm5, xmm5, i).map(|_| ())),
    ];
    for (name, build) in variants {
        for imm in [0u32, 1, 7, 8, 15, 16, 17, 31, 32, 255] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_A116u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..10 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn vex_pshift_ground_truth() {
    // VPSLLD xmm0, xmm1, 4 (imm, distinct): logical shift-left dwords of src1 by 4.
    let b = asm(|a| a.vpslld(xmm0, xmm1, 4u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpslld imm should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x0000_000F_FFFF_FFFF_1000_0000_0000_0001u128; // dwords 1,0x10000000,0xFFFFFFFF,0xF
    assert!(m.run(&l.ops));
    // <<4: 1→0x10 ; 0x10000000→0 (carry out) ; 0xFFFFFFFF→0xFFFFFFF0 ; 0xF→0xF0
    assert_eq!(
        m.xmm[0], 0x0000_00F0_FFFF_FFF0_0000_0000_0000_0010u128,
        "vpslld imm=4 per-dword"
    );

    // VPSRAW xmm0, xmm1, xmm0 (variable count, dst==count): arithmetic >> words by 2.
    let b = asm(|a| a.vpsraw(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_0002u128; // count = 2 (low 64)
    m.xmm[1] = 0x0000_0000_0000_0000_FFFE_0004_7FFF_8000u128; // words -2,4,32767,-32768
    assert!(m.run(&l.ops));
    // >>2 arith: 0x8000(-32768)→0xE000 ; 0x7FFF→0x1FFF ; 4→1 ; 0xFFFE(-2)→0xFFFF
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0000_FFFF_0001_1FFF_E000u128,
        "vpsraw var count=2 dst==count"
    );
}

#[test]
fn vex_pshift_pipeline_agreement() {
    // imm forms: random data, deterministic shift amounts incl. 0, small, >= lane width.
    type ImmBuild = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let imm_variants: &[(&str, ImmBuild, u8)] = &[
        ("vpsllw_i", |a, i| a.vpsllw(xmm0, xmm1, i).map(|_| ()), 2),
        ("vpsrlw_i", |a, i| a.vpsrlw(xmm2, xmm3, i).map(|_| ()), 2),
        ("vpsraw_i", |a, i| a.vpsraw(xmm4, xmm5, i).map(|_| ()), 2),
        ("vpslld_i", |a, i| a.vpslld(xmm0, xmm0, i).map(|_| ()), 4),
        ("vpsrld_i", |a, i| a.vpsrld(xmm6, xmm7, i).map(|_| ()), 4),
        ("vpsrad_i", |a, i| a.vpsrad(xmm8, xmm9, i).map(|_| ()), 4),
        ("vpsllq_i", |a, i| a.vpsllq(xmm10, xmm11, i).map(|_| ()), 8),
        ("vpsrlq_i", |a, i| a.vpsrlq(xmm12, xmm13, i).map(|_| ()), 8),
    ];
    for (name, build, lb) in imm_variants {
        for imm in [0u32, 1, 3, (*lb as u32) * 8 - 1, (*lb as u32) * 8, 255] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_5417u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..12 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }

    // Variable (register) count forms: random data, count register seeded small.
    type RegBuild = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // (name, build, count_register_index)
    let reg_variants: &[(&str, RegBuild, usize)] = &[
        ("vpsllw_r", |a| a.vpsllw(xmm0, xmm1, xmm2).map(|_| ()), 2),
        ("vpsrld_r", |a| a.vpsrld(xmm3, xmm4, xmm5).map(|_| ()), 5),
        ("vpsraw_r_d_cnt", |a| a.vpsraw(xmm0, xmm1, xmm0).map(|_| ()), 0),
        ("vpsrlq_r", |a| a.vpsrlq(xmm6, xmm7, xmm8).map(|_| ()), 8),
    ];
    for (name, build, cnt_idx) in reg_variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_5499u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..24 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            // Seed the count register's low 64 bits to a small value (0..=17), with the
            // rest random, so the shift is often in-range; large counts still occur.
            let small = (rng.next() % 18) as u128;
            xmm[*cnt_idx] = (xmm[*cnt_idx] & !(u64::MAX as u128)) | small;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_shufp_ground_truth() {
    // VSHUFPS xmm0, xmm1, xmm2, 0xD8: dwords 0,1 from src1; dwords 2,3 from src2.
    // imm=0b11_01_10_00 → [src1.d0, src1.d2, src2.d1, src2.d3].
    let b = asm(|a| a.vshufps(xmm0, xmm1, xmm2, 0xD8u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vshufps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_00A3_0000_00A2_0000_00A1_0000_00A0u128; // src1 dwords A0..A3
    m.xmm[2] = 0x0000_00B3_0000_00B2_0000_00B1_0000_00B0u128; // src2 dwords B0..B3
    assert!(m.run(&l.ops));
    // [d0=A0, d2=A2, (src2)d1=B1, d3=B3]
    assert_eq!(
        m.xmm[0], 0x0000_00B3_0000_00B1_0000_00A2_0000_00A0u128,
        "vshufps 0xD8: low from src1, high from src2"
    );

    // VSHUFPD xmm0, xmm1, xmm0, 2 (dst==src2): q0 from src1.q[0], q1 from src2.q[1].
    let b = asm(|a| a.vshufpd(xmm0, xmm1, xmm0, 2u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_AA11_0000_0000_0000_AA00u128; // src1 qwords AA00, AA11
    m.xmm[0] = 0x0000_0000_0000_BB11_0000_0000_0000_BB00u128; // src2(=dst) qwords BB00, BB11
    assert!(m.run(&l.ops));
    // imm=0b10 → q0 = src1.q0 = AA00 ; q1 = src2.q1 = BB11
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_BB11_0000_0000_0000_AA00u128,
        "vshufpd imm=2 dst==src2: q0 from src1, q1 from old-dst"
    );
}

#[test]
fn vex_shufp_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler, u32) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vshufps", |a, i| a.vshufps(xmm0, xmm1, xmm2, i).map(|_| ())),
        ("vshufps_d_s1", |a, i| a.vshufps(xmm0, xmm0, xmm1, i).map(|_| ())),
        ("vshufpd", |a, i| a.vshufpd(xmm3, xmm4, xmm5, i).map(|_| ())),
        ("vshufpd_d_s2", |a, i| a.vshufpd(xmm6, xmm7, xmm6, i).map(|_| ())),
        ("vshufps_same", |a, i| a.vshufps(xmm8, xmm8, xmm8, i).map(|_| ())),
    ];
    for (name, build) in variants {
        for imm in [0x00u32, 0x1B, 0x4E, 0xD8, 0xE4, 0xFF, 0x39, 0x93] {
            let bytes = asm(|a| build(a, imm));
            let lifted = lift(&bytes, 0x1000);
            assert!(lifted.fully_supported, "{name} imm={imm:#x} should lift: {:?}", lifted.ops);
            let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
            let mut rng = Rng(0x3000_5F17u64.wrapping_add(name.len() as u64 * 71 + imm as u64));
            for trial in 0..16 {
                let mut xmm = [0u128; 16];
                for lane in xmm.iter_mut() {
                    *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
                }
                compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
            }
        }
    }
}

#[test]
fn vex_scalar_fp_ground_truth() {
    // VADDSS xmm0, xmm1, xmm2 (distinct): low f32 = src1+src2; upper 96 bits
    // come from SRC1 (not dst, not src2) — the VEX scalar wrinkle.
    let b = asm(|a| a.vaddss(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vaddss should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // dst pre — must be gone
    // src1: low f32 = 1.5 (0x3FC00000); upper 96 = marker.
    m.xmm[1] = 0x1111_1111_2222_2222_3333_3333_3FC0_0000u128;
    // src2: low f32 = 2.25 (0x40100000); upper = different marker (must NOT appear).
    m.xmm[2] = 0x9999_9999_8888_8888_7777_7777_4010_0000u128;
    assert!(m.run(&l.ops));
    // 1.5 + 2.25 = 3.75 = 0x40700000; upper 96 from src1.
    assert_eq!(
        m.xmm[0], 0x1111_1111_2222_2222_3333_3333_4070_0000u128,
        "vaddss: low=sum, upper 96 bits from src1"
    );

    // VADDSD xmm0, xmm0, xmm1 (dst==src1): low f64 = dst+src2; upper 64 from src1(=dst).
    let b = asm(|a| a.vaddsd(xmm0, xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    // src1=dst: low f64 = 1.0 (0x3FF0..); upper 64 = marker.
    m.xmm[0] = 0x1234_5678_9ABC_DEF0_3FF0_0000_0000_0000u128;
    m.xmm[1] = 0x0000_0000_0000_0000_3FE0_0000_0000_0000u128; // src2 low = 0.5
    assert!(m.run(&l.ops));
    // 1.0 + 0.5 = 1.5 = 0x3FF8..; upper 64 from src1.
    assert_eq!(
        m.xmm[0], 0x1234_5678_9ABC_DEF0_3FF8_0000_0000_0000u128,
        "vaddsd dst==src1: low=sum, upper 64 from src1"
    );
}

#[test]
fn vex_scalar_fp_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vaddss", |a| a.vaddss(xmm0, xmm1, xmm2).map(|_| ())),
        ("vsubss_d_s1", |a| a.vsubss(xmm0, xmm0, xmm1).map(|_| ())),
        ("vmulss_d_s2", |a| a.vmulss(xmm3, xmm4, xmm3).map(|_| ())),
        ("vdivss", |a| a.vdivss(xmm5, xmm6, xmm7).map(|_| ())),
        ("vaddsd", |a| a.vaddsd(xmm8, xmm9, xmm10).map(|_| ())),
        ("vsubsd_d_s2", |a| a.vsubsd(xmm0, xmm1, xmm0).map(|_| ())),
        ("vmulsd", |a| a.vmulsd(xmm11, xmm12, xmm13).map(|_| ())),
        ("vdivsd_same", |a| a.vdivsd(xmm2, xmm2, xmm2).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_5FA7u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..48 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                // Mix in some real finite f64/f32 bit patterns plus random bits so the
                // low lane exercises normal values, not just NaN soup.
                let hi = rng.next();
                let lo = rng.next();
                *lane = ((hi as u128) << 64) | lo as u128;
            }
            // Seed a few lanes with clean finite doubles/floats for the low lane.
            xmm[1] = (xmm[1] & !0xFFFF_FFFF_FFFF_FFFFu128) | f64::to_bits(1.5) as u128;
            xmm[2] = (xmm[2] & !0xFFFF_FFFF_FFFF_FFFFu128) | f64::to_bits(-2.25) as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_unpack_ground_truth() {
    // VPUNPCKLDQ xmm0, xmm1, xmm2 (distinct): interleave low dwords —
    // result dwords = [src1.d0, src2.d0, src1.d1, src2.d1].
    let b = asm(|a| a.vpunpckldq(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpunpckldq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0003_0000_0002_0000_0001_0000_0000u128; // dwords 0,1,2,3
    m.xmm[2] = 0x0000_0013_0000_0012_0000_0011_0000_0010u128; // dwords 10,11,12,13
    assert!(m.run(&l.ops));
    // [d0=0, s0=0x10, d1=1, s1=0x11]
    assert_eq!(
        m.xmm[0], 0x0000_0011_0000_0001_0000_0010_0000_0000u128,
        "vpunpckldq interleave low dwords of src1,src2"
    );

    // VPUNPCKHQDQ xmm0, xmm1, xmm0 (dst==src2): high qwords —
    // result = [src1.qw1, src2.qw1]; src2 is the OLD dst.
    let b = asm(|a| a.vpunpckhqdq(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0xAAAA_AAAA_AAAA_AAAA_0000_0000_0000_0000u128; // src1 qw1 = 0xAAAA..
    m.xmm[0] = 0xBBBB_BBBB_BBBB_BBBB_1111_1111_1111_1111u128; // src2 qw1 = 0xBBBB..
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0xBBBB_BBBB_BBBB_BBBB_AAAA_AAAA_AAAA_AAAAu128,
        "vpunpckhqdq dst==src2: qw0 from src1.qw1, qw1 from old-dst.qw1"
    );
}

#[test]
fn vex_unpack_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpunpcklbw", |a| a.vpunpcklbw(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpunpckhwd_d_s1", |a| a.vpunpckhwd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpunpckldq", |a| a.vpunpckldq(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpunpckhqdq_d_s2", |a| a.vpunpckhqdq(xmm6, xmm7, xmm6).map(|_| ())),
        ("vunpcklps", |a| a.vunpcklps(xmm8, xmm9, xmm10).map(|_| ())),
        ("vunpckhpd", |a| a.vunpckhpd(xmm11, xmm12, xmm13).map(|_| ())),
        ("vpunpcklbw_same", |a| a.vpunpcklbw(xmm0, xmm0, xmm0).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0A14u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_pack_ground_truth() {
    // VPACKSSWB xmm0, xmm1, xmm2 (distinct): non-commutative — result low 8 bytes
    // come from src1's 8 words, high 8 bytes from src2's 8 words (signed sat to i8).
    let b = asm(|a| a.vpacksswb(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpacksswb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    // src1 low words [0x0080→127, 0xFF80→-128, 0x7FFF→127, 0x8000→-128]; high words 0.
    m.xmm[1] = 0x0000_0000_0000_0000_8000_7FFF_FF80_0080u128;
    // src2 low words [1,2,3,4]→bytes[01,02,03,04]; high words 0.
    m.xmm[2] = 0x0000_0000_0000_0000_0004_0003_0002_0001u128;
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0000_0000_0403_0201_0000_0000_807F_807Fu128,
        "vpacksswb: low half from src1, high half from src2"
    );

    // VPACKUSWB xmm0, xmm1, xmm0 (dst==src2): scratch must read src1 THEN src2(=old dst).
    let b = asm(|a| a.vpackuswb(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    // src1 low words [0x00FF→255, 0x0100→255, 0xFFFF→0, 0x007F→127] → bytes FF,FF,00,7F.
    m.xmm[1] = 0x0000_0000_0000_0000_007F_FFFF_0100_00FFu128;
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_0005u128; // src2 word0=5 → byte 0x05
    assert!(m.run(&l.ops));
    assert_eq!(
        m.xmm[0], 0x0000_0000_0000_0005_0000_0000_7F00_FFFFu128,
        "vpackuswb dst==src2: low from src1, high byte0 from old dst"
    );
}

#[test]
fn vex_pack_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpacksswb", |a| a.vpacksswb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpackssdw_d_s1", |a| a.vpackssdw(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpackuswb", |a| a.vpackuswb(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpackusdw_d_s2", |a| a.vpackusdw(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpacksswb_same", |a| a.vpacksswb(xmm8, xmm8, xmm8).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0AC7u64.wrapping_add(name.len() as u64 * 71));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_pmul_ground_truth() {
    // VPMULLW xmm0, xmm1, xmm2 (distinct): low 16 of each word product.
    // 0x0003*0x0005=0x000F; 0x1000*0x0010=0x10000 -> low16 0.
    let b = asm(|a| a.vpmullw(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpmullw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // overwritten
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_1000_0003u128;
    m.xmm[2] = 0x0000_0000_0000_0000_0000_0000_0010_0005u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0000_000F, "vpmullw low words");

    // VPMULHUW xmm0, xmm1, xmm0 (dst==src2): unsigned high 16. 0xFFFF*0xFFFF -> 0xFFFE.
    let b = asm(|a| a.vpmulhuw(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128;
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0xFFFE, "vpmulhuw high word, dst==src2");
}

#[test]
fn vex_pmul_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpmullw", |a| a.vpmullw(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpmulld_d_s2", |a| a.vpmulld(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpmulhw", |a| a.vpmulhw(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpmulhuw_d_s1", |a| a.vpmulhuw(xmm0, xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 67));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_pcmp_ground_truth() {
    // VPCMPEQD xmm0, xmm1, xmm2 (distinct, non-destructive): per-dword equality.
    let b = asm(|a| a.vpcmpeqd(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpcmpeqd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // overwritten
    m.xmm[1] = 0x0000_0001_0000_0002_0000_0003_0000_0004u128;
    m.xmm[2] = 0x0000_0001_FFFF_FFFF_0000_0003_0000_0000u128;
    assert!(m.run(&l.ops));
    // dwords equal at positions 3 and 1 -> all-ones; else zero.
    assert_eq!(
        m.xmm[0],
        0xFFFF_FFFF_0000_0000_FFFF_FFFF_0000_0000u128,
        "vpcmpeqd distinct"
    );

    // VPCMPGTQ xmm0, xmm1, xmm0 (dst==src2): signed qword a>b, src2 preserved.
    let b = asm(|a| a.vpcmpgtq(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    // src1 (xmm1) qwords: [5, -1]; src2 (orig xmm0) qwords: [-1, 5]
    m.xmm[1] = ((-1i64 as u64 as u128) << 64) | 5u128;
    m.xmm[0] = ((5u128) << 64) | (-1i64 as u64 as u128);
    assert!(m.run(&l.ops));
    // lane0: 5 > -1 -> ones; lane1: -1 > 5 -> zero.
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFFu128, "vpcmpgtq signed");
}

#[test]
fn vex_pcmp_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpcmpeqb", |a| a.vpcmpeqb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpcmpeqw_d_s2", |a| a.vpcmpeqw(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpcmpeqd", |a| a.vpcmpeqd(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpcmpeqq", |a| a.vpcmpeqq(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpcmpgtb", |a| a.vpcmpgtb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpcmpgtw", |a| a.vpcmpgtw(xmm8, xmm9, xmm10).map(|_| ())),
        ("vpcmpgtd_d_s1", |a| a.vpcmpgtd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpcmpgtq", |a| a.vpcmpgtq(xmm11, xmm12, xmm13).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 61));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_move_ground_truth() {
    // VMOVDQA xmm0, xmm1 (reg->reg): full 128-bit copy.
    let b = asm(|a| a.vmovdqa(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vmovdqa should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0;
    m.xmm[1] = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], m.xmm[1], "vmovdqa reg->reg full copy");

    // VMOVUPS xmm2, xmm3.
    let b = asm(|a| a.vmovups(xmm2, xmm3).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[3] = 0xAAAA_BBBB_CCCC_DDDD_1111_2222_3333_4444u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[2], m.xmm[3], "vmovups reg->reg");

    // 256-bit (YMM) form must remain unsupported (no YMM bank).
    let b = asm(|a| a.vmovdqa(ymm0, ymm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(!l.fully_supported, "vmovdqa ymm must be unsupported");
}

#[test]
fn vex_move_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vmovaps", |a| a.vmovaps(xmm0, xmm1).map(|_| ())),
        ("vmovups", |a| a.vmovups(xmm2, xmm3).map(|_| ())),
        ("vmovapd", |a| a.vmovapd(xmm4, xmm5).map(|_| ())),
        ("vmovupd", |a| a.vmovupd(xmm6, xmm7).map(|_| ())),
        ("vmovdqa", |a| a.vmovdqa(xmm8, xmm9).map(|_| ())),
        ("vmovdqu", |a| a.vmovdqu(xmm10, xmm11).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 59));
        for trial in 0..30 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn packed_fp_arith_ground_truth() {
    let packf = |a: f32, b: f32, c: f32, d: f32| -> u128 {
        (f32::to_bits(a) as u128)
            | ((f32::to_bits(b) as u128) << 32)
            | ((f32::to_bits(c) as u128) << 64)
            | ((f32::to_bits(d) as u128) << 96)
    };
    // ADDPS (SSE, 2-operand): dst = dst + src per lane.
    let b = asm(|a| a.addps(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "addps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = packf(1.0, 2.0, 3.0, 4.0);
    m.xmm[1] = packf(10.0, 20.0, 30.0, 40.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], packf(11.0, 22.0, 33.0, 44.0), "addps all lanes");

    // MULPD (SSE): 2 doubles.
    let b = asm(|a| a.mulpd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = ((f64::to_bits(3.0) as u128) << 64) | f64::to_bits(2.0) as u128;
    m.xmm[1] = ((f64::to_bits(5.0) as u128) << 64) | f64::to_bits(4.0) as u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] as u64, f64::to_bits(8.0), "mulpd lane0 2*4");
    assert_eq!((m.xmm[0] >> 64) as u64, f64::to_bits(15.0), "mulpd lane1 3*5");

    // VSUBPS (VEX, 3-operand, dst==src2): dst = src1 - original dst, per lane.
    let b = asm(|a| a.vsubps(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = packf(1.0, 2.0, 3.0, 4.0);
    m.xmm[1] = packf(10.0, 20.0, 30.0, 40.0);
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], packf(9.0, 18.0, 27.0, 36.0), "vsubps dst==src2");
}

#[test]
fn packed_fp_arith_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("addps", |a| a.addps(xmm0, xmm1).map(|_| ())),
        ("subpd", |a| a.subpd(xmm0, xmm1).map(|_| ())),
        ("mulps", |a| a.mulps(xmm0, xmm1).map(|_| ())),
        ("divpd", |a| a.divpd(xmm0, xmm1).map(|_| ())),
        ("vaddps", |a| a.vaddps(xmm0, xmm1, xmm2).map(|_| ())),
        ("vsubps_d_eq_s2", |a| a.vsubps(xmm0, xmm1, xmm0).map(|_| ())),
        ("vmulpd_d_eq_s1", |a| a.vmulpd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vdivps", |a| a.vdivps(xmm3, xmm4, xmm5).map(|_| ())),
        ("vdivpd", |a| a.vdivpd(xmm6, xmm7, xmm6).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 53));
        for trial in 0..50 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_paddsub_ground_truth() {
    // VPADDD xmm0, xmm1, xmm2 (distinct): per-dword add, non-destructive.
    let b = asm(|a| a.vpaddd(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpaddd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128;
    m.xmm[1] = 0x0000_0001_0000_0002_0000_0003_FFFF_FFFFu128;
    m.xmm[2] = 0x0000_0010_0000_0020_0000_0030_0000_0001u128;
    assert!(m.run(&l.ops));
    // per dword: [0xFFFFFFFF+1=0, 3+0x30=0x33, 2+0x20=0x22, 1+0x10=0x11]
    assert_eq!(
        m.xmm[0],
        0x0000_0011_0000_0022_0000_0033_0000_0000u128,
        "vpaddd distinct wraps lane0"
    );

    // VPSUBW xmm0, xmm1, xmm0 (dst == src2): word subtract, src2 preserved
    // until read via the scratch.
    let b = asm(|a| a.vpsubw(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    let orig0 = 0x0001_0002_0003_0004_0005_0006_0007_0008u128;
    m.xmm[0] = orig0;
    m.xmm[1] = 0x0010_0020_0030_0040_0050_0060_0070_0080u128;
    assert!(m.run(&l.ops));
    // expected = per-word (xmm1 - orig0)
    let mut exp = 0u128;
    for i in 0..8 {
        let s = (m.xmm[1] >> (i * 16)) & 0xFFFF;
        let d = (orig0 >> (i * 16)) & 0xFFFF;
        exp |= ((s.wrapping_sub(d)) & 0xFFFF) << (i * 16);
    }
    assert_eq!(m.xmm[0], exp, "vpsubw dst==src2 alias");
}

#[test]
fn vex_paddsub_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("vpaddb", |a| a.vpaddb(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpaddw_d_eq_s2", |a| a.vpaddw(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpaddd_d_eq_s1", |a| a.vpaddd(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpaddq", |a| a.vpaddq(xmm3, xmm4, xmm5).map(|_| ())),
        ("vpsubb", |a| a.vpsubb(xmm6, xmm7, xmm8).map(|_| ())),
        ("vpsubw", |a| a.vpsubw(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpsubd", |a| a.vpsubd(xmm9, xmm10, xmm9).map(|_| ())),
        ("vpsubq", |a| a.vpsubq(xmm11, xmm12, xmm13).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 47));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn vex_bitwise_ground_truth() {
    // VPAND xmm0, xmm1, xmm2 (distinct): dst = src1 & src2, non-destructive.
    let b = asm(|a| a.vpand(xmm0, xmm1, xmm2).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "vpand should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEFu128; // dst (overwritten)
    m.xmm[1] = 0xFFFF_0000_FFFF_0000_FFFF_0000_FFFF_0000u128;
    m.xmm[2] = 0x1234_5678_9ABC_DEF0_1234_5678_9ABC_DEF0u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], m.xmm[1] & m.xmm[2], "vpand distinct");

    // VPANDN xmm0, xmm1, xmm0 (dst == src2, non-commutative): the hardest
    // aliasing case — dst = ~src1 & (original dst). The scratch must preserve
    // the original dst until after reading it.
    let b = asm(|a| a.vpandn(xmm0, xmm1, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    let orig0 = 0x1234_5678_9ABC_DEF0_0F0F_0F0F_F0F0_F0F0u128;
    m.xmm[0] = orig0;
    m.xmm[1] = 0xAAAA_AAAA_5555_5555_FFFF_0000_0000_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], !m.xmm[1] & orig0, "vpandn dst==src2 alias");

    // VPXOR xmm3, xmm3, xmm3 (zero idiom): all operands the same -> 0.
    let b = asm(|a| a.vpxor(xmm3, xmm3, xmm3).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[3] = 0xCAFE_CAFE_CAFE_CAFE_CAFE_CAFE_CAFE_CAFEu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[3], 0, "vpxor self-zero idiom");
}

#[test]
fn vex_bitwise_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // Deliberately exercise every aliasing shape: distinct, dst==src1,
    // dst==src2, all-same — across commutative and non-commutative ops.
    let variants: &[(&str, Build)] = &[
        ("vpand_distinct", |a| a.vpand(xmm0, xmm1, xmm2).map(|_| ())),
        ("vpandn_d_eq_s2", |a| a.vpandn(xmm0, xmm1, xmm0).map(|_| ())),
        ("vpandn_d_eq_s1", |a| a.vpandn(xmm0, xmm0, xmm1).map(|_| ())),
        ("vpor_d_eq_s1", |a| a.vpor(xmm4, xmm4, xmm5).map(|_| ())),
        ("vpxor_d_eq_s2", |a| a.vpxor(xmm6, xmm7, xmm6).map(|_| ())),
        ("vpxor_all_same", |a| a.vpxor(xmm8, xmm8, xmm8).map(|_| ())),
        ("vandps", |a| a.vandps(xmm0, xmm1, xmm2).map(|_| ())),
        ("vandnpd", |a| a.vandnpd(xmm0, xmm1, xmm2).map(|_| ())),
        ("vorps", |a| a.vorps(xmm9, xmm10, xmm11).map(|_| ())),
        ("vxorpd", |a| a.vxorpd(xmm12, xmm13, xmm12).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 43));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pmaddubsw_ground_truth() {
    // PMADDUBSW: word0 = sat16( u8(d0)*i8(s0) + u8(d1)*i8(s1) ).
    let b = asm(|a| a.pmaddubsw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmaddubsw should lift: {:?}", l.ops);
    // d bytes 0,1 = 200, 100 (unsigned); s bytes 0,1 = 0x7F(127), 0xFF(-1).
    // 200*127 + 100*(-1) = 25400 - 100 = 25300 = 0x62D4 (fits in i16).
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_64C8u128; // bytes: C8=200, 64=100
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_FF7Fu128; // bytes: 7F=127, FF=-1
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x62D4, "pmaddubsw word0 = 25300");

    // Saturation: both products maximal positive: 255*127 + 255*127 = 64770 > 32767.
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128; // 255,255
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_7F7Fu128; // 127,127
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x7FFF, "pmaddubsw saturates to +32767");

    // Negative saturation: 255*-128 + 255*-128 = -65280 < -32768.
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128; // 255,255
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_8080u128; // -128,-128
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x8000, "pmaddubsw saturates to -32768");
}

#[test]
fn pmaddubsw_pipeline_agreement() {
    let bytes = asm(|a| a.pmaddubsw(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pmaddubsw should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile pmaddubsw: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x7562_7377u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("pmaddubsw", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn psign_ground_truth() {
    // PSIGNW: per word, sign of src applied to dst.
    let b = asm(|a| a.psignw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "psignw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // dst words (low->high): 5, 7, 9, 0x8000, 3, 4, 5, 6
    m.xmm[0] = 0x0006_0005_0004_0003_8000_0009_0007_0005u128;
    // src words:            +, -,  0, -,     +, +, +, +   (use 1, -1, 0, -1, ...)
    m.xmm[1] = 0x0001_0001_0001_0001_FFFF_0000_FFFF_0001u128;
    assert!(m.run(&l.ops));
    // word0: src=+1 -> keep 5; word1: src=-1 -> negate 7 -> 0xFFF9;
    // word2: src=0 -> 0; word3: src=-1 -> negate 0x8000 -> 0x8000 (wraps);
    // words4-7: src=+1 -> keep 3,4,5,6.
    assert_eq!(
        m.xmm[0],
        0x0006_0005_0004_0003_8000_0000_FFF9_0005u128,
        "psignw"
    );

    // PSIGND: dword lane negate/zero/keep.
    let b = asm(|a| a.psignd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_000A_0000_0064_0000_0032u128; // dwords: 50, 100, 10, 0
    m.xmm[1] = 0xFFFF_FFFF_0000_0000_0000_0001_FFFF_FFFFu128; // signs: -, +, 0, -
    assert!(m.run(&l.ops));
    // dword0: src- -> -50=0xFFFFFFCE; dword1: src+ -> keep 100; dword2: src0 -> 0;
    // dword3: src- -> negate 0 = 0.
    assert_eq!(
        m.xmm[0],
        0x0000_0000_0000_0000_0000_0064_FFFF_FFCEu128,
        "psignd"
    );
}

#[test]
fn psign_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("psignb", |a| a.psignb(xmm0, xmm1).map(|_| ())),
        ("psignw", |a| a.psignw(xmm0, xmm1).map(|_| ())),
        ("psignd", |a| a.psignd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 23));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn phaddsub_ground_truth() {
    // PHADDW xmm0, xmm1: result words = [a0+a1, a2+a3, a4+a5, a6+a7, b0+b1, ...].
    let b = asm(|a| a.phaddw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "phaddw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // a words (low->high): 1,2,3,4,5,6,7,8
    m.xmm[0] = 0x0008_0007_0006_0005_0004_0003_0002_0001u128;
    // b words: 10,20,30,40,50,60,70,80
    m.xmm[1] = 0x0050_0046_003C_0032_0028_001E_0014_000Au128;
    assert!(m.run(&l.ops));
    // result words = [1+2,3+4,5+6,7+8, 10+20,30+40,50+60,70+80]
    //              = [3,7,11,15, 30,70,110,150] = [3,7,0xB,0xF, 0x1E,0x46,0x6E,0x96]
    assert_eq!(m.xmm[0], 0x0096_006E_0046_001E_000F_000B_0007_0003u128, "phaddw");

    // PHSUBD xmm0, xmm1: dword pairs subtracted: [a0-a1, a2-a3, b0-b1, b2-b3].
    let b = asm(|a| a.phsubd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    // a dwords: 100, 30, 7, 50 ; b dwords: 5, 9, 0, 0
    m.xmm[0] = 0x0000_0032_0000_0007_0000_001E_0000_0064u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0009_0000_0005u128;
    assert!(m.run(&l.ops));
    // [100-30, 7-50, 5-9, 0-0] = [70, -43, -4, 0]
    //   70=0x46, -43=0xFFFFFFD5, -4=0xFFFFFFFC, 0=0
    assert_eq!(
        m.xmm[0],
        0x0000_0000_FFFF_FFFC_FFFF_FFD5_0000_0046u128,
        "phsubd with negatives"
    );
}

#[test]
fn phaddsubsw_ground_truth() {
    // PHADDSW: saturating signed-word horizontal add. 0x7000 + 0x7000 = 0xE000
    // (57344) saturates to +32767 = 0x7FFF.
    let b = asm(|a| a.phaddsw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "phaddsw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // dst word pair 0 = [0x7000, 0x7000]; rest 0.
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_7000_7000u128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x7FFF, "phaddsw saturates to +32767");

    // PHSUBSW: 0x8000(-32768) - 0x0001(1) = -32769 saturates to -32768 = 0x8000.
    let b = asm(|a| a.phsubsw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0001_8000u128; // pair0 = [0x8000, 0x0001]
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x8000, "phsubsw saturates to -32768");
}

#[test]
fn phaddsub_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("phaddw", |a| a.phaddw(xmm0, xmm1).map(|_| ())),
        ("phaddd", |a| a.phaddd(xmm0, xmm1).map(|_| ())),
        ("phsubw", |a| a.phsubw(xmm0, xmm1).map(|_| ())),
        ("phsubd", |a| a.phsubd(xmm0, xmm1).map(|_| ())),
        ("phaddsw", |a| a.phaddsw(xmm0, xmm1).map(|_| ())),
        ("phsubsw", |a| a.phsubsw(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 19));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn ptest_ground_truth() {
    // PTEST xmm0, xmm1: ZF = (xmm0 & xmm1)==0; CF = (xmm1 & ~xmm0)==0.
    let b = asm(|a| a.ptest(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "ptest should lift: {:?}", l.ops);

    // Disjoint bits: AND==0 -> ZF=1. xmm1 has bits outside xmm0 -> (xmm1&~xmm0)!=0 -> CF=0.
    let mut m = Machine::new();
    m.xmm[0] = 0x00FF_00FF_00FF_00FF_00FF_00FF_00FF_00FFu128;
    m.xmm[1] = 0xFF00_FF00_FF00_FF00_FF00_FF00_FF00_FF00u128;
    assert!(m.run(&l.ops));
    assert!(m.zf, "ptest disjoint -> ZF=1");
    assert!(!m.cf, "ptest disjoint -> CF=0");
    assert!(!m.of && !m.sf && !m.pf && !m.af, "ptest clears OF/SF/PF/AF");

    // xmm1 is a subset of xmm0's bits: AND!=0 -> ZF=0; (xmm1&~xmm0)==0 -> CF=1.
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_1234_5678_9ABC_DEF0u128;
    assert!(m.run(&l.ops));
    assert!(!m.zf, "ptest subset -> ZF=0");
    assert!(m.cf, "ptest subset (xmm1 ⊆ xmm0) -> CF=1");

    // ptest xmm0, xmm0 with xmm0 == 0: ZF=1 (and&0) and CF=1 (0 & ~0 == 0).
    let b = asm(|a| a.ptest(xmm0, xmm0).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0;
    assert!(m.run(&l.ops));
    assert!(m.zf && m.cf, "ptest zero,zero -> ZF=1,CF=1");
}

#[test]
fn ptest_pipeline_agreement() {
    let bytes = asm(|a| a.ptest(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "ptest should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile ptest: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x7074_7374u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        // Occasionally force subset / disjoint / zero relationships.
        let a = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[0] = a;
        xmm[1] = match trial % 4 {
            0 => a,          // equal
            1 => a & (((rng.next() as u128) << 64) | rng.next() as u128), // subset of a
            2 => !a,         // disjoint from a
            _ => ((rng.next() as u128) << 64) | rng.next() as u128,       // random
        };
        compare_once_xmm("ptest", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn pcmpq_ground_truth() {
    // PCMPEQQ: per 64-bit lane, all-ones if equal else zero.
    let b = asm(|a| a.pcmpeqq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pcmpeqq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0001_DEAD_BEEF_CAFE_F00Du128; // lane1=1, lane0=...
    m.xmm[1] = 0x0000_0000_0000_0002_DEAD_BEEF_CAFE_F00Du128; // lane1=2(!=), lane0 equal
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFFu128, "pcmpeqq lanes");

    // PCMPGTQ: signed per-lane greater-than. lane0: 1 > -1 (0xFFFF...FFFF) -> true.
    let b = asm(|a| a.pcmpgtq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0005_0000_0000_0000_0001u128; // lane1=5, lane0=1
    m.xmm[1] = 0x0000_0000_0000_0005_FFFF_FFFF_FFFF_FFFFu128; // lane1=5(eq), lane0=-1
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFFu128, "pcmpgtq signed lanes");
}

#[test]
fn pcmpq_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pcmpeqq", |a| a.pcmpeqq(xmm0, xmm1).map(|_| ())),
        ("pcmpgtq", |a| a.pcmpgtq(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 17));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            // Bias toward equal lanes sometimes so the eq path fires.
            let base = rng.next() as u128;
            xmm[0] = (base << 64) | rng.next() as u128;
            xmm[1] = if trial % 3 == 0 { xmm[0] } else { ((rng.next() as u128) << 64) | rng.next() as u128 };
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pinsr_pextr_ground_truth() {
    // PINSRW xmm0, eax, 3: insert low 16 bits of eax into word lane 3 of xmm0.
    let b = asm(|a| a.pinsrw(xmm0, eax, 3u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pinsrw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
    m.gpr[0] = 0x0000_0000_DEAD_BEEF; // eax low 16 = 0xBEEF
    assert!(m.run(&l.ops));
    // word lane 3 = the 0x5555 group (bits 48..64), replaced by 0xBEEF.
    assert_eq!(m.xmm[0], 0x1111_2222_3333_4444_BEEF_6666_7777_8888u128, "pinsrw lane 3");

    // PEXTRD eax, xmm0, 2: extract dword lane 2 into eax (zero-extended).
    let b = asm(|a| a.pextrd(eax, xmm0, 2u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pextrd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x1111_2222_3333_4444_5555_6666_7777_8888u128;
    m.gpr[0] = 0xFFFF_FFFF_FFFF_FFFF; // ensure upper 32 get zeroed
    assert!(m.run(&l.ops));
    // dword lane 2 (bits 64..96) = 0x3333_4444; eax zero-extended.
    assert_eq!(m.gpr[0], 0x0000_0000_3333_4444, "pextrd lane 2 zero-extended");
}

#[test]
fn pinsr_pextr_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    // Each variant uses a distinct lane index to exercise lane math.
    let variants: &[(&str, Build)] = &[
        ("pinsrb", |a| a.pinsrb(xmm0, eax, 11u32).map(|_| ())),
        ("pinsrw", |a| a.pinsrw(xmm0, eax, 5u32).map(|_| ())),
        ("pinsrd", |a| a.pinsrd(xmm0, eax, 3u32).map(|_| ())),
        ("pinsrq", |a| a.pinsrq(xmm0, rax, 1u32).map(|_| ())),
        ("pextrb", |a| a.pextrb(eax, xmm0, 13u32).map(|_| ())),
        ("pextrw", |a| a.pextrw(eax, xmm0, 6u32).map(|_| ())),
        ("pextrd", |a| a.pextrd(eax, xmm0, 1u32).map(|_| ())),
        ("pextrq", |a| a.pextrq(rax, xmm0, 1u32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 13));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            let mut gpr = [0u64; 16];
            gpr[0] = rng.next(); // rax / eax
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, None);
        }
    }
}

#[test]
fn pmovx_ground_truth() {
    // PMOVZXBW: low 8 bytes of src -> 8 zero-extended words.
    // src low bytes = 0x80,0x01,0xFF,... -> words 0x0080,0x0001,0x00FF,...
    let b = asm(|a| a.pmovzxbw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmovzxbw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_00FF_0180u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF_FFFF, 0x00FF_0001_0080, "pmovzxbw words");

    // PMOVSXBW: same input, sign-extended. 0x80->0xFF80, 0x01->0x0001, 0xFF->0xFFFF.
    let b = asm(|a| a.pmovsxbw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_00FF_0180u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF_FFFF, 0xFFFF_0001_FF80, "pmovsxbw words");

    // PMOVSXDQ: low 2 dwords -> 2 sign-extended qwords. 0xFFFF_FFFF(-1)->-1; 0x02->2.
    let b = asm(|a| a.pmovsxdq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0002_FFFF_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_0000_0002_FFFF_FFFF_FFFF_FFFFu128, "pmovsxdq qwords");
}

#[test]
fn pmovx_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pmovsxbw", |a| a.pmovsxbw(xmm0, xmm1).map(|_| ())),
        ("pmovsxbd", |a| a.pmovsxbd(xmm0, xmm1).map(|_| ())),
        ("pmovsxbq", |a| a.pmovsxbq(xmm0, xmm1).map(|_| ())),
        ("pmovsxwd", |a| a.pmovsxwd(xmm0, xmm1).map(|_| ())),
        ("pmovsxwq", |a| a.pmovsxwq(xmm0, xmm1).map(|_| ())),
        ("pmovsxdq", |a| a.pmovsxdq(xmm0, xmm1).map(|_| ())),
        ("pmovzxbw", |a| a.pmovzxbw(xmm0, xmm1).map(|_| ())),
        ("pmovzxbd", |a| a.pmovzxbd(xmm0, xmm1).map(|_| ())),
        ("pmovzxbq", |a| a.pmovzxbq(xmm0, xmm1).map(|_| ())),
        ("pmovzxwd", |a| a.pmovzxwd(xmm0, xmm1).map(|_| ())),
        ("pmovzxwq", |a| a.pmovzxwq(xmm0, xmm1).map(|_| ())),
        ("pmovzxdq", |a| a.pmovzxdq(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64 * 7));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn palignr_ground_truth() {
    // PALIGNR xmm0, xmm1, imm: concat (xmm0 high : xmm1 low), >> imm bytes, low 16.
    // shift=4: result byte j = byte (j+4) of (xmm1 low ++ xmm0 high).
    let b = asm(|a| a.palignr(xmm0, xmm1, 4u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "palignr should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128; // dst (high)
    m.xmm[1] = 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100u128; // src (low), byte k = k
    assert!(m.run(&l.ops));
    // Low 12 bytes come from src bytes 4..16: 0x04,0x05,...,0x0F;
    // top 4 bytes come from dst bytes 0..4 = all 0xFF.
    assert_eq!(m.xmm[0], 0xFFFF_FFFF_0F0E_0D0C_0B0A_0908_0706_0504u128, "palignr shift=4");

    // shift=16: result = dst unchanged (concat >> 16 bytes leaves the dst half).
    let b = asm(|a| a.palignr(xmm0, xmm1, 16u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0xAABB_CCDD_EEFF_0011_2233_4455_6677_8899u128;
    m.xmm[1] = 0x1234_5678_9ABC_DEF0_0FED_CBA9_8765_4321u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xAABB_CCDD_EEFF_0011_2233_4455_6677_8899u128, "palignr shift=16 == dst");

    // shift=20: shifts 4 bytes past the dst half -> top 4 bytes zero.
    let b = asm(|a| a.palignr(xmm0, xmm1, 20u32).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0xAABB_CCDD_EEFF_0011_2233_4455_6677_8899u128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0x0000_0000_AABB_CCDD_EEFF_0011_2233_4455u128, "palignr shift=20");
}

#[test]
fn palignr_pipeline_agreement() {
    for shift in [0u32, 1, 3, 7, 8, 15, 16, 17, 24, 31, 32] {
        let bytes = asm(move |a| a.palignr(xmm0, xmm1, shift).map(|_| ()));
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "palignr {shift} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile palignr {shift}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64 ^ (0x616C6Eu64.wrapping_add(shift as u64)));
        for trial in 0..40 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm("palignr", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pabs_ground_truth() {
    // PABSB: abs of signed bytes. 0xFF(-1)->0x01; 0x80(-128)->0x80 (wraps);
    // 0x7F(127)->0x7F; 0x00->0x00.
    let b = asm(|a| a.pabsb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pabsb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_007F_80FFu128;
    assert!(m.run(&l.ops));
    // bytes [0xFF,0x80,0x7F,0x00] -> abs [0x01,0x80,0x7F,0x00] -> 0x007F_8001.
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x007F_8001, "pabsb bytes");

    // PABSD: abs of INT_MIN stays INT_MIN; abs of -5 = 5.
    let b = asm(|a| a.pabsd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0000_0000_0000_0000_FFFF_FFFB_8000_0000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & u128::from(u64::MAX), 0x0000_0005_8000_0000, "pabsd dwords");
}

#[test]
fn pabs_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pabsb", |a| a.pabsb(xmm0, xmm1).map(|_| ())),
        ("pabsw", |a| a.pabsw(xmm0, xmm1).map(|_| ())),
        ("pabsd", |a| a.pabsd(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            // PABS reads xmm1 into xmm0; seed xmm1 with the data.
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pshufb_ground_truth() {
    // PSHUFB: output byte i = (ctrl[i] & 0x80) ? 0 : data[ctrl[i] & 0x0F].
    // data bytes 0..16 = 0x10,0x11,...,0x1F (byte j holds 0x10+j).
    // ctrl: byte0=0x00 -> data[0]=0x10; byte1=0x0F -> data[15]=0x1F;
    //       byte2=0x80 -> 0 (zeroed); byte3=0x85 -> 0 (high bit set, low nibble ignored).
    let b = asm(|a| a.pshufb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pshufb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x1F1E_1D1C_1B1A_1918_1716_1514_1312_1110u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_8580_0F00u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0000_1F10, "pshufb low 4 bytes (0x10, 0x1F, 0, 0)");

    // Broadcast byte 0 everywhere: all control bytes = 0x00.
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_00ABu128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xABAB_ABAB_ABAB_ABAB_ABAB_ABAB_ABAB_ABABu128, "pshufb broadcast");
}

#[test]
fn pshufb_pipeline_agreement() {
    let bytes = asm(|a| a.pshufb(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pshufb should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile pshufb: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x7368_7566u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        // Mix in some high-bit control bytes so the zeroing path is exercised.
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("pshufb", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn psadbw_ground_truth() {
    // PSADBW: low qword = sum of |a[i]-b[i]| over bytes 0..8, in its low word.
    // a low = all 0xFF, b low = all 0x00 -> 8*255 = 2040 = 0x7F8.
    let b = asm(|a| a.psadbw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "psadbw should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // low qword a = 0xFFFF_FFFF_FFFF_FFFF, b = 0; high qword a = 0x01..mixed, b = 0x03..
    m.xmm[0] = 0x0807_0605_0403_0201_FFFF_FFFF_FFFF_FFFFu128;
    m.xmm[1] = 0x0102_0304_0506_0708_0000_0000_0000_0000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & u128::from(u64::MAX), 0x7F8, "psadbw low qword (8*255)");
    // high qword: |08-01|+|07-02|+|06-03|+|05-04|+|04-05|+|03-06|+|02-07|+|01-08|
    // = 7+5+3+1+1+3+5+7 = 32 = 0x20.
    assert_eq!(m.xmm[0] >> 64, 0x20, "psadbw high qword");
}

#[test]
fn psadbw_pipeline_agreement() {
    let bytes = asm(|a| a.psadbw(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "psadbw should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile psadbw: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x7361_6462u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("psadbw", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn pmuludq_ground_truth() {
    // PMULUDQ: qword0 = a_dword0 * b_dword0 (unsigned); qword1 = a_dword2 * b_dword2.
    // Upper dwords (1 and 3) of each operand are ignored.
    // a_dword0 = 0xFFFF_FFFF, b_dword0 = 0xFFFF_FFFF -> 0xFFFF_FFFE_0000_0001.
    let b = asm(|a| a.pmuludq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmuludq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // dword layout (low->high): a = [FFFF_FFFF, DEAD_BEEF, 0000_0002, CAFE], b = [FFFF_FFFF, 1111, 0000_0003, 2222]
    m.xmm[0] = 0x0000_CAFE_0000_0002_DEAD_BEEF_FFFF_FFFFu128;
    m.xmm[1] = 0x0000_2222_0000_0003_0000_1111_FFFF_FFFFu128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & u128::from(u64::MAX), 0xFFFF_FFFE_0000_0001, "pmuludq qword0");
    assert_eq!(m.xmm[0] >> 64, 0x0000_0000_0000_0006, "pmuludq qword1 (2*3, upper dwords ignored)");
}

#[test]
fn pmuludq_pipeline_agreement() {
    let bytes = asm(|a| a.pmuludq(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pmuludq should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile pmuludq: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x6D75_6C75u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("pmuludq", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn pmuldq_ground_truth() {
    // PMULDQ: qword0 = signed(a.dword0) * signed(b.dword0); qword1 = dwords 2.
    // a.dword0 = -2, b.dword0 = 3 → -6; a.dword2 = -4, b.dword2 = -5 → 20.
    // Upper dwords (1 and 3) are ignored.
    let b = asm(|a| a.pmuldq(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmuldq should lift: {:?}", l.ops);
    let mut m = Machine::new();
    // dwords low→high: a = [-2, DEADBEEF, -4, CAFE], b = [3, 1111, -5, 2222]
    m.xmm[0] = 0x0000_CAFE_FFFF_FFFC_DEAD_BEEF_FFFF_FFFEu128;
    m.xmm[1] = 0x0000_2222_FFFF_FFFB_0000_1111_0000_0003u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & u128::from(u64::MAX), 0xFFFF_FFFF_FFFF_FFFA, "pmuldq qword0 = -6");
    assert_eq!(m.xmm[0] >> 64, 0x14, "pmuldq qword1 = 20");
}

#[test]
fn pmuldq_pipeline_agreement() {
    let bytes = asm(|a| a.pmuldq(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pmuldq should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile pmuldq: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x6D75_6C64u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("pmuldq", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn aesenc_kat() {
    // Full AES-128 ECB known-answer test (FIPS-197 Appendix C.1): this is an
    // EXTERNAL anchor — a wrong S-box, ShiftRows, MixColumns coefficient, round
    // ordering, or XMM byte order cannot reproduce the canonical ciphertext, so
    // the whole AESENC/AESENCLAST path is validated against a public constant,
    // not merely against its own mirror.
    fn pack16(b: [u8; 16]) -> u128 {
        let mut v = 0u128;
        for i in 0..16 {
            v |= (b[i] as u128) << (8 * i);
        }
        v
    }
    // Independently-generated S-box (landmark-checked) for the key schedule.
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }
    fn gf_inv(x: u8) -> u8 {
        if x == 0 {
            return 0;
        }
        let mut r = 1u8;
        let mut base = x;
        let mut e = 254u32;
        while e > 0 {
            if e & 1 != 0 {
                r = gf_mul(r, base);
            }
            base = gf_mul(base, base);
            e >>= 1;
        }
        r
    }
    let mut sbox = [0u8; 256];
    for x in 0..256usize {
        let b = gf_inv(x as u8);
        sbox[x] = b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
    }
    assert_eq!(sbox[0x00], 0x63, "sbox landmark");
    assert_eq!(sbox[0xff], 0x16, "sbox landmark");

    // AES-128 key expansion → 11 round keys.
    let key: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [t[1], t[2], t[3], t[0]];
            for x in t.iter_mut() {
                *x = sbox[*x as usize];
            }
            t[0] ^= rcon[i / 4 - 1];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    let mut rks = [0u128; 11];
    for r in 0..11 {
        let mut b = [0u8; 16];
        for i in 0..4 {
            for j in 0..4 {
                b[4 * i + j] = w[4 * r + i][j];
            }
        }
        rks[r] = pack16(b);
    }

    let pt = pack16([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let ct = pack16([0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a]);

    // xmm0 = state; xmm1..=xmm11 hold round keys rk0..rk10.
    let bytes = asm(|a| {
        a.pxor(xmm0, xmm1)?; // AddRoundKey rk0
        a.aesenc(xmm0, xmm2)?;
        a.aesenc(xmm0, xmm3)?;
        a.aesenc(xmm0, xmm4)?;
        a.aesenc(xmm0, xmm5)?;
        a.aesenc(xmm0, xmm6)?;
        a.aesenc(xmm0, xmm7)?;
        a.aesenc(xmm0, xmm8)?;
        a.aesenc(xmm0, xmm9)?;
        a.aesenc(xmm0, xmm10)?;
        a.aesenclast(xmm0, xmm11)?;
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "aes program should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile aes: {e:?}"));

    let mut xmm = [0u128; 16];
    xmm[0] = pt;
    xmm[1..12].copy_from_slice(&rks);

    // Ground truth: the reference Machine yields the canonical ciphertext.
    let mut m = Machine::new();
    m.xmm = xmm;
    assert!(m.run(&lifted.ops), "aes program should run");
    assert_eq!(m.xmm[0], ct, "AES-128 KAT ciphertext mismatch");

    // Differential: the compiled VM agrees with the reference.
    compare_once_xmm("aesenc_kat", 0, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
}

#[test]
fn aesenc_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("aesenc", |a| a.aesenc(xmm0, xmm1).map(|_| ())),
        ("aesenc_same", |a| a.aesenc(xmm2, xmm2).map(|_| ())),
        ("aesenclast", |a| a.aesenclast(xmm3, xmm4).map(|_| ())),
        ("aesenclast_same", |a| a.aesenclast(xmm5, xmm5).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_AE5Cu64.wrapping_add(name.len() as u64 * 61));
        for trial in 0..48 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
    // Memory round-key form (AESENC xmm, [rbx]).
    let memcase = mem("aesenc xmm0,[rbx]", asm(|a| a.aesenc(xmm0, xmmword_ptr(rbx))));
    run_case(&memcase, 32, 0x00AE_5C9Au64);
}

// The 11 AES-128 round keys for the FIPS-197 C.1 key 000102…0f, as u128s in
// XMM byte order. Independent in-test key schedule (landmark-checked S-box).
fn aes128_test_round_keys() -> [u128; 11] {
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }
    fn gf_inv(x: u8) -> u8 {
        if x == 0 {
            return 0;
        }
        let mut r = 1u8;
        let mut base = x;
        let mut e = 254u32;
        while e > 0 {
            if e & 1 != 0 {
                r = gf_mul(r, base);
            }
            base = gf_mul(base, base);
            e >>= 1;
        }
        r
    }
    let mut sbox = [0u8; 256];
    for x in 0..256usize {
        let b = gf_inv(x as u8);
        sbox[x] = b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
    }
    assert_eq!(sbox[0x53], 0xed, "sbox landmark");
    let key: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [t[1], t[2], t[3], t[0]];
            for x in t.iter_mut() {
                *x = sbox[*x as usize];
            }
            t[0] ^= rcon[i / 4 - 1];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    let mut rks = [0u128; 11];
    for r in 0..11 {
        let mut v = 0u128;
        for i in 0..4 {
            for j in 0..4 {
                v |= (w[4 * r + i][j] as u128) << (8 * (4 * i + j));
            }
        }
        rks[r] = v;
    }
    rks
}

#[test]
fn aesdec_kat() {
    // Full AES-128 decrypt known-answer test, the external anchor for AESDEC/
    // AESDECLAST/AESIMC: decrypt the canonical ciphertext back to the plaintext
    // using the equivalent inverse cipher — ct ^ rk10, then 9 rounds of
    // AESDEC on AESIMC(rk9..rk1), then AESDECLAST(rk0).
    let rks = aes128_test_round_keys();
    let pt: u128 = {
        let b = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let mut v = 0u128;
        for i in 0..16 {
            v |= (b[i] as u128) << (8 * i);
        }
        v
    };
    let ct: u128 = {
        let b = [0x69u8, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a];
        let mut v = 0u128;
        for i in 0..16 {
            v |= (b[i] as u128) << (8 * i);
        }
        v
    };

    // xmm0 = ct; xmm1..=xmm11 hold rk0..rk10. AESIMC transforms the middle keys
    // in place, then AESDEC consumes them.
    let bytes = asm(|a| {
        a.pxor(xmm0, xmm11)?; // ^ rk10
        a.aesimc(xmm10, xmm10)?;
        a.aesdec(xmm0, xmm10)?; // rk9
        a.aesimc(xmm9, xmm9)?;
        a.aesdec(xmm0, xmm9)?; // rk8
        a.aesimc(xmm8, xmm8)?;
        a.aesdec(xmm0, xmm8)?; // rk7
        a.aesimc(xmm7, xmm7)?;
        a.aesdec(xmm0, xmm7)?; // rk6
        a.aesimc(xmm6, xmm6)?;
        a.aesdec(xmm0, xmm6)?; // rk5
        a.aesimc(xmm5, xmm5)?;
        a.aesdec(xmm0, xmm5)?; // rk4
        a.aesimc(xmm4, xmm4)?;
        a.aesdec(xmm0, xmm4)?; // rk3
        a.aesimc(xmm3, xmm3)?;
        a.aesdec(xmm0, xmm3)?; // rk2
        a.aesimc(xmm2, xmm2)?;
        a.aesdec(xmm0, xmm2)?; // rk1
        a.aesdeclast(xmm0, xmm1)?; // rk0
        Ok(())
    });
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "aes-dec program should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile aes-dec: {e:?}"));

    let mut xmm = [0u128; 16];
    xmm[0] = ct;
    xmm[1..12].copy_from_slice(&rks);

    let mut m = Machine::new();
    m.xmm = xmm;
    assert!(m.run(&lifted.ops), "aes-dec program should run");
    assert_eq!(m.xmm[0], pt, "AES-128 decrypt KAT mismatch");

    compare_once_xmm("aesdec_kat", 0, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
}

#[test]
fn aesdec_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("aesdec", |a| a.aesdec(xmm0, xmm1).map(|_| ())),
        ("aesdec_same", |a| a.aesdec(xmm2, xmm2).map(|_| ())),
        ("aesdeclast", |a| a.aesdeclast(xmm3, xmm4).map(|_| ())),
        ("aesimc", |a| a.aesimc(xmm5, xmm6).map(|_| ())),
        ("aesimc_same", |a| a.aesimc(xmm7, xmm7).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_DEC5u64.wrapping_add(name.len() as u64 * 59));
        for trial in 0..48 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
    let memcase = mem("aesdec xmm0,[rbx]", asm(|a| a.aesdec(xmm0, xmmword_ptr(rbx))));
    run_case(&memcase, 32, 0x00DE_C59Au64);
}

#[test]
fn aeskeygenassist_kat() {
    // Run `aeskeygenassist xmm0, xmm1, imm` on the reference Machine.
    fn kga(src: u128, imm: u8) -> u128 {
        let bytes = asm(|a| a.aeskeygenassist(xmm0, xmm1, imm as u32));
        let l = lift(&bytes, 0x1000);
        assert!(l.fully_supported, "aeskeygenassist should lift: {:?}", l.ops);
        let mut m = Machine::new();
        m.xmm[1] = src;
        assert!(m.run(&l.ops), "aeskeygenassist should run");
        m.xmm[0]
    }
    // External anchor: build the AES-128 key schedule the AES-NI way — the
    // Machine's AESKEYGENASSIST for the hard part, a plain word XOR-chain for the
    // rest — and require it to equal the FIPS schedule that yields the KAT.
    let key = aes128_test_round_keys()[0]; // rk0 == the cipher key
    let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut rks = [0u128; 11];
    rks[0] = key;
    for i in 1..=10 {
        let t = kga(rks[i - 1], rcon[i - 1]);
        let assist = (t >> 96) as u32; // word3 = RotWord(SubWord(X3)) ^ rcon
        let prev = rks[i - 1];
        let p = [
            prev as u32,
            (prev >> 32) as u32,
            (prev >> 64) as u32,
            (prev >> 96) as u32,
        ];
        let w0 = p[0] ^ assist;
        let w1 = p[1] ^ w0;
        let w2 = p[2] ^ w1;
        let w3 = p[3] ^ w2;
        rks[i] = (w0 as u128) | ((w1 as u128) << 32) | ((w2 as u128) << 64) | ((w3 as u128) << 96);
    }
    assert_eq!(rks, aes128_test_round_keys(), "AESKEYGENASSIST key schedule != FIPS schedule");

    // Differential VM==Machine over random inputs (RR) and a memory form.
    let bytes = asm(|a| a.aeskeygenassist(xmm0, xmm1, 0x1b));
    let lifted = lift(&bytes, 0x1000);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile aeskeygenassist: {e:?}"));
    let mut rng = Rng(0x3000_6A51u64);
    for trial in 0..48 {
        let mut xmm = [0u128; 16];
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("aeskeygenassist", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
    let memcase = mem("aeskeygenassist xmm0,[rbx]", asm(|a| a.aeskeygenassist(xmm0, xmmword_ptr(rbx), 0x08)));
    run_case(&memcase, 32, 0x006A_519Au64);
}

#[test]
fn insertps_extractps() {
    // INSERTPS xmm0, xmm1, 0x91: count_s=2, count_d=1, zmask=0b0001.
    // → dword1 = src.dword2 (0x33333333); dword0 zeroed; dwords 2,3 kept.
    let b = asm(|a| a.insertps(xmm0, xmm1, 0x91u32));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "insertps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xAAAAAAAA_AAAAAAAA_AAAAAAAA_AAAAAAAAu128;
    m.xmm[1] = 0x44444444_33333333_22222222_11111111u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xAAAAAAAA_AAAAAAAA_33333333_00000000u128, "insertps result");

    // EXTRACTPS eax, xmm0, 2: eax = dword2, zero-extended into rax.
    let b = asm(|a| a.extractps(eax, xmm0, 2u32));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "extractps should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 0xDEAD_BEEF_0000_0000;
    m.xmm[0] = 0x44444444_33333333_22222222_11111111u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[0], 0x3333_3333, "extractps dword2 → eax (zero-extends rax)");

    // INSERTPS differentials across random states (various imm modes).
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("insertps_e5", |a| a.insertps(xmm0, xmm1, 0xE5u32).map(|_| ())),
        ("insertps_4a", |a| a.insertps(xmm2, xmm3, 0x4Au32).map(|_| ())),
        ("insertps_same", |a| a.insertps(xmm4, xmm4, 0x0Fu32).map(|_| ())),
        ("extractps_ecx", |a| a.extractps(ecx, xmm5, 1u32).map(|_| ())),
        ("extractps_r8d", |a| a.extractps(r8d, xmm6, 3u32).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_1457u64.wrapping_add(name.len() as u64 * 47));
        for trial in 0..32 {
            let mut xmm = [0u128; 16];
            for lane in xmm.iter_mut() {
                *lane = ((rng.next() as u128) << 64) | rng.next() as u128;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
    // INSERTPS with an m32 source (count_s ignored; dword1 ← [rbx], no zeroing).
    let memcase = mem("insertps xmm0,[rbx],0x10", asm(|a| a.insertps(xmm0, dword_ptr(rbx), 0x10u32)));
    run_case(&memcase, 32, 0x0014_579Au64);
}

#[test]
fn pcmpistri_kat() {
    // SSE4.2 PCMPISTRI, EqualOrdered substring search (imm=0x0C): find the
    // needle "bc" in the haystack "abcd" → ECX = 1. Ground-truth values confirmed
    // against the real hardware instruction on this host (idx=1, CF=ZF=SF=1, OF=0).
    let b = asm(|a| a.pcmpistri(xmm1, xmm2, 0x0Cu32));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pcmpistri should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[1] = 0xDEAD_BEEF_0000_0000; // rcx; low 32 overwritten
    m.xmm[1] = 0x6362; // "bc\0…"
    m.xmm[2] = 0x6463_6261; // "abcd\0…"
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 1, "pcmpistri 'bc' in 'abcd' → ECX=1 (zero-extends rcx)");
    assert!(m.cf && m.zf && m.sf && !m.of, "pcmpistri flags for the match case");

    // No match: "xy" not in "abcd" → ECX = 16, CF = 0.
    let mut m = Machine::new();
    m.xmm[1] = 0x7978; // "xy"
    m.xmm[2] = 0x6463_6261;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 16, "pcmpistri no match → 16");
    assert!(!m.cf, "pcmpistri no match → CF=0");

    // Differential (ECX + CF/ZF/SF/OF) across imm modes and random small-alphabet
    // byte/word strings (with nulls, so implicit lengths vary).
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pcmpistri_00", |a| a.pcmpistri(xmm0, xmm1, 0x00).map(|_| ())), // EqualAny
        ("pcmpistri_04", |a| a.pcmpistri(xmm0, xmm1, 0x04).map(|_| ())), // Ranges
        ("pcmpistri_08", |a| a.pcmpistri(xmm0, xmm1, 0x08).map(|_| ())), // EqualEach
        ("pcmpistri_0c", |a| a.pcmpistri(xmm0, xmm1, 0x0C).map(|_| ())), // EqualOrdered
        ("pcmpistri_40", |a| a.pcmpistri(xmm0, xmm1, 0x40).map(|_| ())), // MSB index
        ("pcmpistri_4c", |a| a.pcmpistri(xmm0, xmm1, 0x4C).map(|_| ())),
        ("pcmpistri_18", |a| a.pcmpistri(xmm0, xmm1, 0x18).map(|_| ())), // negate
        ("pcmpistri_01", |a| a.pcmpistri(xmm0, xmm1, 0x01).map(|_| ())), // words EqualAny
        ("pcmpistri_09", |a| a.pcmpistri(xmm0, xmm1, 0x09).map(|_| ())), // words EqualEach
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_1571u64.wrapping_add(name.len() as u64 * 53));
        for trial in 0..64 {
            let mut xmm = [0u128; 16];
            for lane in [0usize, 1] {
                let mut v = 0u128;
                for k in 0..16 {
                    v |= ((rng.next() % 5) as u128) << (8 * k);
                }
                xmm[lane] = v;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
    // Memory second-operand form.
    let memcase = mem("pcmpistri xmm0,[rbx],0x0c", asm(|a| a.pcmpistri(xmm0, xmmword_ptr(rbx), 0x0Cu32)));
    run_case(&memcase, 48, 0x0157_1A9Au64);
}

#[test]
fn pcmpistrm_kat() {
    // PCMPISTRM EqualEach, bit mask (imm=0x08): "abc" vs "abd" → XMM0 = 0xFFFB
    // (match everywhere but position 2). Ground truth read off the real CPU.
    let b = asm(|a| a.pcmpistrm(xmm1, xmm2, 0x08u32));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pcmpistrm should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0xDEAD_BEEF; // overwritten
    m.xmm[1] = 0x0063_6261; // "abc\0…"
    m.xmm[2] = 0x0064_6261; // "abd\0…"
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xFFFB, "pcmpistrm bit mask");
    assert!(m.cf && m.zf && m.sf && m.of, "pcmpistrm flags");

    // Unit mask (imm=0x48): each element all-ones or all-zero.
    let b = asm(|a| a.pcmpistrm(xmm1, xmm2, 0x48u32));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[1] = 0x0063_6261;
    m.xmm[2] = 0x0064_6261;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xffff_ffff_ffff_ffff_ffff_ffff_ff00_ffffu128, "pcmpistrm unit mask");

    // Differential (XMM0 + CF/ZF/SF/OF) across imm modes and random strings.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pcmpistrm_00", |a| a.pcmpistrm(xmm1, xmm2, 0x00).map(|_| ())),
        ("pcmpistrm_04", |a| a.pcmpistrm(xmm1, xmm2, 0x04).map(|_| ())),
        ("pcmpistrm_08", |a| a.pcmpistrm(xmm1, xmm2, 0x08).map(|_| ())),
        ("pcmpistrm_0c", |a| a.pcmpistrm(xmm1, xmm2, 0x0C).map(|_| ())),
        ("pcmpistrm_40", |a| a.pcmpistrm(xmm1, xmm2, 0x40).map(|_| ())), // unit mask
        ("pcmpistrm_48", |a| a.pcmpistrm(xmm1, xmm2, 0x48).map(|_| ())),
        ("pcmpistrm_18", |a| a.pcmpistrm(xmm1, xmm2, 0x18).map(|_| ())), // negate
        ("pcmpistrm_01", |a| a.pcmpistrm(xmm1, xmm2, 0x01).map(|_| ())), // words
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_157Du64.wrapping_add(name.len() as u64 * 53));
        for trial in 0..64 {
            let mut xmm = [0u128; 16];
            for lane in [1usize, 2] {
                let mut v = 0u128;
                for k in 0..16 {
                    v |= ((rng.next() % 5) as u128) << (8 * k);
                }
                xmm[lane] = v;
            }
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
    let memcase = mem("pcmpistrm xmm1,[rbx],0x0c", asm(|a| a.pcmpistrm(xmm1, xmmword_ptr(rbx), 0x0Cu32)));
    run_case(&memcase, 48, 0x0157_D19Au64);
}

#[test]
fn pcmpestri_kat() {
    // SSE4.2 PCMPESTRI — explicit lengths from EAX/EDX. EqualOrdered (imm=0x0C):
    // find "bc" (EAX=2) in "abcd" (EDX=4) → ECX=1, CF=ZF=SF=1, OF=0. Ground truth
    // read off the real `_mm_cmpestri`/c/z/s/o on this host.
    let b = asm(|a| a.pcmpestri(xmm1, xmm2, 0x0Cu32));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pcmpestri should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 2; // eax = len(op1)
    m.gpr[2] = 4; // edx = len(op2)
    m.gpr[1] = 0xDEAD_BEEF_0000_0000; // rcx; low 32 overwritten
    m.xmm[1] = 0x6362; // "bc"
    m.xmm[2] = 0x6463_6261; // "abcd"
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 1, "pcmpestri 'bc' in 'abcd' → ECX=1");
    assert!(m.cf && m.zf && m.sf && !m.of, "pcmpestri flags for the match case");

    // No match: "xy"(2) not in "abcd"(4) → ECX=16, CF=0.
    let mut m = Machine::new();
    m.gpr[0] = 2;
    m.gpr[2] = 4;
    m.xmm[1] = 0x7978; // "xy"
    m.xmm[2] = 0x6463_6261;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 16, "pcmpestri no match → 16");
    assert!(!m.cf, "pcmpestri no match → CF=0");

    // Length saturation: EDX=100 is clamped to N=16, still finds "bc" at 1.
    let mut m = Machine::new();
    m.gpr[0] = 2;
    m.gpr[2] = 100;
    m.xmm[1] = 0x6362;
    m.xmm[2] = 0x6463_6261;
    assert!(m.run(&l.ops));
    assert_eq!(m.gpr[1], 1, "pcmpestri EDX=100 clamps to 16 → still matches");

    // Differential (ECX + CF/ZF/SF/OF) across imm modes with random strings AND
    // random explicit lengths in EAX/EDX (incl. negative and oversized, which
    // the op takes as |len| saturated to N).
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pcmpestri_00", |a| a.pcmpestri(xmm0, xmm1, 0x00).map(|_| ())),
        ("pcmpestri_04", |a| a.pcmpestri(xmm0, xmm1, 0x04).map(|_| ())),
        ("pcmpestri_08", |a| a.pcmpestri(xmm0, xmm1, 0x08).map(|_| ())),
        ("pcmpestri_0c", |a| a.pcmpestri(xmm0, xmm1, 0x0C).map(|_| ())),
        ("pcmpestri_40", |a| a.pcmpestri(xmm0, xmm1, 0x40).map(|_| ())),
        ("pcmpestri_4c", |a| a.pcmpestri(xmm0, xmm1, 0x4C).map(|_| ())),
        ("pcmpestri_18", |a| a.pcmpestri(xmm0, xmm1, 0x18).map(|_| ())),
        ("pcmpestri_01", |a| a.pcmpestri(xmm0, xmm1, 0x01).map(|_| ())),
        ("pcmpestri_09", |a| a.pcmpestri(xmm0, xmm1, 0x09).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_E571u64.wrapping_add(name.len() as u64 * 53));
        for trial in 0..64 {
            let mut xmm = [0u128; 16];
            for lane in [0usize, 1] {
                let mut v = 0u128;
                for k in 0..16 {
                    v |= ((rng.next() % 5) as u128) << (8 * k);
                }
                xmm[lane] = v;
            }
            let mut gpr = [0u64; 16];
            // EAX/EDX: signed 32-bit lengths spanning -4..=19 to exercise clamping.
            gpr[0] = ((rng.next() % 24) as i64 - 4) as u64;
            gpr[2] = ((rng.next() % 24) as i64 - 4) as u64;
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, None);
        }
    }
    // Memory second-operand form.
    let memcase = mem("pcmpestri xmm0,[rbx],0x0c", asm(|a| a.pcmpestri(xmm0, xmmword_ptr(rbx), 0x0Cu32)));
    run_case(&memcase, 48, 0x0E57_1A9Au64);
}

#[test]
fn pcmpestrm_kat() {
    // SSE4.2 PCMPESTRM — explicit lengths. EqualEach bit mask (imm=0x08):
    // "abc"(EAX=3) vs "abd"(EDX=3) → XMM0 = 0xFFFB. Ground truth off the real CPU.
    let b = asm(|a| a.pcmpestrm(xmm1, xmm2, 0x08u32));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pcmpestrm should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.gpr[0] = 3;
    m.gpr[2] = 3;
    m.xmm[0] = 0xDEAD_BEEF; // overwritten
    m.xmm[1] = 0x0063_6261; // "abc"
    m.xmm[2] = 0x0064_6261; // "abd"
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xFFFB, "pcmpestrm bit mask");
    assert!(m.cf && m.zf && m.sf && m.of, "pcmpestrm flags");

    // Unit mask (imm=0x48).
    let b = asm(|a| a.pcmpestrm(xmm1, xmm2, 0x48u32));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.gpr[0] = 3;
    m.gpr[2] = 3;
    m.xmm[1] = 0x0063_6261;
    m.xmm[2] = 0x0064_6261;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0], 0xffff_ffff_ffff_ffff_ffff_ffff_ff00_ffffu128, "pcmpestrm unit mask");

    // Differential (XMM0 + CF/ZF/SF/OF) across imm modes, random strings + lengths.
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pcmpestrm_00", |a| a.pcmpestrm(xmm1, xmm2, 0x00).map(|_| ())),
        ("pcmpestrm_04", |a| a.pcmpestrm(xmm1, xmm2, 0x04).map(|_| ())),
        ("pcmpestrm_08", |a| a.pcmpestrm(xmm1, xmm2, 0x08).map(|_| ())),
        ("pcmpestrm_0c", |a| a.pcmpestrm(xmm1, xmm2, 0x0C).map(|_| ())),
        ("pcmpestrm_40", |a| a.pcmpestrm(xmm1, xmm2, 0x40).map(|_| ())),
        ("pcmpestrm_48", |a| a.pcmpestrm(xmm1, xmm2, 0x48).map(|_| ())),
        ("pcmpestrm_18", |a| a.pcmpestrm(xmm1, xmm2, 0x18).map(|_| ())),
        ("pcmpestrm_01", |a| a.pcmpestrm(xmm1, xmm2, 0x01).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_E57Du64.wrapping_add(name.len() as u64 * 53));
        for trial in 0..64 {
            let mut xmm = [0u128; 16];
            for lane in [1usize, 2] {
                let mut v = 0u128;
                for k in 0..16 {
                    v |= ((rng.next() % 5) as u128) << (8 * k);
                }
                xmm[lane] = v;
            }
            let mut gpr = [0u64; 16];
            gpr[0] = ((rng.next() % 24) as i64 - 4) as u64;
            gpr[2] = ((rng.next() % 24) as i64 - 4) as u64;
            compare_once_xmm(name, trial, &lifted, &prog, gpr, [false; 6], xmm, None);
        }
    }
    let memcase = mem("pcmpestrm xmm1,[rbx],0x0c", asm(|a| a.pcmpestrm(xmm1, xmmword_ptr(rbx), 0x0Cu32)));
    run_case(&memcase, 48, 0x0E57_D19Au64);
}

#[test]
fn pmaddwd_ground_truth() {
    // PMADDWD dword0 = a[0]*b[0] + a[1]*b[1] (signed 16-bit lanes).
    // a = [0x0002, 0x0003, ...], b = [0x0005, 0x0007, ...]:
    // 2*5 + 3*7 = 10 + 21 = 31 = 0x1F.
    let b = asm(|a| a.pmaddwd(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pmaddwd should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0003_0002u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0007_0005u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x0000_001F, "pmaddwd dword0");

    // Signed: a=[0xFFFF(-1), 0x0002], b=[0x0003, 0xFFFE(-2)]:
    // (-1)*3 + 2*(-2) = -3 + -4 = -7 = 0xFFFF_FFF9.
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0002_FFFFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_FFFE_0003u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0xFFFF_FFF9, "pmaddwd signed dword0");

    // Overflow edge: 0x8000 * 0x8000 + 0x8000 * 0x8000
    // = 0x4000_0000 + 0x4000_0000 = 0x8000_0000 (wraps to INT_MIN; no saturate).
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_8000_8000u128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_8000_8000u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x8000_0000, "pmaddwd overflow wrap");
}

#[test]
fn pmaddwd_pipeline_agreement() {
    let bytes = asm(|a| a.pmaddwd(xmm0, xmm1).map(|_| ()));
    let lifted = lift(&bytes, 0x1000);
    assert!(lifted.fully_supported, "pmaddwd should lift: {:?}", lifted.ops);
    let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile pmaddwd: {e:?}"));
    let mut rng = Rng(0x3000_0D01u64 ^ 0x6D61_6464u64);
    for trial in 0..80 {
        let mut xmm = [0u128; 16];
        xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
        xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
        compare_once_xmm("pmaddwd", trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
    }
}

#[test]
fn pavg_ground_truth() {
    // PAVGB: (a+b+1)>>1 per unsigned byte. (0xFF+0x01+1)>>1 = 0x100>>1 = 0x80;
    // (0x10+0x20+1)>>1 = 0x31>>1 = 0x18; (0xFF+0xFF+1)>>1 = 0x1FF>>1 = 0xFF.
    let b = asm(|a| a.pavgb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "pavgb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_00FF_10FFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_00FF_2001u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFF_FFFF, 0xFF_1880, "pavgb bytes");

    // PAVGW: (0xFFFF+0x0001+1)>>1 = 0x10000>>1 = 0x8000 (needs 17-bit intermediate).
    let b = asm(|a| a.pavgw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_0000_0000_0000_FFFFu128;
    m.xmm[1] = 0x0000_0000_0000_0000_0000_0000_0000_0001u128;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF, 0x8000, "pavgw word no-overflow");
}

#[test]
fn pavg_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("pavgb", |a| a.pavgb(xmm0, xmm1).map(|_| ())),
        ("pavgw", |a| a.pavgw(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}

#[test]
fn pack_saturate_ground_truth() {
    // PACKUSWB: 8 signed words -> 16 unsigned bytes, clamp to [0,255].
    // low xmm0 words = [0x00FF(255), 0x0100(256->255), 0xFFFF(-1->0), 0x007F(127)].
    let b = asm(|a| a.packuswb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    assert!(l.fully_supported, "packuswb should lift: {:?}", l.ops);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_007F_FFFF_0100_00FFu128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x7F00_FFFF, "packuswb low bytes");
    assert_eq!(m.xmm[0] >> 64, 0, "packuswb upper half (xmm1=0)");

    // PACKSSWB: 8 signed words -> 16 signed bytes, clamp to [-128,127].
    // words = [0x0080(128->127), 0xFF80(-128), 0x7FFF(32767->127), 0x8000(-32768->-128)].
    let b = asm(|a| a.packsswb(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_8000_7FFF_FF80_0080u128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x807F_807F, "packsswb low bytes");

    // PACKSSDW: 4 signed dwords -> 8 signed words, clamp to [-32768,32767].
    // dwords = [0x0000_8000(32768->32767), 0xFFFF_8000(-32768)].
    let b = asm(|a| a.packssdw(xmm0, xmm1).map(|_| ()));
    let l = lift(&b, 0x1000);
    let mut m = Machine::new();
    m.xmm[0] = 0x0000_0000_0000_0000_FFFF_8000_0000_8000u128;
    m.xmm[1] = 0;
    assert!(m.run(&l.ops));
    assert_eq!(m.xmm[0] & 0xFFFF_FFFF, 0x8000_7FFF, "packssdw low words");
}

#[test]
fn pack_saturate_pipeline_agreement() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let variants: &[(&str, Build)] = &[
        ("packsswb", |a| a.packsswb(xmm0, xmm1).map(|_| ())),
        ("packssdw", |a| a.packssdw(xmm0, xmm1).map(|_| ())),
        ("packuswb", |a| a.packuswb(xmm0, xmm1).map(|_| ())),
    ];
    for (name, build) in variants {
        let bytes = asm(*build);
        let lifted = lift(&bytes, 0x1000);
        assert!(lifted.fully_supported, "{name} should lift: {:?}", lifted.ops);
        let prog = compile(&lifted).unwrap_or_else(|e| panic!("compile {name}: {e:?}"));
        let mut rng = Rng(0x3000_0D01u64.wrapping_add(name.len() as u64));
        for trial in 0..60 {
            let mut xmm = [0u128; 16];
            xmm[0] = ((rng.next() as u128) << 64) | rng.next() as u128;
            xmm[1] = ((rng.next() as u128) << 64) | rng.next() as u128;
            compare_once_xmm(name, trial, &lifted, &prog, [0u64; 16], [false; 6], xmm, None);
        }
    }
}
