//! P24 verification: lift → compile → run the VM, and check the result against
//! the lifter's reference `Machine`.
//!
//! The lifter's `Machine` is itself differentially verified against a real
//! x86-64 CPU (see vmguard-lift's `tests/differential.rs`), so matching it
//! closes the chain **real CPU ≡ Machine ≡ compiled x64vm bytecode**. We run
//! every snippet from many randomized initial states (registers, flags and a
//! shared memory region) and require the final 16 GPRs, six flags and memory
//! to agree exactly.

use iced_x86::code_asm::*;

use vm_core::x64vm::Vm;
use vmguard_compile::{compile, flag_regs, gpr_reg};
use vmguard_lift::{lift, Machine};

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

        // --- reference: lifter Machine ---
        let mut m = Machine::new();
        m.gpr = gpr;
        m.cf = flags[0];
        m.pf = flags[1];
        m.af = flags[2];
        m.zf = flags[3];
        m.sf = flags[4];
        m.of = flags[5];
        if case.uses_mem {
            m.seed_mem(MEM_BASE, &seed_bytes);
        }
        assert!(m.run(&lifted.ops), "case `{}`: Machine hit unsupported op", case.name);

        // --- compiled VM bytecode ---
        let mut vm = Vm::new(prog.n_regs);
        #[allow(clippy::needless_range_loop)]
        for i in 0..16 {
            vm.regs[gpr_reg(i) as usize] = gpr[i];
        }
        let fr = flag_regs();
        for (k, &reg) in fr.iter().enumerate() {
            vm.regs[reg as usize] = flags[k] as u64;
        }
        if case.uses_mem {
            for (i, &b) in seed_bytes.iter().enumerate() {
                vm.mem.insert(MEM_BASE + i as u64, b);
            }
        }
        vm.run(&prog)
            .unwrap_or_else(|e| panic!("case `{}`: VM error: {e}", case.name));

        // --- compare ---
        #[allow(clippy::needless_range_loop)]
        for i in 0..16 {
            assert_eq!(
                vm.regs[gpr_reg(i) as usize], m.gpr[i],
                "case `{}` trial {trial}: GPR r{i} mismatch\n  vm    ={:#018x}\n  machine={:#018x}",
                case.name, vm.regs[gpr_reg(i) as usize], m.gpr[i]
            );
        }
        let mref = [m.cf, m.pf, m.af, m.zf, m.sf, m.of];
        let fnames = ["CF", "PF", "AF", "ZF", "SF", "OF"];
        for k in 0..6 {
            assert_eq!(
                vm.regs[fr[k] as usize] != 0,
                mref[k],
                "case `{}` trial {trial}: flag {} mismatch (vm={}, machine={})",
                case.name, fnames[k], vm.regs[fr[k] as usize], mref[k]
            );
        }
        if case.uses_mem {
            // Compare the seeded region plus anything either side stored.
            let mut keys: Vec<u64> = m.mem.keys().chain(vm.mem.keys()).copied().collect();
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                let mv = m.mem.get(&k).copied().unwrap_or(0);
                let vv = vm.mem.get(&k).copied().unwrap_or(0);
                assert_eq!(mv, vv, "case `{}` trial {trial}: mem[{k:#x}]", case.name);
            }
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
