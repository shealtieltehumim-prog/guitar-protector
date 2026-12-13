//! P22 increment 3: differential verification of control flow (Jcc / JMP).
//!
//! Each of the 16 conditional-jump conditions is exercised against a real CPU
//! via a `cmp`-then-branch sequence that returns 1 if taken and 0 otherwise,
//! across the signed/unsigned boundary corpus — so the IR's flag-to-condition
//! logic is checked directly against the hardware. Plus a `max()` using a
//! forward Jcc and a summation loop using a backward Jcc.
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
        let map_len = ((len + page - 1) / page) * page;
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

const ARG_IDX: [usize; 6] = [7, 6, 2, 1, 8, 9];

fn ir_run(bytes: &[u8], args: [u64; 6]) -> u64 {
    let lifted = lift(bytes, 0x1000);
    assert!(lifted.fully_supported, "must lift: {:?}", lifted.ops);
    let mut m = Machine::new();
    for (slot, &v) in ARG_IDX.iter().zip(args.iter()) {
        m.gpr[*slot] = v;
    }
    assert!(m.run(&lifted.ops), "interpreter did not halt cleanly");
    m.gpr[RAX as usize]
}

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
            out.push([a, b, 0, 0, 0, 0]);
        }
    }
    out
}

/// Build `mov rax,rdi; cmp rax,rsi; <jcc> taken; mov eax,0; jmp end;
/// taken: mov eax,1; end: ret` and check the IR agrees with the CPU on
/// whether the branch is taken (1) or not (0).
fn taken_check(name: &str, emit: impl Fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>) {
    for args in corpus() {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut taken = a.create_label();
        let mut end = a.create_label();
        a.mov(rax, rdi).unwrap();
        a.cmp(rax, rsi).unwrap();
        emit(&mut a, taken).unwrap();
        a.mov(eax, 0i32).unwrap();
        a.jmp(end).unwrap();
        a.set_label(&mut taken).unwrap();
        a.mov(eax, 1i32).unwrap();
        a.set_label(&mut end).unwrap();
        a.ret().unwrap();
        let bytes = a.assemble(0x1000).unwrap();

        let native = run_native(&bytes, args);
        let ir = ir_run(&bytes, args);
        assert_eq!(
            ir, native,
            "{name}: args={:X?} ir={ir} cpu={native}",
            &args[..2]
        );
    }
}

#[test]
fn all_conditional_jumps() {
    taken_check("je", |a, l| a.je(l));
    taken_check("jne", |a, l| a.jne(l));
    taken_check("jb", |a, l| a.jb(l));
    taken_check("jae", |a, l| a.jae(l));
    taken_check("jbe", |a, l| a.jbe(l));
    taken_check("ja", |a, l| a.ja(l));
    taken_check("jl", |a, l| a.jl(l));
    taken_check("jge", |a, l| a.jge(l));
    taken_check("jle", |a, l| a.jle(l));
    taken_check("jg", |a, l| a.jg(l));
    taken_check("js", |a, l| a.js(l));
    taken_check("jns", |a, l| a.jns(l));
    taken_check("jo", |a, l| a.jo(l));
    taken_check("jno", |a, l| a.jno(l));
    taken_check("jp", |a, l| a.jp(l));
    taken_check("jnp", |a, l| a.jnp(l));
}

#[test]
fn signed_max_forward_branch() {
    // rax = rdi; if rax >= rsi goto done; rax = rsi; done: ret  (signed max)
    let mut a = CodeAssembler::new(64).unwrap();
    let mut done = a.create_label();
    a.mov(rax, rdi).unwrap();
    a.cmp(rax, rsi).unwrap();
    a.jge(done).unwrap();
    a.mov(rax, rsi).unwrap();
    a.set_label(&mut done).unwrap();
    a.ret().unwrap();
    let bytes = a.assemble(0x1000).unwrap();
    for args in corpus() {
        assert_eq!(ir_run(&bytes, args), run_native(&bytes, args), "max {:X?}", &args[..2]);
    }
}

#[test]
fn summation_loop_backward_branch() {
    // acc=0; i=rdi; if i<=0 goto done; top: acc+=i; i--; if i!=0 goto top;
    // done: rax=acc; ret   -> sum 1..=n for n>0, else 0.
    let mut a = CodeAssembler::new(64).unwrap();
    let mut top = a.create_label();
    let mut done = a.create_label();
    a.xor(eax, eax).unwrap(); // acc = 0
    a.mov(rcx, rdi).unwrap(); // i = n
    a.cmp(rcx, 0i32).unwrap();
    a.jle(done).unwrap();
    a.set_label(&mut top).unwrap();
    a.add(rax, rcx).unwrap();
    a.dec(rcx).unwrap();
    a.jnz(top).unwrap();
    a.set_label(&mut done).unwrap();
    a.ret().unwrap();
    let bytes = a.assemble(0x1000).unwrap();

    for n in [0u64, 1, 2, 5, 10, 100, 1000, u64::MAX /* negative: skip */] {
        let args = [n, 0, 0, 0, 0, 0];
        assert_eq!(ir_run(&bytes, args), run_native(&bytes, args), "sum n={n}");
    }
}
