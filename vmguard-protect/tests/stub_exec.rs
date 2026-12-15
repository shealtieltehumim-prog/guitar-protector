//! P25 increment 2 — the end-to-end milestone, proven natively.
//!
//! We assemble a leaf function, lift+compile it to VM bytecode, generate the
//! enter/exit stub, and then **execute the stub natively** (the host is
//! x86-64). The stub snapshots the CPU into a `Ctx`, calls the real `vm_run`
//! runtime (which runs the bytecode on the VM), and restores the CPU. We call
//! the stub as if it were the function and check its return value (RAX) and
//! final register/flag state against the native-verified lifter `Machine`.
//!
//! This is the whole virtualization pipeline running as real machine code,
//! `lift → compile → embed → VM-execute`, minus only the Windows-PE packaging
//! (the documented P21/P25 debt: Wine cannot initialise in the sandbox).
//! Linux x86-64 only.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use iced_x86::code_asm::*;
use vmguard_compile::compile;
use vmguard_lift::{lift, Lifted, Machine, Op};
use vmguard_protect::runtime::{vm_run, Ctx};
use vmguard_protect::stub::make_stub;

/// Assemble a function body (without a trailing ret) at `ip`; we add the ret.
fn asm_func(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.ret().unwrap();
    a.assemble(0x1000).unwrap()
}

/// Compile a function's bytes to a program (truncated at the first RET).
fn compile_func(bytes: &[u8]) -> (Lifted, vm_core::x64vm::Program) {
    let lifted = lift(bytes, 0x1000);
    let ret_idx = lifted.ops.iter().position(|o| matches!(o, Op::Ret)).unwrap();
    let func = Lifted {
        ops: lifted.ops[..=ret_idx].to_vec(),
        addrs: lifted.addrs[..=ret_idx].to_vec(),
        fully_supported: true,
    };
    assert!(func.ops.iter().all(|o| !matches!(o, Op::Unsupported(_))), "{:?}", func.ops);
    let prog = compile(&func).unwrap();
    (func, prog)
}

/// Execute machine code at a fresh RWX mapping, returning RAX (so the caller
/// can check the stub's register-restore path, not just the ctx).
fn exec(code: &[u8]) -> u64 {
    #[allow(unsafe_code)]
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let len = code.len().div_ceil(page) * page;
        let p = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED, "mmap");
        std::ptr::copy_nonoverlapping(code.as_ptr(), p as *mut u8, code.len());
        assert_eq!(libc::mprotect(p, len, libc::PROT_READ | libc::PROT_EXEC), 0, "mprotect");
        let f: extern "C" fn() -> u64 = std::mem::transmute(p);
        let ret_rax = f();
        libc::munmap(p, len);
        ret_rax
    }
}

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

/// Run one virtualized function natively (via the stub) and compare the full
/// final register+flag state against the lifter Machine.
fn check(name: &str, bytes: &[u8], trials: usize, seed: u64) {
    let (func, prog) = compile_func(bytes);
    let code = prog.code.clone();
    let n_regs = prog.n_regs;

    let mut rng = Rng(seed);
    for trial in 0..trials {
        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let in_rflags = 0x202u64; // standard user-mode flags, no arithmetic flags set

        // Reference: lifter Machine.
        let mut m = Machine::new();
        m.gpr = gpr;
        assert!(m.run(&func.ops), "{name}: Machine");

        // Native: stub -> vm_run -> VM bytecode.
        let mut ctx = Ctx { gpr, rflags: in_rflags, xmm: [0u64; 32] };
        // The stub reads the CURRENT registers, not ctx.gpr — so we load the
        // inputs into real registers via a loader prologue, then run the stub.
        let vm_run_ptr: unsafe extern "C" fn(*mut Ctx, *const u8, usize, usize) = vm_run;
        let stub = make_stub(
            (&mut ctx as *mut Ctx) as u64,
            code.as_ptr() as u64,
            code.len(),
            n_regs,
            vm_run_ptr as usize as u64,
        );
        let routine = build_loaded_call(&gpr, in_rflags, &stub);
        let returned_rax = exec(&routine);
        assert_eq!(returned_rax, ctx.gpr[0], "{name} trial {trial}: restored RAX != ctx RAX");

        // Compare GPRs, except RSP (r4): the native run uses the real hardware
        // stack pointer while Machine uses the random seeded value, and these
        // leaf functions neither read nor write RSP. (Stack-using functions are
        // a later increment that maps the VM's memory to the process stack.)
        for i in 0..16 {
            if i == 4 {
                continue;
            }
            assert_eq!(
                ctx.gpr[i], m.gpr[i],
                "{name} trial {trial}: GPR r{i}  native={:#018x} machine={:#018x}",
                ctx.gpr[i], m.gpr[i]
            );
        }
        // Compare the six arithmetic flags.
        let f = vmguard_protect::runtime::unpack_rflags(ctx.rflags);
        let mref = [m.cf, m.pf, m.af, m.zf, m.sf, m.of];
        let names = ["CF", "PF", "AF", "ZF", "SF", "OF"];
        for k in 0..6 {
            assert_eq!(
                f[k] != 0,
                mref[k],
                "{name} trial {trial}: flag {} native={} machine={}",
                names[k], f[k], mref[k]
            );
        }
    }
}

/// Build a self-contained `extern "C" fn() -> u64` routine that:
///  1. saves the host (Rust) callee-saved registers,
///  2. loads `gpr`+`rflags` into the real registers (the simulated
///     function-entry state), leaving RSP alone,
///  3. `call`s the stub as a subroutine,
///  4. restores the host callee-saved registers and returns.
///
/// Step 1/4 are essential: the stub, acting as the virtualized function,
/// writes the function's *result* into every GPR — including RBX/RBP/R12–R15 —
/// so without save/restore it would corrupt the Rust caller's callee-saved
/// registers. The `call`/`ret` framing also gives the stub a clean return
/// frame (its saved RSP points at the return address `call` pushed).
fn build_loaded_call(gpr: &[u64; 16], rflags: u64, stub: &[u8]) -> Vec<u8> {
    fn movabs(out: &mut Vec<u8>, reg: u8, imm: u64) {
        out.push(0x48 | ((reg >> 3) & 1));
        out.push(0xB8 + (reg & 7));
        out.extend_from_slice(&imm.to_le_bytes());
    }
    let mut e: Vec<u8> = Vec::new();
    // 1. save host callee-saved: push rbx,rbp,r12,r13,r14,r15
    e.extend_from_slice(&[0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);
    // 2. set flags (movabs rax,rflags; push rax; popfq) then GPRs (rax last).
    movabs(&mut e, 0, rflags);
    e.extend_from_slice(&[0x50, 0x9D]); // push rax; popfq
    let order: [u8; 15] = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0];
    for &r in &order {
        movabs(&mut e, r, gpr[r as usize]);
    }
    // 3. align (sub rsp,8) so the stub's entry rsp ≡ 8 mod 16, then call it.
    //    The tail after the call is 15 bytes, so the call's rel32 = 15.
    e.extend_from_slice(&[0x48, 0x83, 0xEC, 0x08]); // sub rsp, 8
    e.push(0xE8);
    e.extend_from_slice(&15i32.to_le_bytes()); // call stub (skip the 15-byte tail)
    // --- tail (15 bytes): unwind + restore host callee-saved + ret ---
    e.extend_from_slice(&[0x48, 0x83, 0xC4, 0x08]); // add rsp, 8
    e.extend_from_slice(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5D, 0x5B]); // pop r15..rbx
    e.push(0xC3); // ret
    // --- the stub (call target) ---
    e.extend_from_slice(stub);
    e
}

#[test]
fn virtualized_leaf_runs_natively() {
    // rax = ((rdi + rsi) - 7) ^ rdi
    check(
        "mix",
        &asm_func(|a| {
            a.mov(rax, rdi)?;
            a.add(rax, rsi)?;
            a.sub(rax, 7i32)?;
            a.xor(rax, rdi)
        }),
        300,
        0xC0FFEE11,
    );
}

#[test]
fn virtualized_arith_flags_run_natively() {
    // Functions whose observable effect includes flags (cmp/setcc).
    check("add_flags", &asm_func(|a| { a.mov(rax, rdi)?; a.add(rax, rsi) }), 300, 0x1234);
    check("sub_flags", &asm_func(|a| { a.mov(rax, rdi)?; a.sub(rax, rsi) }), 300, 0x5678);
    check(
        "cmp_setcc",
        &asm_func(|a| {
            a.mov(rax, rdi)?;
            a.cmp(rdi, rsi)?;
            a.setl(al)
        }),
        300,
        0x9abc,
    );
    check(
        "multi",
        &asm_func(|a| {
            a.mov(rax, rdi)?;
            a.add(rax, rsi)?;
            a.neg(rax)?;
            a.and(rax, rdi)
        }),
        300,
        0xdef0,
    );
}

#[test]
fn virtualized_memory_function_runs_natively() {
    // A function that actually touches memory through a pointer:
    //   rax = [rdi] + [rdi+8];  [rdi+16] = rax;  return rax
    // rdi points at a real 4-qword buffer. vm_run enables raw (process) memory,
    // so the VM reads/writes that real buffer.
    // Separate loads then a reg-reg add (the lifter does not model ALU with a
    // memory operand yet — a deferred P22 item):
    //   rax = [rdi]; rcx = [rdi+8]; rax += rcx; [rdi+16] = rax; return rax
    let bytes = asm_func(|a| {
        a.mov(rax, qword_ptr(rdi))?;
        a.mov(rcx, qword_ptr(rdi + 8))?;
        a.add(rax, rcx)?;
        a.mov(qword_ptr(rdi + 16), rax)
    });
    let (func, prog) = compile_func(&bytes);
    let code = prog.code.clone();
    let n_regs = prog.n_regs;

    let mut rng = Rng(0x0D15_EA5E);
    for trial in 0..200 {
        let x = rng.next();
        let y = rng.next();
        let mut buffer: [u64; 4] = [x, y, 0xDEAD_BEEF, 0];
        let buf_addr = buffer.as_mut_ptr() as u64;

        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        gpr[7] = buf_addr; // rdi

        // Reference: Machine with the buffer mirrored into its sparse memory.
        let mut m = Machine::new();
        m.gpr = gpr;
        let init: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
        m.seed_mem(buf_addr, &init);
        assert!(m.run(&func.ops));

        // Native: the stub runs the VM over the real buffer.
        let mut ctx = Ctx { gpr, rflags: 0x202, xmm: [0u64; 32] };
        let vm_run_ptr: unsafe extern "C" fn(*mut Ctx, *const u8, usize, usize) = vm_run;
        let stub = make_stub(
            (&mut ctx as *mut Ctx) as u64,
            code.as_ptr() as u64,
            code.len(),
            n_regs,
            vm_run_ptr as usize as u64,
        );
        let routine = build_loaded_call(&gpr, 0x202, &stub);
        let returned = exec(&routine);

        // rax result
        assert_eq!(ctx.gpr[0], x.wrapping_add(y), "trial {trial}: sum in rax");
        assert_eq!(ctx.gpr[0], m.gpr[0], "trial {trial}: rax vs Machine");
        assert_eq!(returned, ctx.gpr[0], "trial {trial}: restored rax");
        // the store actually landed in the real buffer
        assert_eq!(buffer[2], x.wrapping_add(y), "trial {trial}: stored sum");
        // and matches the Machine's view of that memory
        let stored_bytes: Vec<u8> = (0..8).map(|i| *m.mem.get(&(buf_addr + 16 + i)).unwrap_or(&0)).collect();
        assert_eq!(buffer[2].to_le_bytes().to_vec(), stored_bytes, "trial {trial}: mem vs Machine");
        // unchanged inputs preserved
        assert_eq!(buffer[0], x);
        assert_eq!(buffer[1], y);
    }
}

#[test]
fn virtualized_sse_runs_natively() {
    // The XMM state-transfer path end-to-end: a virtualized `addsd xmm0, xmm1`
    // reads/writes the real XMM registers through the stub's save/restore and
    // the Ctx.xmm marshalling. We load xmm0/xmm1 from a buffer, call the stub,
    // and read xmm0 back.
    let bytes = asm_func(|a| a.addsd(xmm0, xmm1));
    let (_func, prog) = compile_func(&bytes);
    let code = prog.code.clone();
    let n_regs = prog.n_regs;

    // movups xmmN, [rax+disp8]  (N in 0..=3)
    fn movups_load(out: &mut Vec<u8>, n: u8, disp: i8) {
        out.extend_from_slice(&[0x0F, 0x10, 0x40 | (n << 3), disp as u8]);
    }
    // movups [rax+disp8], xmmN
    fn movups_store(out: &mut Vec<u8>, n: u8, disp: i8) {
        out.extend_from_slice(&[0x0F, 0x11, 0x40 | (n << 3), disp as u8]);
    }
    fn movabs(out: &mut Vec<u8>, reg: u8, imm: u64) {
        out.push(0x48 | ((reg >> 3) & 1));
        out.push(0xB8 + (reg & 7));
        out.extend_from_slice(&imm.to_le_bytes());
    }

    let mut rng = Rng(0x5E_5E_00F1);
    for trial in 0..200 {
        let a = f64::from_bits(rng.next()) % 1e6 + 1.5;
        let b = f64::from_bits(rng.next()) % 1e6 - 2.25;
        // Guard against NaN from the raw-bit modulo above; fall back to finite.
        let a = if a.is_finite() { a } else { 3.5 };
        let b = if b.is_finite() { b } else { -1.25 };

        let mut inbuf = [0u64; 8]; // xmm0..xmm3 (low,high) pairs
        inbuf[0] = a.to_bits();
        inbuf[1] = 0xAAAA_BBBB_CCCC_DDDD; // xmm0 high — addsd must preserve it
        inbuf[2] = b.to_bits();
        let mut outbuf = [0u64; 8];

        let mut gpr = [0u64; 16];
        for g in gpr.iter_mut() {
            *g = rng.next();
        }
        let mut ctx = Ctx { gpr, rflags: 0x202, xmm: [0u64; 32] };
        let vm_run_ptr: unsafe extern "C" fn(*mut Ctx, *const u8, usize, usize) = vm_run;
        let stub = make_stub(
            (&mut ctx as *mut Ctx) as u64,
            code.as_ptr() as u64,
            code.len(),
            n_regs,
            vm_run_ptr as usize as u64,
        );

        // Routine: load xmm0..3 from inbuf, call stub, store xmm0..3 to outbuf.
        let mut e: Vec<u8> = Vec::new();
        movabs(&mut e, 0, inbuf.as_ptr() as u64); // rax = &inbuf
        movups_load(&mut e, 0, 0);
        movups_load(&mut e, 1, 16);
        movups_load(&mut e, 2, 32);
        movups_load(&mut e, 3, 48);
        e.extend_from_slice(&[0x48, 0x83, 0xEC, 0x08]); // sub rsp, 8
        // call stub: rel32 = length of the tail that follows the call.
        let mut tail: Vec<u8> = Vec::new();
        movabs(&mut tail, 0, outbuf.as_mut_ptr() as u64); // rax = &outbuf
        movups_store(&mut tail, 0, 0);
        movups_store(&mut tail, 1, 16);
        movups_store(&mut tail, 2, 32);
        movups_store(&mut tail, 3, 48);
        tail.extend_from_slice(&[0x48, 0x83, 0xC4, 0x08]); // add rsp, 8
        tail.push(0xC3); // ret
        e.push(0xE8);
        e.extend_from_slice(&(tail.len() as i32).to_le_bytes());
        e.extend_from_slice(&tail);
        e.extend_from_slice(&stub);

        let _ = exec(&e);

        let got = f64::from_bits(outbuf[0]);
        let want = a + b;
        assert_eq!(
            got.to_bits(),
            want.to_bits(),
            "trial {trial}: addsd native = {got}, want {want}"
        );
        // addsd preserves the upper 64 bits of xmm0.
        assert_eq!(outbuf[1], 0xAAAA_BBBB_CCCC_DDDD, "trial {trial}: xmm0 high preserved");
    }
}

/// Compile a single-instruction function to a Program and run it through the
/// real `vm_run` runtime (not the stub), servicing any VM-exit natively.
/// Returns the final `Ctx`. Used to prove the CPUID/RDTSC/XGETBV exits are
/// serviced and the VM resumes to completion.
fn run_through_runtime(bytes: &[u8], gpr: [u64; 16]) -> Ctx {
    let (_lifted, prog) = compile_func(bytes);
    let mut ctx = Ctx { gpr, rflags: 0x202, xmm: [0u64; 32] };
    #[allow(unsafe_code)]
    unsafe {
        vm_run(
            &mut ctx as *mut Ctx,
            prog.code.as_ptr(),
            prog.code.len(),
            prog.n_regs,
        );
    }
    ctx
}

#[test]
fn cpuid_exit_serviced_natively() {
    // CPUID with EAX=0 (vendor/highest-leaf) and EAX=1 (feature info): the VM
    // exits, vm_run runs the real CPUID, writes EAX/EBX/ECX/EDX back, and the
    // VM resumes to HALT. Compare against this host's own CPUID.
    for leaf in [0u32, 1u32] {
        let bytes = asm_func(|a| a.cpuid().map(|_| ()));
        let mut gpr = [0u64; 16];
        gpr[0] = leaf as u64; // RAX
        gpr[1] = 0; // RCX (subleaf)
        let ctx = run_through_runtime(&bytes, gpr);
        let r = core::arch::x86_64::__cpuid_count(leaf, 0);
        assert_eq!(ctx.gpr[0], r.eax as u64, "leaf {leaf}: EAX");
        assert_eq!(ctx.gpr[3], r.ebx as u64, "leaf {leaf}: EBX");
        assert_eq!(ctx.gpr[1], r.ecx as u64, "leaf {leaf}: ECX");
        assert_eq!(ctx.gpr[2], r.edx as u64, "leaf {leaf}: EDX");
    }
}

#[test]
fn rdtsc_exit_serviced_natively() {
    // The serviced RDTSC must return a value within the window bracketed by two
    // real host reads — proving vm_run ran the real instruction (not a stub).
    let bytes = asm_func(|a| a.rdtsc().map(|_| ()));
    let before = unsafe { core::arch::x86_64::_rdtsc() };
    let ctx = run_through_runtime(&bytes, [0u64; 16]);
    let after = unsafe { core::arch::x86_64::_rdtsc() };
    let tsc = (ctx.gpr[0] & 0xFFFF_FFFF) | (ctx.gpr[2] << 32); // EDX:EAX
    assert!(tsc >= before && tsc <= after, "rdtsc {tsc} not in [{before}, {after}]");
}

#[test]
fn xgetbv_exit_serviced_natively() {
    // XGETBV with ECX=0 reads XCR0; compare against the host's own XCR0.
    let bytes = asm_func(|a| a.xgetbv().map(|_| ()));
    let mut gpr = [0u64; 16];
    gpr[1] = 0; // ECX selects XCR0
    let ctx = run_through_runtime(&bytes, gpr);
    let xcr0 = unsafe { core::arch::x86_64::_xgetbv(0) };
    let got = (ctx.gpr[0] & 0xFFFF_FFFF) | (ctx.gpr[2] << 32); // EDX:EAX
    assert_eq!(got, xcr0, "xgetbv XCR0");
}
