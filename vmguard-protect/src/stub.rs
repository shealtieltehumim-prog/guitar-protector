//! The native **enter/exit stub** — the machine code that replaces a
//! virtualized function's entry. It snapshots the live CPU state into a
//! [`crate::runtime::Ctx`], calls [`crate::runtime::vm_run`] over the
//! function's bytecode, restores the (now result-bearing) CPU state, and
//! returns to the caller.
//!
//! P25 increment 2 generates the stub with the context, bytecode and runtime
//! addresses baked in as immediates, and verifies it by executing it natively
//! (the host is x86-64), proving a virtualized function returns the correct
//! result end-to-end — the milestone, minus the Windows-PE packaging, which is
//! the documented debt. In a real injected stub these absolute addresses are
//! resolved against the `.vmp0`/`.vmp1` sections and the image base; that
//! relocation step is a later increment.
//!
//! Register discipline: because the stub restores **every** GPR + RFLAGS from
//! the context it saved on entry, any register the function does not modify is
//! returned unchanged — so a well-behaved function's callee-saved registers are
//! preserved automatically, with no separate prologue/epilogue.

// x86 register encodings.
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;

/// Byte offset of `Ctx::rflags` (after the 16 GPRs).
const RFLAGS_OFF: i32 = 128;
/// Byte offset of `Ctx::xmm` (after rflags); XMM i occupies `XMM_OFF + i*16`.
const XMM_OFF: i32 = 136;

fn rex(w: bool, r: u8, x: u8, b: u8) -> u8 {
    0x40 | ((w as u8) << 3) | ((r & 1) << 2) | ((x & 1) << 1) | (b & 1)
}

#[derive(Default)]
struct Enc {
    out: Vec<u8>,
}
impl Enc {
    fn b(&mut self, v: u8) {
        self.out.push(v);
    }
    fn imm32(&mut self, v: i32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn imm64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    /// movabs reg, imm64
    fn movabs(&mut self, reg: u8, imm: u64) {
        self.b(rex(true, 0, 0, reg >> 3));
        self.b(0xB8 + (reg & 7));
        self.imm64(imm);
    }
    /// mov [base + disp32], src   (base ∈ {rax,rcx}: no SIB)
    fn store(&mut self, base: u8, disp: i32, src: u8) {
        self.b(rex(true, src >> 3, 0, base >> 3));
        self.b(0x89);
        self.b((0b10 << 6) | ((src & 7) << 3) | (base & 7));
        self.imm32(disp);
    }
    /// mov dst, [base + disp32]
    fn load(&mut self, dst: u8, base: u8, disp: i32) {
        self.b(rex(true, dst >> 3, 0, base >> 3));
        self.b(0x8B);
        self.b((0b10 << 6) | ((dst & 7) << 3) | (base & 7));
        self.imm32(disp);
    }
    /// mov [moffs64], rax  (A3)
    fn store_rax_abs(&mut self, abs: u64) {
        self.b(rex(true, 0, 0, 0));
        self.b(0xA3);
        self.imm64(abs);
    }
    fn push(&mut self, reg: u8) {
        if reg >= 8 {
            self.b(0x41);
        }
        self.b(0x50 + (reg & 7));
    }
    fn pop(&mut self, reg: u8) {
        if reg >= 8 {
            self.b(0x41);
        }
        self.b(0x58 + (reg & 7));
    }
    fn pushfq(&mut self) {
        self.b(0x9C);
    }
    fn popfq(&mut self) {
        self.b(0x9D);
    }
    /// sub rsp, imm8
    fn sub_rsp(&mut self, imm: u8) {
        self.b(0x48);
        self.b(0x83);
        self.b(0xEC);
        self.b(imm);
    }
    /// call rax
    fn call_rax(&mut self) {
        self.b(0xFF);
        self.b(0xD0);
    }
    fn ret(&mut self) {
        self.b(0xC3);
    }
    /// movups [base + disp32], xmmN   (base ∈ {rax}: mod=10, rm=000, no SIB)
    fn movups_store(&mut self, base: u8, disp: i32, xmm: u8) {
        debug_assert_eq!(base & 7, RAX & 7, "movups base must be rax");
        if xmm >= 8 {
            self.b(0x44); // REX.R for xmm8..15
        }
        self.b(0x0F);
        self.b(0x11);
        self.b(0x80 | ((xmm & 7) << 3)); // mod=10, reg=xmm&7, rm=000 (rax)
        self.imm32(disp);
    }
    /// movups xmmN, [base + disp32]
    fn movups_load(&mut self, xmm: u8, base: u8, disp: i32) {
        debug_assert_eq!(base & 7, RAX & 7, "movups base must be rax");
        if xmm >= 8 {
            self.b(0x44);
        }
        self.b(0x0F);
        self.b(0x10);
        self.b(0x80 | ((xmm & 7) << 3));
        self.imm32(disp);
    }
}

/// All 16 GPRs except RAX (saved via the moffs form) and RSP (handled
/// specially), in the order the save/restore loops walk.
const OTHER_GPRS: [u8; 14] = [RCX, RDX, RBX, RBP, RSI, RDI, 8, 9, 10, 11, 12, 13, 14, 15];

/// Generate the enter/exit stub. Addresses are baked as immediates:
/// `ctx_addr` → the [`crate::runtime::Ctx`], `code_addr`/`code_len`/`n_regs` →
/// the embedded program, `vm_run_addr` → [`crate::runtime::vm_run`].
pub fn make_stub(
    ctx_addr: u64,
    code_addr: u64,
    code_len: usize,
    n_regs: usize,
    vm_run_addr: u64,
) -> Vec<u8> {
    let mut e = Enc::default();

    // --- save CPU state into Ctx ---
    e.store_rax_abs(ctx_addr); // [ctx+0] = rax (frees rax)
    e.movabs(RAX, ctx_addr); // rax = &ctx
    e.store(RAX, (RCX as i32) * 8, RCX);
    e.store(RAX, (RDX as i32) * 8, RDX);
    e.store(RAX, (RBX as i32) * 8, RBX);
    e.store(RAX, (RSP as i32) * 8, RSP); // entry rsp
    e.store(RAX, (RBP as i32) * 8, RBP);
    e.store(RAX, (RSI as i32) * 8, RSI);
    e.store(RAX, (RDI as i32) * 8, RDI);
    for r in [8u8, 9, 10, 11, 12, 13, 14, 15] {
        e.store(RAX, (r as i32) * 8, r);
    }
    // packed rflags -> ctx (rcx already saved, reuse as scratch)
    e.pushfq();
    e.pop(RCX);
    e.store(RAX, RFLAGS_OFF, RCX);
    // XMM0..15 -> ctx (rax still = &ctx).
    for n in 0u8..16 {
        e.movups_store(RAX, XMM_OFF + (n as i32) * 16, n);
    }

    // --- call vm_run(ctx, code, code_len, n_regs)  [SysV: rdi,rsi,rdx,rcx] ---
    e.movabs(RDI, ctx_addr);
    e.movabs(RSI, code_addr);
    e.movabs(RDX, code_len as u64);
    e.movabs(RCX, n_regs as u64);
    e.sub_rsp(8); // entry rsp ≡ 8 mod 16 → ≡ 0 before the call
    e.movabs(RAX, vm_run_addr);
    e.call_rax();

    // --- restore CPU state from Ctx (result of the virtualized function) ---
    e.movabs(RAX, ctx_addr);
    // XMM first (rax = &ctx; independent of the GPR restores below).
    for n in 0u8..16 {
        e.movups_load(n, RAX, XMM_OFF + (n as i32) * 16);
    }
    // flags
    e.load(RCX, RAX, RFLAGS_OFF);
    e.push(RCX);
    e.popfq();
    for &r in &OTHER_GPRS {
        e.load(r, RAX, (r as i32) * 8);
    }
    e.load(RSP, RAX, (RSP as i32) * 8); // restore entry rsp
    e.load(RAX, RAX, 0); // rax last
    e.ret();

    e.out
}
