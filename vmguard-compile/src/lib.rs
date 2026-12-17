//! vmguard-compile — lower the `vmguard-lift` IR to `vm-core::x64vm` bytecode
//! (guitar-protector phase P24).
//!
//! This is the hinge of the binary-level protector: the lifter turns machine
//! code into IR (`Op`s over 16 GPRs + flags + memory), and this crate turns
//! that IR into the route-B VM's bytecode, which `vm-core::x64vm` executes.
//! Once the native stub generator (P25) enters this bytecode in place of the
//! original function, the protected binary runs the VM instead of the code.
//!
//! **Register layout.** The VM is a flat virtual register file; the compiler
//! pins a fixed mapping:
//! * virtual regs `0..=15` ← the 16 x86-64 GPRs (encoding order),
//! * virtual regs `16..=21` ← the six arithmetic flags CF,PF,AF,ZF,SF,OF,
//! * everything from `22` up ← freshly allocated scratch.
//!
//! **Correctness strategy.** The lifter ships a reference `Machine` that is
//! differentially verified against a real CPU (see `vmguard-lift`). The
//! compiler is verified by running the compiled bytecode and checking its
//! final GPRs, flags and memory against that `Machine` over randomized inputs
//! — so the chain `real CPU ≡ Machine ≡ compiled VM bytecode` is closed.
//!
//! **Increment 1 scope:** straight-line ops — MOV, the ALU ops
//! (ADD/SUB/AND/OR/XOR/CMP/TEST), the unary ops (INC/DEC/NEG/NOT), LEA,
//! LOAD/STORE, MOVZX/MOVSX/MOVSXD, SETcc, CMOVcc, XCHG. Control flow
//! (JMP/Jcc/RET-as-terminator), ADC/SBB and LAHF are the next increments and
//! currently return [`CompileError::Unsupported`].

use vm_core::x64vm::{Builder, MemWidth, Program, Reg};
use vm_core::x64vm::Label;
use vmguard_lift::{
    AluKind, AluSrc, BitCountKind, BitTestKind, BlsKind, CarryOp, Cc, DepKind, ExtSrc, FpArithKind, Gpr, Lifted, MaskKind,
    MemRef, MulKind, Op, Operand, RAX, RBX, RCX, RDI, RDX, RSI, RepPrefix, Rm, RotKind, ShiftKind,
    StringKind, UnKind, Width, XmmBitKind, XmmLaneKind, XmmMem, XmmShiftCount,
};

/// Virtual-register index of flag CF; PF,AF,ZF,SF,OF follow at 17..=21.
const CF: Reg = 16;
const PF: Reg = 17;
const AF: Reg = 18;
const ZF: Reg = 19;
const SF: Reg = 20;
const OF: Reg = 21;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// An IR op this increment does not lower yet.
    Unsupported(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::Unsupported(s) => write!(f, "cannot compile op yet: {s}"),
        }
    }
}
impl std::error::Error for CompileError {}

fn mem_width(w: Width) -> MemWidth {
    match w {
        Width::W8 => MemWidth::B1,
        Width::W16 => MemWidth::B2,
        Width::W32 => MemWidth::B4,
        Width::W64 => MemWidth::B8,
    }
}

fn width_mask(w: Width) -> u64 {
    match w {
        Width::W64 => u64::MAX,
        _ => (1u64 << w.bits()) - 1,
    }
}

struct Compiler {
    b: Builder,
    /// GPR i lives at virtual register i, so this is just identity, but kept
    /// explicit for clarity and in case the mapping is randomized later.
    gpr: [Reg; 16],
    zero: Reg,
    one: Reg,
}

impl Compiler {
    fn new() -> Self {
        let mut b = Builder::new();
        // Pin regs 0..=15 for GPRs and 16..=21 for flags (CF,PF,AF,ZF,SF,OF).
        let mut gpr = [0u16; 16];
        for g in gpr.iter_mut() {
            *g = b.reg();
        }
        for _ in 0..6 {
            b.reg();
        }
        debug_assert_eq!(gpr[0], 0);
        debug_assert_eq!(gpr[15], 15);
        // First scratch registers: two reusable constants.
        let zero = b.reg(); // 22
        let one = b.reg(); // 23
        b.mov_imm(zero, 0);
        b.mov_imm(one, 1);
        Compiler { b, gpr, zero, one }
    }

    fn imm(&mut self, v: u64) -> Reg {
        let r = self.b.reg();
        self.b.mov_imm(r, v);
        r
    }

    /// Read a GPR value masked to `width` (matching `Machine::read`).
    fn read_gpr(&mut self, g: Gpr, width: Width) -> Reg {
        let src = self.gpr[g.idx as usize];
        if width == Width::W64 {
            src
        } else {
            let m = self.imm(width_mask(width));
            let d = self.b.reg();
            self.b.and(d, src, m);
            d
        }
    }

    /// Evaluate a source operand to a value register at `width`
    /// (matching `Machine::operand`).
    fn operand(&mut self, op: Operand, width: Width) -> Reg {
        match op {
            Operand::Reg(g) => self.read_gpr(g, g.width),
            Operand::Imm(v) => self.imm(v & width_mask(width)),
        }
    }

    /// Write `val` into GPR `g` honouring x86 partial-register semantics.
    fn write_gpr(&mut self, g: Gpr, width: Width, val: Reg) {
        let dst = self.gpr[g.idx as usize];
        match width {
            Width::W64 => self.b.mov(dst, val),
            Width::W32 => {
                // zero-extend: dst = val & 0xFFFF_FFFF
                let m = self.imm(0xFFFF_FFFF);
                self.b.and(dst, val, m);
            }
            Width::W16 | Width::W8 => {
                // preserve upper bits: dst = (dst & !mask) | (val & mask)
                let mask = width_mask(width);
                let mreg = self.imm(mask);
                let keepreg = self.imm(!mask);
                let lo = self.b.reg();
                self.b.and(lo, val, mreg);
                let keep = self.b.reg();
                self.b.and(keep, dst, keepreg);
                self.b.or(dst, keep, lo);
            }
        }
    }

    /// Effective address `base + index*scale + disp`, scale via repeated ADD
    /// (the VM substrate has no shift/multiply yet; scale ∈ {1,2,4,8}).
    fn effective_addr(&mut self, m: &MemRef) -> Reg {
        let acc = self.b.reg();
        // start from base (or zero)
        match m.base {
            Some(i) => self.b.mov(acc, self.gpr[i as usize]),
            None => self.b.mov(acc, self.zero),
        }
        if let Some(i) = m.index {
            let idx = self.gpr[i as usize];
            let scaled = self.scale(idx, m.scale);
            let t = self.b.reg();
            self.b.add(t, acc, scaled);
            self.b.mov(acc, t);
        }
        if m.disp != 0 {
            let d = self.imm(m.disp as u64);
            let t = self.b.reg();
            self.b.add(t, acc, d);
            self.b.mov(acc, t);
        }
        acc
    }

    /// `src * scale` for scale ∈ {1,2,4,8}, built from doublings (ADD).
    fn scale(&mut self, src: Reg, scale: u8) -> Reg {
        let mut cur = src;
        let mut s = scale;
        while s > 1 {
            let d = self.b.reg();
            self.b.add(d, cur, cur); // double
            cur = d;
            s /= 2;
        }
        cur
    }

    fn clear_flag(&mut self, flag: Reg) {
        self.b.mov(flag, self.zero);
    }

    /// SF/ZF/PF from a result register at `width`.
    fn set_szp(&mut self, res: Reg, width: Width) {
        let w = mem_width(width);
        self.b.fzero(ZF, res, w);
        self.b.fsign(SF, res, w);
        self.b.fparity(PF, res);
    }

    fn lower_sub_flags(&mut self, a: Reg, b: Reg, width: Width) {
        let w = mem_width(width);
        let res = self.b.reg();
        self.b.sub(res, a, b);
        self.b.fcarry_sub(CF, a, b, w);
        self.b.fovf_sub(OF, a, b, res, w);
        self.b.faux_sub(AF, a, b);
        self.set_szp(res, width);
    }

    /// Compute `a <kind> b` at `width` into a fresh register, setting all flag
    /// registers exactly. Shared by register-only and memory ALU lowering.
    fn alu_compute(&mut self, kind: AluKind, a: Reg, b: Reg, width: Width) -> Reg {
        let w = mem_width(width);
        let res = self.b.reg();
        match kind {
            AluKind::Add => {
                self.b.add(res, a, b);
                self.b.fcarry_add(CF, a, b, w);
                self.b.fovf_add(OF, a, b, res, w);
                self.b.faux_add(AF, a, b);
                self.set_szp(res, width);
            }
            AluKind::Sub => {
                self.b.sub(res, a, b);
                self.b.fcarry_sub(CF, a, b, w);
                self.b.fovf_sub(OF, a, b, res, w);
                self.b.faux_sub(AF, a, b);
                self.set_szp(res, width);
            }
            AluKind::And => {
                self.b.and(res, a, b);
                self.clear_flag(CF);
                self.clear_flag(OF);
                self.clear_flag(AF);
                self.set_szp(res, width);
            }
            AluKind::Or => {
                self.b.or(res, a, b);
                self.clear_flag(CF);
                self.clear_flag(OF);
                self.clear_flag(AF);
                self.set_szp(res, width);
            }
            AluKind::Xor => {
                self.b.xor(res, a, b);
                self.clear_flag(CF);
                self.clear_flag(OF);
                self.clear_flag(AF);
                self.set_szp(res, width);
            }
            AluKind::Adc => {
                // Snapshot the incoming carry before we recompute CF.
                let cin = self.b.reg();
                self.b.mov(cin, CF);
                let t = self.b.reg();
                self.b.add(t, a, b);
                self.b.add(res, t, cin); // res = a + b + cin
                self.b.fcarry_addc(CF, a, b, cin, w);
                self.b.fovf_add(OF, a, b, res, w);
                self.b.faux_addc(AF, a, b, cin);
                self.set_szp(res, width);
            }
            AluKind::Sbb => {
                let cin = self.b.reg();
                self.b.mov(cin, CF);
                let t = self.b.reg();
                self.b.sub(t, a, b);
                self.b.sub(res, t, cin); // res = a - b - cin
                self.b.fcarry_subc(CF, a, b, cin, w);
                self.b.fovf_sub(OF, a, b, res, w);
                self.b.faux_subc(AF, a, b, cin);
                self.set_szp(res, width);
            }
        }
        res
    }

    fn lower_alu(&mut self, kind: AluKind, dst: Gpr, src: Operand, writeback: bool) {
        let width = dst.width;
        let a = self.read_gpr(dst, width);
        let b = self.operand(src, width);
        let res = self.alu_compute(kind, a, b, width);
        if writeback {
            self.write_gpr(dst, width, res);
        }
    }

    /// ALU where one operand is memory.
    fn lower_alumem(&mut self, kind: AluKind, dst: Rm, src: AluSrc, width: Width, writeback: bool) {
        let a = self.read_rm(dst, width);
        let b = self.read_alusrc(src, width);
        let res = self.alu_compute(kind, a, b, width);
        if writeback {
            self.write_rm(dst, width, res);
        }
    }

    fn read_rm(&mut self, rm: Rm, width: Width) -> Reg {
        match rm {
            Rm::Reg(g) => self.read_gpr(g, width),
            Rm::Mem(m) => {
                let addr = self.effective_addr(&m);
                let v = self.b.reg();
                self.b.load(v, addr, mem_width(width), false);
                v
            }
        }
    }
    fn read_alusrc(&mut self, src: AluSrc, width: Width) -> Reg {
        match src {
            AluSrc::Reg(g) => self.read_gpr(g, width),
            AluSrc::Imm(v) => self.imm(v & width_mask(width)),
            AluSrc::Mem(m) => {
                let addr = self.effective_addr(&m);
                let v = self.b.reg();
                self.b.load(v, addr, mem_width(width), false);
                v
            }
        }
    }
    fn write_rm(&mut self, rm: Rm, width: Width, val: Reg) {
        match rm {
            Rm::Reg(g) => self.write_gpr(g, width, val),
            Rm::Mem(m) => {
                let addr = self.effective_addr(&m);
                self.b.store(addr, val, mem_width(width));
            }
        }
    }

    /// Lower an immediate-count SHL/SHR/SAR with exact flags. CL-count shifts
    /// (runtime count) are not lowered yet.
    fn lower_shift(&mut self, kind: ShiftKind, dst: Gpr, count: Operand)
        -> Result<(), CompileError> {
        let width = dst.width;
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let cmask = if width == Width::W64 { 0x3F } else { 0x1F };
        let n = match count {
            Operand::Imm(v) => v & cmask,
            Operand::Reg(g) => {
                self.lower_shift_cl(kind, dst, g);
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(()); // no operand or flag change
        }
        let a = self.read_gpr(dst, width);
        let ncode = self.imm(n);
        let res = self.b.reg();
        match kind {
            ShiftKind::Shl => self.b.shl(res, a, ncode, w),
            ShiftKind::Shr => self.b.shr(res, a, ncode, w),
            ShiftKind::Sar => self.b.sar(res, a, ncode, w),
        }
        // CF = last bit shifted out.
        let one = self.one;
        let cf = {
            let shamt = match kind {
                ShiftKind::Shl => self.imm(bits - n), // bit (bits-n) of a
                ShiftKind::Shr | ShiftKind::Sar => self.imm(n - 1), // bit (n-1) of a
            };
            let t = self.b.reg();
            self.b.shr(t, a, shamt, w);
            let d = self.b.reg();
            self.b.and(d, t, one);
            d
        };
        self.b.mov(CF, cf);
        // OF defined only for a count of 1 (left unchanged otherwise).
        if n == 1 {
            let of = match kind {
                ShiftKind::Shl => {
                    // MSB(result) XOR CF
                    let shamt = self.imm(bits - 1);
                    let m = self.b.reg();
                    self.b.shr(m, res, shamt, w);
                    let msb = self.b.reg();
                    self.b.and(msb, m, one);
                    let x = self.b.reg();
                    self.b.xor(x, msb, cf);
                    x
                }
                ShiftKind::Shr => {
                    // MSB of the original operand
                    let shamt = self.imm(bits - 1);
                    let m = self.b.reg();
                    self.b.shr(m, a, shamt, w);
                    let msb = self.b.reg();
                    self.b.and(msb, m, one);
                    msb
                }
                ShiftKind::Sar => self.zero,
            };
            self.b.mov(OF, of);
        }
        self.set_szp(res, width);
        // AF left undefined (unchanged).
        self.write_gpr(dst, width, res);
        Ok(())
    }

    /// Lower an immediate-count ROL/ROR. Rotates affect only CF and OF; built
    /// from `SHL`/`SHR`/`OR` on the VM substrate (no rotate opcode needed).
    fn lower_rotate(&mut self, kind: RotKind, dst: Gpr, count: Operand)
        -> Result<(), CompileError> {
        let width = dst.width;
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let cmask = if width == Width::W64 { 0x3F } else { 0x1F };
        let n = match count {
            Operand::Imm(v) => v & cmask,
            Operand::Reg(g) => {
                self.lower_rotate_cl(kind, dst, g);
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(());
        }
        let a = self.read_gpr(dst, width);
        let ln = self.imm(n);
        let rn = self.imm(bits - n);
        let res = self.b.reg();
        {
            let t1 = self.b.reg();
            let t2 = self.b.reg();
            match kind {
                RotKind::Rol => {
                    self.b.shl(t1, a, ln, w);
                    self.b.shr(t2, a, rn, w);
                }
                RotKind::Ror => {
                    self.b.shr(t1, a, ln, w);
                    self.b.shl(t2, a, rn, w);
                }
            }
            self.b.or(res, t1, t2);
        }
        let one = self.one;
        // CF: ROL → LSB(res); ROR → MSB(res).
        let cf = match kind {
            RotKind::Rol => {
                let d = self.b.reg();
                self.b.and(d, res, one);
                d
            }
            RotKind::Ror => {
                let shamt = self.imm(bits - 1);
                let m = self.b.reg();
                self.b.shr(m, res, shamt, w);
                let d = self.b.reg();
                self.b.and(d, m, one);
                d
            }
        };
        self.b.mov(CF, cf);
        if n == 1 {
            // msb(res)
            let shamt = self.imm(bits - 1);
            let mtmp = self.b.reg();
            self.b.shr(mtmp, res, shamt, w);
            let msb = self.b.reg();
            self.b.and(msb, mtmp, one);
            let of = match kind {
                RotKind::Rol => {
                    // MSB(res) XOR CF
                    let x = self.b.reg();
                    self.b.xor(x, msb, cf);
                    x
                }
                RotKind::Ror => {
                    // MSB(res) XOR bit(bits-2)(res)
                    let shamt2 = self.imm(bits - 2);
                    let m2 = self.b.reg();
                    self.b.shr(m2, res, shamt2, w);
                    let b2 = self.b.reg();
                    self.b.and(b2, m2, one);
                    let x = self.b.reg();
                    self.b.xor(x, msb, b2);
                    x
                }
            };
            self.b.mov(OF, of);
        }
        // SF/ZF/PF/AF left unchanged (rotates do not touch them).
        self.write_gpr(dst, width, res);
        Ok(())
    }

    /// `mask ? cand : old`, where `mask` is 0 or all-ones and `cand`/`old` are
    /// 0/1 flag values. Used to apply a flag conditionally (on a runtime
    /// count) without a branch.
    fn select_mask(&mut self, mask: Reg, cand: Reg, old: Reg) -> Reg {
        let nm = self.b.reg();
        self.b.not(nm, mask);
        let x = self.b.reg();
        self.b.and(x, mask, cand);
        let y = self.b.reg();
        self.b.and(y, nm, old);
        let r = self.b.reg();
        self.b.or(r, x, y);
        r
    }

    /// Runtime-count (CL) SHL/SHR/SAR. The count masks to 5/6 bits; a zero
    /// count leaves flags unchanged (mask-selected), OF is applied only when
    /// the count is 1, AF is left undefined. Matches `Machine` exactly.
    fn lower_shift_cl(&mut self, kind: ShiftKind, dst: Gpr, cl: Gpr) {
        let width = dst.width;
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let cmask = if width == Width::W64 { 0x3F } else { 0x1F };
        let one = self.one;
        let a = self.read_gpr(dst, width);
        let clv = self.read_gpr(cl, Width::W8);
        let cmr = self.imm(cmask);
        let n = self.b.reg();
        self.b.and(n, clv, cmr); // masked count
        let res = self.b.reg();
        match kind {
            ShiftKind::Shl => self.b.shl(res, a, n, w),
            ShiftKind::Shr => self.b.shr(res, a, n, w),
            ShiftKind::Sar => self.b.sar(res, a, n, w),
        }
        // nz = (n != 0) → mask of all-ones when the shift actually happened.
        let isz = self.b.reg();
        self.b.fzero(isz, n, MemWidth::B1);
        let nz = self.b.reg();
        self.b.xor(nz, isz, one);
        let mask_nz = self.b.reg();
        self.b.neg(mask_nz, nz);
        // CF candidate (garbage for n==0, discarded by the select).
        let cf_cand = {
            let shamt = self.b.reg();
            match kind {
                ShiftKind::Shl => {
                    let bi = self.imm(bits);
                    self.b.sub(shamt, bi, n); // bits - n
                }
                ShiftKind::Shr | ShiftKind::Sar => self.b.sub(shamt, n, one), // n - 1
            }
            let t = self.b.reg();
            self.b.shr(t, a, shamt, w);
            let d = self.b.reg();
            self.b.and(d, t, one);
            d
        };
        let newcf = self.select_mask(mask_nz, cf_cand, CF);
        self.b.mov(CF, newcf);
        // SF/ZF/PF from the result, applied only when n != 0.
        let zf_cand = self.b.reg();
        self.b.fzero(zf_cand, res, w);
        let nzf = self.select_mask(mask_nz, zf_cand, ZF);
        self.b.mov(ZF, nzf);
        let sf_cand = self.b.reg();
        self.b.fsign(sf_cand, res, w);
        let nsf = self.select_mask(mask_nz, sf_cand, SF);
        self.b.mov(SF, nsf);
        let pf_cand = self.b.reg();
        self.b.fparity(pf_cand, res);
        let npf = self.select_mask(mask_nz, pf_cand, PF);
        self.b.mov(PF, npf);
        // OF, applied only when n == 1.
        let nm1 = self.b.reg();
        self.b.xor(nm1, n, one);
        let iso = self.b.reg();
        self.b.fzero(iso, nm1, MemWidth::B1);
        let mask_one = self.b.reg();
        self.b.neg(mask_one, iso);
        let of_cand = match kind {
            ShiftKind::Shl => {
                let shamt = self.imm(bits - 1);
                let m = self.b.reg();
                self.b.shr(m, res, shamt, w);
                let msb = self.b.reg();
                self.b.and(msb, m, one);
                let x = self.b.reg();
                self.b.xor(x, msb, cf_cand);
                x
            }
            ShiftKind::Shr => {
                let shamt = self.imm(bits - 1);
                let m = self.b.reg();
                self.b.shr(m, a, shamt, w);
                let msb = self.b.reg();
                self.b.and(msb, m, one);
                msb
            }
            ShiftKind::Sar => self.zero,
        };
        let nof = self.select_mask(mask_one, of_cand, OF);
        self.b.mov(OF, nof);
        self.write_gpr(dst, width, res);
    }

    /// Runtime-count (CL) ROL/ROR. Rotates affect only CF and OF; a zero count
    /// leaves them unchanged; OF only for a count of 1.
    fn lower_rotate_cl(&mut self, kind: RotKind, dst: Gpr, cl: Gpr) {
        let width = dst.width;
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let cmask = if width == Width::W64 { 0x3F } else { 0x1F };
        let one = self.one;
        let a = self.read_gpr(dst, width);
        let clv = self.read_gpr(cl, Width::W8);
        let cmr = self.imm(cmask);
        let n = self.b.reg();
        self.b.and(n, clv, cmr);
        // res = rotate(a, n): for n==0 the two shift amounts are n and bits-n;
        // bits-0 == bits, which the VM shift masks back to 0, so both halves
        // equal `a` and OR gives `a` — correct no-op.
        let rn = self.b.reg();
        {
            let bi = self.imm(bits);
            self.b.sub(rn, bi, n); // bits - n
        }
        let res = self.b.reg();
        {
            let t1 = self.b.reg();
            let t2 = self.b.reg();
            match kind {
                RotKind::Rol => {
                    self.b.shl(t1, a, n, w);
                    self.b.shr(t2, a, rn, w);
                }
                RotKind::Ror => {
                    self.b.shr(t1, a, n, w);
                    self.b.shl(t2, a, rn, w);
                }
            }
            self.b.or(res, t1, t2);
        }
        // nz / is-one masks.
        let isz = self.b.reg();
        self.b.fzero(isz, n, MemWidth::B1);
        let nz = self.b.reg();
        self.b.xor(nz, isz, one);
        let mask_nz = self.b.reg();
        self.b.neg(mask_nz, nz);
        // CF: ROL → LSB(res), ROR → MSB(res).
        let cf_cand = match kind {
            RotKind::Rol => {
                let d = self.b.reg();
                self.b.and(d, res, one);
                d
            }
            RotKind::Ror => {
                let shamt = self.imm(bits - 1);
                let m = self.b.reg();
                self.b.shr(m, res, shamt, w);
                let d = self.b.reg();
                self.b.and(d, m, one);
                d
            }
        };
        let newcf = self.select_mask(mask_nz, cf_cand, CF);
        self.b.mov(CF, newcf);
        // OF only for n == 1.
        let nm1 = self.b.reg();
        self.b.xor(nm1, n, one);
        let iso = self.b.reg();
        self.b.fzero(iso, nm1, MemWidth::B1);
        let mask_one = self.b.reg();
        self.b.neg(mask_one, iso);
        let shamt = self.imm(bits - 1);
        let mtmp = self.b.reg();
        self.b.shr(mtmp, res, shamt, w);
        let msb = self.b.reg();
        self.b.and(msb, mtmp, one);
        let of_cand = match kind {
            RotKind::Rol => {
                let x = self.b.reg();
                self.b.xor(x, msb, cf_cand);
                x
            }
            RotKind::Ror => {
                let shamt2 = self.imm(bits - 2);
                let m2 = self.b.reg();
                self.b.shr(m2, res, shamt2, w);
                let b2 = self.b.reg();
                self.b.and(b2, m2, one);
                let x = self.b.reg();
                self.b.xor(x, msb, b2);
                x
            }
        };
        let nof = self.select_mask(mask_one, of_cand, OF);
        self.b.mov(OF, nof);
        self.write_gpr(dst, width, res);
    }

    /// Lower an immediate-count RCL/RCR with exact flags. CF is one extra bit
    /// beyond the operand, so together they form a `width+1`-bit ring; see
    /// the module-level derivation in `lower_rotate_carry_cl`'s sibling
    /// comment. CL-count RCL/RCR are lowered by `lower_rotate_carry_cl`.
    fn lower_rotate_carry(&mut self, kind: RotKind, dst: Gpr, count: Operand)
        -> Result<(), CompileError> {
        let width = dst.width;
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let cmask = if width == Width::W64 { 0x3F } else { 0x1F };
        let n = match count {
            Operand::Imm(v) => v & cmask,
            Operand::Reg(g) => {
                self.lower_rotate_carry_cl(kind, dst, g);
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(()); // no operand or flag change
        }
        let a = self.read_gpr(dst, width);
        let one = self.one;
        let t1 = self.b.reg();
        let t2 = self.b.reg();
        // The "wrap-around" term is a shift by `bits - n + 1`, which hits
        // exactly `bits` when n == 1 — the VM's shift opcodes mask the count
        // mod `bits`, so a literal shift by `bits` returns the input
        // unchanged rather than 0. Short-circuit that one case to the zero
        // register instead (every other n keeps the shift amount in
        // [1, bits-1], where the VM's masking is a no-op).
        let t3 = if n == 1 {
            self.zero
        } else {
            let t3 = self.b.reg();
            let sh = self.imm(bits - n + 1);
            match kind {
                RotKind::Rol => self.b.shr(t3, a, sh, w),
                RotKind::Ror => self.b.shl(t3, a, sh, w),
            }
            t3
        };
        match kind {
            RotKind::Rol => {
                let ln = self.imm(n);
                self.b.shl(t1, a, ln, w);
                let sh2 = self.imm(n - 1);
                self.b.shl(t2, CF, sh2, w);
            }
            RotKind::Ror => {
                let ln = self.imm(n);
                self.b.shr(t1, a, ln, w);
                let sh2 = self.imm(bits - n);
                self.b.shl(t2, CF, sh2, w);
            }
        }
        let tmp = self.b.reg();
        self.b.or(tmp, t1, t2);
        let res = self.b.reg();
        self.b.or(res, tmp, t3);
        // CF: the bit of the ORIGINAL operand that rotates into the carry —
        // bit(bits-n) for RCL, bit(n-1) for RCR.
        let cf = {
            let shamt = match kind {
                RotKind::Rol => self.imm(bits - n),
                RotKind::Ror => self.imm(n - 1),
            };
            let m = self.b.reg();
            self.b.shr(m, a, shamt, w);
            let d = self.b.reg();
            self.b.and(d, m, one);
            d
        };
        self.b.mov(CF, cf);
        if n == 1 {
            let shamt = self.imm(bits - 1);
            let mtmp = self.b.reg();
            self.b.shr(mtmp, res, shamt, w);
            let msb = self.b.reg();
            self.b.and(msb, mtmp, one);
            let of = match kind {
                RotKind::Rol => {
                    let x = self.b.reg();
                    self.b.xor(x, msb, cf);
                    x
                }
                RotKind::Ror => {
                    let shamt2 = self.imm(bits - 2);
                    let m2 = self.b.reg();
                    self.b.shr(m2, res, shamt2, w);
                    let b2 = self.b.reg();
                    self.b.and(b2, m2, one);
                    let x = self.b.reg();
                    self.b.xor(x, msb, b2);
                    x
                }
            };
            self.b.mov(OF, of);
        }
        // SF/ZF/PF/AF left unchanged (RCL/RCR do not touch them).
        self.write_gpr(dst, width, res);
        Ok(())
    }

    /// Runtime-count (CL) RCL/RCR.
    ///
    /// **Derivation.** CF is one extra bit beyond the `width`-bit operand, so
    /// together they form a `width+1`-bit ring; rotating it left/right by `n`
    /// and splitting the result back into `(new_a, new_cf)` gives (for
    /// `1 <= n <= bits-1` — the only range `n` can take here, since the 5/6-bit
    /// count mask this lifter uses is always `< bits+1`, so the `MOD (bits+1)`
    /// the ISA defines is a no-op; see `vmguard-lift::Machine::rotate_carry`):
    /// * RCL: `new_cf = bit(bits-n)(a)`;
    ///   `new_a = (a<<n) | (cf<<(n-1)) | (a>>(bits-n+1))`.
    /// * RCR: `new_cf = bit(n-1)(a)`;
    ///   `new_a = (a>>n) | (cf<<(bits-n)) | (a<<(bits-n+1))`.
    ///
    /// Unlike plain ROL/ROR's CL lowering, `new_a` does not reduce to the
    /// unmodified `a` at `n == 0` on its own (the carry-bit term doesn't
    /// vanish by itself), so the destination value itself — not just the
    /// flags — is mask-selected on `n != 0`. OF is mask-selected on `n == 1`,
    /// matching plain ROL/ROR's CL lowering (and the `a >> (bits-n+1)` term
    /// at `n == 1` would wrap the same way the immediate-count version special
    /// -cases, so it too is mask-selected to 0 there instead).
    fn lower_rotate_carry_cl(&mut self, kind: RotKind, dst: Gpr, cl: Gpr) {
        let width = dst.width;
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let cmask = if width == Width::W64 { 0x3F } else { 0x1F };
        let one = self.one;
        let a = self.read_gpr(dst, width);
        let clv = self.read_gpr(cl, Width::W8);
        let cmr = self.imm(cmask);
        let n = self.b.reg();
        self.b.and(n, clv, cmr);

        // nz = (n != 0), is_one = (n == 1), as all-ones/all-zero masks.
        let isz = self.b.reg();
        self.b.fzero(isz, n, MemWidth::B1);
        let nz = self.b.reg();
        self.b.xor(nz, isz, one);
        let mask_nz = self.b.reg();
        self.b.neg(mask_nz, nz);
        let nm1 = self.b.reg();
        self.b.xor(nm1, n, one);
        let iso = self.b.reg();
        self.b.fzero(iso, nm1, MemWidth::B1);
        let mask_one = self.b.reg();
        self.b.neg(mask_one, iso);

        let bi = self.imm(bits);
        let bits_minus_n = self.b.reg();
        self.b.sub(bits_minus_n, bi, n);
        let n_minus_1 = self.b.reg();
        self.b.sub(n_minus_1, n, one);

        let t1 = self.b.reg();
        let t2 = self.b.reg();
        let t3_raw = self.b.reg();
        match kind {
            RotKind::Rol => {
                self.b.shl(t1, a, n, w);
                self.b.shl(t2, CF, n_minus_1, w);
                let sh = self.b.reg();
                self.b.add(sh, bits_minus_n, one);
                self.b.shr(t3_raw, a, sh, w);
            }
            RotKind::Ror => {
                self.b.shr(t1, a, n, w);
                self.b.shl(t2, CF, bits_minus_n, w);
                let sh = self.b.reg();
                self.b.add(sh, bits_minus_n, one);
                self.b.shl(t3_raw, a, sh, w);
            }
        }
        // Force the wrap-around term to 0 exactly when n == 1 (see doc comment).
        let t3 = self.select_mask(mask_one, self.zero, t3_raw);
        let tmp = self.b.reg();
        self.b.or(tmp, t1, t2);
        let cand = self.b.reg();
        self.b.or(cand, tmp, t3);

        // CF candidate from the ORIGINAL a (garbage, and discarded below, at n==0).
        let cf_cand = {
            let shamt = match kind {
                RotKind::Rol => bits_minus_n,
                RotKind::Ror => n_minus_1,
            };
            let m = self.b.reg();
            self.b.shr(m, a, shamt, w);
            let d = self.b.reg();
            self.b.and(d, m, one);
            d
        };

        // OF candidate from the rotated candidate result (only selected at n==1,
        // where `cand` already equals the true result).
        let shamt = self.imm(bits - 1);
        let mtmp = self.b.reg();
        self.b.shr(mtmp, cand, shamt, w);
        let msb = self.b.reg();
        self.b.and(msb, mtmp, one);
        let of_cand = match kind {
            RotKind::Rol => {
                let x = self.b.reg();
                self.b.xor(x, msb, cf_cand);
                x
            }
            RotKind::Ror => {
                let shamt2 = self.imm(bits - 2);
                let m2 = self.b.reg();
                self.b.shr(m2, cand, shamt2, w);
                let b2 = self.b.reg();
                self.b.and(b2, m2, one);
                let x = self.b.reg();
                self.b.xor(x, msb, b2);
                x
            }
        };

        let newcf = self.select_mask(mask_nz, cf_cand, CF);
        let newof = self.select_mask(mask_one, of_cand, OF);
        let newres = self.select_mask(mask_nz, cand, a);
        self.b.mov(CF, newcf);
        self.b.mov(OF, newof);
        self.write_gpr(dst, width, newres);
    }

    /// Lower 2-/3-operand IMUL: `dst = a * b` with CF=OF on signed overflow.
    /// `dst = av * bv` (low `width` bits), CF=OF=signed-overflow. Shared by the
    /// register/immediate and memory-source IMUL lowerings.
    fn imul_from_vals(&mut self, dst: Gpr, av: Reg, bv: Reg, width: Width) {
        let w = mem_width(width);
        let res = self.b.reg();
        self.b.mul_lo(res, av, bv, w);
        let ovf = self.b.reg();
        self.b.imul_ovf(ovf, av, bv, w);
        self.b.mov(CF, ovf);
        self.b.mov(OF, ovf);
        // SF/ZF/PF/AF undefined (left unchanged).
        self.write_gpr(dst, width, res);
    }

    fn lower_imul(&mut self, dst: Gpr, a: Operand, b: Operand) {
        let width = dst.width;
        let av = self.operand(a, width);
        let bv = self.operand(b, width);
        self.imul_from_vals(dst, av, bv, width);
    }

    fn lower_imul_mem(&mut self, dst: Gpr, mem: &MemRef, other: Operand, width: Width) {
        let addr = self.effective_addr(mem);
        let av = self.b.reg();
        self.b.load(av, addr, mem_width(width), false);
        let bv = self.operand(other, width);
        self.imul_from_vals(dst, av, bv, width);
    }

    /// Lower 1-operand MUL/IMUL: `RDX:RAX = RAX * src`. CF=OF when the high
    /// half is significant; SF/ZF/PF/AF undefined.
    fn lower_mulwide(&mut self, signed: bool, src: AluSrc, width: Width) {
        let w = mem_width(width);
        let rax = Gpr { idx: RAX, width };
        let a = self.read_gpr(rax, width);
        let b = self.read_alusrc(src, width);
        let low = self.b.reg();
        self.b.mul_lo(low, a, b, w);
        let high = self.b.reg();
        let ovf = self.b.reg();
        if signed {
            self.b.imul_hi(high, a, b, w);
            // Same "does the signed product fit in `width` bits" condition
            // as 2-/3-operand IMUL.
            self.b.imul_ovf(ovf, a, b, w);
        } else {
            self.b.mul_hi(high, a, b, w);
            let hi_zero = self.b.reg();
            self.b.fzero(hi_zero, high, w);
            self.b.not(ovf, hi_zero);
        }
        self.b.mov(CF, ovf);
        self.b.mov(OF, ovf);
        // SF/ZF/PF/AF undefined (left unchanged).
        self.write_gpr(rax, width, low);
        self.write_gpr(Gpr { idx: RDX, width }, width, high);
    }

    /// Lower 1-operand DIV/IDIV: `RDX:RAX / src`, quotient → RAX, remainder
    /// → RDX. All flags undefined (left unchanged). `DIV_Q`/`DIV_R` (or
    /// `IDIV_Q`/`IDIV_R`) do the actual division in the VM itself — there is
    /// no bytecode-level divide primitive to build this from, unlike every
    /// other op so far — and raise `VmError::DivideFault` on divisor 0 or a
    /// quotient overflow, aborting the run exactly as the real CPU's `#DE`
    /// aborts the instruction: no RAX/RDX write happens either way.
    fn lower_divrem(&mut self, signed: bool, src: AluSrc, width: Width) {
        let w = mem_width(width);
        let rax = Gpr { idx: RAX, width };
        let rdx = Gpr { idx: RDX, width };
        let lo = self.read_gpr(rax, width);
        let hi = self.read_gpr(rdx, width);
        let divisor = self.read_alusrc(src, width);
        let q = self.b.reg();
        let r = self.b.reg();
        if signed {
            self.b.idiv_q(q, hi, lo, divisor, w);
            self.b.idiv_r(r, hi, lo, divisor, w);
        } else {
            self.b.div_q(q, hi, lo, divisor, w);
            self.b.div_r(r, hi, lo, divisor, w);
        }
        self.write_gpr(rax, width, q);
        self.write_gpr(rdx, width, r);
    }

    /// Lower CDQ/CQO: `RDX = RAX's sign bit ? width.mask() : 0`.
    fn lower_extend_rdx(&mut self, width: Width) {
        let w = mem_width(width);
        let bits = width.bits() as u64;
        let a = self.read_gpr(Gpr { idx: RAX, width }, width);
        let shamt = self.imm(bits - 1);
        let sb = self.b.reg();
        self.b.shr(sb, a, shamt, w);
        let bit = self.b.reg();
        self.b.and(bit, sb, self.one);
        let res = self.b.reg();
        self.b.neg(res, bit);
        self.write_gpr(Gpr { idx: RDX, width }, width, res);
    }

    /// `rsp -= 8; [rsp] = src`. (RSP is GPR index 4.)
    fn lower_push(&mut self, src: Operand) {
        // Snapshot the value first: read_gpr returns the live RSP register for
        // W64, so `push rsp` would otherwise store the decremented value.
        let v0 = self.operand(src, Width::W64);
        let v = self.b.reg();
        self.b.mov(v, v0);
        let sp = self.gpr[4];
        let eight = self.imm(8);
        let nsp = self.b.reg();
        self.b.sub(nsp, sp, eight);
        self.b.mov(sp, nsp);
        self.b.store(nsp, v, MemWidth::B8);
    }

    /// `dst = [rsp]; rsp += 8`.
    fn lower_pop(&mut self, dst: Gpr) {
        let sp = self.gpr[4];
        let v = self.b.reg();
        self.b.load(v, sp, MemWidth::B8, false);
        let eight = self.imm(8);
        let nsp = self.b.reg();
        self.b.add(nsp, sp, eight);
        self.b.mov(sp, nsp);
        // Written last, so `pop rsp` correctly ends with rsp = the loaded value.
        self.write_gpr(dst, Width::W64, v);
    }

    fn lower_string(&mut self, kind: StringKind, width: Width, prefix: RepPrefix) {
        let mw = mem_width(width);
        let step = self.imm(width.bits() as u64 / 8);
        let si = self.gpr[RSI as usize];
        let di = self.gpr[RDI as usize];
        let cx = self.gpr[RCX as usize];
        let has_rep = prefix != RepPrefix::None;

        let done = self.b.new_label();
        let body = self.b.new_label();

        if has_rep {
            let cxz = self.b.reg();
            self.b.fzero(cxz, cx, MemWidth::B8);
            self.b.jcc(cxz, done);
        }

        self.b.bind(body);

        match kind {
            StringKind::Movs => {
                let v = self.b.reg();
                self.b.load(v, si, mw, false);
                self.b.store(di, v, mw);
                let nsi = self.b.reg();
                self.b.add(nsi, si, step);
                self.b.mov(si, nsi);
                let ndi = self.b.reg();
                self.b.add(ndi, di, step);
                self.b.mov(di, ndi);
            }
            StringKind::Stos => {
                let v = self.read_gpr(Gpr { idx: RAX, width }, width);
                self.b.store(di, v, mw);
                let ndi = self.b.reg();
                self.b.add(ndi, di, step);
                self.b.mov(di, ndi);
            }
            StringKind::Lods => {
                let v = self.b.reg();
                self.b.load(v, si, mw, false);
                self.write_gpr(Gpr { idx: RAX, width }, width, v);
                let nsi = self.b.reg();
                self.b.add(nsi, si, step);
                self.b.mov(si, nsi);
            }
            StringKind::Cmps => {
                let a = self.b.reg();
                self.b.load(a, si, mw, false);
                let b = self.b.reg();
                self.b.load(b, di, mw, false);
                self.lower_sub_flags(a, b, width);
                let nsi = self.b.reg();
                self.b.add(nsi, si, step);
                self.b.mov(si, nsi);
                let ndi = self.b.reg();
                self.b.add(ndi, di, step);
                self.b.mov(di, ndi);
            }
            StringKind::Scas => {
                let a = self.read_gpr(Gpr { idx: RAX, width }, width);
                let b = self.b.reg();
                self.b.load(b, di, mw, false);
                self.lower_sub_flags(a, b, width);
                let ndi = self.b.reg();
                self.b.add(ndi, di, step);
                self.b.mov(di, ndi);
            }
        }

        if has_rep {
            let one = self.imm(1);
            let ncx = self.b.reg();
            self.b.sub(ncx, cx, one);
            self.b.mov(cx, ncx);
            let cxz = self.b.reg();
            self.b.fzero(cxz, cx, MemWidth::B8);
            let not_zero = self.b.reg();
            self.b.sub(not_zero, one, cxz);

            match prefix {
                RepPrefix::Repe => {
                    // Continue if RCX != 0 AND ZF == 1.
                    let cont = self.b.reg();
                    self.b.and(cont, not_zero, ZF);
                    self.b.jcc(cont, body);
                }
                RepPrefix::Repne => {
                    // Continue if RCX != 0 AND ZF == 0.
                    let zf_inv = self.b.reg();
                    self.b.sub(zf_inv, one, ZF);
                    let cont = self.b.reg();
                    self.b.and(cont, not_zero, zf_inv);
                    self.b.jcc(cont, body);
                }
                _ => {
                    // Plain REP: continue while RCX != 0.
                    self.b.jcc(not_zero, body);
                }
            }
        }

        self.b.bind(done);
    }

    /// Compute a unary op over input reg `a`, emitting the same flag effects as
    /// the register form, and return the result reg. Shared by the register and
    /// memory-operand lowerings.
    fn unary_compute(&mut self, kind: UnKind, a: Reg, width: Width) -> Reg {
        let w = mem_width(width);
        let res = self.b.reg();
        match kind {
            UnKind::Inc => {
                self.b.add(res, a, self.one);
                // INC leaves CF untouched; sets OF/AF/SZP.
                self.b.fovf_add(OF, a, self.one, res, w);
                self.b.faux_add(AF, a, self.one);
                self.set_szp(res, width);
            }
            UnKind::Dec => {
                self.b.sub(res, a, self.one);
                self.b.fovf_sub(OF, a, self.one, res, w);
                self.b.faux_sub(AF, a, self.one);
                self.set_szp(res, width);
            }
            UnKind::Neg => {
                // NEG == 0 - a: all flags as SUB(0, a).
                self.b.sub(res, self.zero, a);
                self.b.fcarry_sub(CF, self.zero, a, w);
                self.b.fovf_sub(OF, self.zero, a, res, w);
                self.b.faux_sub(AF, self.zero, a);
                self.set_szp(res, width);
            }
            UnKind::Not => {
                self.b.not(res, a); // NOT affects no flags
            }
            UnKind::Bswap => {
                // Byte reversal; no flags. nbytes = 4 or 8 (lift restricts width).
                let nbytes = (width.bits() / 8) as u8;
                self.b.bswap(res, a, nbytes);
            }
        }
        res
    }

    fn lower_unary(&mut self, kind: UnKind, dst: Gpr) {
        let width = dst.width;
        let a = self.read_gpr(dst, width);
        let res = self.unary_compute(kind, a, width);
        self.write_gpr(dst, width, res);
    }

    fn lower_unary_mem(&mut self, kind: UnKind, mem: &MemRef, width: Width) {
        let w = mem_width(width);
        let addr = self.effective_addr(mem);
        let a = self.b.reg();
        self.b.load(a, addr, w, false);
        let res = self.unary_compute(kind, a, width);
        self.b.store(addr, res, w);
    }

    /// Build a 0/1 condition value from the flag registers.
    fn eval_cc(&mut self, cc: Cc) -> Reg {
        let not = |c: &mut Compiler, x: Reg| {
            let d = c.b.reg();
            c.b.xor(d, x, c.one);
            d
        };
        let or = |c: &mut Compiler, x: Reg, y: Reg| {
            let d = c.b.reg();
            c.b.or(d, x, y);
            d
        };
        let xor = |c: &mut Compiler, x: Reg, y: Reg| {
            let d = c.b.reg();
            c.b.xor(d, x, y);
            d
        };
        // Copy a flag to a fresh reg so callers never alias a flag register.
        let f = |c: &mut Compiler, flag: Reg| {
            let d = c.b.reg();
            c.b.mov(d, flag);
            d
        };
        match cc {
            Cc::O => f(self, OF),
            Cc::No => {
                let o = f(self, OF);
                not(self, o)
            }
            Cc::B => f(self, CF),
            Cc::Ae => {
                let c = f(self, CF);
                not(self, c)
            }
            Cc::E => f(self, ZF),
            Cc::Ne => {
                let z = f(self, ZF);
                not(self, z)
            }
            Cc::Be => {
                let (c, z) = (f(self, CF), f(self, ZF));
                or(self, c, z)
            }
            Cc::A => {
                let (c, z) = (f(self, CF), f(self, ZF));
                let o = or(self, c, z);
                not(self, o)
            }
            Cc::S => f(self, SF),
            Cc::Ns => {
                let s = f(self, SF);
                not(self, s)
            }
            Cc::P => f(self, PF),
            Cc::Np => {
                let p = f(self, PF);
                not(self, p)
            }
            Cc::L => {
                let (s, o) = (f(self, SF), f(self, OF));
                xor(self, s, o)
            }
            Cc::Ge => {
                let (s, o) = (f(self, SF), f(self, OF));
                let ne = xor(self, s, o);
                not(self, ne)
            }
            Cc::Le => {
                let (s, o, z) = (f(self, SF), f(self, OF), f(self, ZF));
                let ne = xor(self, s, o);
                or(self, z, ne)
            }
            Cc::G => {
                let (s, o, z) = (f(self, SF), f(self, OF), f(self, ZF));
                let ne = xor(self, s, o);
                let le = or(self, z, ne);
                not(self, le)
            }
        }
    }

    /// Sign- or zero-extend the low `src_width` bits of `val` to 64 bits.
    fn extend(&mut self, val: Reg, src_width: Width, signed: bool) -> Reg {
        let mask = width_mask(src_width);
        let z = {
            let m = self.imm(mask);
            let d = self.b.reg();
            self.b.and(d, val, m);
            d
        };
        if !signed || src_width == Width::W64 {
            return z;
        }
        // sign-extend: hi = NEG(signbit) & !mask;  result = z | hi
        let sbit = self.b.reg();
        self.b.fsign(sbit, z, mem_width(src_width));
        let smask = self.b.reg();
        self.b.neg(smask, sbit); // 0 or all-ones
        let himask = self.imm(!mask);
        let hi = self.b.reg();
        self.b.and(hi, smask, himask);
        let out = self.b.reg();
        self.b.or(out, z, hi);
        out
    }

    fn lower(&mut self, op: &Op) -> Result<(), CompileError> {
        match op {
            Op::Mov { dst, src } => {
                let v = self.operand(*src, dst.width);
                self.write_gpr(*dst, dst.width, v);
            }
            Op::Alu { kind, dst, src, writeback } => {
                self.lower_alu(*kind, *dst, *src, *writeback);
            }
            Op::AluMem { kind, dst, src, width, writeback } => {
                self.lower_alumem(*kind, *dst, *src, *width, *writeback);
            }
            Op::Unary { kind, dst } => self.lower_unary(*kind, *dst),
            Op::UnaryMem { kind, mem, width } => self.lower_unary_mem(*kind, mem, *width),
            Op::Andn { dst, src1, src2, width } => {
                // dst = (~src1) & src2; flags like a logical AND.
                let a = self.read_gpr(*src1, *width);
                let b = self.read_alusrc(*src2, *width);
                let tmp = self.b.reg();
                self.b.not(tmp, a);
                let res = self.b.reg();
                self.b.and(res, tmp, b);
                self.clear_flag(CF);
                self.clear_flag(OF);
                self.clear_flag(AF);
                self.set_szp(res, *width);
                self.write_gpr(*dst, *width, res);
            }
            Op::Bls { kind, dst, src, width } => {
                let w = mem_width(*width);
                let s = self.read_alusrc(*src, *width);
                let res = self.b.reg();
                match kind {
                    BlsKind::Blsi => {
                        let neg = self.b.reg();
                        self.b.sub(neg, self.zero, s); // -src
                        self.b.and(res, s, neg);
                    }
                    BlsKind::Blsr => {
                        let t = self.b.reg();
                        self.b.sub(t, s, self.one); // src-1
                        self.b.and(res, s, t);
                    }
                    BlsKind::Blsmsk => {
                        let t = self.b.reg();
                        self.b.sub(t, s, self.one); // src-1
                        self.b.xor(res, s, t);
                    }
                }
                // CF: Blsi → (src != 0); Blsr/Blsmsk → (src == 0).
                match kind {
                    BlsKind::Blsi => {
                        let z = self.b.reg();
                        self.b.fzero(z, s, w);
                        self.b.xor(CF, z, self.one); // 1 - (src==0) = (src!=0)
                    }
                    _ => self.b.fzero(CF, s, w),
                }
                self.clear_flag(OF);
                self.clear_flag(AF);
                self.set_szp(res, *width);
                self.write_gpr(*dst, *width, res);
            }
            Op::ShiftX { kind, dst, src, count, width } => {
                // Flag-free shift; the VM shift op masks the count to width-1.
                let w = mem_width(*width);
                let a = self.read_alusrc(*src, *width);
                let cnt = self.read_gpr(*count, *width);
                let res = self.b.reg();
                match kind {
                    ShiftKind::Shl => self.b.shl(res, a, cnt, w),
                    ShiftKind::Shr => self.b.shr(res, a, cnt, w),
                    ShiftKind::Sar => self.b.sar(res, a, cnt, w),
                }
                self.write_gpr(*dst, *width, res);
            }
            Op::Rorx { dst, src, imm, width } => {
                // Flag-free rotate-right by imm, built from shr | shl.
                let bits = width.bits() as u64;
                let n = (*imm as u64) & (bits - 1);
                let a = self.read_alusrc(*src, *width);
                if n == 0 {
                    self.write_gpr(*dst, *width, a);
                } else {
                    let w = mem_width(*width);
                    let hi = self.b.reg();
                    let sh_n = self.imm(n);
                    self.b.shr(hi, a, sh_n, w); // a >> n
                    let lo = self.b.reg();
                    let sh_bn = self.imm(bits - n);
                    self.b.shl(lo, a, sh_bn, w); // a << (bits-n)
                    let res = self.b.reg();
                    self.b.or(res, hi, lo);
                    self.write_gpr(*dst, *width, res);
                }
            }
            Op::Bextr { dst, src, control, width } => {
                // Dedicated VM op does the dynamic start/len extraction; here we
                // model the flags: ZF per result, CF/OF/SF/AF/PF cleared.
                let val = self.read_alusrc(*src, *width);
                let ctl = self.gpr[control.idx as usize];
                let dst_r = self.gpr[dst.idx as usize];
                let nbytes = (width.bits() / 8) as u8;
                self.b.bextr(dst_r, val, ctl, nbytes);
                let w = mem_width(*width);
                self.b.fzero(ZF, dst_r, w);
                self.clear_flag(CF);
                self.clear_flag(OF);
                self.clear_flag(SF);
                self.clear_flag(AF);
                self.clear_flag(PF);
            }
            Op::BitDeposit { kind, dst, src, mask, width } => {
                // Dedicated VM op scatters/gathers bits through the mask; no flags.
                let maskv = self.read_alusrc(*mask, *width);
                let srcv = self.gpr[src.idx as usize];
                let dst_r = self.gpr[dst.idx as usize];
                let nbytes = (width.bits() / 8) as u8;
                match kind {
                    DepKind::Pdep => self.b.pdep(dst_r, srcv, maskv, nbytes),
                    DepKind::Pext => self.b.pext(dst_r, srcv, maskv, nbytes),
                }
            }
            Op::Bzhi { dst, src, index, width } => {
                // Dedicated VM op writes the result and CF (= N >= opsize); here
                // we model ZF/SF from the result and clear OF/AF/PF.
                let val = self.read_alusrc(*src, *width);
                let idx = self.gpr[index.idx as usize];
                let dst_r = self.gpr[dst.idx as usize];
                let nbytes = (width.bits() / 8) as u8;
                self.b.bzhi(dst_r, val, idx, CF, nbytes);
                let w = mem_width(*width);
                self.b.fzero(ZF, dst_r, w);
                self.b.fsign(SF, dst_r, w);
                self.clear_flag(OF);
                self.clear_flag(AF);
                self.clear_flag(PF);
            }
            Op::Mulx { dst_hi, dst_lo, src, width } => {
                // Unsigned wide multiply rDX * src; no flags. Write lo then hi so a
                // shared destination keeps the high half (per SDM).
                let w = mem_width(*width);
                let rdx = Gpr { idx: RDX, width: *width };
                let a = self.read_gpr(rdx, *width);
                let b = self.read_alusrc(*src, *width);
                let low = self.b.reg();
                self.b.mul_lo(low, a, b, w);
                let high = self.b.reg();
                self.b.mul_hi(high, a, b, w);
                self.write_gpr(*dst_lo, *width, low);
                self.write_gpr(*dst_hi, *width, high);
            }
            Op::Shift { kind, dst, count } => self.lower_shift(*kind, *dst, *count)?,
            Op::Rotate { kind, dst, count } => self.lower_rotate(*kind, *dst, *count)?,
            Op::RotateCarry { kind, dst, count } => self.lower_rotate_carry(*kind, *dst, *count)?,
            Op::Imul { dst, a, b } => self.lower_imul(*dst, *a, *b),
            Op::ImulMem { dst, mem, other, width } => {
                self.lower_imul_mem(*dst, mem, *other, *width)
            }
            Op::MulWide { signed, src, width } => self.lower_mulwide(*signed, *src, *width),
            Op::DivRem { signed, src, width } => self.lower_divrem(*signed, *src, *width),
            Op::ExtendRdx { width } => self.lower_extend_rdx(*width),
            Op::Push { src } => self.lower_push(*src),
            Op::Pop { dst } => self.lower_pop(*dst),
            Op::Lea { dst, mem } => {
                let addr = self.effective_addr(mem);
                self.write_gpr(*dst, dst.width, addr);
            }
            Op::Load { dst, mem } => {
                let addr = self.effective_addr(mem);
                let v = self.b.reg();
                self.b.load(v, addr, mem_width(dst.width), false);
                self.write_gpr(*dst, dst.width, v);
            }
            Op::Store { mem, src, width } => {
                let addr = self.effective_addr(mem);
                let v = self.operand(*src, *width);
                self.b.store(addr, v, mem_width(*width));
            }
            Op::Ext { dst, src, src_width, signed } => {
                let raw = match src {
                    ExtSrc::Reg(g) => self.read_gpr(*g, *src_width),
                    ExtSrc::Mem(m) => {
                        let addr = self.effective_addr(m);
                        let v = self.b.reg();
                        // LOAD can sign/zero-extend directly.
                        self.b.load(v, addr, mem_width(*src_width), *signed);
                        v
                    }
                };
                let ext = match src {
                    // memory load already extended; register needs explicit extend
                    ExtSrc::Mem(_) => raw,
                    ExtSrc::Reg(_) => self.extend(raw, *src_width, *signed),
                };
                self.write_gpr(*dst, dst.width, ext);
            }
            Op::Setcc { cc, dst } => {
                let cond = self.eval_cc(*cc);
                self.write_gpr(*dst, Width::W8, cond);
            }
            Op::SetccMem { cc, mem } => {
                let cond = self.eval_cc(*cc);
                let addr = self.effective_addr(mem);
                self.b.store(addr, cond, MemWidth::B1);
            }
            Op::Cmov { cc, dst, src } => {
                let cond = self.eval_cc(*cc);
                let srcval = self.operand(*src, dst.width);
                let dstval = self.read_gpr(*dst, dst.width);
                // sel = (NEG(cond) & src) | (~NEG(cond) & dst)
                let m = self.b.reg();
                self.b.neg(m, cond);
                let nm = self.b.reg();
                self.b.not(nm, m);
                let x = self.b.reg();
                self.b.and(x, m, srcval);
                let y = self.b.reg();
                self.b.and(y, nm, dstval);
                let sel = self.b.reg();
                self.b.or(sel, x, y);
                self.write_gpr(*dst, dst.width, sel);
            }
            Op::Xchg { a, b } => {
                // Snapshot both into fresh registers first: read_gpr returns the
                // live GPR register for W64, so writing `a` would otherwise
                // clobber `va` before it is stored into `b`.
                let va0 = self.read_gpr(*a, a.width);
                let va = self.b.reg();
                self.b.mov(va, va0);
                let vb0 = self.read_gpr(*b, b.width);
                let vb = self.b.reg();
                self.b.mov(vb, vb0);
                self.write_gpr(*a, a.width, vb);
                self.write_gpr(*b, b.width, va);
            }
            Op::XchgMem { reg, mem, width } => {
                // Capture the address once, load memory, store the register's old
                // value to it, then load the old memory value into the register.
                let w = mem_width(*width);
                let addr = self.effective_addr(mem);
                let vmem = self.b.reg();
                self.b.load(vmem, addr, w, false);
                let vreg = self.read_gpr(*reg, *width);
                self.b.store(addr, vreg, w);
                self.write_gpr(*reg, *width, vmem);
            }
            Op::Movbe { reg, mem, width, load } => {
                // Byte-reverse between register and memory via the BSWAP op
                // (nbytes ∈ {2,4,8}); no flags.
                let w = mem_width(*width);
                let nbytes = (width.bits() / 8) as u8;
                let addr = self.effective_addr(mem);
                if *load {
                    let v = self.b.reg();
                    self.b.load(v, addr, w, false);
                    let sw = self.b.reg();
                    self.b.bswap(sw, v, nbytes);
                    self.write_gpr(*reg, *width, sw);
                } else {
                    let v = self.read_gpr(*reg, *width);
                    let sw = self.b.reg();
                    self.b.bswap(sw, v, nbytes);
                    self.b.store(addr, sw, w);
                }
            }
            Op::Xadd { dst, src, width } => {
                // temp = dst + src (ADD flags); src = old dst; dst = temp.
                match dst {
                    Rm::Reg(g) => {
                        // Snapshot old dst: read_gpr hands back the live GPR for
                        // W64, and we must not clobber it before src is written.
                        let a0 = self.read_gpr(*g, *width);
                        let a = self.b.reg();
                        self.b.mov(a, a0);
                        let b = self.read_gpr(*src, *width);
                        let sum = self.alu_compute(AluKind::Add, a, b, *width);
                        // src first, then dst, so an aliased destination keeps the sum.
                        self.write_gpr(*src, *width, a);
                        self.write_gpr(*g, *width, sum);
                    }
                    Rm::Mem(m) => {
                        // Capture the address once (from the original registers),
                        // store the sum, then overwrite src with the old dst.
                        let w = mem_width(*width);
                        let addr = self.effective_addr(m);
                        let a = self.b.reg();
                        self.b.load(a, addr, w, false);
                        let b = self.read_gpr(*src, *width);
                        let sum = self.alu_compute(AluKind::Add, a, b, *width);
                        self.b.store(addr, sum, w);
                        self.write_gpr(*src, *width, a);
                    }
                }
            }
            Op::Cmpxchg { dst, src, width } => {
                // Flags like `CMP acc, dst`; then branchless selects pick the
                // writeback: equal → dst=src (acc untouched), else → acc=dst
                // (dst unchanged). `mask` is all-ones iff ZF==1 (equal).
                let acc = Gpr { idx: RAX, width: *width };
                match dst {
                    Rm::Reg(g) => {
                        let temp = self.read_gpr(*g, *width);
                        let accv = self.read_gpr(acc, *width);
                        let srcv = self.read_gpr(*src, *width);
                        self.lower_sub_flags(accv, temp, *width);
                        let mask = self.b.reg();
                        self.b.neg(mask, ZF);
                        let new_acc = self.select_mask(mask, accv, temp);
                        let new_dest = self.select_mask(mask, srcv, temp);
                        // Accumulator first, so an aliased dst (CMPXCHG rax, r)
                        // keeps the equal-case dst=src write.
                        self.write_gpr(acc, *width, new_acc);
                        self.write_gpr(*g, *width, new_dest);
                    }
                    Rm::Mem(m) => {
                        let w = mem_width(*width);
                        let addr = self.effective_addr(m);
                        let temp = self.b.reg();
                        self.b.load(temp, addr, w, false);
                        let accv = self.read_gpr(acc, *width);
                        let srcv = self.read_gpr(*src, *width);
                        self.lower_sub_flags(accv, temp, *width);
                        let mask = self.b.reg();
                        self.b.neg(mask, ZF);
                        let new_acc = self.select_mask(mask, accv, temp);
                        let new_dest = self.select_mask(mask, srcv, temp);
                        // Store to the captured address before touching the acc.
                        self.b.store(addr, new_dest, w);
                        self.write_gpr(acc, *width, new_acc);
                    }
                }
            }
            Op::CmpxchgPair { mem, wide } => {
                // CMPXCHG8B/16B: all semantics in one VM opcode, which reads the
                // RAX/RBX/RCX/RDX regs + the address and writes ZF (only).
                let addr = self.effective_addr(mem);
                let rax = self.gpr[RAX as usize];
                let rbx = self.gpr[RBX as usize];
                let rcx = self.gpr[RCX as usize];
                let rdx = self.gpr[RDX as usize];
                if *wide {
                    self.b.cmpxchg16b(addr, rax, rbx, rcx, rdx, ZF);
                } else {
                    self.b.cmpxchg8b(addr, rax, rbx, rcx, rdx, ZF);
                }
            }
            Op::AddCarryX { use_of, dst, src, width } => {
                // dst = dst + src + flag; carry-out goes back to that one flag
                // (OF for ADOX, CF for ADCX); no other flag is emitted.
                let w = mem_width(*width);
                let flag = if *use_of { OF } else { CF };
                let a = self.read_gpr(*dst, *width);
                let b = self.read_alusrc(*src, *width);
                let cin = self.b.reg();
                self.b.mov(cin, flag); // snapshot carry-in before overwriting
                let t = self.b.reg();
                self.b.add(t, a, b);
                let res = self.b.reg();
                self.b.add(res, t, cin); // res = a + b + cin
                self.b.fcarry_addc(flag, a, b, cin, w);
                self.write_gpr(*dst, *width, res);
            }
            // Control flow is handled in `compile`, where the per-op label
            // table is in scope.
            Op::Ret | Op::Jmp { .. } | Op::Jcc { .. } | Op::Loop { .. } | Op::CallExt { .. }
            | Op::JmpExt { .. } => {
                unreachable!("control-flow op routed to lower()")
            }
            Op::BitTest { kind, dst, idx } => {
                let w = dst.width;
                let val = self.read_gpr(*dst, w);
                let bit_idx = match idx {
                    Operand::Reg(g) => {
                        let raw = self.read_gpr(*g, w);
                        let modmask = self.imm((w.bits() as u64) - 1);
                        let r = self.b.reg();
                        self.b.and(r, raw, modmask);
                        r
                    }
                    Operand::Imm(v) => self.imm(*v % (w.bits() as u64)),
                };
                let shifted = self.b.reg();
                self.b.shr(shifted, val, bit_idx, mem_width(w));
                let one = self.imm(1);
                let cf_val = self.b.reg();
                self.b.and(cf_val, shifted, one);
                let cf_reg: Reg = CF;
                self.b.mov(cf_reg, cf_val);
                match kind {
                    BitTestKind::None => {}
                    BitTestKind::Set => {
                        let bit = self.b.reg();
                        self.b.shl(bit, one, bit_idx, mem_width(w));
                        let result = self.b.reg();
                        self.b.or(result, val, bit);
                        self.write_gpr(*dst, w, result);
                    }
                    BitTestKind::Reset => {
                        let bit = self.b.reg();
                        self.b.shl(bit, one, bit_idx, mem_width(w));
                        let not_bit = self.b.reg();
                        self.b.not(not_bit, bit);
                        let result = self.b.reg();
                        self.b.and(result, val, not_bit);
                        self.write_gpr(*dst, w, result);
                    }
                    BitTestKind::Complement => {
                        let bit = self.b.reg();
                        self.b.shl(bit, one, bit_idx, mem_width(w));
                        let result = self.b.reg();
                        self.b.xor(result, val, bit);
                        self.write_gpr(*dst, w, result);
                    }
                }
            }
            Op::BitTestMem { kind, mem, width, idx } => {
                let w = *width;
                let mw = mem_width(w);
                let pos = idx % (w.bits() as u64); // immediate, taken mod opsize
                let addr = self.effective_addr(mem);
                let val = self.b.reg();
                self.b.load(val, addr, mw, false);
                let bit_idx = self.imm(pos);
                let shifted = self.b.reg();
                self.b.shr(shifted, val, bit_idx, mw);
                let one = self.imm(1);
                let cf_val = self.b.reg();
                self.b.and(cf_val, shifted, one);
                self.b.mov(CF, cf_val);
                let store_back = |c: &mut Compiler, result: Reg| {
                    c.b.store(addr, result, mw);
                };
                match kind {
                    BitTestKind::None => {}
                    BitTestKind::Set => {
                        let bit = self.b.reg();
                        self.b.shl(bit, one, bit_idx, mw);
                        let result = self.b.reg();
                        self.b.or(result, val, bit);
                        store_back(self, result);
                    }
                    BitTestKind::Reset => {
                        let bit = self.b.reg();
                        self.b.shl(bit, one, bit_idx, mw);
                        let not_bit = self.b.reg();
                        self.b.not(not_bit, bit);
                        let result = self.b.reg();
                        self.b.and(result, val, not_bit);
                        store_back(self, result);
                    }
                    BitTestKind::Complement => {
                        let bit = self.b.reg();
                        self.b.shl(bit, one, bit_idx, mw);
                        let result = self.b.reg();
                        self.b.xor(result, val, bit);
                        store_back(self, result);
                    }
                }
            }
            Op::BitTestMemReg { kind, mem, width, idx } => {
                // Register-index bit-string: all of the signed byte/bit math and
                // the byte RMW run natively in the VM opcode.
                let addr = self.effective_addr(mem);
                let idx_reg = self.gpr[idx.idx as usize];
                let wbytes = (width.bits() / 8) as u8;
                let k = match kind {
                    BitTestKind::None => 0,
                    BitTestKind::Set => 1,
                    BitTestKind::Reset => 2,
                    BitTestKind::Complement => 3,
                };
                self.b.bt_mem_reg(addr, idx_reg, wbytes, k, CF);
            }
            Op::ShiftDouble { right, dst, src, count, width } => {
                let w = *width;
                let mw = mem_width(w);
                let dst_r = self.gpr[dst.idx as usize];
                let src_r = self.read_gpr(*src, w);
                let cnt = match count {
                    Operand::Imm(v) => self.imm(*v),
                    Operand::Reg(g) => self.read_gpr(*g, Width::W8),
                };
                let cf_reg: Reg = CF;
                let sf_reg: Reg = SF;
                let zf_reg: Reg = ZF;
                let pf_reg: Reg = PF;
                if *right {
                    self.b.shrd(dst_r, src_r, cnt, cf_reg, sf_reg, zf_reg, pf_reg, mw);
                } else {
                    self.b.shld(dst_r, src_r, cnt, cf_reg, sf_reg, zf_reg, pf_reg, mw);
                }
            }
            Op::BitScan { reverse, dst, src, width } => {
                let val = self.read_alusrc(*src, *width);
                let zf_reg: Reg = ZF;
                let dst_r = self.gpr[dst.idx as usize];
                let mw = mem_width(*width);
                if *reverse {
                    self.b.bsr(dst_r, val, zf_reg, mw);
                } else {
                    self.b.bsf(dst_r, val, zf_reg, mw);
                }
            }
            Op::Crc32 { dst, src, src_width } => {
                // src read masked to its width; VM folds nbytes bytes into dst's CRC.
                let val = self.read_alusrc(*src, *src_width);
                let dst_r = self.gpr[dst.idx as usize];
                let nbytes = (src_width.bits() / 8) as u8;
                self.b.crc32(dst_r, val, nbytes);
            }
            Op::BitCount { kind, dst, src, width } => {
                let val = self.read_alusrc(*src, *width);
                let dst_r = self.gpr[dst.idx as usize];
                let mw = mem_width(*width);
                let zf_reg: Reg = ZF;
                match kind {
                    BitCountKind::Pop => {
                        self.b.popcnt(dst_r, val, zf_reg, mw);
                        let zero = self.imm(0);
                        let cf_reg: Reg = CF;
                        let of_reg: Reg = OF;
                        let sf_reg: Reg = SF;
                        let pf_reg: Reg = PF;
                        let af_reg: Reg = AF;
                        self.b.mov(cf_reg, zero);
                        self.b.mov(of_reg, zero);
                        self.b.mov(sf_reg, zero);
                        self.b.mov(pf_reg, zero);
                        self.b.mov(af_reg, zero);
                    }
                    BitCountKind::LeadZ => {
                        let cf_reg: Reg = CF;
                        self.b.lzcnt(dst_r, val, cf_reg, zf_reg, mw);
                    }
                    BitCountKind::TrailZ => {
                        let cf_reg: Reg = CF;
                        self.b.tzcnt(dst_r, val, cf_reg, zf_reg, mw);
                    }
                }
            }
            Op::Leave => {
                let bp = self.gpr[5]; // RBP
                let sp = self.gpr[4]; // RSP
                self.b.mov(sp, bp); // rsp = rbp
                let v = self.b.reg();
                self.b.load(v, sp, MemWidth::B8, false); // v = [rsp]
                let eight = self.imm(8);
                let nsp = self.b.reg();
                self.b.add(nsp, sp, eight); // rsp += 8
                self.b.mov(sp, nsp);
                self.b.mov(bp, v); // rbp = popped value
            }
            Op::Enter { size } => {
                let bp = self.gpr[5]; // RBP
                let sp = self.gpr[4]; // RSP
                let eight = self.imm(8);
                let nsp = self.b.reg();
                self.b.sub(nsp, sp, eight);
                self.b.mov(sp, nsp);
                self.b.store(nsp, bp, MemWidth::B8);
                self.b.mov(bp, sp);
                if *size > 0 {
                    let sz = self.imm(*size as u64);
                    let nsp2 = self.b.reg();
                    self.b.sub(nsp2, sp, sz);
                    self.b.mov(sp, nsp2);
                }
            }
            Op::String { kind, width, prefix } => {
                self.lower_string(*kind, *width, *prefix);
            }
            Op::Nop | Op::Cld | Op::Pause => {}
            Op::Cpuid => {
                self.b.cpuid_native();
            }
            Op::Rdtsc { with_pid } => {
                self.b.rdtsc_native(*with_pid);
            }
            Op::Xgetbv => {
                self.b.xgetbv_native();
            }
            Op::XmmMov { dst, src, width } => {
                let wbytes = width.bytes();
                match (dst, src) {
                    (XmmMem::Xmm(d), XmmMem::Xmm(s)) => {
                        self.b.xmm_mov_rr(*d, *s, wbytes);
                    }
                    (XmmMem::Xmm(d), XmmMem::Mem(m)) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_load(*d, addr, wbytes);
                    }
                    (XmmMem::Mem(m), XmmMem::Xmm(s)) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_store(addr, *s, wbytes);
                    }
                    (XmmMem::Mem(_), XmmMem::Mem(_)) => {
                        return Err(CompileError::Unsupported("XMM mem→mem move".into()));
                    }
                }
            }
            Op::XmmArith { kind, dst, src, double } => {
                let k = match kind {
                    FpArithKind::Add => 0,
                    FpArithKind::Sub => 1,
                    FpArithKind::Mul => 2,
                    FpArithKind::Div => 3,
                };
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_arith_rr(*dst, *s, k, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_arith_rm(*dst, addr, k, *double);
                    }
                }
            }
            Op::XmmArith3 { kind, dst, src1, src2, double } => {
                // VEX scalar FP: low lane = src1 OP src2, upper lanes from src1.
                // scratch <- src1 (full copy); XMM_ARITH preserves the scratch's
                // upper lanes (= src1's), writing only the low lane.
                let k = match kind {
                    FpArithKind::Add => 0,
                    FpArithKind::Sub => 1,
                    FpArithKind::Mul => 2,
                    FpArithKind::Div => 3,
                };
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_arith_rr(VEX_SCRATCH, *s, k, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_arith_rm(VEX_SCRATCH, addr, k, *double);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmArithPacked { kind, dst, src, double } => {
                let k = match kind {
                    FpArithKind::Add => 0,
                    FpArithKind::Sub => 1,
                    FpArithKind::Mul => 2,
                    FpArithKind::Div => 3,
                };
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_farith_p_rr(*dst, *s, k, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_farith_p_rm(*dst, addr, k, *double);
                    }
                }
            }
            Op::XmmArithPacked3 { kind, dst, src1, src2, double } => {
                let k = match kind {
                    FpArithKind::Add => 0,
                    FpArithKind::Sub => 1,
                    FpArithKind::Mul => 2,
                    FpArithKind::Div => 3,
                };
                // VEX 3-operand via the scratch XMM (see XmmBitwise3).
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_farith_p_rr(VEX_SCRATCH, *s, k, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_farith_p_rm(VEX_SCRATCH, addr, k, *double);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmCompare { src1, src2, double } => {
                match src2 {
                    XmmMem::Xmm(s2) => self.b.xmm_cmp_rr(CF, PF, ZF, *src1, *s2, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_cmp_rm(CF, PF, ZF, *src1, addr, *double);
                    }
                }
                // UCOMIS/COMIS clear OF/SF/AF; CF/PF/ZF were set by the op.
                self.clear_flag(OF);
                self.clear_flag(SF);
                self.clear_flag(AF);
            }
            Op::CvtI2F { dst, src, src64, to_double } => {
                let iwidth = if *src64 { Width::W64 } else { Width::W32 };
                let src_reg = match src {
                    Rm::Reg(g) => self.read_gpr(*g, iwidth),
                    Rm::Mem(m) => {
                        let addr = self.effective_addr(m);
                        let tmp = self.b.reg();
                        self.b.load(tmp, addr, mem_width(iwidth), false);
                        tmp
                    }
                };
                self.b.xmm_cvt_i2f(*dst, src_reg, *src64, *to_double);
            }
            Op::XmmCvtPacked { kind, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_cvt_packed_rr(*dst, *s, *kind),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_cvt_packed_rm(*dst, addr, *kind);
                }
            },
            Op::CvtI2F3 { dst, src1, src, src64, to_double } => {
                // VEX VCVTSI2SS/SD: low = convert(GPR), upper from src1 via the scratch.
                let iwidth = if *src64 { Width::W64 } else { Width::W32 };
                let src_reg = match src {
                    Rm::Reg(g) => self.read_gpr(*g, iwidth),
                    Rm::Mem(m) => {
                        let addr = self.effective_addr(m);
                        let tmp = self.b.reg();
                        self.b.load(tmp, addr, mem_width(iwidth), false);
                        tmp
                    }
                };
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                self.b.xmm_cvt_i2f(VEX_SCRATCH, src_reg, *src64, *to_double);
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::CvtF2F { dst, src, to_double } => match src {
                XmmMem::Xmm(s) => self.b.xmm_cvt_f2f_rr(*dst, *s, *to_double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_cvt_f2f_rm(*dst, addr, *to_double);
                }
            },
            Op::CvtF2F3 { dst, src1, src2, to_double } => {
                // VEX scalar convert: low = convert(src2), upper from src1. The VM's
                // CVT preserves the destination's upper lanes, so scratch=src1 carries them.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_cvt_f2f_rr(VEX_SCRATCH, *s, *to_double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_cvt_f2f_rm(VEX_SCRATCH, addr, *to_double);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::CvtF2I { dst, src, from_double, truncate } => {
                let dst64 = dst.width == Width::W64;
                let tmp = self.b.reg();
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_cvt_f2i_rr(tmp, *s, *from_double, *truncate, dst64),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_cvt_f2i_rm(tmp, addr, *from_double, *truncate, dst64);
                    }
                }
                // Apply GPR-width write semantics (a 32-bit dest zero-extends).
                self.write_gpr(*dst, dst.width, tmp);
            }
            Op::XmmSqrt { dst, src, double } => match src {
                XmmMem::Xmm(s) => self.b.xmm_sqrt_rr(*dst, *s, *double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_sqrt_rm(*dst, addr, *double);
                }
            },
            Op::XmmMinMax { dst, src, is_max, double } => match src {
                XmmMem::Xmm(s) => self.b.xmm_minmax_rr(*dst, *s, *is_max, *double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_minmax_rm(*dst, addr, *is_max, *double);
                }
            },
            Op::XmmFpSqrtPacked { dst, src, double } => match src {
                XmmMem::Xmm(s) => self.b.xmm_fsqrt_p_rr(*dst, *s, *double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_fsqrt_p_rm(*dst, addr, *double);
                }
            },
            Op::XmmFpMinMaxPacked { dst, src, is_max, double } => match src {
                XmmMem::Xmm(s) => self.b.xmm_fminmax_p_rr(*dst, *s, *is_max, *double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_fminmax_p_rm(*dst, addr, *is_max, *double);
                }
            },
            Op::XmmFpCmp { dst, src, imm, double, scalar } => match src {
                XmmMem::Xmm(s) => self.b.xmm_fcmp_rr(*dst, *s, *imm, *double, *scalar),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_fcmp_rm(*dst, addr, *imm, *double, *scalar);
                }
            },
            Op::XmmBitwise { kind, dst, src } => {
                let k = match kind {
                    XmmBitKind::And => 0,
                    XmmBitKind::Or => 1,
                    XmmBitKind::Xor => 2,
                    XmmBitKind::AndNot => 3,
                };
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_bit_rr(*dst, *s, k),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_bit_rm(*dst, addr, k);
                    }
                }
            }
            Op::XmmBitwise3 { kind, dst, src1, src2 } => {
                let k = match kind {
                    XmmBitKind::And => 0,
                    XmmBitKind::Or => 1,
                    XmmBitKind::Xor => 2,
                    XmmBitKind::AndNot => 3,
                };
                // Compute into the VEX scratch (XMM 16) so no input is
                // clobbered regardless of dst/src1/src2 aliasing, then copy
                // the result to dst. XmmBitKind math is width-agnostic, so the
                // move width (16) is immaterial.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_bit_rr(VEX_SCRATCH, *s, k),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_bit_rm(VEX_SCRATCH, addr, k);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedAddSub { sub, dst, src, lane_bytes } => match src {
                XmmMem::Xmm(s) => self.b.xmm_padd_rr(*dst, *s, *sub, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_padd_rm(*dst, addr, *sub, *lane_bytes);
                }
            },
            Op::XmmPackedAddSub3 { sub, lane_bytes, dst, src1, src2 } => {
                // VEX 3-operand via the scratch XMM (see XmmBitwise3).
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_padd_rr(VEX_SCRATCH, *s, *sub, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_padd_rm(VEX_SCRATCH, addr, *sub, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedSat { sub, signed, dst, src, lane_bytes } => {
                let flags = (*sub as u8) | ((*signed as u8) << 1);
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_psat_rr(*dst, *s, flags, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_psat_rm(*dst, addr, flags, *lane_bytes);
                    }
                }
            }
            Op::XmmPackedSat3 { sub, signed, lane_bytes, dst, src1, src2 } => {
                let flags = (*sub as u8) | ((*signed as u8) << 1);
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_psat_rr(VEX_SCRATCH, *s, flags, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_psat_rm(VEX_SCRATCH, addr, flags, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedCmp { gt, dst, src, lane_bytes } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pcmp_rr(*dst, *s, *gt, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pcmp_rm(*dst, addr, *gt, *lane_bytes);
                }
            },
            Op::XmmPackedCmp3 { gt, lane_bytes, dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pcmp_rr(VEX_SCRATCH, *s, *gt, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pcmp_rm(VEX_SCRATCH, addr, *gt, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMul { kind, dst, src } => {
                let k = match kind {
                    MulKind::LowW => 0,
                    MulKind::LowD => 1,
                    MulKind::HighW => 2,
                    MulKind::HighUw => 3,
                };
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_pmul_rr(*dst, *s, k),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmul_rm(*dst, addr, k);
                    }
                }
            }
            Op::XmmPackedMul3 { kind, dst, src1, src2 } => {
                let k = match kind {
                    MulKind::LowW => 0,
                    MulKind::LowD => 1,
                    MulKind::HighW => 2,
                    MulKind::HighUw => 3,
                };
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pmul_rr(VEX_SCRATCH, *s, k),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmul_rm(VEX_SCRATCH, addr, k);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPack { signed_out, src_bits, dst, src } => {
                let flags = (*signed_out as u8) | (((*src_bits == 32) as u8) << 1);
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_pack_rr(*dst, *s, flags),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pack_rm(*dst, addr, flags);
                    }
                }
            }
            Op::XmmPack3 { signed_out, src_bits, dst, src1, src2 } => {
                // PACK is non-commutative: result low half from src1, high from src2.
                // scratch <- src1 puts src1 in the "dst" (a) position of XMM_PACK.
                let flags = (*signed_out as u8) | (((*src_bits == 32) as u8) << 1);
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pack_rr(VEX_SCRATCH, *s, flags),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pack_rm(VEX_SCRATCH, addr, flags);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMinMax { max, signed, dst, src, lane_bytes } => {
                let flags = (*max as u8) | ((*signed as u8) << 1);
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_pminmax_rr(*dst, *s, flags, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pminmax_rm(*dst, addr, flags, *lane_bytes);
                    }
                }
            }
            Op::XmmPackedMinMax3 { max, signed, lane_bytes, dst, src1, src2 } => {
                let flags = (*max as u8) | ((*signed as u8) << 1);
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pminmax_rr(VEX_SCRATCH, *s, flags, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pminmax_rm(VEX_SCRATCH, addr, flags, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedAvg { dst, src, lane_bytes } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pavg_rr(*dst, *s, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pavg_rm(*dst, addr, *lane_bytes);
                }
            },
            Op::XmmPackedAvg3 { dst, src1, src2, lane_bytes } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pavg_rr(VEX_SCRATCH, *s, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pavg_rm(VEX_SCRATCH, addr, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMaddWd { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pmaddwd_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pmaddwd_rm(*dst, addr);
                }
            },
            Op::XmmPackedMulUdq { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pmuludq_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pmuludq_rm(*dst, addr);
                }
            },
            Op::XmmPackedMulDq { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pmuldq_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pmuldq_rm(*dst, addr);
                }
            },
            Op::XmmAesEnc { dst, src, last } => match src {
                XmmMem::Xmm(s) => {
                    if *last {
                        self.b.xmm_aesenclast_rr(*dst, *s);
                    } else {
                        self.b.xmm_aesenc_rr(*dst, *s);
                    }
                }
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    if *last {
                        self.b.xmm_aesenclast_rm(*dst, addr);
                    } else {
                        self.b.xmm_aesenc_rm(*dst, addr);
                    }
                }
            },
            Op::XmmAesDec { dst, src, last } => match src {
                XmmMem::Xmm(s) => {
                    if *last {
                        self.b.xmm_aesdeclast_rr(*dst, *s);
                    } else {
                        self.b.xmm_aesdec_rr(*dst, *s);
                    }
                }
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    if *last {
                        self.b.xmm_aesdeclast_rm(*dst, addr);
                    } else {
                        self.b.xmm_aesdec_rm(*dst, addr);
                    }
                }
            },
            Op::XmmAesImc { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_aesimc_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_aesimc_rm(*dst, addr);
                }
            },
            Op::XmmAesKeygen { dst, src, rcon } => match src {
                XmmMem::Xmm(s) => self.b.xmm_aeskeygen_rr(*dst, *s, *rcon),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_aeskeygen_rm(*dst, addr, *rcon);
                }
            },
            Op::XmmInsertps { dst, src, imm } => match src {
                XmmMem::Xmm(s) => self.b.xmm_insertps_rr(*dst, *s, *imm),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_insertps_rm(*dst, addr, *imm);
                }
            },
            Op::XmmPcmpistri { src1, src2, imm } => {
                // Implicit ECX destination; CF/ZF/SF/OF set by the op, AF cleared.
                let dst = self.gpr[RCX as usize];
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pcmpistri_rr(dst, *src1, *s, CF, ZF, SF, OF, *imm),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pcmpistri_rm(dst, *src1, addr, CF, ZF, SF, OF, *imm);
                    }
                }
                self.clear_flag(AF);
            }
            Op::XmmPcmpistrm { src1, src2, imm } => {
                // Implicit XMM0 destination; CF/ZF/SF/OF set by the op, AF cleared.
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pcmpistrm_rr(*src1, *s, CF, ZF, SF, OF, *imm),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pcmpistrm_rm(*src1, addr, CF, ZF, SF, OF, *imm);
                    }
                }
                self.clear_flag(AF);
            }
            Op::XmmPcmpestri { src1, src2, imm } => {
                // Explicit lengths from EAX/EDX; ECX index; CF/ZF/SF/OF set, AF cleared.
                let dst = self.gpr[RCX as usize];
                let eax = self.gpr[RAX as usize];
                let edx = self.gpr[RDX as usize];
                match src2 {
                    XmmMem::Xmm(s) => {
                        self.b.xmm_pcmpestri_rr(dst, *src1, *s, eax, edx, CF, ZF, SF, OF, *imm)
                    }
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pcmpestri_rm(dst, *src1, addr, eax, edx, CF, ZF, SF, OF, *imm);
                    }
                }
                self.clear_flag(AF);
            }
            Op::XmmPcmpestrm { src1, src2, imm } => {
                // Explicit lengths from EAX/EDX; XMM0 mask; CF/ZF/SF/OF set, AF cleared.
                let eax = self.gpr[RAX as usize];
                let edx = self.gpr[RDX as usize];
                match src2 {
                    XmmMem::Xmm(s) => {
                        self.b.xmm_pcmpestrm_rr(*src1, *s, eax, edx, CF, ZF, SF, OF, *imm)
                    }
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pcmpestrm_rm(*src1, addr, eax, edx, CF, ZF, SF, OF, *imm);
                    }
                }
                self.clear_flag(AF);
            }
            Op::XmmPackedSadbw { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_psadbw_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_psadbw_rm(*dst, addr);
                }
            },
            Op::XmmPackedMaddWd3 { dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pmaddwd_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmaddwd_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMulUdq3 { dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pmuludq_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmuludq_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMulDq3 { dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pmuldq_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmuldq_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedSadbw3 { dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_psadbw_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_psadbw_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmShuffleBytes { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pshufb_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pshufb_rm(*dst, addr);
                }
            },
            Op::XmmShuffleBytes3 { dst, src1, src2 } => {
                // scratch holds the data (src1); PSHUFB uses src2 as control.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pshufb_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pshufb_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedAbs { dst, src, lane_bytes } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pabs_rr(*dst, *s, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pabs_rm(*dst, addr, *lane_bytes);
                }
            },
            Op::XmmAlignr { dst, src, shift } => match src {
                XmmMem::Xmm(s) => self.b.xmm_palignr_rr(*dst, *s, *shift),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_palignr_rm(*dst, addr, *shift);
                }
            },
            Op::XmmAlignr3 { dst, src1, src2, shift } => {
                // concat(src1:src2) >> shift bytes; src1 is the high half (= PALIGNR dst).
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_palignr_rr(VEX_SCRATCH, *s, *shift),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_palignr_rm(VEX_SCRATCH, addr, *shift);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedWiden { dst, src, src_bytes, dst_bytes, signed } => {
                self.b.xmm_pmovx_rr(*dst, *src, *src_bytes, *dst_bytes, *signed);
            }
            Op::XmmInsert { dst, src, elem_bytes, index } => {
                let src_reg = self.read_gpr(*src, Width::W64);
                self.b.xmm_insert(*dst, src_reg, *elem_bytes, *index);
            }
            Op::XmmExtract { dst, src, elem_bytes, index } => {
                let tmp = self.b.reg();
                self.b.xmm_extract(tmp, *src, *elem_bytes, *index);
                self.write_gpr(*dst, dst.width, tmp);
            }
            Op::XmmHAddSub { sub, sat, lane_bytes, dst, src } => {
                let flags = (*sub as u8) | ((*sat as u8) << 1);
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_haddsub_rr(*dst, *s, flags, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_haddsub_rm(*dst, addr, flags, *lane_bytes);
                    }
                }
            }
            Op::XmmHAddSub3 { sub, sat, lane_bytes, dst, src1, src2 } => {
                // Non-commutative: low result lanes from src1, high from src2.
                let flags = (*sub as u8) | ((*sat as u8) << 1);
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_haddsub_rr(VEX_SCRATCH, *s, flags, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_haddsub_rm(VEX_SCRATCH, addr, flags, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmFpHAddSub { sub, double, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_fhaddsub_rr(*dst, *s, *sub, *double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_fhaddsub_rm(*dst, addr, *sub, *double);
                }
            },
            Op::XmmFpHAddSub3 { sub, double, dst, src1, src2 } => {
                // Non-commutative: low result lanes from src1, high from src2.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_fhaddsub_rr(VEX_SCRATCH, *s, *sub, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_fhaddsub_rm(VEX_SCRATCH, addr, *sub, *double);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedSign { lane_bytes, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_psign_rr(*dst, *s, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_psign_rm(*dst, addr, *lane_bytes);
                }
            },
            Op::XmmPackedMaddUbsw { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pmaddubsw_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pmaddubsw_rm(*dst, addr);
                }
            },
            Op::XmmPackedMulHrsw { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_pmulhrsw_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_pmulhrsw_rm(*dst, addr);
                }
            },
            Op::XmmPackedSign3 { lane_bytes, dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_psign_rr(VEX_SCRATCH, *s, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_psign_rm(VEX_SCRATCH, addr, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMaddUbsw3 { dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pmaddubsw_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmaddubsw_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPackedMulHrsw3 { dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_pmulhrsw_rr(VEX_SCRATCH, *s),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pmulhrsw_rm(VEX_SCRATCH, addr);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmBlendImm { lane_bytes, imm, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_blendimm_rr(*dst, *s, *imm, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_blendimm_rm(*dst, addr, *imm, *lane_bytes);
                }
            },
            Op::XmmBlendImm3 { lane_bytes, imm, dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_blendimm_rr(VEX_SCRATCH, *s, *imm, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_blendimm_rm(VEX_SCRATCH, addr, *imm, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmBlendVar { lane_bytes, dst, src } => match src {
                // The mask is the implicit XMM0.
                XmmMem::Xmm(s) => self.b.xmm_blendvar_rr(*dst, *s, 0, *lane_bytes),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_blendvar_rm(*dst, addr, 0, *lane_bytes);
                }
            },
            Op::XmmBlendVar3 { lane_bytes, dst, src1, src2, mask } => {
                // 4-operand: mask is an explicit XMM register (0..15, never the scratch).
                // scratch <- src1 leaves the mask register intact for the blend.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_blendvar_rr(VEX_SCRATCH, *s, *mask, *lane_bytes),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_blendvar_rm(VEX_SCRATCH, addr, *mask, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmRound { double, packed, mode, dst, src } => {
                let flags = (*double as u8) | ((*packed as u8) << 1);
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_round_rr(*dst, *s, flags, *mode),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_round_rm(*dst, addr, flags, *mode);
                    }
                }
            }
            Op::XmmRound3 { double, mode, dst, src1, src2 } => {
                // Scalar: low = round(src2), upper from src1. XMM_ROUND keeps the
                // destination's upper lanes, so scratch=src1 provides them.
                let flags = *double as u8; // packed = 0
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_round_rr(VEX_SCRATCH, *s, flags, *mode),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_round_rm(VEX_SCRATCH, addr, flags, *mode);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmDotProduct3 { double, imm, dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_dp_rr(VEX_SCRATCH, *s, *imm, *double),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_dp_rm(VEX_SCRATCH, addr, *imm, *double);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmDotProduct { double, imm, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_dp_rr(*dst, *s, *imm, *double),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_dp_rm(*dst, addr, *imm, *double);
                }
            },
            Op::XmmClmul { imm, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_clmul_rr(*dst, *s, *imm),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_clmul_rm(*dst, addr, *imm);
                }
            },
            Op::XmmClmul3 { imm, dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_clmul_rr(VEX_SCRATCH, *s, *imm),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_clmul_rm(VEX_SCRATCH, addr, *imm);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPhMinPos { dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_phminpos_rr(*dst, *s),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_phminpos_rm(*dst, addr);
                }
            },
            Op::XmmMpsadbw { imm, dst, src } => match src {
                XmmMem::Xmm(s) => self.b.xmm_mpsadbw_rr(*dst, *s, *imm),
                XmmMem::Mem(m) => {
                    let addr = self.effective_addr(m);
                    self.b.xmm_mpsadbw_rm(*dst, addr, *imm);
                }
            },
            Op::XmmMpsadbw3 { imm, dst, src1, src2 } => {
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match src2 {
                    XmmMem::Xmm(s) => self.b.xmm_mpsadbw_rr(VEX_SCRATCH, *s, *imm),
                    XmmMem::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_mpsadbw_rm(VEX_SCRATCH, addr, *imm);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmPtest { dst, src } => {
                self.b.xmm_ptest(*dst, *src, ZF, CF);
                // PTEST clears OF/AF/PF/SF.
                let z = self.imm(0);
                self.b.mov(OF, z);
                self.b.mov(AF, z);
                self.b.mov(PF, z);
                self.b.mov(SF, z);
            }
            Op::XmmMoveMask { dst, src, kind } => {
                let k = match kind {
                    MaskKind::Byte => 0,
                    MaskKind::Ps => 1,
                    MaskKind::Pd => 2,
                };
                let tmp = self.b.reg();
                self.b.xmm_movmsk(tmp, *src, k);
                self.write_gpr(*dst, dst.width, tmp);
            }
            Op::MovToXmm { dst, src, width } => {
                let w = if *width == 8 { Width::W64 } else { Width::W32 };
                let src_reg = match src {
                    Rm::Reg(g) => self.read_gpr(*g, w),
                    Rm::Mem(m) => {
                        let addr = self.effective_addr(m);
                        let tmp = self.b.reg();
                        self.b.load(tmp, addr, mem_width(w), false);
                        tmp
                    }
                };
                self.b.xmm_from_gpr(*dst, src_reg, *width);
            }
            Op::MovFromXmm { dst, src, width } => {
                let w = if *width == 8 { Width::W64 } else { Width::W32 };
                let tmp = self.b.reg();
                self.b.xmm_to_gpr(tmp, *src, *width);
                match dst {
                    Rm::Reg(g) => self.write_gpr(*g, w, tmp),
                    Rm::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.store(addr, tmp, mem_width(w));
                    }
                }
            }
            Op::Pshufd { dst, src, imm } => self.b.xmm_pshufd(*dst, *src, *imm),
            Op::Shufp { dst, src, imm, double } => self.b.xmm_shufp(*dst, *src, *imm, *double),
            Op::Shufp3 { dst, src1, src2, imm, double } => {
                // Non-commutative: low lanes from src1, high lanes from src2.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                self.b.xmm_shufp(VEX_SCRATCH, *src2, *imm, *double);
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmUnpack { high, dst, src, lane_bytes } => {
                self.b.xmm_unpck(*dst, *src, *high, *lane_bytes)
            }
            Op::XmmUnpack3 { high, dst, src1, src2, lane_bytes } => {
                // Non-commutative interleave: low lanes from src1, high from src2.
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                self.b.xmm_unpck(VEX_SCRATCH, *src2, *high, *lane_bytes);
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::XmmLaneMove { kind, dst, src } => {
                let k = match kind {
                    XmmLaneKind::MovqZx => 0,
                    XmmLaneKind::LowToHigh => 1,
                    XmmLaneKind::HighToLow => 2,
                };
                match src {
                    XmmMem::Xmm(s) => self.b.xmm_lanemove(*dst, *s, k),
                    XmmMem::Mem(_) => {
                        return Err(CompileError::Unsupported("XMM lane-move from memory".into()))
                    }
                }
            }
            Op::XmmShift { kind, dst, count, lane_bytes } => {
                let k = match kind {
                    ShiftKind::Shl => 0,
                    ShiftKind::Shr => 1,
                    ShiftKind::Sar => 2,
                };
                match count {
                    XmmShiftCount::Imm(i) => self.b.xmm_pshift_imm(*dst, k, *lane_bytes, *i),
                    XmmShiftCount::Xmm(s) => self.b.xmm_pshift_rr(*dst, *s, k, *lane_bytes),
                    XmmShiftCount::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pshift_rm(*dst, addr, k, *lane_bytes);
                    }
                }
            }
            Op::XmmByteShift { dst, left, count } => {
                self.b.xmm_byteshift(*dst, *left, *count);
            }
            Op::XmmShift3 { kind, dst, src1, count, lane_bytes } => {
                // 3-operand: data from src1, count from the third operand. The count
                // register (0..15) never collides with the scratch (16).
                let k = match kind {
                    ShiftKind::Shl => 0,
                    ShiftKind::Shr => 1,
                    ShiftKind::Sar => 2,
                };
                const VEX_SCRATCH: u8 = 16;
                self.b.xmm_mov_rr(VEX_SCRATCH, *src1, 16);
                match count {
                    XmmShiftCount::Imm(i) => self.b.xmm_pshift_imm(VEX_SCRATCH, k, *lane_bytes, *i),
                    XmmShiftCount::Xmm(s) => self.b.xmm_pshift_rr(VEX_SCRATCH, *s, k, *lane_bytes),
                    XmmShiftCount::Mem(m) => {
                        let addr = self.effective_addr(m);
                        self.b.xmm_pshift_rm(VEX_SCRATCH, addr, k, *lane_bytes);
                    }
                }
                self.b.xmm_mov_rr(*dst, VEX_SCRATCH, 16);
            }
            Op::SignExtendAx { dst_width } => {
                let sw = match dst_width {
                    Width::W16 => Width::W8,
                    Width::W32 => Width::W16,
                    Width::W64 => Width::W32,
                    Width::W8 => unreachable!(),
                };
                let val = self.read_gpr(Gpr { idx: RAX, width: sw }, sw);
                let ext = self.extend(val, sw, true);
                self.write_gpr(Gpr { idx: RAX, width: *dst_width }, *dst_width, ext);
            }
            Op::CarryFlag { op } => match op {
                CarryOp::Set => {
                    let one = self.one;
                    self.b.mov(CF, one);
                }
                CarryOp::Clear => {
                    let zero = self.zero;
                    self.b.mov(CF, zero);
                }
                CarryOp::Complement => {
                    let one = self.one;
                    self.b.xor(CF, CF, one);
                }
            },
            Op::Lahf => {
                // AH = SF<<7 | ZF<<6 | AF<<4 | PF<<2 | 1<<1 | CF.
                let w = MemWidth::B8;
                let i2 = self.imm(2);
                let i4 = self.imm(4);
                let i6 = self.imm(6);
                let i7 = self.imm(7);
                let pf2 = self.b.reg();
                self.b.shl(pf2, PF, i2, w);
                let af4 = self.b.reg();
                self.b.shl(af4, AF, i4, w);
                let zf6 = self.b.reg();
                self.b.shl(zf6, ZF, i6, w);
                let sf7 = self.b.reg();
                self.b.shl(sf7, SF, i7, w);
                let b0 = self.b.reg();
                self.b.or(b0, CF, i2); // CF | (1<<1)
                let b1 = self.b.reg();
                self.b.or(b1, b0, pf2);
                let b2 = self.b.reg();
                self.b.or(b2, b1, af4);
                let b3 = self.b.reg();
                self.b.or(b3, b2, zf6);
                let byte = self.b.reg();
                self.b.or(byte, b3, sf7);
                // rax = (rax & ~0xFF00) | (byte << 8)
                let rax = self.gpr[RAX as usize];
                let keep = self.imm(!0xFF00u64);
                let masked = self.b.reg();
                self.b.and(masked, rax, keep);
                let i8 = self.imm(8);
                let byte8 = self.b.reg();
                self.b.shl(byte8, byte, i8, w);
                self.b.or(rax, masked, byte8);
            }
            Op::Sahf => {
                // Set CF/PF/AF/ZF/SF from AH (bits 8..16 of RAX); OF untouched.
                let w = MemWidth::B8;
                let rax = self.gpr[RAX as usize];
                let one = self.one;
                let i8 = self.imm(8);
                let ah = self.b.reg();
                self.b.shr(ah, rax, i8, w); // ah = rax >> 8
                self.b.and(CF, ah, one); // CF = ah & 1
                let i2 = self.imm(2);
                let t2 = self.b.reg();
                self.b.shr(t2, ah, i2, w);
                self.b.and(PF, t2, one);
                let i4 = self.imm(4);
                let t4 = self.b.reg();
                self.b.shr(t4, ah, i4, w);
                self.b.and(AF, t4, one);
                let i6 = self.imm(6);
                let t6 = self.b.reg();
                self.b.shr(t6, ah, i6, w);
                self.b.and(ZF, t6, one);
                let i7 = self.imm(7);
                let t7 = self.b.reg();
                self.b.shr(t7, ah, i7, w);
                self.b.and(SF, t7, one);
            }
            Op::Pushfq => {
                // Assemble the RFLAGS image (CF | 1<<1 | PF<<2 | AF<<4 | ZF<<6 |
                // SF<<7 | OF<<11) and push it; unmodeled bits are 0.
                let w = MemWidth::B8;
                let pf2 = self.b.reg();
                let i = self.imm(2);
                self.b.shl(pf2, PF, i, w);
                let af4 = self.b.reg();
                let i = self.imm(4);
                self.b.shl(af4, AF, i, w);
                let zf6 = self.b.reg();
                let i = self.imm(6);
                self.b.shl(zf6, ZF, i, w);
                let sf7 = self.b.reg();
                let i = self.imm(7);
                self.b.shl(sf7, SF, i, w);
                let of11 = self.b.reg();
                let i = self.imm(11);
                self.b.shl(of11, OF, i, w);
                let one_bit1 = self.imm(2);
                let a0 = self.b.reg();
                self.b.or(a0, CF, one_bit1);
                let a1 = self.b.reg();
                self.b.or(a1, a0, pf2);
                let a2 = self.b.reg();
                self.b.or(a2, a1, af4);
                let a3 = self.b.reg();
                self.b.or(a3, a2, zf6);
                let a4 = self.b.reg();
                self.b.or(a4, a3, sf7);
                let flags = self.b.reg();
                self.b.or(flags, a4, of11);
                // push flags: rsp -= 8; [rsp] = flags.
                let sp = self.gpr[4];
                let eight = self.imm(8);
                let nsp = self.b.reg();
                self.b.sub(nsp, sp, eight);
                self.b.mov(sp, nsp);
                self.b.store(nsp, flags, MemWidth::B8);
            }
            Op::Popfq => {
                // v = [rsp]; rsp += 8; distribute bits to the flag regs.
                let w = MemWidth::B8;
                let sp = self.gpr[4];
                let v = self.b.reg();
                self.b.load(v, sp, MemWidth::B8, false);
                let eight = self.imm(8);
                let nsp = self.b.reg();
                self.b.add(nsp, sp, eight);
                self.b.mov(sp, nsp);
                let one = self.one;
                self.b.and(CF, v, one);
                for (flag, pos) in [(PF, 2u64), (AF, 4), (ZF, 6), (SF, 7), (OF, 11)] {
                    let ipos = self.imm(pos);
                    let t = self.b.reg();
                    self.b.shr(t, v, ipos, w);
                    self.b.and(flag, t, one);
                }
            }
            Op::MaskMovDqu { data, mask } => {
                // Byte-granular masked store to [RDI]; done natively in the VM op.
                let rdi = self.gpr[RDI as usize];
                self.b.maskmovdqu(*data, *mask, rdi);
            }
            Op::Xlat => {
                // AL = [RBX + (RAX & 0xFF)]; upper RAX bits preserved.
                let rax = self.gpr[RAX as usize];
                let rbx = self.gpr[RBX as usize];
                let ff = self.imm(0xFF);
                let al = self.b.reg();
                self.b.and(al, rax, ff);
                let addr = self.b.reg();
                self.b.add(addr, rbx, al);
                let byte = self.b.reg();
                self.b.load(byte, addr, MemWidth::B1, false); // zero-extended byte
                let keep = self.imm(!0xFFu64);
                let masked = self.b.reg();
                self.b.and(masked, rax, keep);
                self.b.or(rax, masked, byte);
            }
            Op::Unsupported(m) => return Err(CompileError::Unsupported(m.clone())),
        }
        Ok(())
    }
}

/// Compile a lifted function into x64vm bytecode.
///
/// Control flow is supported (P24 increment 2): the lifter resolves branch
/// targets to op indices, and the compiler gives every lifted op its own VM
/// label, so `Jmp`/`Jcc` lower to the VM's `JMP`/computed-`jcc`. `RET` lowers
/// to `HALT` (the VM's run ends there, as `Machine` ends at the matching
/// `Ret`). `ADC/SBB` and `LAHF` are still `Unsupported`.
pub fn compile(lifted: &Lifted) -> Result<Program, CompileError> {
    let mut c = Compiler::new();
    // One label per lifted op, so a branch target (an op index) maps to the
    // start of that op's compiled code.
    let labels: Vec<Label> = (0..lifted.ops.len()).map(|_| c.b.new_label()).collect();
    for (i, op) in lifted.ops.iter().enumerate() {
        c.b.bind(labels[i]);
        match op {
            Op::Ret => c.b.halt(),
            Op::Jmp { target } => c.b.jmp(labels[*target]),
            Op::Jcc { cc, target } => {
                let cond = c.eval_cc(*cc);
                c.b.jcc(cond, labels[*target]);
            }
            Op::Loop { cc, target } => {
                let cx = c.gpr[RCX as usize];
                let one = c.imm(1);
                let ncx = c.b.reg();
                c.b.sub(ncx, cx, one);
                c.b.mov(cx, ncx);
                let cxz = c.b.reg();
                c.b.fzero(cxz, cx, MemWidth::B8);
                let one2 = c.imm(1);
                let not_zero = c.b.reg();
                c.b.sub(not_zero, one2, cxz);
                let cond = match cc {
                    Some(cond_cc) => {
                        let cc_val = c.eval_cc(*cond_cc);
                        let combined = c.b.reg();
                        c.b.and(combined, not_zero, cc_val);
                        combined
                    }
                    None => not_zero,
                };
                c.b.jcc(cond, labels[*target]);
            }
            Op::CallExt { target } | Op::JmpExt { target } => {
                let addr = match target {
                    AluSrc::Reg(g) => c.read_gpr(*g, Width::W64),
                    AluSrc::Imm(v) => c.imm(*v),
                    AluSrc::Mem(m) => {
                        let ea = c.effective_addr(m);
                        let loaded = c.b.reg();
                        c.b.load(loaded, ea, MemWidth::B8, false);
                        loaded
                    }
                };
                if matches!(op, Op::CallExt { .. }) {
                    c.b.call_native(addr);
                } else {
                    c.b.jmp_native(addr);
                }
            }
            other => c.lower(other)?,
        }
    }
    Ok(c.b.finish())
}

/// The fixed virtual-register index of GPR `idx` (0..=15) in compiled output.
pub fn gpr_reg(idx: usize) -> Reg {
    idx as Reg
}

/// The fixed virtual-register indices of the six flags, in CF,PF,AF,ZF,SF,OF
/// order.
pub fn flag_regs() -> [Reg; 6] {
    [CF, PF, AF, ZF, SF, OF]
}
