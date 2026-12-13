//! Route-B VM substrate: the x86-64-oriented virtual machine that lifted
//! native code (see `vmguard-lift`) is compiled down to.
//!
//! This is a deliberately different machine from vm-core's route-A typed-stack
//! VM. Where that one runs scalar `Value`s for the `#[virtualize]` source
//! macro, this one is a **register machine over raw 64-bit words** with
//! byte-addressable memory — the shape needed to represent machine code. It is
//! a new module rather than a retrofit so route-A's interpreter (and its 183
//! tests) are untouched; the per-build obfuscation machinery (opcode
//! randomization, handler metamorphism, rolling key) is wired into this
//! substrate in later P23 increments.
//!
//! ## Increment 1 — the primitive basis (AGENT_MANDATE 2C.3) + memory
//!
//! VMProtect reduces the logic operations to a tiny primitive set and derives
//! the rest, so a single `x XOR y` becomes a chain of handlers that is far
//! harder to pattern-match than one `xor`. This module takes the same stance:
//! the only logic primitives are **NAND** and **NOR**; `NOT`, `AND`, `OR`,
//! `XOR` are built from NAND chains, and `NEG`/`SUB` from `ADD` + `NOT`
//! (`NEG(a) = ADD(NOT(a), 1)`, `SUB(a,b) = ADD(a, NEG(b))`). `ADD` is the one
//! arithmetic primitive. Memory is `LOAD`/`STORE` at widths 1/2/4/8 with
//! zero/sign extension.
//!
//! Each derived construction is proven equal to its direct meaning over random
//! inputs in the tests below — the "verified, not guessed" discipline applied
//! to the primitive basis itself.
//!
//! Full RFLAGS emulation and conditional-jump decomposition are the next
//! increments; this one establishes the register/memory model and the logic
//! basis that everything else stands on.

use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Opcodes
// ---------------------------------------------------------------------------

/// Stop execution.
pub const HALT: u8 = 0x00;
/// `reg[dst] = imm64`.
pub const MOV_IMM: u8 = 0x01;
/// `reg[dst] = reg[src]`.
pub const MOV: u8 = 0x02;
/// `reg[dst] = reg[a] + reg[b]` (wrapping, 64-bit). The one arithmetic primitive.
pub const ADD: u8 = 0x03;
/// `reg[dst] = !(reg[a] & reg[b])`. Logic primitive.
pub const NAND: u8 = 0x04;
/// `reg[dst] = !(reg[a] | reg[b])`. Logic primitive.
pub const NOR: u8 = 0x05;
/// `reg[dst] = zero/sign-extend(mem[reg[addr] .. +width])`.
pub const LOAD: u8 = 0x06;
/// `mem[reg[addr] .. +width] = reg[src]`.
pub const STORE: u8 = 0x07;

/// Memory-access width, encoded as a single byte in the bytecode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemWidth {
    B1 = 1,
    B2 = 2,
    B4 = 4,
    B8 = 8,
}

impl MemWidth {
    fn bytes(self) -> u64 {
        self as u64
    }
    fn mask(self) -> u64 {
        match self {
            MemWidth::B8 => u64::MAX,
            _ => (1u64 << (self.bytes() * 8)) - 1,
        }
    }
    fn from_u8(b: u8) -> Option<MemWidth> {
        Some(match b {
            1 => MemWidth::B1,
            2 => MemWidth::B2,
            4 => MemWidth::B4,
            8 => MemWidth::B8,
            _ => return None,
        })
    }
}

/// A register index. Registers are virtual and single-assignment-friendly:
/// the builder hands out fresh indices, so a program never aliases a live
/// value by accident. The real register allocator (P24) maps x64 GPRs and IR
/// temps onto these.
pub type Reg = u16;

// ---------------------------------------------------------------------------
// Program + builder
// ---------------------------------------------------------------------------

/// A compiled route-B program: a flat bytecode stream plus the number of
/// virtual registers it uses.
#[derive(Debug, Clone, Default)]
pub struct Program {
    pub code: Vec<u8>,
    pub n_regs: usize,
}

/// Emits [`Program`] bytecode and hands out fresh virtual registers.
#[derive(Debug, Default)]
pub struct Builder {
    code: Vec<u8>,
    next_reg: u16,
}

impl Builder {
    pub fn new() -> Self {
        Builder::default()
    }

    /// Allocate a fresh virtual register.
    pub fn reg(&mut self) -> Reg {
        let r = self.next_reg;
        self.next_reg += 1;
        r
    }

    fn u8(&mut self, b: u8) {
        self.code.push(b);
    }
    fn r(&mut self, r: Reg) {
        self.code.extend_from_slice(&r.to_le_bytes());
    }
    fn u64v(&mut self, v: u64) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    // --- primitives ---

    pub fn mov_imm(&mut self, dst: Reg, imm: u64) {
        self.u8(MOV_IMM);
        self.r(dst);
        self.u64v(imm);
    }
    pub fn mov(&mut self, dst: Reg, src: Reg) {
        self.u8(MOV);
        self.r(dst);
        self.r(src);
    }
    pub fn add(&mut self, dst: Reg, a: Reg, b: Reg) {
        self.u8(ADD);
        self.r(dst);
        self.r(a);
        self.r(b);
    }
    pub fn nand(&mut self, dst: Reg, a: Reg, b: Reg) {
        self.u8(NAND);
        self.r(dst);
        self.r(a);
        self.r(b);
    }
    pub fn nor(&mut self, dst: Reg, a: Reg, b: Reg) {
        self.u8(NOR);
        self.r(dst);
        self.r(a);
        self.r(b);
    }
    pub fn load(&mut self, dst: Reg, addr: Reg, width: MemWidth, signed: bool) {
        self.u8(LOAD);
        self.r(dst);
        self.r(addr);
        self.u8(width as u8);
        self.u8(signed as u8);
    }
    pub fn store(&mut self, addr: Reg, src: Reg, width: MemWidth) {
        self.u8(STORE);
        self.r(addr);
        self.r(src);
        self.u8(width as u8);
    }
    pub fn halt(&mut self) {
        self.u8(HALT);
    }

    // --- derived logic, built only from NAND (the VMProtect basis) ---

    /// `dst = !a`  — `NAND(a, a)`.
    pub fn not(&mut self, dst: Reg, a: Reg) {
        self.nand(dst, a, a);
    }
    /// `dst = a & b`  — `NOT(NAND(a, b))`.
    pub fn and(&mut self, dst: Reg, a: Reg, b: Reg) {
        let t = self.reg();
        self.nand(t, a, b);
        self.not(dst, t);
    }
    /// `dst = a | b`  — `NAND(NOT a, NOT b)`.
    pub fn or(&mut self, dst: Reg, a: Reg, b: Reg) {
        let na = self.reg();
        let nb = self.reg();
        self.not(na, a);
        self.not(nb, b);
        self.nand(dst, na, nb);
    }
    /// `dst = a ^ b`  — the classic four-NAND XOR:
    /// `t = NAND(a,b); dst = NAND(NAND(a,t), NAND(b,t))`.
    pub fn xor(&mut self, dst: Reg, a: Reg, b: Reg) {
        let t = self.reg();
        let u = self.reg();
        let v = self.reg();
        self.nand(t, a, b);
        self.nand(u, a, t);
        self.nand(v, b, t);
        self.nand(dst, u, v);
    }
    /// `dst = -a`  — `ADD(NOT(a), 1)`.
    pub fn neg(&mut self, dst: Reg, a: Reg) {
        let na = self.reg();
        let one = self.reg();
        self.not(na, a);
        self.mov_imm(one, 1);
        self.add(dst, na, one);
    }
    /// `dst = a - b`  — `ADD(a, NEG(b))`.
    pub fn sub(&mut self, dst: Reg, a: Reg, b: Reg) {
        let nb = self.reg();
        self.neg(nb, b);
        self.add(dst, a, nb);
    }

    /// Finish, producing a [`Program`]. Appends a `HALT` if the last op was
    /// not already one.
    pub fn finish(mut self) -> Program {
        if self.code.last() != Some(&HALT) {
            self.u8(HALT);
        }
        Program {
            code: self.code,
            n_regs: self.next_reg as usize,
        }
    }
}

// ---------------------------------------------------------------------------
// Interpreter (reference semantics)
// ---------------------------------------------------------------------------

/// The route-B machine state: a virtual register file and byte-addressable
/// memory (sparse; unseeded bytes read as 0, matching the lifter's model so
/// results can be cross-checked in later phases).
#[derive(Debug, Clone, Default)]
pub struct Vm {
    pub regs: Vec<u64>,
    pub mem: HashMap<u64, u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    BadOpcode(u8),
    BadWidth(u8),
    Truncated,
    BadRegister(Reg),
    StepLimit,
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VmError::BadOpcode(b) => write!(f, "bad opcode 0x{b:02X}"),
            VmError::BadWidth(b) => write!(f, "bad memory width {b}"),
            VmError::Truncated => write!(f, "bytecode truncated mid-instruction"),
            VmError::BadRegister(r) => write!(f, "register {r} out of range"),
            VmError::StepLimit => write!(f, "exceeded step limit"),
        }
    }
}
impl std::error::Error for VmError {}

struct Cursor<'a> {
    code: &'a [u8],
    ip: usize,
}
impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, VmError> {
        let b = *self.code.get(self.ip).ok_or(VmError::Truncated)?;
        self.ip += 1;
        Ok(b)
    }
    fn reg(&mut self) -> Result<Reg, VmError> {
        let lo = self.u8()? as u16;
        let hi = self.u8()? as u16;
        Ok(lo | (hi << 8))
    }
    fn u64v(&mut self) -> Result<u64, VmError> {
        let mut v = 0u64;
        for i in 0..8 {
            v |= (self.u8()? as u64) << (8 * i);
        }
        Ok(v)
    }
}

impl Vm {
    /// A machine with `n_regs` zeroed registers and empty memory.
    pub fn new(n_regs: usize) -> Self {
        Vm {
            regs: vec![0; n_regs],
            mem: HashMap::new(),
        }
    }

    fn get(&self, r: Reg) -> Result<u64, VmError> {
        self.regs
            .get(r as usize)
            .copied()
            .ok_or(VmError::BadRegister(r))
    }
    fn set(&mut self, r: Reg, v: u64) -> Result<(), VmError> {
        *self.regs.get_mut(r as usize).ok_or(VmError::BadRegister(r))? = v;
        Ok(())
    }

    fn load_mem(&self, addr: u64, w: MemWidth, signed: bool) -> u64 {
        let mut v = 0u64;
        for i in 0..w.bytes() {
            let b = *self.mem.get(&addr.wrapping_add(i)).unwrap_or(&0);
            v |= (b as u64) << (8 * i);
        }
        if signed && w != MemWidth::B8 {
            let bits = w.bytes() * 8;
            let shift = 64 - bits;
            (((v << shift) as i64) >> shift) as u64
        } else {
            v
        }
    }

    fn store_mem(&mut self, addr: u64, w: MemWidth, val: u64) {
        let val = val & w.mask();
        for i in 0..w.bytes() {
            self.mem.insert(addr.wrapping_add(i), (val >> (8 * i)) as u8);
        }
    }

    /// Run `prog` to completion (HALT, end of code, or the step guard).
    pub fn run(&mut self, prog: &Program) -> Result<(), VmError> {
        if self.regs.len() < prog.n_regs {
            self.regs.resize(prog.n_regs, 0);
        }
        const MAX_STEPS: u64 = 100_000_000;
        let mut c = Cursor {
            code: &prog.code,
            ip: 0,
        };
        let mut steps = 0u64;
        while c.ip < prog.code.len() {
            steps += 1;
            if steps > MAX_STEPS {
                return Err(VmError::StepLimit);
            }
            match c.u8()? {
                HALT => return Ok(()),
                MOV_IMM => {
                    let (d, v) = (c.reg()?, c.u64v()?);
                    self.set(d, v)?;
                }
                MOV => {
                    let (d, s) = (c.reg()?, c.reg()?);
                    let v = self.get(s)?;
                    self.set(d, v)?;
                }
                ADD => {
                    let (d, a, b) = (c.reg()?, c.reg()?, c.reg()?);
                    let v = self.get(a)?.wrapping_add(self.get(b)?);
                    self.set(d, v)?;
                }
                NAND => {
                    let (d, a, b) = (c.reg()?, c.reg()?, c.reg()?);
                    let v = !(self.get(a)? & self.get(b)?);
                    self.set(d, v)?;
                }
                NOR => {
                    let (d, a, b) = (c.reg()?, c.reg()?, c.reg()?);
                    let v = !(self.get(a)? | self.get(b)?);
                    self.set(d, v)?;
                }
                LOAD => {
                    let (d, addr) = (c.reg()?, c.reg()?);
                    let w = MemWidth::from_u8(c.u8()?).ok_or(VmError::BadWidth(0))?;
                    let signed = c.u8()? != 0;
                    let v = self.load_mem(self.get(addr)?, w, signed);
                    self.set(d, v)?;
                }
                STORE => {
                    let (addr, src) = (c.reg()?, c.reg()?);
                    let w = MemWidth::from_u8(c.u8()?).ok_or(VmError::BadWidth(0))?;
                    self.store_mem(self.get(addr)?, w, self.get(src)?);
                }
                other => return Err(VmError::BadOpcode(other)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A small deterministic xorshift so failures reproduce.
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

    /// Build `dst = f(a, b)` over two input registers, run it with `(av, bv)`,
    /// and return the result register's value.
    fn eval2(
        emit: impl FnOnce(&mut Builder, Reg, Reg, Reg),
        av: u64,
        bv: u64,
    ) -> u64 {
        let mut b = Builder::new();
        let ra = b.reg();
        let rb = b.reg();
        let dst = b.reg();
        emit(&mut b, dst, ra, rb);
        let prog = b.finish();
        let mut vm = Vm::new(prog.n_regs);
        vm.regs[ra as usize] = av;
        vm.regs[rb as usize] = bv;
        vm.run(&prog).unwrap();
        vm.regs[dst as usize]
    }

    #[test]
    fn nand_nor_primitives() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for _ in 0..2000 {
            let (a, b) = (rng.next(), rng.next());
            assert_eq!(eval2(|bld, d, a, b| bld.nand(d, a, b), a, b), !(a & b));
            assert_eq!(eval2(|bld, d, a, b| bld.nor(d, a, b), a, b), !(a | b));
            assert_eq!(eval2(|bld, d, a, b| bld.add(d, a, b), a, b), a.wrapping_add(b));
        }
    }

    #[test]
    fn derived_logic_equals_direct() {
        let mut rng = Rng(0xDEAD_BEEF_0BAD_F00D);
        // Include tricky edge values alongside random ones.
        let edges = [0u64, 1, u64::MAX, 0x8000_0000_0000_0000, 0xFFFF_FFFF];
        for _ in 0..4000 {
            let a = if rng.next() & 7 == 0 {
                edges[(rng.next() as usize) % edges.len()]
            } else {
                rng.next()
            };
            let b = if rng.next() & 7 == 0 {
                edges[(rng.next() as usize) % edges.len()]
            } else {
                rng.next()
            };
            assert_eq!(eval2(|bld, d, a, _| bld.not(d, a), a, b), !a, "NOT a={a:#x}");
            assert_eq!(eval2(|bld, d, a, b| bld.and(d, a, b), a, b), a & b, "AND");
            assert_eq!(eval2(|bld, d, a, b| bld.or(d, a, b), a, b), a | b, "OR");
            assert_eq!(eval2(|bld, d, a, b| bld.xor(d, a, b), a, b), a ^ b, "XOR");
            assert_eq!(
                eval2(|bld, d, a, _| bld.neg(d, a), a, b),
                0u64.wrapping_sub(a),
                "NEG"
            );
            assert_eq!(
                eval2(|bld, d, a, b| bld.sub(d, a, b), a, b),
                a.wrapping_sub(b),
                "SUB"
            );
        }
    }

    #[test]
    fn or_via_nor_basis() {
        // OR can equally be built on the NOR primitive: OR(a,b) = NOT(NOR(a,b)).
        // (Kept as a direct check that the NOR primitive is usable as a basis,
        // for later metamorphism that picks per-build between NAND and NOR
        // derivations.)
        let mut rng = Rng(0x0C0F_FEE0_1234_9999);
        for _ in 0..2000 {
            let (a, b) = (rng.next(), rng.next());
            let mut bld = Builder::new();
            let ra = bld.reg();
            let rb = bld.reg();
            let t = bld.reg();
            let dst = bld.reg();
            bld.nor(t, ra, rb);
            bld.not(dst, t);
            let prog = bld.finish();
            let mut vm = Vm::new(prog.n_regs);
            vm.regs[ra as usize] = a;
            vm.regs[rb as usize] = b;
            vm.run(&prog).unwrap();
            assert_eq!(vm.regs[dst as usize], a | b);
        }
    }

    #[test]
    fn memory_roundtrip_all_widths() {
        let widths = [MemWidth::B1, MemWidth::B2, MemWidth::B4, MemWidth::B8];
        let mut rng = Rng(0xABCD_1234_5678_9999);
        for w in widths {
            for _ in 0..500 {
                let val = rng.next();
                let addr = 0x4000 + (rng.next() % 0x800);
                let mut b = Builder::new();
                let raddr = b.reg();
                let rval = b.reg();
                let rout_z = b.reg();
                let rout_s = b.reg();
                b.mov_imm(raddr, addr);
                b.mov_imm(rval, val);
                b.store(raddr, rval, w);
                b.load(rout_z, raddr, w, false);
                b.load(rout_s, raddr, w, true);
                let prog = b.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.run(&prog).unwrap();
                let truncated = val & w.mask();
                assert_eq!(vm.regs[rout_z as usize], truncated, "zero-extended load");
                let expect_s = if w == MemWidth::B8 {
                    truncated
                } else {
                    let bits = w.bytes() * 8;
                    let shift = 64 - bits;
                    (((truncated << shift) as i64) >> shift) as u64
                };
                assert_eq!(vm.regs[rout_s as usize], expect_s, "sign-extended load");
            }
        }
    }

    #[test]
    fn program_appends_halt() {
        let mut b = Builder::new();
        let r = b.reg();
        b.mov_imm(r, 7);
        let prog = b.finish();
        assert_eq!(*prog.code.last().unwrap(), HALT);
    }
}
