//! vmguard-lift — x86-64 decoder and semantic lifter (phase P22).
//!
//! The protector cannot virtualize machine code it does not *understand*.
//! This crate decodes a byte stream with `iced-x86` and lifts each
//! instruction into a small, explicit IR that captures not just the data
//! operation but the **exact RFLAGS semantics** — the point where naive
//! devirtualizers and lifters routinely get it wrong, and where a correct
//! protector earns its keep.
//!
//! ## Scope of this increment
//!
//! P22 lands the first vertical slice end-to-end, validated differentially
//! against a real CPU (see the crate's tests): straight-line integer code
//! made of MOV, the flag-setting ALU ops (ADD/SUB/AND/OR/XOR/CMP/TEST),
//! the unary ops (INC/DEC/NEG/NOT), and LEA, terminated by RET. Operand
//! widths 8/16/32/64 with correct partial-register write semantics (a 32-bit
//! write zero-extends to 64; 16/8-bit writes preserve the upper bits).
//!
//! Memory loads/stores, control flow (Jcc/JMP/CALL), RIP-relative addressing
//! and the wider ISA are deliberately **not yet** lifted; such instructions
//! produce [`Op::Unsupported`] so coverage is always honest and measurable,
//! never silently wrong. Those are the next P22 increments.

#![deny(unsafe_code)]

use iced_x86::{ConditionCode, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

// ---------------------------------------------------------------------------
// Register model
// ---------------------------------------------------------------------------

/// Operand width in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    W8,
    W16,
    W32,
    W64,
}

impl Width {
    pub fn bits(self) -> u32 {
        match self {
            Width::W8 => 8,
            Width::W16 => 16,
            Width::W32 => 32,
            Width::W64 => 64,
        }
    }
    /// Mask covering the low `bits` of a u64.
    pub fn mask(self) -> u64 {
        match self {
            Width::W64 => u64::MAX,
            _ => (1u64 << self.bits()) - 1,
        }
    }
    /// The sign bit for this width.
    pub fn sign_bit(self) -> u64 {
        1u64 << (self.bits() - 1)
    }
}

/// A general-purpose register reference: an index 0..=15 in x86 encoding
/// order (RAX=0, RCX=1, RDX=2, RBX=3, RSP=4, RBP=5, RSI=6, RDI=7, R8..R15)
/// plus the access width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gpr {
    pub idx: u8,
    pub width: Width,
}

/// Map an iced `Register` to our `(index, width)` model.
///
/// Returns `None` for anything this slice does not model yet: non-GPRs
/// (XMM/segment/…), the high-byte registers AH/BH/CH/DH, and the `None`
/// register. Callers turn that into [`Op::Unsupported`].
pub fn map_reg(reg: Register) -> Option<Gpr> {
    if !reg.is_gpr() {
        return None;
    }
    // High-byte registers alias bits 8..16 of their parent and need distinct
    // read/write handling; left to a later increment.
    if matches!(reg, Register::AH | Register::BH | Register::CH | Register::DH) {
        return None;
    }
    let width = match reg.size() {
        1 => Width::W8,
        2 => Width::W16,
        4 => Width::W32,
        8 => Width::W64,
        _ => return None,
    };
    let full = reg.full_register(); // RAX-family 64-bit parent
    let idx = (full as u32).checked_sub(Register::RAX as u32)?;
    if idx > 15 {
        return None;
    }
    Some(Gpr {
        idx: idx as u8,
        width,
    })
}

/// Map an iced XMM `Register` to a 0..=15 index. Returns `None` for
/// non-XMM registers and for XMM16..XMM31 (AVX-512, not modeled here).
pub fn xmm_idx(reg: Register) -> Option<u8> {
    if !reg.is_xmm() {
        return None;
    }
    let idx = (reg as u32).checked_sub(Register::XMM0 as u32)?;
    if idx > 15 {
        return None;
    }
    Some(idx as u8)
}

// Convenience indices (verified by a unit test, not assumed).
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

// ---------------------------------------------------------------------------
// IR
// ---------------------------------------------------------------------------

/// A source operand for an IR op: a register read, or an immediate already
/// extended to its final 64-bit value by the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Reg(Gpr),
    Imm(u64),
}

/// The source of a zero/sign extension (MOVZX/MOVSX/MOVSXD): a narrower
/// register or a memory location, read at `src_width`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtSrc {
    Reg(Gpr),
    Mem(MemRef),
}

/// Binary ALU operation kind (all set flags). `Adc`/`Sbb` additionally read
/// the incoming carry flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AluKind {
    Add,
    Sub,
    Adc,
    Sbb,
    And,
    Or,
    Xor,
}

/// Unary operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnKind {
    Inc,
    Dec,
    Neg,
    Not,
    /// BSWAP — reverse byte order of a 32/64-bit register. Sets no flags.
    Bswap,
}

/// BMI1 lowest-set-bit op selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlsKind {
    /// BLSI: isolate lowest set bit — `src & -src`.
    Blsi,
    /// BLSR: clear lowest set bit — `src & (src-1)`.
    Blsr,
    /// BLSMSK: mask up to and including lowest set bit — `src ^ (src-1)`.
    Blsmsk,
}

/// Shift kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftKind {
    Shl,
    Shr,
    Sar,
}

/// Rotate kind (no carry involvement — ROL/ROR, not RCL/RCR).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotKind {
    Rol,
    Ror,
}

/// String operation variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringKind {
    Movs,  // MOVSB/W/D/Q: [RSI] → [RDI]
    Stos,  // STOSB/W/D/Q: RAX → [RDI]
    Lods,  // LODSB/W/D/Q: [RSI] → RAX
    Cmps,  // CMPSB/W/D/Q: [RSI] - [RDI], flags only
    Scas,  // SCASB/W/D/Q: RAX - [RDI], flags only
}

/// Repeat prefix for string operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepPrefix {
    None,
    Rep,    // REP (for MOVS/STOS/LODS — repeat RCX times)
    Repe,   // REPE/REPZ (for CMPS/SCAS — repeat while equal, RCX times)
    Repne,  // REPNE/REPNZ (for CMPS/SCAS — repeat while not equal, RCX times)
}

/// Width of an XMM data move: 32-bit scalar single, 64-bit scalar double,
/// or a full 128-bit register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmmWidth {
    W32,
    W64,
    W128,
}

impl XmmWidth {
    /// Number of low bytes the move touches.
    pub fn bytes(self) -> u8 {
        match self {
            XmmWidth::W32 => 4,
            XmmWidth::W64 => 8,
            XmmWidth::W128 => 16,
        }
    }
}

/// An XMM data-move location: an XMM register (0..=15) or a memory reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmmMem {
    Xmm(u8),
    Mem(MemRef),
}

/// The shift-count source for a packed shift (PSLL/PSRL/PSRA). An immediate,
/// or the low 64 bits of an XMM register / m128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmmShiftCount {
    Imm(u8),
    Xmm(u8),
    Mem(MemRef),
}

/// Scalar floating-point arithmetic kind (ADDSS/SD, SUBSS/SD, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpArithKind {
    Add,
    Sub,
    Mul,
    Div,
}

/// 128-bit packed bitwise-logical kind. Covers the integer PXOR/PAND/POR/
/// PANDN and the float-typed aliases (XORPS/XORPD/ANDPS/…), which are all
/// bit-identical full-register operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmmBitKind {
    And,
    Or,
    Xor,
    /// ANDN: `dst = (!dst) & src`.
    AndNot,
}

/// Packed-multiply kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MulKind {
    /// PMULLW: low 16 bits of each 16-bit product.
    LowW,
    /// PMULLD: low 32 bits of each 32-bit product.
    LowD,
    /// PMULHW: high 16 bits of each signed 16-bit product.
    HighW,
    /// PMULHUW: high 16 bits of each unsigned 16-bit product.
    HighUw,
}

/// 64-bit lane move kind for the MOVQ-zero / MOVLHPS / MOVHLPS family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmmLaneKind {
    /// MOVQ xmm, xmm/m64: `dst[63:0] = src[63:0]`, `dst[127:64] = 0`.
    MovqZx,
    /// MOVLHPS: `dst[127:64] = src[63:0]`, `dst[63:0]` unchanged.
    LowToHigh,
    /// MOVHLPS: `dst[63:0] = src[127:64]`, `dst[127:64]` unchanged.
    HighToLow,
}

/// Sign-mask extraction kind for MOVMSKPS/MOVMSKPD/PMOVMSKB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskKind {
    /// PMOVMSKB: MSB of each of the 16 bytes → 16-bit mask.
    Byte,
    /// MOVMSKPS: sign bit of each of the 4 single-precision lanes → 4-bit mask.
    Ps,
    /// MOVMSKPD: sign bit of each of the 2 double-precision lanes → 2-bit mask.
    Pd,
}

/// Bit-counting variant: POPCNT, LZCNT, or TZCNT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitCountKind {
    Pop,    // POPCNT
    LeadZ,  // LZCNT
    TrailZ, // TZCNT
}

/// Bit-test side effect: what to do with the tested bit after copying it to CF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitTestKind {
    /// BT — test only, no modification.
    None,
    /// BTS — set the bit.
    Set,
    /// BTR — reset (clear) the bit.
    Reset,
    /// BTC — complement (toggle) the bit.
    Complement,
}

/// Branch condition, evaluated from the flags. Names follow the Intel `Jcc`
/// conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cc {
    E,   // ZF
    Ne,  // !ZF
    B,   // CF            (below / carry)
    Ae,  // !CF           (above-or-equal)
    Be,  // CF || ZF
    A,   // !CF && !ZF
    L,   // SF != OF
    Ge,  // SF == OF
    Le,  // ZF || SF != OF
    G,   // !ZF && SF == OF
    S,   // SF
    Ns,  // !SF
    O,   // OF
    No,  // !OF
    P,   // PF
    Np,  // !PF
}

impl Cc {
    fn eval(self, m: &Machine) -> bool {
        match self {
            Cc::E => m.zf,
            Cc::Ne => !m.zf,
            Cc::B => m.cf,
            Cc::Ae => !m.cf,
            Cc::Be => m.cf || m.zf,
            Cc::A => !m.cf && !m.zf,
            Cc::L => m.sf != m.of,
            Cc::Ge => m.sf == m.of,
            Cc::Le => m.zf || (m.sf != m.of),
            Cc::G => !m.zf && (m.sf == m.of),
            Cc::S => m.sf,
            Cc::Ns => !m.sf,
            Cc::O => m.of,
            Cc::No => !m.of,
            Cc::P => m.pf,
            Cc::Np => !m.pf,
        }
    }
}

/// A memory reference `base + index*scale + disp` (address computation only;
/// used by LEA in this slice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemRef {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub disp: i64,
}

/// A read/writable ALU location: a register or a memory reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rm {
    Reg(Gpr),
    Mem(MemRef),
}

/// Direct carry-flag manipulation: STC / CLC / CMC. Affects only CF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarryOp {
    Set,
    Clear,
    Complement,
}

/// BMI2 parallel bit deposit (PDEP) / extract (PEXT). No flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind {
    Pdep,
    Pext,
}

/// An ALU source operand that may additionally be memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AluSrc {
    Reg(Gpr),
    Imm(u64),
    Mem(MemRef),
}

/// One lifted operation. A function lifts to a `Vec<Op>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `dst = src` (no flags).
    Mov { dst: Gpr, src: Operand },
    /// `dst = dst <kind> src`, setting flags. `writeback == false` models
    /// CMP (Sub) and TEST (And): flags only.
    Alu {
        kind: AluKind,
        dst: Gpr,
        src: Operand,
        writeback: bool,
    },
    /// INC/DEC/NEG/NOT on `dst`.
    Unary { kind: UnKind, dst: Gpr },
    /// INC/DEC/NEG/NOT on a memory operand (same flag effects as the register
    /// form). BSWAP never takes this form.
    UnaryMem { kind: UnKind, mem: MemRef, width: Width },
    /// BMI1 ANDN: `dst = (~src1) & src2`, flags like a logical AND (CF=OF=AF=0,
    /// SZP per result). `src1` is a register (VEX.vvvv), `src2` an r/m.
    Andn { dst: Gpr, src1: Gpr, src2: AluSrc, width: Width },
    /// BMI1 lowest-set-bit ops over a single r/m source. Blsi = `src & -src`,
    /// Blsr = `src & (src-1)`, Blsmsk = `src ^ (src-1)`. OF=AF=0, SZP per result;
    /// CF = (src != 0) for Blsi, (src == 0) for Blsr/Blsmsk.
    Bls { kind: BlsKind, dst: Gpr, src: AluSrc, width: Width },
    /// BMI2 flag-free shift SHLX/SHRX/SARX: `dst = src <shift> (count & (bits-1))`,
    /// count from a register; affects **no** flags. `src` is an r/m.
    ShiftX { kind: ShiftKind, dst: Gpr, src: AluSrc, count: Gpr, width: Width },
    /// BMI2 RORX: `dst = rotate_right(src, imm & (bits-1))`, affects **no** flags.
    /// `src` is an r/m.
    Rorx { dst: Gpr, src: AluSrc, imm: u8, width: Width },
    /// BMI1 BEXTR: extract `len` bits of `src` starting at bit `start`, where
    /// `start = control[7:0]` and `len = control[15:8]`. ZF per result; CF/OF
    /// cleared; SF/AF/PF cleared (SDM leaves them undefined).
    Bextr { dst: Gpr, src: AluSrc, control: Gpr, width: Width },
    /// BMI2 PDEP/PEXT: scatter/gather bits of `src` through `mask`. No flags.
    /// `src` is a register (VEX.vvvv), `mask` an r/m.
    BitDeposit { kind: DepKind, dst: Gpr, src: Gpr, mask: AluSrc, width: Width },
    /// BMI2 BZHI: zero bits `[N..)` of `src`, where `N = index[7:0]`. CF set when
    /// `N >= operand size` (bits kept unchanged); ZF/SF per result; OF/AF/PF
    /// cleared (SDM leaves AF/PF undefined).
    Bzhi { dst: Gpr, src: AluSrc, index: Gpr, width: Width },
    /// BMI2 MULX: unsigned `rDX * src` → `(dst_hi:dst_lo)` full double-width
    /// product, affecting **no** flags. The multiplicand rDX is implicit; `src`
    /// is an r/m. If `dst_hi == dst_lo`, the high half is written.
    Mulx { dst_hi: Gpr, dst_lo: Gpr, src: AluSrc, width: Width },
    /// ALU where one operand is memory: `dst = dst <kind> src` at `width`,
    /// setting flags like [`Op::Alu`]. `writeback == false` is CMP/TEST.
    /// Exactly one of `dst`/`src` is memory (as x86 requires).
    AluMem {
        kind: AluKind,
        dst: Rm,
        src: AluSrc,
        width: Width,
        writeback: bool,
    },
    /// SHL/SHR/SAR of `dst` by `count` (an immediate or CL). W32/W64 only.
    Shift { kind: ShiftKind, dst: Gpr, count: Operand },
    /// ROL/ROR of `dst` by `count` (an immediate or CL). W32/W64 only.
    Rotate { kind: RotKind, dst: Gpr, count: Operand },
    /// RCL/RCR of `dst` by `count` (an immediate or CL): rotate through CF,
    /// treating CF as one extra bit beyond `dst` (a `width`+1-bit ring).
    /// `kind` reuses `RotKind` (`Rol` = RCL, `Ror` = RCR). W32/W64 only.
    RotateCarry { kind: RotKind, dst: Gpr, count: Operand },
    /// `dst = a * b` (two-/three-operand IMUL; low `dst.width` bits). Sets
    /// CF/OF on signed overflow; SF/ZF/PF/AF undefined. W32/W64 only.
    Imul { dst: Gpr, a: Operand, b: Operand },
    /// Two-/three-operand IMUL with a memory source: `dst = [mem] * other`,
    /// where `other` is `dst` itself (2-operand `imul dst,[mem]`) or an
    /// immediate (3-operand `imul dst,[mem],imm`). Flags as [`Op::Imul`].
    ImulMem { dst: Gpr, mem: MemRef, other: Operand, width: Width },
    /// 1-operand MUL/IMUL: `RDX:RAX = RAX * src` (`signed` picks IMUL). Low
    /// half → RAX, high half → RDX; CF=OF when the high half is significant;
    /// SF/ZF/PF/AF undefined. W32/W64 only.
    MulWide { signed: bool, src: AluSrc, width: Width },
    /// 1-operand DIV/IDIV: `RDX:RAX = RDX:RAX / src` (`signed` picks IDIV).
    /// Quotient → RAX, remainder → RDX; all flags undefined. W32/W64 only.
    /// On divide-by-zero or a quotient that does not fit back into `width`
    /// bits (the real CPU's `#DE`), `Machine::run` returns `false` without
    /// writing RAX/RDX — see `Machine::divrem`.
    DivRem { signed: bool, src: AluSrc, width: Width },
    /// CDQ/CQO: `RDX = RAX's sign bit ? width.mask() : 0` — the usual DIV/IDIV
    /// setup that sign-extends RAX into RDX:RAX. No flags. W32/W64 only.
    ExtendRdx { width: Width },
    /// `rsp -= 8; [rsp] = src` — 64-bit PUSH (no flags).
    Push { src: Operand },
    /// `dst = [rsp]; rsp += 8` — 64-bit POP (no flags).
    Pop { dst: Gpr },
    /// `dst = effective address of mem` (no flags, no memory access).
    Lea { dst: Gpr, mem: MemRef },
    /// `dst = [mem]` — load `dst.width` bytes from memory (no flags).
    Load { dst: Gpr, mem: MemRef },
    /// `[mem] = src` — store `width` bytes to memory (no flags). `width`
    /// comes from the memory operand's size (for an immediate source the
    /// register side does not fix it).
    Store { mem: MemRef, src: Operand, width: Width },
    /// `dst = zero/sign-extend(src)` — MOVZX/MOVSX/MOVSXD (no flags). `src` is
    /// read at `src_width`; the result is written at `dst.width`.
    Ext {
        dst: Gpr,
        src: ExtSrc,
        src_width: Width,
        signed: bool,
    },
    /// `dst = cc ? 1 : 0` — SETcc into an 8-bit register (no flags).
    Setcc { cc: Cc, dst: Gpr },
    /// `[mem] = cc ? 1 : 0` — SETcc storing a byte to memory (no flags).
    SetccMem { cc: Cc, mem: MemRef },
    /// `dst = cc ? src : dst` — CMOVcc (no flags). The destination is always
    /// written (so a 32-bit CMOV zero-extends even when not taken, matching
    /// the CPU — the differential test confirms this).
    Cmov { cc: Cc, dst: Gpr, src: Operand },
    /// Exchange two registers (no flags).
    Xchg { a: Gpr, b: Gpr },
    /// Exchange a register with a memory location (no flags). `reg` and the
    /// memory operand share `width`.
    XchgMem { reg: Gpr, mem: MemRef, width: Width },
    /// MOVBE: move with byte-order reversal between `reg` and memory (no flags).
    /// `load` true = `MOVBE reg, [mem]`; false = `MOVBE [mem], reg`. Widths 16/32/64.
    Movbe { reg: Gpr, mem: MemRef, width: Width, load: bool },
    /// XADD: `temp = dst + src` (full ADD flags); `src = old dst`; `dst = temp`.
    /// `dst` is an r/m, `src` a register of the same width.
    Xadd { dst: Rm, src: Gpr, width: Width },
    /// CMPXCHG: compare the accumulator (AL/AX/EAX/RAX) with `dst`, setting all
    /// six flags like `CMP acc, dst`. If equal (ZF=1) then `dst = src`; else the
    /// accumulator is loaded with `dst` (and `dst` is written back unchanged).
    /// `dst` is an r/m, `src` a register of the same width.
    Cmpxchg { dst: Rm, src: Gpr, width: Width },
    /// CMPXCHG8B / CMPXCHG16B: compare `EDX:EAX` (or `RDX:RAX` when `wide`) with
    /// the memory operand. If equal, set ZF=1 and store `ECX:EBX` (`RCX:RBX`);
    /// otherwise clear ZF and load the memory value into `EDX:EAX` (`RDX:RAX`).
    /// Only ZF is affected — CF/PF/AF/SF/OF are preserved. The register halves
    /// are hi:lo = (RDX,RAX)/(RCX,RBX); for the 8B form the 32-bit writes to
    /// EAX/EDX zero-extend.
    CmpxchgPair { mem: MemRef, wide: bool },
    /// ADX ADCX/ADOX: `dst = dst + src + flag`, where `flag` (and the carry-out
    /// it receives) is OF when `use_of`, else CF — the *only* flag affected.
    /// `src` is an r/m; r32/r64.
    AddCarryX { use_of: bool, dst: Gpr, src: AluSrc, width: Width },
    /// STC/CLC/CMC — set, clear, or complement CF. No other flags affected.
    CarryFlag { op: CarryOp },
    /// Load SF/ZF/AF/PF/CF into AH (bit 1 reads 1), matching `lahf`.
    Lahf,
    /// Store AH into SF/ZF/AF/PF/CF (`sahf`). OF is unaffected.
    Sahf,
    /// PUSHFQ — push the 64-bit RFLAGS image onto the stack. Only the modeled
    /// arithmetic flags (CF/PF/AF/ZF/SF/OF) and the mandatory bit 1 are present;
    /// unmodeled bits (DF/IF/…) are pushed as 0.
    Pushfq,
    /// POPFQ — pop RFLAGS from the stack into the modeled arithmetic flags.
    Popfq,
    /// XLATB — `AL = [RBX + ZeroExtend(AL)]` (byte table lookup). No flags; the
    /// upper bits of RAX are preserved.
    Xlat,
    /// Unconditional near jump to another op (by index into the op list).
    Jmp { target: usize },
    /// Conditional near jump: if `cc` holds, go to `target`, else fall through.
    Jcc { cc: Cc, target: usize },
    /// LOOP/LOOPE/LOOPNE — decrement RCX (flags untouched by the
    /// decrement itself), then branch to `target` if RCX != 0 and, when
    /// `cc` is `Some`, the condition also holds (`Cc::E` for LOOPE/LOOPZ,
    /// `Cc::Ne` for LOOPNE/LOOPNZ). Always full 64-bit RCX — no
    /// address-size-prefix (ECX-only) support.
    Loop { cc: Option<Cc>, target: usize },
    /// External call (VM-exit): load the target function pointer from `target`
    /// (register or memory — the IAT pattern `call [rip+disp]` uses `Mem`),
    /// exit the VM, call natively, re-enter with RAX = return value.
    /// Machine::run returns `false` with `call_ext_target` set to the resolved
    /// address; x64vm halts with `VmError::CallNative(addr)`.
    CallExt { target: AluSrc },
    /// Indirect/external JMP — tail-call semantics: VM exits permanently.
    /// Machine::run returns `false` with `jmp_ext_target` set;
    /// x64vm halts with `VmError::JmpNative(addr)`.
    JmpExt { target: AluSrc },
    /// `leave` = `mov rsp, rbp; pop rbp`. Single op to preserve 1:1 mapping.
    Leave,
    /// `enter size, 0` = `push rbp; mov rbp, rsp; sub rsp, size`.
    /// Nesting level > 0 is unsupported (extremely rare in modern x64 code).
    Enter { size: u16 },
    /// SHLD/SHRD: double-precision shift. `dst` is shifted by `count` positions,
    /// filling with bits from `src`. Count is masked to `width.bits()` (mod 32/64).
    /// If the masked count is 0, no change and no flags modified.
    /// CF = last bit shifted out of `dst`; SF/ZF/PF set from result.
    ShiftDouble { right: bool, dst: Gpr, src: Gpr, count: Operand, width: Width },
    /// BSF/BSR: scan `src` for the first set bit (forward from LSB or reverse
    /// from MSB). Sets ZF=1 if src==0 (dst unchanged); otherwise ZF=0 and
    /// dst = bit index. Other flags undefined.
    BitScan { reverse: bool, dst: Gpr, src: AluSrc, width: Width },
    /// BT/BTS/BTR/BTC: test bit `idx` of `dst`, copying it to CF. `kind`
    /// determines the side effect on the tested bit: `None` (BT),
    /// `Set` (BTS), `Reset` (BTR), `Complement` (BTC).
    /// SF/ZF/AF/PF/OF are undefined after execution.
    BitTest { kind: BitTestKind, dst: Gpr, idx: Operand },
    /// BT/BTS/BTR/BTC on a memory bit-base with an **immediate** index: the
    /// index is taken modulo the operand size so the access stays within the
    /// `width` operand at `mem` (unlike a register index, which addresses a bit
    /// string and is not handled here). CF ← old bit; S/R/C writes back.
    BitTestMem { kind: BitTestKind, mem: MemRef, width: Width, idx: u64 },
    /// BT/BTS/BTR/BTC on a memory bit-base with a **register** index — bit-string
    /// addressing: the index register, read as a signed value of the operand
    /// `width`, selects the byte `mem + floor(idx/8)` and bit `idx mod 8`
    /// (0..7). CF ← old bit; S/R/C writes that byte back. Only the containing
    /// byte is affected (the net memory effect of the wider access).
    BitTestMemReg { kind: BitTestKind, mem: MemRef, width: Width, idx: Gpr },
    /// POPCNT/LZCNT/TZCNT: count bits in `src`.
    /// POPCNT: ZF = (result == 0), CF=0, OF=0, SF=0, PF=0, AF=0.
    /// LZCNT/TZCNT: CF = (src == 0), ZF = (result == 0).
    BitCount { kind: BitCountKind, dst: Gpr, src: AluSrc, width: Width },
    /// CRC32 — accumulate `src` (an r/m of `src_width`) into `dst`'s running
    /// CRC using the reflected Castagnoli polynomial (the bare x86 instruction,
    /// no pre/post complement). The 32-bit result zero-extends into `dst`.
    Crc32 { dst: Gpr, src: AluSrc, src_width: Width },
    /// String operation at given width with optional REP/REPE/REPNE prefix.
    /// Direction is always forward (DF=0, per Windows x64 ABI guarantee).
    /// RSI and/or RDI are adjusted by width bytes each step.
    String { kind: StringKind, width: Width, prefix: RepPrefix },
    /// NOP — no operation. Preserves 1:1 mapping for padding instructions.
    Nop,
    /// CLD — clear direction flag. No-op in our model (DF is always 0).
    Cld,
    /// CBW/CWDE/CDQE — sign-extend accumulator.
    /// CBW: AL → AX, CWDE: AX → EAX, CDQE: EAX → RAX. No flags.
    SignExtendAx { dst_width: Width },
    /// PAUSE — spin-loop hint. No-op in our model (no micro-architectural
    /// pipeline to hint).
    Pause,
    /// CPUID — reads EAX/ECX (leaf/subleaf) and writes EAX/EBX/ECX/EDX with
    /// real processor identification data. Halts execution for the native
    /// stub to execute the real instruction and inject results.
    Cpuid,
    /// RDTSC/RDTSCP — reads the processor timestamp counter into EDX:EAX.
    /// RDTSCP (`with_pid: true`) additionally writes ECX = IA32_TSC_AUX.
    /// Halts execution for the native stub, same as `Cpuid`.
    Rdtsc { with_pid: bool },
    /// XGETBV — reads the XCR specified by ECX into EDX:EAX. Halts
    /// execution for the native stub, same as `Cpuid`.
    Xgetbv,
    /// XMM data move: MOVSS/MOVSD (scalar) and MOVAPS/MOVUPS/MOVAPD/MOVUPD/
    /// MOVDQA/MOVDQU (full 128-bit). Semantics depend on `width` and the
    /// register-vs-memory form of `src`/`dst`. For `W128`, all 128 bits are
    /// copied. For scalar (`W32`/`W64`) reg→reg, the low bits are copied and
    /// the destination's upper bits are preserved (Intel MOVSS/MOVSD reg-reg
    /// semantics). For scalar mem→reg, the low bits are loaded and the
    /// destination's upper bits zeroed. For reg→mem, the low bits are stored.
    /// (No alignment faults are modeled — MOVAPS and MOVUPS lift identically.)
    XmmMov { dst: XmmMem, src: XmmMem, width: XmmWidth },
    /// Scalar floating-point arithmetic: ADDSD/SUBSD/MULSD/DIVSD (`double`)
    /// and ADDSS/SUBSS/MULSS/DIVSS. Computes `dst[low] = dst[low] OP src[low]`
    /// on the low 64 (double) or 32 (single) bits, interpreted as IEEE-754,
    /// preserving `dst`'s upper bits. `src` is an XMM register or m64/m32.
    XmmArith { kind: FpArithKind, dst: u8, src: XmmMem, double: bool },
    XmmArith3 { kind: FpArithKind, dst: u8, src1: u8, src2: XmmMem, double: bool },
    /// Packed FP arithmetic: ADDPS/ADDPD/SUBPS/SUBPD/MULPS/MULPD/DIVPS/DIVPD.
    /// Applies `kind` to every lane (4×f32 or 2×f64 per `double`):
    /// `dst[i] = dst[i] OP src[i]`. `src` is an XMM reg or m128.
    XmmArithPacked { kind: FpArithKind, dst: u8, src: XmmMem, double: bool },
    /// VEX.128 packed FP arithmetic (VADDPS/…/VDIVPD): three-operand
    /// non-destructive `dst[i] = src1[i] OP src2[i]` over every lane.
    /// 128-bit only; `src2` an XMM reg or m128.
    XmmArithPacked3 { kind: FpArithKind, dst: u8, src1: u8, src2: XmmMem, double: bool },
    /// Scalar FP ordered/unordered compare: UCOMISD/UCOMISS/COMISD/COMISS.
    /// Compares the low `double`?64:32 bits of `src1` (XMM reg) against `src2`
    /// (XMM reg or m64/m32) and sets ZF/PF/CF (unordered→all set; a<b→CF;
    /// a==b→ZF; a>b→none), clearing OF/SF/AF. COMIS vs UCOMIS differ only in
    /// signaling-NaN exceptions, which this model (no MXCSR) does not raise,
    /// so both lift here identically.
    XmmCompare { src1: u8, src2: XmmMem, double: bool },
    /// Integer → scalar FP conversion: CVTSI2SD/CVTSI2SS. Converts the signed
    /// integer in `src` (a GPR or m32/m64; `src64` selects the 64-bit form)
    /// to `to_double`?f64:f32 and writes it to `dst`'s low 64/32 bits,
    /// preserving the upper bits. Round-to-nearest-even (default MXCSR);
    /// never overflows (every int fits the FP exponent range).
    CvtI2F { dst: u8, src: Rm, src64: bool, to_double: bool },
    /// VEX VCVTSI2SS/SD: 3-operand — low lane converted from the GPR `src`, the
    /// upper lanes taken from `src1`.
    CvtI2F3 { dst: u8, src1: u8, src: Rm, src64: bool, to_double: bool },
    /// Scalar FP → FP conversion: CVTSD2SS (`to_double`=false) and CVTSS2SD
    /// (`to_double`=true). Converts `src`'s low bits (the opposite width) to
    /// `dst`'s low 64/32 bits, preserving the upper bits.
    CvtF2F { dst: u8, src: XmmMem, to_double: bool },
    /// VEX VCVTSS2SD/SD2SS: 3-operand — low lane converted from `src2`, the upper
    /// lanes taken from `src1`.
    CvtF2F3 { dst: u8, src1: u8, src2: XmmMem, to_double: bool },
    /// Scalar FP → signed-integer conversion: CVTTSD2SI/CVTTSS2SI (`truncate`)
    /// and the rounding CVTSD2SI/CVTSS2SI. `src` is an XMM reg or m64/m32
    /// (`from_double` selects the width); `dst` is a GPR (its `width` selects
    /// a 32- or 64-bit result). Out-of-range or NaN inputs produce the x86
    /// "integer indefinite" (INT_MIN of the destination width) — NOT Rust's
    /// saturating `as`, which the reference `Machine` models explicitly.
    CvtF2I { dst: Gpr, src: XmmMem, from_double: bool, truncate: bool },
    /// Packed 32-bit lane conversion (CVTDQ2PS / CVTPS2DQ / CVTTPS2DQ and their
    /// VEX forms): four 32-bit lanes, no width change. `kind` 0 = i32→f32,
    /// 1 = f32→i32 (round), 2 = f32→i32 (truncate). `src` is an XMM reg or m128.
    XmmCvtPacked { kind: u8, dst: u8, src: XmmMem },
    /// Scalar square root: SQRTSD/SQRTSS. `dst[low] = sqrt(src[low])` on the
    /// low 64/32 bits (`double`), preserving `dst`'s upper bits. `src` is an
    /// XMM reg or m64/m32. (Unary: unlike the arithmetic ops, the result is a
    /// function of `src` alone, not of `dst`.)
    XmmSqrt { dst: u8, src: XmmMem, double: bool },
    /// Scalar FP min/max: MINSD/MAXSD/MINSS/MAXSS. Intel semantics are
    /// `dst = (dst OP src) ? dst : src` with OP being `<` (min) or `>` (max)
    /// — NOT IEEE minNum/maxNum. Consequences the model reproduces: if either
    /// operand is NaN, or they are equal (including +0 vs −0), the result is
    /// `src`. Operates on the low 64/32 bits (`double`), preserving `dst`'s
    /// upper bits. `src` is an XMM reg or m64/m32.
    XmmMinMax { dst: u8, src: XmmMem, is_max: bool, double: bool },
    /// Packed FP square root: SQRTPS (4×f32) / SQRTPD (2×f64). Each lane is the
    /// IEEE square root of the corresponding `src` lane (sqrt(−0)=−0, sqrt(neg)
    /// =NaN); `dst` is fully overwritten.
    XmmFpSqrtPacked { dst: u8, src: XmmMem, double: bool },
    /// Packed FP min/max: MINPS/MAXPS (4×f32) / MINPD/MAXPD (2×f64). Each lane
    /// uses the same `(dst OP src) ? dst : src` rule as the scalar form (so a
    /// NaN lane or an equal pair yields the `src` lane).
    XmmFpMinMaxPacked { dst: u8, src: XmmMem, is_max: bool, double: bool },
    /// FP compare with predicate (CMPPS/CMPPD/CMPSS/CMPSD): each compared lane
    /// becomes all-ones (true) or all-zero (false) per `imm[2:0]` (EQ/LT/LE/
    /// UNORD/NEQ/NLT/NLE/ORD). `double` picks f64 lanes; `scalar` compares only
    /// the low lane and preserves `dst`'s upper bits (CMPSS/CMPSD).
    XmmFpCmp { dst: u8, src: XmmMem, imm: u8, double: bool, scalar: bool },
    /// MASKMOVDQU — byte-granular masked store of `data` to `[RDI]`: byte `i` is
    /// written iff the MSB of `mask` byte `i` is set; unselected bytes are left
    /// unchanged. No flags.
    MaskMovDqu { data: u8, mask: u8 },
    /// 128-bit packed bitwise logic: PXOR/PAND/POR/PANDN and the float-typed
    /// aliases XORPS/XORPD/ANDPS/ANDPD/ORPS/ORPD/ANDNPS/ANDNPD. Operates on
    /// the whole 128-bit register: `dst = dst OP src`. `src` is an XMM reg or
    /// m128.
    XmmBitwise { kind: XmmBitKind, dst: u8, src: XmmMem },
    /// VEX.128 packed bitwise: VPAND/VPANDN/VPOR/VPXOR and the FP-typed
    /// VANDPS/VANDNPS/VORPS/VXORPS (+pd) — three-operand, non-destructive:
    /// `dst = src1 OP src2`. 128-bit only (dst is XMM); `src2` an XMM or
    /// m128. The hardware also zeroes the upper YMM lanes, which this model
    /// (128-bit XMM state) represents implicitly.
    XmmBitwise3 { kind: XmmBitKind, dst: u8, src1: u8, src2: XmmMem },
    /// VEX.128 packed integer add/sub (VPADDB/W/D/Q, VPSUBB/W/D/Q),
    /// three-operand non-destructive `dst = src1 OP src2` over `lane_bytes`
    /// (1/2/4/8) lanes, wrapping. 128-bit only; `src2` an XMM or m128.
    XmmPackedAddSub3 { sub: bool, lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem },
    /// VEX.128 packed integer compare (VPCMPEQB/W/D/Q, VPCMPGTB/W/D/Q),
    /// three-operand `dst = cmp(src1, src2)` per `lane_bytes` (1/2/4/8) lane
    /// (all-ones / zero). `gt` = signed greater-than, else equality. 128-bit
    /// only; `src2` an XMM reg or m128.
    XmmPackedCmp3 { gt: bool, lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem },
    /// VEX.128 packed integer multiply (VPMULLW/VPMULLD/VPMULHW/VPMULHUW),
    /// three-operand `dst = src1 * src2` (low or high bits per `kind`).
    /// 128-bit only; `src2` an XMM reg or m128.
    XmmPackedMul3 { kind: MulKind, dst: u8, src1: u8, src2: XmmMem },
    /// VEX.128 packed integer min/max (VPMINUB/…/VPMAXUD), three-operand
    /// `dst = minmax(src1, src2)` over `lane_bytes` (1/2/4) lanes. `max`
    /// selects max vs min; `signed` the comparison. 128-bit only.
    XmmPackedMinMax3 { max: bool, signed: bool, lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem },
    /// VEX.128 saturating packed add/sub (VPADDSB/W, VPADDUSB/W, VPSUBSB/W,
    /// VPSUBUSB/W), three-operand `dst = sat(src1 ± src2)` over `lane_bytes`
    /// (1/2) lanes; `signed` selects signed vs unsigned saturation. 128-bit
    /// only; `src2` an XMM reg or m128.
    XmmPackedSat3 { sub: bool, signed: bool, lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem },
    /// Packed integer add/sub: PADDB/W/D/Q and PSUBB/W/D/Q. Splits the 128-bit
    /// register into `16 / lane_bytes` lanes of `lane_bytes` ∈ {1,2,4,8} and
    /// does `dst[i] = dst[i] ± src[i]` per lane with wraparound (modular, no
    /// saturation). `src` is an XMM reg or m128.
    XmmPackedAddSub { sub: bool, dst: u8, src: XmmMem, lane_bytes: u8 },
    /// Packed integer compare: PCMPEQB/W/D (`gt`=false) and PCMPGTB/W/D
    /// (`gt`=true, signed greater-than). Per lane of `lane_bytes` ∈ {1,2,4},
    /// sets the lane to all-ones if the predicate holds, else all-zeros.
    /// `src` is an XMM reg or m128.
    XmmPackedCmp { gt: bool, dst: u8, src: XmmMem, lane_bytes: u8 },
    /// Sign-mask extraction MOVMSKPS/MOVMSKPD/PMOVMSKB: gather one bit per lane
    /// of the XMM source `src` into the low bits of the GPR `dst` (the rest
    /// zeroed). `src` is always an XMM register (no memory form).
    XmmMoveMask { dst: Gpr, src: u8, kind: MaskKind },
    /// Packed integer shift: PSLLW/D/Q, PSRLW/D/Q (logical) and PSRAW/D
    /// (arithmetic). Each lane of `lane_bytes` is shifted by `count`; a count
    /// ≥ the lane width produces 0 (logical) or the replicated sign
    /// (arithmetic). `kind` reuses `ShiftKind` (Shl/Shr/Sar). PSRA has no
    /// 64-bit lane form in SSE2.
    XmmShift { kind: ShiftKind, dst: u8, count: XmmShiftCount, lane_bytes: u8 },
    XmmShift3 { kind: ShiftKind, dst: u8, src1: u8, count: XmmShiftCount, lane_bytes: u8 },
    /// PSLLDQ/PSRLDQ — shift the whole 128-bit register by `count` *bytes*
    /// (immediate, saturated to 16), zero-filling. `left` picks PSLLDQ.
    XmmByteShift { dst: u8, left: bool, count: u8 },
    /// MOVD/MOVQ, GPR/mem → XMM: `dst` low `width` (4 or 8) bytes = `src`,
    /// with the rest of the 128-bit register zeroed. `src` is a GPR or memory.
    MovToXmm { dst: u8, src: Rm, width: u8 },
    /// MOVD/MOVQ, XMM → GPR/mem: `dst` = the low `width` (4 or 8) bytes of the
    /// XMM `src`. A register destination follows normal GPR-width semantics
    /// (a 32-bit write zero-extends); a memory destination stores `width`
    /// bytes.
    MovFromXmm { dst: Rm, src: u8, width: u8 },
    /// PSHUFD: `dst` dword i = `src` dword `(imm >> 2i) & 3`, for i in 0..4
    /// (a pure permutation of the source's four 32-bit lanes). `src` is an
    /// XMM register (memory form not yet lifted).
    Pshufd { dst: u8, src: u8, imm: u8 },
    /// SHUFPS (`double`=false) / SHUFPD (`double`=true): the low half of the
    /// result is selected from `dst`, the high half from `src`, by `imm`.
    /// SHUFPS: dst dwords ← dst[imm0], dst[imm1], src[imm2], src[imm3].
    /// SHUFPD: dst qwords ← dst[imm0], src[imm1]. `src` is an XMM register.
    Shufp { dst: u8, src: u8, imm: u8, double: bool },
    Shufp3 { dst: u8, src1: u8, src2: u8, imm: u8, double: bool },
    /// PUNPCKL/H*/UNPCKL/HPS/PD: interleave the low (`high`=false) or high
    /// (`high`=true) `lanes/2` lanes of `dst` and `src`, lane size
    /// `lane_bytes` ∈ {1,2,4,8}. Result lane `2i` ← dst lane, `2i+1` ← src
    /// lane. `src` is an XMM register.
    XmmUnpack { high: bool, dst: u8, src: u8, lane_bytes: u8 },
    XmmUnpack3 { high: bool, dst: u8, src1: u8, src2: u8, lane_bytes: u8 },
    /// 64-bit lane move: MOVQ (zero-extend), MOVLHPS, MOVHLPS. `src` is an XMM
    /// register (and, for `MovqZx`, possibly m64).
    XmmLaneMove { kind: XmmLaneKind, dst: u8, src: XmmMem },
    /// Saturating packed integer add/sub: PADDSB/W, PADDUSB/W, PSUBSB/W,
    /// PSUBUSB/W. Per lane (`lane_bytes` ∈ {1,2}): `dst ± src` clamped to the
    /// signed (`signed`=true) or unsigned lane range. `src` is an XMM reg or
    /// m128.
    XmmPackedSat { sub: bool, signed: bool, dst: u8, src: XmmMem, lane_bytes: u8 },
    /// Packed integer multiply: PMULLW/PMULLD (low bits) and PMULHW/PMULHUW
    /// (high 16 bits, signed/unsigned). `src` is an XMM reg or m128.
    XmmPackedMul { kind: MulKind, dst: u8, src: XmmMem },
    /// Pack-with-saturation: PACKSSWB/PACKSSDW (signed) and PACKUSWB
    /// (unsigned). Narrows the `src_bits`-wide (16 or 32) signed lanes of
    /// `dst` then `src` into half-width lanes, saturating to the signed
    /// (`signed_out`) or unsigned output range. `src` is an XMM reg or m128.
    XmmPack { signed_out: bool, src_bits: u8, dst: u8, src: XmmMem },
    XmmPack3 { signed_out: bool, src_bits: u8, dst: u8, src1: u8, src2: XmmMem },
    /// Packed integer min/max: PMIN*/PMAX* over `lane_bytes`-wide lanes
    /// (1/2/4), with `signed` selecting the per-lane comparison. `src` is an
    /// XMM reg or m128. Covers the SSE2 set (PMINUB/PMAXUB/PMINSW/PMAXSW)
    /// plus the SSE4.1 widenings.
    XmmPackedMinMax { max: bool, signed: bool, dst: u8, src: XmmMem, lane_bytes: u8 },
    /// Packed unsigned rounding average: PAVGB (byte) / PAVGW (word).
    /// Per lane `(a + b + 1) >> 1` computed without overflow. `src` is an
    /// XMM reg or m128.
    XmmPackedAvg { dst: u8, src: XmmMem, lane_bytes: u8 },
    /// VEX.128 packed unsigned rounding average (VPAVGB/VPAVGW), three-operand
    /// `dst = avg(src1, src2)` per `lane_bytes` (1/2) lane. 128-bit only.
    XmmPackedAvg3 { dst: u8, src1: u8, src2: XmmMem, lane_bytes: u8 },
    /// PMADDWD — multiply the eight signed 16-bit lanes pairwise and add
    /// adjacent products into four signed 32-bit results. `src` is an XMM
    /// reg or m128. The add wraps mod 2^32 (x86 does not saturate here).
    XmmPackedMaddWd { dst: u8, src: XmmMem },
    XmmPackedMaddWd3 { dst: u8, src1: u8, src2: XmmMem },
    /// PMULUDQ — multiply the low unsigned 32 bits of each 64-bit lane
    /// (dwords 0 and 2) into two full 64-bit products. `src` is an XMM reg
    /// or m128.
    XmmPackedMulUdq { dst: u8, src: XmmMem },
    XmmPackedMulUdq3 { dst: u8, src1: u8, src2: XmmMem },
    /// PMULDQ — multiply the low *signed* 32 bits of each 64-bit lane (dwords
    /// 0 and 2) into two signed 64-bit products.
    XmmPackedMulDq { dst: u8, src: XmmMem },
    XmmPackedMulDq3 { dst: u8, src1: u8, src2: XmmMem },
    /// AES-NI AESENC/AESENCLAST: one AES encryption round on `dst` (ShiftRows,
    /// SubBytes, and — unless `last` — MixColumns), then XOR the round key `src`.
    XmmAesEnc { dst: u8, src: XmmMem, last: bool },
    /// AES-NI AESDEC/AESDECLAST: one AES decryption round on `dst` (InvShiftRows,
    /// InvSubBytes, and — unless `last` — InvMixColumns), then XOR round key `src`.
    XmmAesDec { dst: u8, src: XmmMem, last: bool },
    /// AES-NI AESIMC: `dst = InvMixColumns(src)` (no round-key XOR).
    XmmAesImc { dst: u8, src: XmmMem },
    /// AES-NI AESKEYGENASSIST: key-schedule assist with `rcon` = imm8.
    XmmAesKeygen { dst: u8, src: XmmMem, rcon: u8 },
    /// INSERTPS: copy source dword `imm[7:6]` (register form) or an m32 into
    /// `dst` dword `imm[5:4]`, then zero each `dst` dword flagged by `imm[3:0]`.
    XmmInsertps { dst: u8, src: XmmMem, imm: u8 },
    /// SSE4.2 PCMPISTRI (implicit-length string compare, index → ECX). Sets
    /// CF/ZF/SF/OF per the comparison; AF cleared. `src1` is a register, `src2`
    /// an r/m, and the index result is written to ECX (zero-extending RCX).
    XmmPcmpistri { src1: u8, src2: XmmMem, imm: u8 },
    /// SSE4.2 PCMPISTRM (implicit-length string compare, mask → XMM0). Same
    /// flags as PCMPISTRI; the mask result is written to XMM0.
    XmmPcmpistrm { src1: u8, src2: XmmMem, imm: u8 },
    /// SSE4.2 PCMPESTRI (explicit-length string compare, index → ECX). Like
    /// PCMPISTRI but the valid element counts come from EAX (src1) and EDX
    /// (src2), each taken as the absolute value of the signed 32-bit register
    /// saturated to the element count.
    XmmPcmpestri { src1: u8, src2: XmmMem, imm: u8 },
    /// SSE4.2 PCMPESTRM (explicit-length string compare, mask → XMM0). Like
    /// PCMPISTRM with explicit lengths from EAX/EDX (see `XmmPcmpestri`).
    XmmPcmpestrm { src1: u8, src2: XmmMem, imm: u8 },
    /// PSADBW — sum of absolute differences of unsigned bytes. For each
    /// 64-bit half, `sum(|a[i]-b[i]|)` over its eight bytes is placed in the
    /// low word of that qword; the rest of each qword is zeroed. `src` is an
    /// XMM reg or m128.
    XmmPackedSadbw { dst: u8, src: XmmMem },
    XmmPackedSadbw3 { dst: u8, src1: u8, src2: XmmMem },
    /// PSHUFB — byte shuffle. For each of the 16 output bytes, the control
    /// byte in `src` selects a source byte from `dst` by its low 4 bits, or
    /// writes 0 when the control byte's high bit is set. `src` is an XMM reg
    /// or m128.
    XmmShuffleBytes { dst: u8, src: XmmMem },
    /// VPSHUFB — VEX.128 three-operand byte shuffle: data from `src1`,
    /// control from `src2`, result to `dst`. 128-bit only; `src2` an XMM
    /// reg or m128.
    XmmShuffleBytes3 { dst: u8, src1: u8, src2: XmmMem },
    /// PABSB/PABSW/PABSD — packed absolute value of the signed lanes of
    /// `src` into `dst` (dst is write-only). `lane_bytes` is 1/2/4. The abs
    /// of INT_MIN wraps back to INT_MIN (two's-complement negate). `src` is
    /// an XMM reg or m128.
    XmmPackedAbs { dst: u8, src: XmmMem, lane_bytes: u8 },
    /// PALIGNR — concatenate `dst` (high) and `src` (low) into a 32-byte
    /// value, shift right by `shift` bytes, and keep the low 16 bytes in
    /// `dst`. Bytes shifted in past the top are zero. `src` is an XMM reg or
    /// m128.
    XmmAlignr { dst: u8, src: XmmMem, shift: u8 },
    XmmAlignr3 { dst: u8, src1: u8, src2: XmmMem, shift: u8 },
    /// PMOVSX*/PMOVZX* — packed widen: take the low `16/dst_bytes` elements
    /// of `src` (each `src_bytes` wide) and sign- or zero-extend each to
    /// `dst_bytes`. Register source only. Covers all 12 SSE4.1 variants.
    XmmPackedWiden { dst: u8, src: u8, src_bytes: u8, dst_bytes: u8, signed: bool },
    /// PINSRB/W/D/Q — insert the low `elem_bytes` of GPR `src` into XMM `dst`
    /// at lane `index` (already reduced mod the lane count). GPR source only.
    XmmInsert { dst: u8, src: Gpr, elem_bytes: u8, index: u8 },
    /// PEXTRB/W/D/Q — extract lane `index` (reduced mod the lane count) of
    /// XMM `src` into GPR `dst`, zero-extended. GPR destination only.
    XmmExtract { dst: Gpr, src: u8, elem_bytes: u8, index: u8 },
    /// PTEST — set ZF = `(dst & src) == 0` and CF = `(src & !dst) == 0` over
    /// all 128 bits; OF/AF/PF/SF are cleared. Register source only.
    XmmPtest { dst: u8, src: u8 },
    /// PHADDW/PHADDD/PHSUBW/PHSUBD (and the saturating PHADDSW/PHSUBSW) —
    /// horizontal add/subtract of adjacent lane pairs over `lane_bytes`
    /// (2 or 4) lanes: the low half of the result comes from `dst`'s pairs,
    /// the high half from `src`'s. `sat` selects signed-word saturation
    /// (only valid for `lane_bytes == 2`); otherwise the result wraps. `src`
    /// is an XMM reg or m128.
    XmmHAddSub { sub: bool, sat: bool, lane_bytes: u8, dst: u8, src: XmmMem },
    XmmHAddSub3 { sub: bool, sat: bool, lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem },
    /// HADDPS/HADDPD/HSUBPS/HSUBPD — packed horizontal FP add/sub: the result's
    /// low half pairs adjacent lanes of `dst`, the high half pairs adjacent lanes
    /// of `src`. `double` selects 2×f64 vs 4×f32; `sub` picks subtract.
    XmmFpHAddSub { sub: bool, double: bool, dst: u8, src: XmmMem },
    XmmFpHAddSub3 { sub: bool, double: bool, dst: u8, src1: u8, src2: XmmMem },
    /// PSIGNB/PSIGNW/PSIGND — per `lane_bytes` (1/2/4) lane: negate the `dst`
    /// lane if the `src` lane is negative, zero it if `src` is zero, else
    /// leave it. `src` is an XMM reg or m128.
    XmmPackedSign { lane_bytes: u8, dst: u8, src: XmmMem },
    XmmPackedSign3 { lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem },
    /// PMADDUBSW — multiply the unsigned bytes of `dst` by the signed bytes
    /// of `src`, add adjacent products, and saturate each sum to a signed
    /// 16-bit word (8 words out). `src` is an XMM reg or m128.
    XmmPackedMaddUbsw { dst: u8, src: XmmMem },
    XmmPackedMaddUbsw3 { dst: u8, src1: u8, src2: XmmMem },
    /// PMULHRSW — packed Q15 rounded multiply-high of signed words:
    /// `((a*b >> 14) + 1) >> 1` per word (8 words). `src` is an XMM reg or
    /// m128.
    XmmPackedMulHrsw { dst: u8, src: XmmMem },
    XmmPackedMulHrsw3 { dst: u8, src1: u8, src2: XmmMem },
    /// PBLENDW/BLENDPS/BLENDPD — immediate blend: for each `lane_bytes`
    /// (2/4/8) lane, bit `i` of `imm` selects `src` (1) or `dst` (0). `src`
    /// is an XMM reg or m128.
    XmmBlendImm { lane_bytes: u8, imm: u8, dst: u8, src: XmmMem },
    XmmBlendImm3 { lane_bytes: u8, imm: u8, dst: u8, src1: u8, src2: XmmMem },
    /// PBLENDVB/BLENDVPS/BLENDVPD — variable blend: per `lane_bytes` (1/4/8)
    /// lane, the high bit of the corresponding lane of the implicit mask
    /// register XMM0 selects `src` (1) or `dst` (0). `src` is an XMM reg or
    /// m128.
    XmmBlendVar { lane_bytes: u8, dst: u8, src: XmmMem },
    XmmBlendVar3 { lane_bytes: u8, dst: u8, src1: u8, src2: XmmMem, mask: u8 },
    /// ROUNDPS/ROUNDPD/ROUNDSS/ROUNDSD — round FP lanes to integer values by
    /// `mode` (0 nearest-even, 1 floor, 2 ceil, 3 truncate). `packed` rounds
    /// every lane; otherwise only the low lane is rounded and the rest of
    /// `dst` is preserved. `src` is an XMM reg or m128.
    XmmRound { double: bool, packed: bool, mode: u8, dst: u8, src: XmmMem },
    XmmRound3 { double: bool, mode: u8, dst: u8, src1: u8, src2: XmmMem },
    /// DPPS/DPPD — dot product. `imm` high nibble bits select which lane
    /// products enter the sum; low nibble bits select which result lanes get
    /// the sum (others zero). `double` selects 2×f64 vs 4×f32. `src` is an
    /// XMM reg or m128.
    XmmDotProduct { double: bool, imm: u8, dst: u8, src: XmmMem },
    XmmDotProduct3 { double: bool, imm: u8, dst: u8, src1: u8, src2: XmmMem },
    /// PCLMULQDQ — carry-less (GF(2)) multiply of a selected 64-bit qword of
    /// `dst` by a selected qword of `src`, giving a 128-bit result. `imm` bit 0
    /// picks dst's qword, bit 4 picks src's. `src` is an XMM reg or m128.
    XmmClmul { imm: u8, dst: u8, src: XmmMem },
    XmmClmul3 { imm: u8, dst: u8, src1: u8, src2: XmmMem },
    /// PHMINPOSUW — minimum unsigned 16-bit word of `src` (lowest index wins
    /// ties) in result word 0, its index in word 1, rest zeroed. Single source
    /// (the VEX form shares this). `src` is an XMM reg or m128.
    XmmPhMinPos { dst: u8, src: XmmMem },
    /// MPSADBW — eight sliding 4-byte sums-of-absolute-differences. imm[1:0]
    /// selects src's reference 4-byte block (×4), imm[2] selects dst's byte
    /// offset (0/4). `src` is an XMM reg or m128.
    XmmMpsadbw { imm: u8, dst: u8, src: XmmMem },
    XmmMpsadbw3 { imm: u8, dst: u8, src1: u8, src2: XmmMem },
    /// Return — terminates execution here.
    Ret,
    /// An instruction this slice does not lift yet. Carries the mnemonic text
    /// so coverage reporting is exact.
    Unsupported(String),
}

/// A lifted function: its ops (one per decoded instruction, so branch targets
/// index directly into `ops`), the address of each op, and whether every
/// instruction was understood.
#[derive(Debug, Clone)]
pub struct Lifted {
    pub ops: Vec<Op>,
    pub addrs: Vec<u64>,
    pub fully_supported: bool,
}

impl Lifted {
    /// Count of unsupported ops (0 when `fully_supported`).
    pub fn unsupported_count(&self) -> usize {
        self.ops
            .iter()
            .filter(|o| matches!(o, Op::Unsupported(_)))
            .count()
    }
}

// ---------------------------------------------------------------------------
// Lifter
// ---------------------------------------------------------------------------

/// Decode `code` (starting at virtual address `rip`) and lift it to IR.
///
/// The whole buffer is decoded (not stopped at the first RET) so that branch
/// targets within the function resolve to op indices. One op is produced per
/// instruction, so `Jmp`/`Jcc` targets index directly into `ops`.
pub fn lift(code: &[u8], rip: u64) -> Lifted {
    // Pass 1: decode every instruction, recording its address.
    let mut decoder = Decoder::with_ip(64, code, rip, DecoderOptions::NONE);
    let mut raw: Vec<Instruction> = Vec::new();
    let mut instr = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut instr);
        raw.push(instr);
    }
    let mut idx_of: std::collections::HashMap<u64, usize> =
        std::collections::HashMap::with_capacity(raw.len());
    for (i, ins) in raw.iter().enumerate() {
        idx_of.insert(ins.ip(), i);
    }

    // Pass 2: lift, resolving branch targets to indices.
    let mut ops = Vec::with_capacity(raw.len());
    let mut fully = true;
    for ins in &raw {
        let op = lift_one(ins, &idx_of);
        if matches!(op, Op::Unsupported(_)) {
            fully = false;
        }
        ops.push(op);
    }
    Lifted {
        addrs: raw.iter().map(|i| i.ip()).collect(),
        ops,
        fully_supported: fully,
    }
}

/// Condition code for a `Jcc` mnemonic, if it is one we model.
fn cc_of(m: Mnemonic) -> Option<Cc> {
    Some(match m {
        Mnemonic::Je => Cc::E,
        Mnemonic::Jne => Cc::Ne,
        Mnemonic::Jb => Cc::B,
        Mnemonic::Jae => Cc::Ae,
        Mnemonic::Jbe => Cc::Be,
        Mnemonic::Ja => Cc::A,
        Mnemonic::Jl => Cc::L,
        Mnemonic::Jge => Cc::Ge,
        Mnemonic::Jle => Cc::Le,
        Mnemonic::Jg => Cc::G,
        Mnemonic::Js => Cc::S,
        Mnemonic::Jns => Cc::Ns,
        Mnemonic::Jo => Cc::O,
        Mnemonic::Jno => Cc::No,
        Mnemonic::Jp => Cc::P,
        Mnemonic::Jnp => Cc::Np,
        _ => return None,
    })
}

/// `Some(cc)` for a LOOP-family mnemonic: `None` for plain LOOP,
/// `Some(Some(Cc::E))` for LOOPE/LOOPZ, `Some(Some(Cc::Ne))` for
/// LOOPNE/LOOPNZ. `None` (outer) for any other mnemonic.
fn loop_kind(m: Mnemonic) -> Option<Option<Cc>> {
    match m {
        Mnemonic::Loop => Some(None),
        Mnemonic::Loope => Some(Some(Cc::E)),
        Mnemonic::Loopne => Some(Some(Cc::Ne)),
        _ => None,
    }
}

/// Map an iced `ConditionCode` (shared by Jcc/SETcc/CMOVcc) to our [`Cc`].
fn cc_from_condition(code: ConditionCode) -> Option<Cc> {
    Some(match code {
        ConditionCode::o => Cc::O,
        ConditionCode::no => Cc::No,
        ConditionCode::b => Cc::B,
        ConditionCode::ae => Cc::Ae,
        ConditionCode::e => Cc::E,
        ConditionCode::ne => Cc::Ne,
        ConditionCode::be => Cc::Be,
        ConditionCode::a => Cc::A,
        ConditionCode::s => Cc::S,
        ConditionCode::ns => Cc::Ns,
        ConditionCode::p => Cc::P,
        ConditionCode::np => Cc::Np,
        ConditionCode::l => Cc::L,
        ConditionCode::ge => Cc::Ge,
        ConditionCode::le => Cc::Le,
        ConditionCode::g => Cc::G,
        ConditionCode::None => return None,
    })
}

fn operand_of(instr: &Instruction, i: u32) -> Option<Operand> {
    match instr.op_kind(i) {
        OpKind::Register => map_reg(instr.op_register(i)).map(Operand::Reg),
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(Operand::Imm(instr.immediate(i))),
        _ => None,
    }
}

fn dst_reg(instr: &Instruction) -> Option<Gpr> {
    if instr.op_kind(0) == OpKind::Register {
        map_reg(instr.op_register(0))
    } else {
        None
    }
}

fn lift_alu(instr: &Instruction, kind: AluKind, writeback: bool) -> Op {
    match (instr.op_kind(0), instr.op_kind(1)) {
        // reg, reg/imm → register-only form.
        (OpKind::Register, k1) if k1 != OpKind::Memory => {
            match (dst_reg(instr), operand_of(instr, 1)) {
                (Some(dst), Some(src)) => Op::Alu { kind, dst, src, writeback },
                _ => unsupported(instr),
            }
        }
        // reg, [mem] → memory source.
        (OpKind::Register, OpKind::Memory) => {
            match (dst_reg(instr), mem_ref(instr)) {
                (Some(dst), Some(m)) => Op::AluMem {
                    kind,
                    dst: Rm::Reg(dst),
                    src: AluSrc::Mem(m),
                    width: dst.width,
                    writeback,
                },
                _ => unsupported(instr),
            }
        }
        // [mem], reg/imm → memory destination.
        (OpKind::Memory, _) => match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(width)) => {
                let src = match instr.op_kind(1) {
                    OpKind::Register => match map_reg(instr.op_register(1)) {
                        Some(g) => AluSrc::Reg(g),
                        None => return unsupported(instr),
                    },
                    OpKind::Memory => return unsupported(instr), // mem,mem impossible
                    _ => AluSrc::Imm(instr.immediate(1)),
                };
                Op::AluMem { kind, dst: Rm::Mem(m), src, width, writeback }
            }
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

fn lift_mulx(instr: &Instruction) -> Op {
    // MULX dst_hi, dst_lo, src(r/m) — implicit multiplicand rDX; r32/r64, no flags.
    let dst_hi = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let dst_lo = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst_hi.width => g,
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) if g.width == dst_hi.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::Mulx { dst_hi, dst_lo, src, width: dst_hi.width }
}

fn lift_rorx(instr: &Instruction) -> Op {
    // RORX dst, src(r/m), imm8 — 3-operand, r32/r64, no flags.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let imm = instr.immediate8();
    Op::Rorx { dst, src, imm, width: dst.width }
}

fn lift_bextr(instr: &Instruction) -> Op {
    // BEXTR dst, src(r/m), control(reg) — 3-operand, r32/r64. start=ctl[7:0],
    // len=ctl[15:8].
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let control = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) if g.width == dst.width => g,
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::Bextr { dst, src, control, width: dst.width }
}

fn lift_bitdeposit(instr: &Instruction, kind: DepKind) -> Op {
    // PDEP/PEXT r, r, r/m — op0=dst, op1=src (VEX.vvvv reg), op2=mask (r/m), r32/r64.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => g,
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let mask = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::BitDeposit { kind, dst, src, mask, width: dst.width }
}

fn lift_bzhi(instr: &Instruction) -> Op {
    // BZHI dst, src(r/m), index(reg) — 3-operand, r32/r64. N = index[7:0].
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let index = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) if g.width == dst.width => g,
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::Bzhi { dst, src, index, width: dst.width }
}

fn lift_shiftx(instr: &Instruction, kind: ShiftKind) -> Op {
    // SHLX/SHRX/SARX dst, src(r/m), count(reg) — 3-operand, r32/r64, no flags.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let count = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) if g.width == dst.width => g,
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::ShiftX { kind, dst, src, count, width: dst.width }
}

fn lift_bls(instr: &Instruction, kind: BlsKind) -> Op {
    // BLSI/BLSR/BLSMSK dst, r/m — 2-operand (op0=dst reg, op1=src r/m), r32/r64.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::Bls { kind, dst, src, width: dst.width }
}

fn lift_andn(instr: &Instruction) -> Op {
    // ANDN r, r, r/m — 3-operand (op0=dst, op1=src1 reg, op2=src2 r/m), r32/r64.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src1 = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => g,
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    let src2 = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::Andn { dst, src1, src2, width: dst.width }
}

fn lift_unary(instr: &Instruction, kind: UnKind) -> Op {
    match instr.op_kind(0) {
        OpKind::Register => match dst_reg(instr) {
            Some(dst) => Op::Unary { kind, dst },
            None => unsupported(instr),
        },
        OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
            (Some(mem), Some(width)) => Op::UnaryMem { kind, mem, width },
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

fn unsupported(instr: &Instruction) -> Op {
    Op::Unsupported(format!("{:?}", instr.mnemonic()))
}

/// Lift MOVZX/MOVSX/MOVSXD: `dst` (reg) ← zero/sign-extended reg or memory.
fn lift_ext(instr: &Instruction, signed: bool) -> Op {
    let dst = match dst_reg(instr) {
        Some(d) => d,
        None => return unsupported(instr),
    };
    match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) => Op::Ext {
                dst,
                src: ExtSrc::Reg(g),
                src_width: g.width,
                signed,
            },
            None => unsupported(instr),
        },
        OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
            (Some(mem), Some(w)) => Op::Ext {
                dst,
                src: ExtSrc::Mem(mem),
                src_width: w,
                signed,
            },
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

/// x86 shift-count mask (6 bits for 64-bit operands, 5 bits otherwise).
fn shift_count_mask(w: Width) -> u64 {
    if w == Width::W64 {
        0x3F
    } else {
        0x1F
    }
}

/// The `(dst register, count operand)` shared by shifts and rotates. The
/// destination must be a W32/W64 register (8/16-bit and memory destinations are
/// deferred); the count is an immediate, the implicit 1, or CL. Returns `None`
/// for anything unsupported.
fn shift_dst_count(instr: &Instruction) -> Option<(Gpr, Operand)> {
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return None,
    };
    let count = if instr.op_count() >= 2 {
        match instr.op_kind(1) {
            OpKind::Register => match map_reg(instr.op_register(1)) {
                // Only CL is a legal shift-/rotate-count register.
                Some(g) if g.idx == RCX && g.width == Width::W8 => Operand::Reg(g),
                _ => return None,
            },
            OpKind::Immediate8 => Operand::Imm(instr.immediate(1) & 0xFF),
            _ => return None,
        }
    } else {
        Operand::Imm(1) // the shift-/rotate-by-1 encoding
    };
    Some((dst, count))
}

/// Lift SHL/SHR/SAR.
fn lift_shift(instr: &Instruction, kind: ShiftKind) -> Op {
    match shift_dst_count(instr) {
        Some((dst, count)) => Op::Shift { kind, dst, count },
        None => unsupported(instr),
    }
}

/// Lift ROL/ROR.
fn lift_rotate(instr: &Instruction, kind: RotKind) -> Op {
    match shift_dst_count(instr) {
        Some((dst, count)) => Op::Rotate { kind, dst, count },
        None => unsupported(instr),
    }
}

/// Lift RCL/RCR.
fn lift_rotate_carry(instr: &Instruction, kind: RotKind) -> Op {
    match shift_dst_count(instr) {
        Some((dst, count)) => Op::RotateCarry { kind, dst, count },
        None => unsupported(instr),
    }
}

/// Lift 2-/3-operand IMUL (1-operand RDX:RAX form deferred). Destination must
/// be a W32/W64 register; source operands must be register/immediate.
fn lift_imul(instr: &Instruction) -> Op {
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    // Memory source: `imul dst,[mem]` (2-op) or `imul dst,[mem],imm` (3-op).
    // The single memory operand is always op1.
    if instr.op_kind(1) == OpKind::Memory {
        let (mem, width) = match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(wd)) if matches!(wd, Width::W32 | Width::W64) && wd == dst.width => {
                (m, wd)
            }
            _ => return unsupported(instr),
        };
        let other = match instr.op_count() {
            2 => Operand::Reg(dst),
            3 => match operand_of(instr, 2) {
                Some(o) => o,
                None => return unsupported(instr),
            },
            _ => return unsupported(instr),
        };
        return Op::ImulMem { dst, mem, other, width };
    }
    let (a, b) = match instr.op_count() {
        // imul dst, src   →   dst = dst * src
        2 => (Some(Operand::Reg(dst)), operand_of(instr, 1)),
        // imul dst, src, imm   →   dst = src * imm
        3 => (operand_of(instr, 1), operand_of(instr, 2)),
        _ => return unsupported(instr),
    };
    match (a, b) {
        (Some(a), Some(b)) => Op::Imul { dst, a, b },
        _ => unsupported(instr),
    }
}

/// The single W32/W64 register-or-memory operand shared by the 1-operand
/// MUL/IMUL/DIV/IDIV forms. `None` for anything else (8/16-bit, immediate).
fn alusrc_w32w64(instr: &Instruction) -> Option<(AluSrc, Width)> {
    match instr.op_kind(0) {
        OpKind::Register => match map_reg(instr.op_register(0)) {
            Some(g) if matches!(g.width, Width::W32 | Width::W64) => Some((AluSrc::Reg(g), g.width)),
            _ => None,
        },
        OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(wd)) if matches!(wd, Width::W32 | Width::W64) => Some((AluSrc::Mem(m), wd)),
            _ => None,
        },
        _ => None,
    }
}

/// Lift 1-operand MUL/IMUL (`RDX:RAX = RAX * r/m`). W32/W64 register or memory
/// source.
fn lift_mulwide(instr: &Instruction, signed: bool) -> Op {
    match alusrc_w32w64(instr) {
        Some((src, width)) => Op::MulWide { signed, src, width },
        None => unsupported(instr),
    }
}

/// Lift 1-operand DIV/IDIV (`RDX:RAX / r/m`). W32/W64 register or memory
/// source.
fn lift_divrem(instr: &Instruction, signed: bool) -> Op {
    match alusrc_w32w64(instr) {
        Some((src, width)) => Op::DivRem { signed, src, width },
        None => unsupported(instr),
    }
}

/// Lift PUSH (64-bit register or immediate source; memory source deferred).
fn lift_push(instr: &Instruction) -> Op {
    match operand_of(instr, 0) {
        Some(Operand::Reg(g)) if g.width == Width::W64 => Op::Push { src: Operand::Reg(g) },
        Some(Operand::Imm(v)) => Op::Push { src: Operand::Imm(v) },
        _ => unsupported(instr),
    }
}

/// Lift POP into a 64-bit register (memory destination deferred).
fn lift_pop(instr: &Instruction) -> Op {
    match dst_reg(instr) {
        Some(g) if g.width == Width::W64 => Op::Pop { dst: g },
        _ => unsupported(instr),
    }
}

/// Lift XCHG when both operands are registers (reg/mem form is a later increment).
fn lift_xchg(instr: &Instruction) -> Op {
    match (instr.op_kind(0), instr.op_kind(1)) {
        (OpKind::Register, OpKind::Register) => {
            match (map_reg(instr.op_register(0)), map_reg(instr.op_register(1))) {
                (Some(a), Some(b)) => Op::Xchg { a, b },
                _ => unsupported(instr),
            }
        }
        // XCHG reg, [mem] and XCHG [mem], reg — the register may be either operand.
        (OpKind::Register, OpKind::Memory) => match (map_reg(instr.op_register(0)), mem_ref(instr), mem_width(instr)) {
            (Some(reg), Some(mem), Some(width)) if reg.width == width => Op::XchgMem { reg, mem, width },
            _ => unsupported(instr),
        },
        (OpKind::Memory, OpKind::Register) => match (map_reg(instr.op_register(1)), mem_ref(instr), mem_width(instr)) {
            (Some(reg), Some(mem), Some(width)) if reg.width == width => Op::XchgMem { reg, mem, width },
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

fn lift_movbe(instr: &Instruction) -> Op {
    // MOVBE reg, [mem] / [mem], reg — 16/32/64, register may be either operand.
    let movbe_ok = |reg: Option<Gpr>, mem: Option<MemRef>, w: Option<Width>, load: bool| match (reg, mem, w) {
        (Some(reg), Some(mem), Some(width))
            if reg.width == width && matches!(width, Width::W16 | Width::W32 | Width::W64) =>
        {
            Op::Movbe { reg, mem, width, load }
        }
        _ => unsupported(instr),
    };
    match (instr.op_kind(0), instr.op_kind(1)) {
        (OpKind::Register, OpKind::Memory) => {
            movbe_ok(map_reg(instr.op_register(0)), mem_ref(instr), mem_width(instr), true)
        }
        (OpKind::Memory, OpKind::Register) => {
            movbe_ok(map_reg(instr.op_register(1)), mem_ref(instr), mem_width(instr), false)
        }
        _ => unsupported(instr),
    }
}

fn lift_xadd(instr: &Instruction) -> Op {
    // XADD r/m, reg — op0 = dst (r/m), op1 = src (register, same width).
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) => g,
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    match instr.op_kind(0) {
        OpKind::Register => match map_reg(instr.op_register(0)) {
            Some(g) if g.width == src.width => Op::Xadd { dst: Rm::Reg(g), src, width: g.width },
            _ => unsupported(instr),
        },
        OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(w)) if w == src.width => Op::Xadd { dst: Rm::Mem(m), src, width: w },
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

fn lift_addcarryx(instr: &Instruction, use_of: bool) -> Op {
    // ADCX/ADOX dst, src(r/m) — op0=dst reg, op1=src r/m, same width; r32/r64.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::AddCarryX { use_of, dst, src, width: dst.width }
}

fn lift_cmpxchg(instr: &Instruction) -> Op {
    // CMPXCHG r/m, reg — op0 = dst (r/m), op1 = src (register, same width).
    // The accumulator (AL/AX/EAX/RAX) is implicit at the operand width.
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) => g,
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    match instr.op_kind(0) {
        OpKind::Register => match map_reg(instr.op_register(0)) {
            Some(g) if g.width == src.width => Op::Cmpxchg { dst: Rm::Reg(g), src, width: g.width },
            _ => unsupported(instr),
        },
        OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(w)) if w == src.width => Op::Cmpxchg { dst: Rm::Mem(m), src, width: w },
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

fn lift_jmp_ext(instr: &Instruction) -> Op {
    match instr.op_kind(0) {
        OpKind::Register => match map_reg(instr.op_register(0)) {
            Some(g) if matches!(g.width, Width::W64) => {
                Op::JmpExt { target: AluSrc::Reg(g) }
            }
            _ => unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => Op::JmpExt { target: AluSrc::Mem(m) },
            None => unsupported(instr),
        },
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Op::JmpExt { target: AluSrc::Imm(instr.near_branch_target()) }
        }
        _ => unsupported(instr),
    }
}

fn lift_call(instr: &Instruction) -> Op {
    match instr.op_kind(0) {
        OpKind::Register => match map_reg(instr.op_register(0)) {
            Some(g) if matches!(g.width, Width::W64) => {
                Op::CallExt { target: AluSrc::Reg(g) }
            }
            _ => unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => Op::CallExt { target: AluSrc::Mem(m) },
            None => unsupported(instr),
        },
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Op::CallExt { target: AluSrc::Imm(instr.near_branch_target()) }
        }
        _ => unsupported(instr),
    }
}

fn cmps_prefix(instr: &Instruction) -> RepPrefix {
    if instr.has_repe_prefix() {
        RepPrefix::Repe
    } else if instr.has_repne_prefix() {
        RepPrefix::Repne
    } else {
        RepPrefix::None
    }
}

fn lift_bittest(instr: &Instruction, kind: BitTestKind) -> Op {
    // Memory bit-base. An immediate index is taken modulo the operand size
    // (stays within the operand); a register index selects a bit in a signed
    // bit string (byte `mem + floor(idx/8)`), handled by `BitTestMemReg`.
    if instr.op_kind(0) == OpKind::Memory {
        let (mem, width) = match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(w)) if matches!(w, Width::W16 | Width::W32 | Width::W64) => (m, w),
            _ => return unsupported(instr),
        };
        return match instr.op_kind(1) {
            OpKind::Immediate8 => Op::BitTestMem { kind, mem, width, idx: instr.immediate(1) },
            OpKind::Register => match map_reg(instr.op_register(1)) {
                Some(idx) if idx.width == width => Op::BitTestMemReg { kind, mem, width, idx },
                _ => unsupported(instr),
            },
            _ => unsupported(instr),
        };
    }
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let idx = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) => Operand::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Immediate8 => Operand::Imm(instr.immediate(1)),
        _ => return unsupported(instr),
    };
    Op::BitTest { kind, dst, idx }
}

fn lift_shiftdouble(instr: &Instruction, right: bool) -> Op {
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match map_reg(instr.op_register(1)) {
        Some(g) if g.width == dst.width => g,
        _ => return unsupported(instr),
    };
    let count = match instr.op_kind(2) {
        OpKind::Register => match map_reg(instr.op_register(2)) {
            Some(g) => Operand::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Immediate8 => Operand::Imm(instr.immediate(2)),
        _ => return unsupported(instr),
    };
    Op::ShiftDouble { right, dst, src, count, width: dst.width }
}

fn lift_crc32(instr: &Instruction) -> Op {
    // CRC32 r32/r64, r/m8/16/32/64. dst accumulates; src width is independent.
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let (src, src_width) = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) => (AluSrc::Reg(g), g.width),
            None => return unsupported(instr),
        },
        OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
            (Some(m), Some(w)) => (AluSrc::Mem(m), w),
            _ => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::Crc32 { dst, src, src_width }
}

fn lift_bitcount(instr: &Instruction, kind: BitCountKind) -> Op {
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::BitCount { kind, dst, src, width: dst.width }
}

fn lift_bitscan(instr: &Instruction, reverse: bool) -> Op {
    let dst = match dst_reg(instr) {
        Some(d) if matches!(d.width, Width::W32 | Width::W64) => d,
        _ => return unsupported(instr),
    };
    let src = match instr.op_kind(1) {
        OpKind::Register => match map_reg(instr.op_register(1)) {
            Some(g) if g.width == dst.width => AluSrc::Reg(g),
            _ => return unsupported(instr),
        },
        OpKind::Memory => match mem_ref(instr) {
            Some(m) => AluSrc::Mem(m),
            None => return unsupported(instr),
        },
        _ => return unsupported(instr),
    };
    Op::BitScan { reverse, dst, src, width: dst.width }
}

/// True for the SSE instructions this slice lifts (data moves and scalar
/// arithmetic). For `Movsd` (shared with the string MOVSD in iced) only the
/// XMM-operand form counts.
fn is_sse(instr: &Instruction) -> bool {
    use Mnemonic::*;
    match instr.mnemonic() {
        Movss | Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu => true,
        // LDDQU/MOVNTDQA (loads) and MOVNTDQ/PS/PD (stores) are architecturally
        // identical 128-bit moves — the non-temporal hint has no arch effect.
        Lddqu | Movntdqa | Movntdq | Movntps | Movntpd => true,
        // VEX.128 packed moves map 1:1 to the SSE moves (upper-YMM zeroing is
        // implicit in the 128-bit model). 128-bit only: reject YMM operands.
        Vmovaps | Vmovups | Vmovapd | Vmovupd | Vmovdqa | Vmovdqu | Vlddqu | Vmovntdqa
        | Vmovntdq | Vmovntps | Vmovntpd => {
            !(instr.op_register(0).is_ymm() || instr.op_register(1).is_ymm())
        }
        Addsd | Subsd | Mulsd | Divsd | Addss | Subss | Mulss | Divss => true,
        Vaddsd | Vsubsd | Vmulsd | Vdivsd | Vaddss | Vsubss | Vmulss | Vdivss => {
            instr.op_register(0).is_xmm()
        }
        Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd => true,
        Vaddps | Vsubps | Vmulps | Vdivps | Vaddpd | Vsubpd | Vmulpd | Vdivpd => {
            instr.op_register(0).is_xmm()
        }
        Ucomisd | Ucomiss | Comisd | Comiss => true,
        Cvtsi2sd | Cvtsi2ss | Cvtsd2ss | Cvtss2sd => true,
        Cvtdq2ps | Cvtps2dq | Cvttps2dq => true,
        Vcvtdq2ps | Vcvtps2dq | Vcvttps2dq => instr.op_register(0).is_xmm(),
        // Width-changing packed conversions (register source only, XMM↔XMM).
        Cvtps2pd | Cvtpd2ps | Cvtdq2pd | Cvtpd2dq | Cvttpd2dq => {
            instr.op_kind(1) == OpKind::Register && instr.op_register(1).is_xmm()
        }
        Vcvtps2pd | Vcvtpd2ps | Vcvtdq2pd | Vcvtpd2dq | Vcvttpd2dq => {
            instr.op_register(0).is_xmm()
                && instr.op_kind(1) == OpKind::Register
                && instr.op_register(1).is_xmm()
        }
        Cvttsd2si | Cvttss2si | Cvtsd2si | Cvtss2si => true,
        // VEX scalar float→int: 2-operand (GPR dst, XMM/mem src), same layout as SSE.
        Vcvttsd2si | Vcvttss2si | Vcvtsd2si | Vcvtss2si => true,
        // VEX scalar converts: 3-operand (dst, src1 for upper lanes, src2 value).
        Vcvtsd2ss | Vcvtss2sd | Vcvtsi2sd | Vcvtsi2ss => instr.op_register(0).is_xmm(),
        Sqrtsd | Sqrtss => true,
        Minsd | Maxsd | Minss | Maxss => true,
        Sqrtps | Sqrtpd => true,
        Minps | Maxps | Minpd | Maxpd => true,
        // FP compare-with-predicate. CMPSD shares its mnemonic with the string
        // instruction; the SSE form is the 3-operand (xmm, xmm/m, imm8) one.
        Cmpps | Cmppd | Cmpss => true,
        Cmpsd => instr.op_count() == 3,
        // op0 is the implicit [rDI] memory; the two XMM regs are op1/op2.
        Maskmovdqu => instr.op_register(1).is_xmm() && instr.op_register(2).is_xmm(),
        Pxor | Pand | Por | Pandn => true,
        Xorps | Xorpd | Andps | Andpd | Orps | Orpd | Andnps | Andnpd => true,
        // VEX.128 three-operand bitwise (dst must be XMM; 256-bit YMM unsupported).
        Vpxor | Vpand | Vpor | Vpandn | Vxorps | Vxorpd | Vandps | Vandpd | Vorps | Vorpd
        | Vandnps | Vandnpd => instr.op_register(0).is_xmm(),
        Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq => true,
        Vpaddb | Vpaddw | Vpaddd | Vpaddq | Vpsubb | Vpsubw | Vpsubd | Vpsubq => {
            instr.op_register(0).is_xmm()
        }
        Paddsb | Paddsw | Paddusb | Paddusw | Psubsb | Psubsw | Psubusb | Psubusw => true,
        Vpaddsb | Vpaddsw | Vpaddusb | Vpaddusw | Vpsubsb | Vpsubsw | Vpsubusb | Vpsubusw => {
            instr.op_register(0).is_xmm()
        }
        Pmullw | Pmulld | Pmulhw | Pmulhuw => true,
        Vpmullw | Vpmulld | Vpmulhw | Vpmulhuw => instr.op_register(0).is_xmm(),
        Packsswb | Packssdw | Packuswb | Packusdw => true,
        Pminub | Pmaxub | Pminsw | Pmaxsw => true,
        Pminsb | Pmaxsb | Pminuw | Pmaxuw | Pminsd | Pmaxsd | Pminud | Pmaxud => true,
        Vpminub | Vpmaxub | Vpminsw | Vpmaxsw | Vpminsb | Vpmaxsb | Vpminuw | Vpmaxuw
        | Vpminsd | Vpmaxsd | Vpminud | Vpmaxud => instr.op_register(0).is_xmm(),
        Pavgb | Pavgw => true,
        Vpavgb | Vpavgw => instr.op_register(0).is_xmm(),
        Vpacksswb | Vpackssdw | Vpackuswb | Vpackusdw => instr.op_register(0).is_xmm(),
        Pmaddwd => true,
        Pmuludq => true,
        Pmuldq => true,
        Aesenc | Aesenclast | Aesdec | Aesdeclast | Aesimc | Aeskeygenassist => true,
        Insertps => true,
        Pcmpistri | Pcmpistrm => true,
        Pcmpestri | Pcmpestrm => true,
        Psadbw => true,
        Vpmaddwd | Vpmuludq | Vpmuldq | Vpsadbw => instr.op_register(0).is_xmm(),
        Pshufb => true,
        Vpshufb => instr.op_register(0).is_xmm(),
        Pabsb | Pabsw | Pabsd => true,
        Vpabsb | Vpabsw | Vpabsd => instr.op_register(0).is_xmm(),
        Palignr => true,
        Vpalignr => instr.op_register(0).is_xmm(),
        Pmovsxbw | Pmovsxbd | Pmovsxbq | Pmovsxwd | Pmovsxwq | Pmovsxdq => {
            instr.op_register(1).is_xmm()
        }
        Pmovzxbw | Pmovzxbd | Pmovzxbq | Pmovzxwd | Pmovzxwq | Pmovzxdq => {
            instr.op_register(1).is_xmm()
        }
        Vpmovsxbw | Vpmovsxbd | Vpmovsxbq | Vpmovsxwd | Vpmovsxwq | Vpmovsxdq | Vpmovzxbw
        | Vpmovzxbd | Vpmovzxbq | Vpmovzxwd | Vpmovzxwq | Vpmovzxdq => {
            instr.op_register(0).is_xmm() && instr.op_register(1).is_xmm()
        }
        Pinsrb | Pinsrw | Pinsrd | Pinsrq => instr.op_kind(1) == OpKind::Register,
        Pextrb | Pextrw | Pextrd | Pextrq | Extractps => instr.op_kind(0) == OpKind::Register,
        Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpgtb | Pcmpgtw | Pcmpgtd => true,
        Pcmpeqq | Pcmpgtq => true,
        Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq | Vpcmpgtb | Vpcmpgtw | Vpcmpgtd
        | Vpcmpgtq => instr.op_register(0).is_xmm(),
        Ptest => instr.op_kind(1) == OpKind::Register,
        Phaddw | Phaddd | Phsubw | Phsubd | Phaddsw | Phsubsw => true,
        Vphaddw | Vphaddd | Vphsubw | Vphsubd | Vphaddsw | Vphsubsw => {
            instr.op_register(0).is_xmm()
        }
        Haddps | Haddpd | Hsubps | Hsubpd => true,
        Vhaddps | Vhaddpd | Vhsubps | Vhsubpd => instr.op_register(0).is_xmm(),
        Psignb | Psignw | Psignd => true,
        Pmaddubsw => true,
        Pmulhrsw => true,
        Vpsignb | Vpsignw | Vpsignd => instr.op_register(0).is_xmm(),
        Vpmaddubsw | Vpmulhrsw => instr.op_register(0).is_xmm(),
        Pblendw | Blendps | Blendpd => true,
        Vpblendw | Vblendps | Vblendpd => instr.op_register(0).is_xmm(),
        Pblendvb | Blendvps | Blendvpd => true,
        Vpblendvb | Vblendvps | Vblendvpd => instr.op_register(0).is_xmm(),
        Roundps | Roundpd | Roundss | Roundsd => true,
        Vroundps | Vroundpd | Vroundss | Vroundsd => instr.op_register(0).is_xmm(),
        Dpps | Dppd => true,
        Vdpps | Vdppd => instr.op_register(0).is_xmm(),
        Pclmulqdq => true,
        Vpclmulqdq => instr.op_register(0).is_xmm(),
        Phminposuw => true,
        Vphminposuw => instr.op_register(0).is_xmm(),
        Mpsadbw => true,
        Vmpsadbw => instr.op_register(0).is_xmm(),
        Pmovmskb | Movmskps | Movmskpd => true,
        Psllw | Pslld | Psllq | Psrlw | Psrld | Psrlq | Psraw | Psrad => true,
        Pslldq | Psrldq => true,
        Vpsllw | Vpslld | Vpsllq | Vpsrlw | Vpsrld | Vpsrlq | Vpsraw | Vpsrad => {
            instr.op_register(0).is_xmm()
        }
        Movd | Movq => true,
        Movlhps | Movhlps => true,
        Movddup | Movsldup | Movshdup => true,
        Vmovddup | Vmovsldup | Vmovshdup => instr.op_register(0).is_xmm(),
        Pshufd | Shufps | Shufpd => true,
        Vpshufd => instr.op_register(0).is_xmm(),
        Vshufps | Vshufpd => instr.op_register(0).is_xmm(),
        Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq => true,
        Punpckhbw | Punpckhwd | Punpckhdq | Punpckhqdq => true,
        Vpunpcklbw | Vpunpcklwd | Vpunpckldq | Vpunpcklqdq => instr.op_register(0).is_xmm(),
        Vpunpckhbw | Vpunpckhwd | Vpunpckhdq | Vpunpckhqdq => instr.op_register(0).is_xmm(),
        Vunpcklps | Vunpckhps | Vunpcklpd | Vunpckhpd => instr.op_register(0).is_xmm(),
        Unpcklps | Unpckhps | Unpcklpd | Unpckhpd => true,
        Movsd => instr.op_register(0).is_xmm() || instr.op_register(1).is_xmm(),
        _ => false,
    }
}

/// Decode operand `i` as an XMM data-move location (XMM register or memory).
fn xmm_operand(instr: &Instruction, i: u32) -> Option<XmmMem> {
    match instr.op_kind(i) {
        OpKind::Register => xmm_idx(instr.op_register(i)).map(XmmMem::Xmm),
        OpKind::Memory => mem_ref(instr).map(XmmMem::Mem),
        _ => None,
    }
}

/// Lift any SSE instruction accepted by [`is_sse`] into its IR op.
fn lift_sse(instr: &Instruction) -> Op {
    use Mnemonic::*;
    // Scalar ordered/unordered compare: src1 is an XMM register, src2 is
    // XMM reg or memory; sets flags.
    let cmp_double = match instr.mnemonic() {
        Ucomisd | Comisd => Some(true),
        Ucomiss | Comiss => Some(false),
        _ => None,
    };
    if let Some(double) = cmp_double {
        let src1 = match xmm_operand(instr, 0) {
            Some(XmmMem::Xmm(d)) => d,
            _ => return unsupported(instr),
        };
        let src2 = match xmm_operand(instr, 1) {
            Some(x) => x,
            None => return unsupported(instr),
        };
        return Op::XmmCompare { src1, src2, double };
    }

    // Conversions.
    match instr.mnemonic() {
        Cvtsi2sd | Cvtsi2ss => {
            let to_double = instr.mnemonic() == Cvtsi2sd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let (src, src64) = match instr.op_kind(1) {
                OpKind::Register => match map_reg(instr.op_register(1)) {
                    Some(g) if matches!(g.width, Width::W32 | Width::W64) => {
                        (Rm::Reg(g), g.width == Width::W64)
                    }
                    _ => return unsupported(instr),
                },
                OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
                    (Some(m), Some(w)) if matches!(w, Width::W32 | Width::W64) => {
                        (Rm::Mem(m), w == Width::W64)
                    }
                    _ => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::CvtI2F { dst, src, src64, to_double };
        }
        Cvtdq2ps | Cvtps2dq | Cvttps2dq | Vcvtdq2ps | Vcvtps2dq | Vcvttps2dq => {
            // Packed 32-bit conversion (single source). VEX forms share the layout,
            // so they route in as a pure-frontend add onto the same Op.
            let kind = match instr.mnemonic() {
                Cvtdq2ps | Vcvtdq2ps => 0u8,
                Cvtps2dq | Vcvtps2dq => 1,
                _ => 2, // Cvttps2dq | Vcvttps2dq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmCvtPacked { kind, dst, src };
        }
        Cvtps2pd | Cvtpd2ps | Cvtdq2pd | Cvtpd2dq | Cvttpd2dq | Vcvtps2pd | Vcvtpd2ps
        | Vcvtdq2pd | Vcvtpd2dq | Vcvttpd2dq => {
            // Width-changing packed conversions (register source only). VEX forms
            // route in pure-frontend (all single-source).
            let kind = match instr.mnemonic() {
                Cvtps2pd | Vcvtps2pd => 3u8,
                Cvtpd2ps | Vcvtpd2ps => 4,
                Cvtdq2pd | Vcvtdq2pd => 5,
                Cvtpd2dq | Vcvtpd2dq => 6,
                _ => 7, // Cvttpd2dq | Vcvttpd2dq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => XmmMem::Xmm(s),
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmCvtPacked { kind, dst, src };
        }
        Cvtsd2ss | Cvtss2sd => {
            let to_double = instr.mnemonic() == Cvtss2sd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::CvtF2F { dst, src, to_double };
        }
        Vcvtss2sd | Vcvtsd2ss => {
            // 3-operand: low lane = convert(src2), upper lanes from src1.
            let to_double = instr.mnemonic() == Vcvtss2sd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::CvtF2F3 { dst, src1, src2, to_double };
        }
        Vcvtsi2sd | Vcvtsi2ss => {
            // 3-operand: low lane = convert(GPR src), upper lanes from src1.
            let to_double = instr.mnemonic() == Vcvtsi2sd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let (src, src64) = match instr.op_kind(2) {
                OpKind::Register => match map_reg(instr.op_register(2)) {
                    Some(g) if matches!(g.width, Width::W32 | Width::W64) => {
                        (Rm::Reg(g), g.width == Width::W64)
                    }
                    _ => return unsupported(instr),
                },
                OpKind::Memory => match (mem_ref(instr), mem_width(instr)) {
                    (Some(m), Some(w)) if matches!(w, Width::W32 | Width::W64) => {
                        (Rm::Mem(m), w == Width::W64)
                    }
                    _ => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::CvtI2F3 { dst, src1, src, src64, to_double };
        }
        Cvttsd2si | Cvttss2si | Cvtsd2si | Cvtss2si | Vcvttsd2si | Vcvttss2si | Vcvtsd2si
        | Vcvtss2si => {
            // VEX forms are a pure-frontend add: identical 2-operand layout (GPR dst,
            // XMM/mem src), writing a GPR so there is no upper-lane concern.
            let from_double = matches!(instr.mnemonic(), Cvttsd2si | Cvtsd2si | Vcvttsd2si | Vcvtsd2si);
            let truncate = matches!(instr.mnemonic(), Cvttsd2si | Cvttss2si | Vcvttsd2si | Vcvttss2si);
            let dst = match dst_reg(instr) {
                Some(g) if matches!(g.width, Width::W32 | Width::W64) => g,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::CvtF2I { dst, src, from_double, truncate };
        }
        Sqrtsd | Sqrtss => {
            let double = instr.mnemonic() == Sqrtsd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmSqrt { dst, src, double };
        }
        Minsd | Maxsd | Minss | Maxss => {
            let is_max = matches!(instr.mnemonic(), Maxsd | Maxss);
            let double = matches!(instr.mnemonic(), Minsd | Maxsd);
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmMinMax { dst, src, is_max, double };
        }
        Sqrtps | Sqrtpd => {
            let double = instr.mnemonic() == Sqrtpd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmFpSqrtPacked { dst, src, double };
        }
        Minps | Maxps | Minpd | Maxpd => {
            let is_max = matches!(instr.mnemonic(), Maxps | Maxpd);
            let double = matches!(instr.mnemonic(), Minpd | Maxpd);
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmFpMinMaxPacked { dst, src, is_max, double };
        }
        Cmpps | Cmppd | Cmpss | Cmpsd => {
            let double = matches!(instr.mnemonic(), Cmppd | Cmpsd);
            let scalar = matches!(instr.mnemonic(), Cmpss | Cmpsd);
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmFpCmp { dst, src, imm: instr.immediate8(), double, scalar };
        }
        Maskmovdqu => {
            // op0 is the implicit [rDI] destination; op1 = data, op2 = mask.
            let data = match xmm_idx(instr.op_register(1)) {
                Some(d) => d,
                None => return unsupported(instr),
            };
            let mask = match xmm_idx(instr.op_register(2)) {
                Some(m) => m,
                None => return unsupported(instr),
            };
            return Op::MaskMovDqu { data, mask };
        }
        Pxor | Pand | Por | Pandn | Xorps | Xorpd | Andps | Andpd | Orps | Orpd | Andnps
        | Andnpd => {
            let kind = match instr.mnemonic() {
                Pand | Andps | Andpd => XmmBitKind::And,
                Por | Orps | Orpd => XmmBitKind::Or,
                Pxor | Xorps | Xorpd => XmmBitKind::Xor,
                _ => XmmBitKind::AndNot, // Pandn | Andnps | Andnpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmBitwise { kind, dst, src };
        }
        Vpxor | Vpand | Vpor | Vpandn | Vxorps | Vxorpd | Vandps | Vandpd | Vorps | Vorpd
        | Vandnps | Vandnpd => {
            let kind = match instr.mnemonic() {
                Vpand | Vandps | Vandpd => XmmBitKind::And,
                Vpor | Vorps | Vorpd => XmmBitKind::Or,
                Vpxor | Vxorps | Vxorpd => XmmBitKind::Xor,
                _ => XmmBitKind::AndNot, // Vpandn | Vandnps | Vandnpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmBitwise3 { kind, dst, src1, src2 };
        }
        Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq => {
            let sub = matches!(instr.mnemonic(), Psubb | Psubw | Psubd | Psubq);
            let lane_bytes = match instr.mnemonic() {
                Paddb | Psubb => 1,
                Paddw | Psubw => 2,
                Paddd | Psubd => 4,
                _ => 8, // Paddq | Psubq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedAddSub { sub, dst, src, lane_bytes };
        }
        Vpaddb | Vpaddw | Vpaddd | Vpaddq | Vpsubb | Vpsubw | Vpsubd | Vpsubq => {
            let sub = matches!(instr.mnemonic(), Vpsubb | Vpsubw | Vpsubd | Vpsubq);
            let lane_bytes = match instr.mnemonic() {
                Vpaddb | Vpsubb => 1,
                Vpaddw | Vpsubw => 2,
                Vpaddd | Vpsubd => 4,
                _ => 8, // Vpaddq | Vpsubq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedAddSub3 { sub, lane_bytes, dst, src1, src2 };
        }
        Paddsb | Paddsw | Paddusb | Paddusw | Psubsb | Psubsw | Psubusb | Psubusw => {
            let sub = matches!(instr.mnemonic(), Psubsb | Psubsw | Psubusb | Psubusw);
            let signed = matches!(instr.mnemonic(), Paddsb | Paddsw | Psubsb | Psubsw);
            let lane_bytes = match instr.mnemonic() {
                Paddsb | Paddusb | Psubsb | Psubusb => 1,
                _ => 2, // *w
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedSat { sub, signed, dst, src, lane_bytes };
        }
        Vpaddsb | Vpaddsw | Vpaddusb | Vpaddusw | Vpsubsb | Vpsubsw | Vpsubusb | Vpsubusw => {
            let sub = matches!(instr.mnemonic(), Vpsubsb | Vpsubsw | Vpsubusb | Vpsubusw);
            let signed = matches!(instr.mnemonic(), Vpaddsb | Vpaddsw | Vpsubsb | Vpsubsw);
            let lane_bytes = match instr.mnemonic() {
                Vpaddsb | Vpaddusb | Vpsubsb | Vpsubusb => 1,
                _ => 2, // *w
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedSat3 { sub, signed, lane_bytes, dst, src1, src2 };
        }
        Pmullw | Pmulld | Pmulhw | Pmulhuw => {
            let kind = match instr.mnemonic() {
                Pmullw => MulKind::LowW,
                Pmulld => MulKind::LowD,
                Pmulhw => MulKind::HighW,
                _ => MulKind::HighUw,
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMul { kind, dst, src };
        }
        Vpmullw | Vpmulld | Vpmulhw | Vpmulhuw => {
            let kind = match instr.mnemonic() {
                Vpmullw => MulKind::LowW,
                Vpmulld => MulKind::LowD,
                Vpmulhw => MulKind::HighW,
                _ => MulKind::HighUw,
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMul3 { kind, dst, src1, src2 };
        }
        Packsswb | Packssdw | Packuswb | Packusdw => {
            let signed_out = matches!(instr.mnemonic(), Packsswb | Packssdw);
            let src_bits: u8 = match instr.mnemonic() {
                Packssdw | Packusdw => 32,
                _ => 16, // Packsswb | Packuswb
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPack { signed_out, src_bits, dst, src };
        }
        Pminub | Pmaxub | Pminsw | Pmaxsw | Pminsb | Pmaxsb | Pminuw | Pmaxuw | Pminsd
        | Pmaxsd | Pminud | Pmaxud => {
            let max = matches!(
                instr.mnemonic(),
                Pmaxub | Pmaxsw | Pmaxsb | Pmaxuw | Pmaxsd | Pmaxud
            );
            let signed = matches!(
                instr.mnemonic(),
                Pminsw | Pmaxsw | Pminsb | Pmaxsb | Pminsd | Pmaxsd
            );
            let lane_bytes = match instr.mnemonic() {
                Pminub | Pmaxub | Pminsb | Pmaxsb => 1,
                Pminsw | Pmaxsw | Pminuw | Pmaxuw => 2,
                _ => 4, // Pminsd | Pmaxsd | Pminud | Pmaxud
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMinMax { max, signed, dst, src, lane_bytes };
        }
        Vpminub | Vpmaxub | Vpminsw | Vpmaxsw | Vpminsb | Vpmaxsb | Vpminuw | Vpmaxuw
        | Vpminsd | Vpmaxsd | Vpminud | Vpmaxud => {
            let max = matches!(
                instr.mnemonic(),
                Vpmaxub | Vpmaxsw | Vpmaxsb | Vpmaxuw | Vpmaxsd | Vpmaxud
            );
            let signed = matches!(
                instr.mnemonic(),
                Vpminsw | Vpmaxsw | Vpminsb | Vpmaxsb | Vpminsd | Vpmaxsd
            );
            let lane_bytes = match instr.mnemonic() {
                Vpminub | Vpmaxub | Vpminsb | Vpmaxsb => 1,
                Vpminsw | Vpmaxsw | Vpminuw | Vpmaxuw => 2,
                _ => 4, // Vpminsd | Vpmaxsd | Vpminud | Vpmaxud
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMinMax3 { max, signed, lane_bytes, dst, src1, src2 };
        }
        Pavgb | Pavgw => {
            let lane_bytes = if instr.mnemonic() == Pavgb { 1 } else { 2 };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedAvg { dst, src, lane_bytes };
        }
        Vpavgb | Vpavgw => {
            let lane_bytes = if instr.mnemonic() == Vpavgb { 1 } else { 2 };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedAvg3 { dst, src1, src2, lane_bytes };
        }
        Vpacksswb | Vpackssdw | Vpackuswb | Vpackusdw => {
            let signed_out = matches!(instr.mnemonic(), Vpacksswb | Vpackssdw);
            let src_bits: u8 = match instr.mnemonic() {
                Vpackssdw | Vpackusdw => 32,
                _ => 16, // Vpacksswb | Vpackuswb
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPack3 { signed_out, src_bits, dst, src1, src2 };
        }
        Pmaddwd => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMaddWd { dst, src };
        }
        Pmuludq => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMulUdq { dst, src };
        }
        Pmuldq => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMulDq { dst, src };
        }
        Aesenc | Aesenclast => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let last = instr.mnemonic() == Mnemonic::Aesenclast;
            return Op::XmmAesEnc { dst, src, last };
        }
        Aesdec | Aesdeclast => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let last = instr.mnemonic() == Mnemonic::Aesdeclast;
            return Op::XmmAesDec { dst, src, last };
        }
        Aesimc => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmAesImc { dst, src };
        }
        Aeskeygenassist => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmAesKeygen { dst, src, rcon: instr.immediate8() };
        }
        Insertps => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmInsertps { dst, src, imm: instr.immediate8() };
        }
        Pcmpistri => {
            let src1 = match xmm_idx(instr.op_register(0)) {
                Some(s) => s,
                None => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPcmpistri { src1, src2, imm: instr.immediate8() };
        }
        Pcmpistrm => {
            let src1 = match xmm_idx(instr.op_register(0)) {
                Some(s) => s,
                None => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPcmpistrm { src1, src2, imm: instr.immediate8() };
        }
        Pcmpestri => {
            let src1 = match xmm_idx(instr.op_register(0)) {
                Some(s) => s,
                None => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPcmpestri { src1, src2, imm: instr.immediate8() };
        }
        Pcmpestrm => {
            let src1 = match xmm_idx(instr.op_register(0)) {
                Some(s) => s,
                None => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPcmpestrm { src1, src2, imm: instr.immediate8() };
        }
        Psadbw => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedSadbw { dst, src };
        }
        Vpmaddwd | Vpmuludq | Vpmuldq | Vpsadbw => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return match instr.mnemonic() {
                Vpmaddwd => Op::XmmPackedMaddWd3 { dst, src1, src2 },
                Vpmuludq => Op::XmmPackedMulUdq3 { dst, src1, src2 },
                Vpmuldq => Op::XmmPackedMulDq3 { dst, src1, src2 },
                _ => Op::XmmPackedSadbw3 { dst, src1, src2 }, // Vpsadbw
            };
        }
        Pshufb => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmShuffleBytes { dst, src };
        }
        Vpshufb => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmShuffleBytes3 { dst, src1, src2 };
        }
        Pabsb | Pabsw | Pabsd | Vpabsb | Vpabsw | Vpabsd => {
            // VPABS* is a single-source op (no VVVV), so it maps 1:1 onto the
            // existing 2-operand PABS* path — a pure-frontend add.
            let lane_bytes = match instr.mnemonic() {
                Pabsb | Vpabsb => 1,
                Pabsw | Vpabsw => 2,
                _ => 4, // Pabsd | Vpabsd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedAbs { dst, src, lane_bytes };
        }
        Palignr => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let shift = instr.immediate8();
            return Op::XmmAlignr { dst, src, shift };
        }
        Vpalignr => {
            // 3-operand: concat(src1:src2) (src1 high, src2 low) >> shift bytes.
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let shift = instr.immediate8();
            return Op::XmmAlignr3 { dst, src1, src2, shift };
        }
        Pmovsxbw | Pmovsxbd | Pmovsxbq | Pmovsxwd | Pmovsxwq | Pmovsxdq | Pmovzxbw | Pmovzxbd
        | Pmovzxbq | Pmovzxwd | Pmovzxwq | Pmovzxdq | Vpmovsxbw | Vpmovsxbd | Vpmovsxbq
        | Vpmovsxwd | Vpmovsxwq | Vpmovsxdq | Vpmovzxbw | Vpmovzxbd | Vpmovzxbq | Vpmovzxwd
        | Vpmovzxwq | Vpmovzxdq => {
            // VPMOVSX/ZX* is a single-source op (no VVVV) — a pure-frontend add
            // onto the existing 2-operand PMOVSX/ZX widening path.
            let signed = matches!(
                instr.mnemonic(),
                Pmovsxbw | Pmovsxbd | Pmovsxbq | Pmovsxwd | Pmovsxwq | Pmovsxdq | Vpmovsxbw
                    | Vpmovsxbd | Vpmovsxbq | Vpmovsxwd | Vpmovsxwq | Vpmovsxdq
            );
            let (src_bytes, dst_bytes) = match instr.mnemonic() {
                Pmovsxbw | Pmovzxbw | Vpmovsxbw | Vpmovzxbw => (1u8, 2u8),
                Pmovsxbd | Pmovzxbd | Vpmovsxbd | Vpmovzxbd => (1, 4),
                Pmovsxbq | Pmovzxbq | Vpmovsxbq | Vpmovzxbq => (1, 8),
                Pmovsxwd | Pmovzxwd | Vpmovsxwd | Vpmovzxwd => (2, 4),
                Pmovsxwq | Pmovzxwq | Vpmovsxwq | Vpmovzxwq => (2, 8),
                _ => (4, 8), // Pmovsxdq | Pmovzxdq | Vpmovsxdq | Vpmovzxdq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmPackedWiden { dst, src, src_bytes, dst_bytes, signed };
        }
        Pinsrb | Pinsrw | Pinsrd | Pinsrq => {
            let elem_bytes = match instr.mnemonic() {
                Pinsrb => 1u8,
                Pinsrw => 2,
                Pinsrd => 4,
                _ => 8, // Pinsrq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match map_reg(instr.op_register(1)) {
                    Some(g) => g,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let lanes = 16 / elem_bytes;
            let index = instr.immediate8() & (lanes - 1);
            return Op::XmmInsert { dst, src, elem_bytes, index };
        }
        Pextrb | Pextrw | Pextrd | Pextrq | Extractps => {
            let elem_bytes = match instr.mnemonic() {
                Pextrb => 1u8,
                Pextrw => 2,
                Pextrd | Extractps => 4, // EXTRACTPS extracts a 32-bit dword, like PEXTRD
                _ => 8, // Pextrq
            };
            let dst = match instr.op_kind(0) {
                OpKind::Register => match map_reg(instr.op_register(0)) {
                    Some(g) => g,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src = match xmm_idx(instr.op_register(1)) {
                Some(s) => s,
                None => return unsupported(instr),
            };
            let lanes = 16 / elem_bytes;
            let index = instr.immediate8() & (lanes - 1);
            return Op::XmmExtract { dst, src, elem_bytes, index };
        }
        Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpeqq | Pcmpgtb | Pcmpgtw | Pcmpgtd | Pcmpgtq => {
            let gt = matches!(instr.mnemonic(), Pcmpgtb | Pcmpgtw | Pcmpgtd | Pcmpgtq);
            let lane_bytes = match instr.mnemonic() {
                Pcmpeqb | Pcmpgtb => 1,
                Pcmpeqw | Pcmpgtw => 2,
                Pcmpeqd | Pcmpgtd => 4,
                _ => 8, // Pcmpeqq | Pcmpgtq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedCmp { gt, dst, src, lane_bytes };
        }
        Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq | Vpcmpgtb | Vpcmpgtw | Vpcmpgtd
        | Vpcmpgtq => {
            let gt = matches!(instr.mnemonic(), Vpcmpgtb | Vpcmpgtw | Vpcmpgtd | Vpcmpgtq);
            let lane_bytes = match instr.mnemonic() {
                Vpcmpeqb | Vpcmpgtb => 1,
                Vpcmpeqw | Vpcmpgtw => 2,
                Vpcmpeqd | Vpcmpgtd => 4,
                _ => 8, // Vpcmpeqq | Vpcmpgtq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedCmp3 { gt, lane_bytes, dst, src1, src2 };
        }
        Ptest => {
            let dst = match xmm_idx(instr.op_register(0)) {
                Some(d) => d,
                None => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmPtest { dst, src };
        }
        Phaddw | Phaddd | Phsubw | Phsubd | Phaddsw | Phsubsw => {
            let sub = matches!(instr.mnemonic(), Phsubw | Phsubd | Phsubsw);
            let sat = matches!(instr.mnemonic(), Phaddsw | Phsubsw);
            // PHADDSW/PHSUBSW are word-only; the others pick width by suffix.
            let lane_bytes = if matches!(instr.mnemonic(), Phaddd | Phsubd) { 4 } else { 2 };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmHAddSub { sub, sat, lane_bytes, dst, src };
        }
        Vphaddw | Vphaddd | Vphsubw | Vphsubd | Vphaddsw | Vphsubsw => {
            let sub = matches!(instr.mnemonic(), Vphsubw | Vphsubd | Vphsubsw);
            let sat = matches!(instr.mnemonic(), Vphaddsw | Vphsubsw);
            let lane_bytes = if matches!(instr.mnemonic(), Vphaddd | Vphsubd) { 4 } else { 2 };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmHAddSub3 { sub, sat, lane_bytes, dst, src1, src2 };
        }
        Haddps | Haddpd | Hsubps | Hsubpd => {
            let sub = matches!(instr.mnemonic(), Hsubps | Hsubpd);
            let double = matches!(instr.mnemonic(), Haddpd | Hsubpd);
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmFpHAddSub { sub, double, dst, src };
        }
        Vhaddps | Vhaddpd | Vhsubps | Vhsubpd => {
            let sub = matches!(instr.mnemonic(), Vhsubps | Vhsubpd);
            let double = matches!(instr.mnemonic(), Vhaddpd | Vhsubpd);
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmFpHAddSub3 { sub, double, dst, src1, src2 };
        }
        Psignb | Psignw | Psignd => {
            let lane_bytes = match instr.mnemonic() {
                Psignb => 1,
                Psignw => 2,
                _ => 4, // Psignd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedSign { lane_bytes, dst, src };
        }
        Pmaddubsw => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMaddUbsw { dst, src };
        }
        Pmulhrsw => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPackedMulHrsw { dst, src };
        }
        Vpsignb | Vpsignw | Vpsignd | Vpmaddubsw | Vpmulhrsw => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return match instr.mnemonic() {
                Vpsignb => Op::XmmPackedSign3 { lane_bytes: 1, dst, src1, src2 },
                Vpsignw => Op::XmmPackedSign3 { lane_bytes: 2, dst, src1, src2 },
                Vpsignd => Op::XmmPackedSign3 { lane_bytes: 4, dst, src1, src2 },
                Vpmaddubsw => Op::XmmPackedMaddUbsw3 { dst, src1, src2 },
                _ => Op::XmmPackedMulHrsw3 { dst, src1, src2 }, // Vpmulhrsw
            };
        }
        Pblendw | Blendps | Blendpd => {
            let lane_bytes = match instr.mnemonic() {
                Pblendw => 2u8,
                Blendps => 4,
                _ => 8, // Blendpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmBlendImm { lane_bytes, imm, dst, src };
        }
        Vpblendw | Vblendps | Vblendpd => {
            // 3-operand + imm8: per lane, imm bit selects src2 (1) or src1 (0).
            let lane_bytes = match instr.mnemonic() {
                Vpblendw => 2u8,
                Vblendps => 4,
                _ => 8, // Vblendpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmBlendImm3 { lane_bytes, imm, dst, src1, src2 };
        }
        Pblendvb | Blendvps | Blendvpd => {
            // Mask is the implicit XMM0; iced decodes just dst + src.
            let lane_bytes = match instr.mnemonic() {
                Pblendvb => 1u8,
                Blendvps => 4,
                _ => 8, // Blendvpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmBlendVar { lane_bytes, dst, src };
        }
        Vpblendvb | Vblendvps | Vblendvpd => {
            // 4-operand: op0=dst, op1=src1, op2=src2, op3=mask (explicit XMM, is4-encoded).
            // Per lane, the mask's high bit selects src2 (1) or src1 (0).
            let lane_bytes = match instr.mnemonic() {
                Vpblendvb => 1u8,
                Vblendvps => 4,
                _ => 8, // Vblendvpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let mask = match instr.op_kind(3) {
                OpKind::Register => match xmm_idx(instr.op_register(3)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmBlendVar3 { lane_bytes, dst, src1, src2, mask };
        }
        Roundps | Roundpd | Roundss | Roundsd | Vroundps | Vroundpd => {
            // VROUNDPS/PD are single-source packed rounds — pure-frontend onto the
            // existing packed ROUND path (scalar VEX VROUNDSS/SD is 3-operand, below).
            let double = matches!(instr.mnemonic(), Roundpd | Roundsd | Vroundpd);
            let packed = matches!(instr.mnemonic(), Roundps | Roundpd | Vroundps | Vroundpd);
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            // imm[2] set means "use MXCSR" (default round-to-nearest here).
            let mode = if imm & 0b100 != 0 { 0 } else { imm & 0b11 };
            return Op::XmmRound { double, packed, mode, dst, src };
        }
        Vroundss | Vroundsd => {
            // 3-operand scalar: low lane = round(src2), upper lanes from src1.
            let double = instr.mnemonic() == Vroundsd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            let mode = if imm & 0b100 != 0 { 0 } else { imm & 0b11 };
            return Op::XmmRound3 { double, mode, dst, src1, src2 };
        }
        Dpps | Dppd => {
            let double = instr.mnemonic() == Dppd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmDotProduct { double, imm, dst, src };
        }
        Vdpps | Vdppd => {
            // 3-operand + imm8: dot product of src1 and src2 (multiply is symmetric).
            let double = instr.mnemonic() == Vdppd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmDotProduct3 { double, imm, dst, src1, src2 };
        }
        Pclmulqdq => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmClmul { imm, dst, src };
        }
        Vpclmulqdq => {
            // 3-operand: carry-less multiply of a selected qword of src1 by one of src2.
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmClmul3 { imm, dst, src1, src2 };
        }
        Phminposuw | Vphminposuw => {
            // Single-source reduction; the VEX form shares the layout (pure-frontend).
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmPhMinPos { dst, src };
        }
        Mpsadbw => {
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmMpsadbw { imm, dst, src };
        }
        Vmpsadbw => {
            // 3-operand: SAD reference block from src2, slid across src1.
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::XmmMpsadbw3 { imm, dst, src1, src2 };
        }
        Pmovmskb | Movmskps | Movmskpd => {
            let kind = match instr.mnemonic() {
                Pmovmskb => MaskKind::Byte,
                Movmskps => MaskKind::Ps,
                _ => MaskKind::Pd,
            };
            let dst = match dst_reg(instr) {
                Some(g) if matches!(g.width, Width::W32 | Width::W64) => g,
                _ => return unsupported(instr),
            };
            let src = match xmm_operand(instr, 1) {
                Some(XmmMem::Xmm(s)) => s,
                _ => return unsupported(instr),
            };
            return Op::XmmMoveMask { dst, src, kind };
        }
        Psllw | Pslld | Psllq | Psrlw | Psrld | Psrlq | Psraw | Psrad => {
            let kind = match instr.mnemonic() {
                Psllw | Pslld | Psllq => ShiftKind::Shl,
                Psrlw | Psrld | Psrlq => ShiftKind::Shr,
                _ => ShiftKind::Sar, // Psraw | Psrad
            };
            let lane_bytes = match instr.mnemonic() {
                Psllw | Psrlw | Psraw => 2,
                Pslld | Psrld | Psrad => 4,
                _ => 8, // Psllq | Psrlq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let count = match instr.op_kind(1) {
                OpKind::Immediate8 => XmmShiftCount::Imm(instr.immediate8()),
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(x) => XmmShiftCount::Xmm(x),
                    None => return unsupported(instr),
                },
                OpKind::Memory => match mem_ref(instr) {
                    Some(m) => XmmShiftCount::Mem(m),
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmShift { kind, dst, count, lane_bytes };
        }
        Pslldq | Psrldq => {
            let left = instr.mnemonic() == Pslldq;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            if instr.op_kind(1) != OpKind::Immediate8 {
                return unsupported(instr);
            }
            return Op::XmmByteShift { dst, left, count: instr.immediate8() };
        }
        Vpsllw | Vpslld | Vpsllq | Vpsrlw | Vpsrld | Vpsrlq | Vpsraw | Vpsrad => {
            // 3-operand: op0=dst, op1=src1 (data), op2=count (imm8 / xmm / m128).
            let kind = match instr.mnemonic() {
                Vpsllw | Vpslld | Vpsllq => ShiftKind::Shl,
                Vpsrlw | Vpsrld | Vpsrlq => ShiftKind::Shr,
                _ => ShiftKind::Sar, // Vpsraw | Vpsrad
            };
            let lane_bytes = match instr.mnemonic() {
                Vpsllw | Vpsrlw | Vpsraw => 2,
                Vpslld | Vpsrld | Vpsrad => 4,
                _ => 8, // Vpsllq | Vpsrlq
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let count = match instr.op_kind(2) {
                OpKind::Immediate8 => XmmShiftCount::Imm(instr.immediate8()),
                OpKind::Register => match xmm_idx(instr.op_register(2)) {
                    Some(x) => XmmShiftCount::Xmm(x),
                    None => return unsupported(instr),
                },
                OpKind::Memory => match mem_ref(instr) {
                    Some(m) => XmmShiftCount::Mem(m),
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmShift3 { kind, dst, src1, count, lane_bytes };
        }
        Movd | Movq => {
            let width = if instr.mnemonic() == Movq { 8 } else { 4 };
            let o0_xmm = instr.op_register(0).is_xmm();
            let o1_xmm = instr.op_register(1).is_xmm();
            if o0_xmm && !o1_xmm {
                // xmm <- gpr/mem
                let dst = match xmm_idx(instr.op_register(0)) {
                    Some(d) => d,
                    None => return unsupported(instr),
                };
                let src = match instr.op_kind(1) {
                    OpKind::Register => match map_reg(instr.op_register(1)) {
                        Some(g) => Rm::Reg(g),
                        None => return unsupported(instr),
                    },
                    OpKind::Memory => match mem_ref(instr) {
                        Some(m) => Rm::Mem(m),
                        None => return unsupported(instr),
                    },
                    _ => return unsupported(instr),
                };
                return Op::MovToXmm { dst, src, width };
            }
            if o1_xmm && !o0_xmm {
                // gpr/mem <- xmm
                let src = match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                };
                let dst = match instr.op_kind(0) {
                    OpKind::Register => match map_reg(instr.op_register(0)) {
                        Some(g) => Rm::Reg(g),
                        None => return unsupported(instr),
                    },
                    OpKind::Memory => match mem_ref(instr) {
                        Some(m) => Rm::Mem(m),
                        None => return unsupported(instr),
                    },
                    _ => return unsupported(instr),
                };
                return Op::MovFromXmm { dst, src, width };
            }
            // xmm <- xmm MOVQ: zero-extend the low 64 bits.
            if o0_xmm && o1_xmm {
                if let (Some(d), Some(s)) =
                    (xmm_idx(instr.op_register(0)), xmm_idx(instr.op_register(1)))
                {
                    return Op::XmmLaneMove {
                        kind: XmmLaneKind::MovqZx,
                        dst: d,
                        src: XmmMem::Xmm(s),
                    };
                }
            }
            return unsupported(instr);
        }
        Movlhps | Movhlps => {
            let kind = if instr.mnemonic() == Movlhps {
                XmmLaneKind::LowToHigh
            } else {
                XmmLaneKind::HighToLow
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmLaneMove { kind, dst, src: XmmMem::Xmm(src) };
        }
        Movddup | Movsldup | Movshdup | Vmovddup | Vmovsldup | Vmovshdup => {
            // Single-source dword-duplicate moves, all expressible as a fixed-imm
            // PSHUFD permute (pure bit copies, bit-exact): MOVDDUP → [d0,d1,d0,d1],
            // MOVSLDUP → [d0,d0,d2,d2], MOVSHDUP → [d1,d1,d3,d3]. Register source.
            let imm = match instr.mnemonic() {
                Movddup | Vmovddup => 0x44u8,   // sels [0,1,0,1]
                Movsldup | Vmovsldup => 0xA0,   // sels [0,0,2,2]
                _ => 0xF5,                       // Movshdup | Vmovshdup: sels [1,1,3,3]
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::Pshufd { dst, src, imm };
        }
        Pshufd | Shufps | Shufpd | Vpshufd => {
            // imm8 is op2 for PSHUFD/VPSHUFD and SHUFPS/PD. VPSHUFD is a single
            // -source permute, so it maps 1:1 onto PSHUFD (upper-YMM zeroing is
            // implicit in the 128-bit model).
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            // Register source only for now.
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return match instr.mnemonic() {
                Pshufd | Vpshufd => Op::Pshufd { dst, src, imm },
                Shufps => Op::Shufp { dst, src, imm, double: false },
                _ => Op::Shufp { dst, src, imm, double: true },
            };
        }
        Vshufps | Vshufpd => {
            // 3-operand + imm8: low lanes selected from src1, high lanes from src2.
            let double = instr.mnemonic() == Vshufpd;
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match instr.op_kind(2) {
                OpKind::Register => match xmm_idx(instr.op_register(2)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let imm = instr.immediate8();
            return Op::Shufp3 { dst, src1, src2, imm, double };
        }
        Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq | Punpckhbw | Punpckhwd | Punpckhdq
        | Punpckhqdq | Unpcklps | Unpckhps | Unpcklpd | Unpckhpd => {
            let high = matches!(
                instr.mnemonic(),
                Punpckhbw | Punpckhwd | Punpckhdq | Punpckhqdq | Unpckhps | Unpckhpd
            );
            let lane_bytes = match instr.mnemonic() {
                Punpcklbw | Punpckhbw => 1,
                Punpcklwd | Punpckhwd => 2,
                Punpckldq | Punpckhdq | Unpcklps | Unpckhps => 4,
                _ => 8, // Punpcklqdq | Punpckhqdq | Unpcklpd | Unpckhpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmUnpack { high, dst, src, lane_bytes };
        }
        Vpunpcklbw | Vpunpcklwd | Vpunpckldq | Vpunpcklqdq | Vpunpckhbw | Vpunpckhwd
        | Vpunpckhdq | Vpunpckhqdq | Vunpcklps | Vunpckhps | Vunpcklpd | Vunpckhpd => {
            let high = matches!(
                instr.mnemonic(),
                Vpunpckhbw | Vpunpckhwd | Vpunpckhdq | Vpunpckhqdq | Vunpckhps | Vunpckhpd
            );
            let lane_bytes = match instr.mnemonic() {
                Vpunpcklbw | Vpunpckhbw => 1,
                Vpunpcklwd | Vpunpckhwd => 2,
                Vpunpckldq | Vpunpckhdq | Vunpcklps | Vunpckhps => 4,
                _ => 8, // Vpunpcklqdq | Vpunpckhqdq | Vunpcklpd | Vunpckhpd
            };
            let dst = match xmm_operand(instr, 0) {
                Some(XmmMem::Xmm(d)) => d,
                _ => return unsupported(instr),
            };
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match instr.op_kind(2) {
                OpKind::Register => match xmm_idx(instr.op_register(2)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            return Op::XmmUnpack3 { high, dst, src1, src2, lane_bytes };
        }
        _ => {}
    }

    // Scalar arithmetic: dst is an XMM register, src is XMM reg or memory.
    let arith = match instr.mnemonic() {
        Addsd => Some((FpArithKind::Add, true)),
        Subsd => Some((FpArithKind::Sub, true)),
        Mulsd => Some((FpArithKind::Mul, true)),
        Divsd => Some((FpArithKind::Div, true)),
        Addss => Some((FpArithKind::Add, false)),
        Subss => Some((FpArithKind::Sub, false)),
        Mulss => Some((FpArithKind::Mul, false)),
        Divss => Some((FpArithKind::Div, false)),
        _ => None,
    };
    if let Some((kind, double)) = arith {
        let dst = match xmm_operand(instr, 0) {
            Some(XmmMem::Xmm(d)) => d,
            _ => return unsupported(instr),
        };
        let src = match xmm_operand(instr, 1) {
            Some(x) => x,
            None => return unsupported(instr),
        };
        return Op::XmmArith { kind, dst, src, double };
    }

    // VEX scalar arithmetic: 3-operand; low lane = src1 OP src2, upper lanes from src1.
    let varith = match instr.mnemonic() {
        Vaddsd => Some((FpArithKind::Add, true)),
        Vsubsd => Some((FpArithKind::Sub, true)),
        Vmulsd => Some((FpArithKind::Mul, true)),
        Vdivsd => Some((FpArithKind::Div, true)),
        Vaddss => Some((FpArithKind::Add, false)),
        Vsubss => Some((FpArithKind::Sub, false)),
        Vmulss => Some((FpArithKind::Mul, false)),
        Vdivss => Some((FpArithKind::Div, false)),
        _ => None,
    };
    if let Some((kind, double)) = varith {
        let dst = match xmm_operand(instr, 0) {
            Some(XmmMem::Xmm(d)) => d,
            _ => return unsupported(instr),
        };
        let src1 = match instr.op_kind(1) {
            OpKind::Register => match xmm_idx(instr.op_register(1)) {
                Some(s) => s,
                None => return unsupported(instr),
            },
            _ => return unsupported(instr),
        };
        let src2 = match xmm_operand(instr, 2) {
            Some(x) => x,
            None => return unsupported(instr),
        };
        return Op::XmmArith3 { kind, dst, src1, src2, double };
    }

    // Packed FP arithmetic (SSE ADDPS/… and VEX VADDPS/…).
    let packed_arith = match instr.mnemonic() {
        Addpd | Vaddpd => Some((FpArithKind::Add, true)),
        Subpd | Vsubpd => Some((FpArithKind::Sub, true)),
        Mulpd | Vmulpd => Some((FpArithKind::Mul, true)),
        Divpd | Vdivpd => Some((FpArithKind::Div, true)),
        Addps | Vaddps => Some((FpArithKind::Add, false)),
        Subps | Vsubps => Some((FpArithKind::Sub, false)),
        Mulps | Vmulps => Some((FpArithKind::Mul, false)),
        Divps | Vdivps => Some((FpArithKind::Div, false)),
        _ => None,
    };
    if let Some((kind, double)) = packed_arith {
        let vex = matches!(
            instr.mnemonic(),
            Vaddps | Vsubps | Vmulps | Vdivps | Vaddpd | Vsubpd | Vmulpd | Vdivpd
        );
        let dst = match xmm_operand(instr, 0) {
            Some(XmmMem::Xmm(d)) => d,
            _ => return unsupported(instr),
        };
        if vex {
            let src1 = match instr.op_kind(1) {
                OpKind::Register => match xmm_idx(instr.op_register(1)) {
                    Some(s) => s,
                    None => return unsupported(instr),
                },
                _ => return unsupported(instr),
            };
            let src2 = match xmm_operand(instr, 2) {
                Some(x) => x,
                None => return unsupported(instr),
            };
            return Op::XmmArithPacked3 { kind, dst, src1, src2, double };
        }
        let src = match xmm_operand(instr, 1) {
            Some(x) => x,
            None => return unsupported(instr),
        };
        return Op::XmmArithPacked { kind, dst, src, double };
    }

    // Data moves.
    let width = match instr.mnemonic() {
        Movss => XmmWidth::W32,
        Movsd => XmmWidth::W64,
        Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu => XmmWidth::W128,
        // Non-temporal / unaligned-load aliases: identical 128-bit move semantics.
        Lddqu | Movntdqa | Movntdq | Movntps | Movntpd => XmmWidth::W128,
        // VEX.128 packed moves (2-operand, 128-bit) — same semantics.
        Vmovaps | Vmovups | Vmovapd | Vmovupd | Vmovdqa | Vmovdqu => XmmWidth::W128,
        Vlddqu | Vmovntdqa | Vmovntdq | Vmovntps | Vmovntpd => XmmWidth::W128,
        _ => return unsupported(instr),
    };
    let dst = match xmm_operand(instr, 0) {
        Some(x) => x,
        None => return unsupported(instr),
    };
    let src = match xmm_operand(instr, 1) {
        Some(x) => x,
        None => return unsupported(instr),
    };
    // mem→mem is not a valid encoding for these; guard defensively.
    if matches!(dst, XmmMem::Mem(_)) && matches!(src, XmmMem::Mem(_)) {
        return unsupported(instr);
    }
    Op::XmmMov { dst, src, width }
}

fn lift_one(instr: &Instruction, idx_of: &std::collections::HashMap<u64, usize>) -> Op {
    // Near branches (conditional and unconditional) resolve to op indices.
    if let Some(cc) = cc_of(instr.mnemonic()) {
        return match resolve_near_target(instr, idx_of) {
            Some(target) => Op::Jcc { cc, target },
            None => unsupported(instr),
        };
    }
    if instr.mnemonic() == Mnemonic::Jmp {
        return match resolve_near_target(instr, idx_of) {
            Some(target) => Op::Jmp { target },
            None => lift_jmp_ext(instr),
        };
    }
    if let Some(cc) = loop_kind(instr.mnemonic()) {
        return match resolve_near_target(instr, idx_of) {
            Some(target) => Op::Loop { cc, target },
            None => unsupported(instr),
        };
    }
    if instr.mnemonic() == Mnemonic::Call {
        return lift_call(instr);
    }
    // SSE data moves and scalar FP arithmetic. This must run before the big
    // mnemonic match: iced shares `Mnemonic::Movsd` between the string MOVSD
    // (handled as a string op below) and the SSE scalar MOVSD, so the SSE
    // form is detected here by its XMM operands first.
    if is_sse(instr) {
        return lift_sse(instr);
    }
    // SETcc / CMOVcc share iced's condition_code() with Jcc (handled above).
    let cc_code = instr.condition_code();
    if cc_code != ConditionCode::None {
        if let Some(cc) = cc_from_condition(cc_code) {
            // SETcc: single 8-bit destination. CMOVcc: two operands, reg dst.
            if instr.op_count() == 1 {
                return match dst_reg(instr) {
                    Some(dst) => Op::Setcc { cc, dst },
                    None => match (instr.op_kind(0), mem_ref(instr)) {
                        (OpKind::Memory, Some(mem)) => Op::SetccMem { cc, mem },
                        _ => unsupported(instr),
                    },
                };
            }
            if instr.op_count() == 2 {
                return match (dst_reg(instr), operand_of(instr, 1)) {
                    (Some(dst), Some(src)) => Op::Cmov { cc, dst, src },
                    _ => unsupported(instr),
                };
            }
        }
    }
    match instr.mnemonic() {
        Mnemonic::Mov => lift_mov(instr),
        Mnemonic::Add => lift_alu(instr, AluKind::Add, true),
        Mnemonic::Sub => lift_alu(instr, AluKind::Sub, true),
        Mnemonic::Adc => lift_alu(instr, AluKind::Adc, true),
        Mnemonic::Sbb => lift_alu(instr, AluKind::Sbb, true),
        Mnemonic::And => lift_alu(instr, AluKind::And, true),
        Mnemonic::Or => lift_alu(instr, AluKind::Or, true),
        Mnemonic::Xor => lift_alu(instr, AluKind::Xor, true),
        Mnemonic::Cmp => lift_alu(instr, AluKind::Sub, false),
        Mnemonic::Test => lift_alu(instr, AluKind::And, false),
        Mnemonic::Inc => lift_unary(instr, UnKind::Inc),
        Mnemonic::Dec => lift_unary(instr, UnKind::Dec),
        Mnemonic::Neg => lift_unary(instr, UnKind::Neg),
        Mnemonic::Not => lift_unary(instr, UnKind::Not),
        Mnemonic::Andn => lift_andn(instr),
        Mnemonic::Blsi => lift_bls(instr, BlsKind::Blsi),
        Mnemonic::Blsr => lift_bls(instr, BlsKind::Blsr),
        Mnemonic::Blsmsk => lift_bls(instr, BlsKind::Blsmsk),
        Mnemonic::Shlx => lift_shiftx(instr, ShiftKind::Shl),
        Mnemonic::Shrx => lift_shiftx(instr, ShiftKind::Shr),
        Mnemonic::Sarx => lift_shiftx(instr, ShiftKind::Sar),
        Mnemonic::Rorx => lift_rorx(instr),
        Mnemonic::Bextr => lift_bextr(instr),
        Mnemonic::Pdep => lift_bitdeposit(instr, DepKind::Pdep),
        Mnemonic::Pext => lift_bitdeposit(instr, DepKind::Pext),
        Mnemonic::Bzhi => lift_bzhi(instr),
        Mnemonic::Mulx => lift_mulx(instr),
        Mnemonic::Bswap => match dst_reg(instr) {
            // BSWAP is defined only for 32- and 64-bit registers.
            Some(dst) if matches!(dst.width, Width::W32 | Width::W64) => {
                Op::Unary { kind: UnKind::Bswap, dst }
            }
            _ => unsupported(instr),
        },
        Mnemonic::Movzx => lift_ext(instr, false),
        Mnemonic::Movsx | Mnemonic::Movsxd => lift_ext(instr, true),
        Mnemonic::Shl => lift_shift(instr, ShiftKind::Shl),
        Mnemonic::Shr => lift_shift(instr, ShiftKind::Shr),
        Mnemonic::Sar => lift_shift(instr, ShiftKind::Sar),
        Mnemonic::Rol => lift_rotate(instr, RotKind::Rol),
        Mnemonic::Ror => lift_rotate(instr, RotKind::Ror),
        Mnemonic::Rcl => lift_rotate_carry(instr, RotKind::Rol),
        Mnemonic::Rcr => lift_rotate_carry(instr, RotKind::Ror),
        Mnemonic::Imul => {
            if instr.op_count() == 1 {
                lift_mulwide(instr, true)
            } else {
                lift_imul(instr)
            }
        }
        Mnemonic::Mul => lift_mulwide(instr, false),
        Mnemonic::Div => lift_divrem(instr, false),
        Mnemonic::Idiv => lift_divrem(instr, true),
        Mnemonic::Cwd => Op::ExtendRdx { width: Width::W16 },
        Mnemonic::Cdq => Op::ExtendRdx { width: Width::W32 },
        Mnemonic::Cqo => Op::ExtendRdx { width: Width::W64 },
        Mnemonic::Push => lift_push(instr),
        Mnemonic::Pop => lift_pop(instr),
        Mnemonic::Xchg => lift_xchg(instr),
        Mnemonic::Movbe => lift_movbe(instr),
        Mnemonic::Xadd => lift_xadd(instr),
        Mnemonic::Cmpxchg => lift_cmpxchg(instr),
        Mnemonic::Cmpxchg8b => match mem_ref(instr) {
            Some(mem) if instr.op_kind(0) == OpKind::Memory => Op::CmpxchgPair { mem, wide: false },
            _ => unsupported(instr),
        },
        Mnemonic::Cmpxchg16b => match mem_ref(instr) {
            Some(mem) if instr.op_kind(0) == OpKind::Memory => Op::CmpxchgPair { mem, wide: true },
            _ => unsupported(instr),
        },
        Mnemonic::Adcx => lift_addcarryx(instr, false),
        Mnemonic::Adox => lift_addcarryx(instr, true),
        Mnemonic::Lea => match (dst_reg(instr), mem_ref(instr)) {
            (Some(dst), Some(mem)) if instr.op_kind(1) == OpKind::Memory => Op::Lea { dst, mem },
            _ => unsupported(instr),
        },
        Mnemonic::Leave => Op::Leave,
        Mnemonic::Enter => {
            let level = instr.immediate8_2nd();
            if level == 0 {
                Op::Enter { size: instr.immediate16() }
            } else {
                unsupported(instr)
            }
        }
        Mnemonic::Bsf => lift_bitscan(instr, false),
        Mnemonic::Bsr => lift_bitscan(instr, true),
        Mnemonic::Shld => lift_shiftdouble(instr, false),
        Mnemonic::Shrd => lift_shiftdouble(instr, true),
        Mnemonic::Crc32 => lift_crc32(instr),
        Mnemonic::Popcnt => lift_bitcount(instr, BitCountKind::Pop),
        Mnemonic::Lzcnt => lift_bitcount(instr, BitCountKind::LeadZ),
        Mnemonic::Tzcnt => lift_bitcount(instr, BitCountKind::TrailZ),
        Mnemonic::Bt => lift_bittest(instr, BitTestKind::None),
        Mnemonic::Bts => lift_bittest(instr, BitTestKind::Set),
        Mnemonic::Btr => lift_bittest(instr, BitTestKind::Reset),
        Mnemonic::Btc => lift_bittest(instr, BitTestKind::Complement),
        Mnemonic::Movsb => Op::String { kind: StringKind::Movs, width: Width::W8, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Movsw => Op::String { kind: StringKind::Movs, width: Width::W16, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Movsd => Op::String { kind: StringKind::Movs, width: Width::W32, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Movsq => Op::String { kind: StringKind::Movs, width: Width::W64, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Stosb => Op::String { kind: StringKind::Stos, width: Width::W8, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Stosw => Op::String { kind: StringKind::Stos, width: Width::W16, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Stosd => Op::String { kind: StringKind::Stos, width: Width::W32, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Stosq => Op::String { kind: StringKind::Stos, width: Width::W64, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Lodsb => Op::String { kind: StringKind::Lods, width: Width::W8, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Lodsw => Op::String { kind: StringKind::Lods, width: Width::W16, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Lodsd => Op::String { kind: StringKind::Lods, width: Width::W32, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Lodsq => Op::String { kind: StringKind::Lods, width: Width::W64, prefix: if instr.has_rep_prefix() { RepPrefix::Rep } else { RepPrefix::None } },
        Mnemonic::Cmpsb => Op::String { kind: StringKind::Cmps, width: Width::W8, prefix: cmps_prefix(instr) },
        Mnemonic::Cmpsw => Op::String { kind: StringKind::Cmps, width: Width::W16, prefix: cmps_prefix(instr) },
        Mnemonic::Cmpsd => Op::String { kind: StringKind::Cmps, width: Width::W32, prefix: cmps_prefix(instr) },
        Mnemonic::Cmpsq => Op::String { kind: StringKind::Cmps, width: Width::W64, prefix: cmps_prefix(instr) },
        Mnemonic::Scasb => Op::String { kind: StringKind::Scas, width: Width::W8, prefix: cmps_prefix(instr) },
        Mnemonic::Scasw => Op::String { kind: StringKind::Scas, width: Width::W16, prefix: cmps_prefix(instr) },
        Mnemonic::Scasd => Op::String { kind: StringKind::Scas, width: Width::W32, prefix: cmps_prefix(instr) },
        Mnemonic::Scasq => Op::String { kind: StringKind::Scas, width: Width::W64, prefix: cmps_prefix(instr) },
        Mnemonic::Nop => Op::Nop,
        // Architectural no-ops in the sequential VM model: CET landing pads,
        // memory fences, and prefetch hints have no observable effect here.
        Mnemonic::Endbr64 | Mnemonic::Endbr32 => Op::Nop,
        Mnemonic::Sfence | Mnemonic::Lfence | Mnemonic::Mfence => Op::Nop,
        Mnemonic::Prefetcht0
        | Mnemonic::Prefetcht1
        | Mnemonic::Prefetcht2
        | Mnemonic::Prefetchnta
        | Mnemonic::Prefetchw
        | Mnemonic::Prefetchwt1 => Op::Nop,
        // Cache-management hints: no observable effect on the VM's memory model.
        Mnemonic::Clflush | Mnemonic::Clflushopt | Mnemonic::Clwb | Mnemonic::Cldemote => Op::Nop,
        Mnemonic::Cld => Op::Cld,
        Mnemonic::Cbw => Op::SignExtendAx { dst_width: Width::W16 },
        Mnemonic::Cwde => Op::SignExtendAx { dst_width: Width::W32 },
        Mnemonic::Cdqe => Op::SignExtendAx { dst_width: Width::W64 },
        Mnemonic::Stc => Op::CarryFlag { op: CarryOp::Set },
        Mnemonic::Clc => Op::CarryFlag { op: CarryOp::Clear },
        Mnemonic::Cmc => Op::CarryFlag { op: CarryOp::Complement },
        Mnemonic::Lahf => Op::Lahf,
        Mnemonic::Sahf => Op::Sahf,
        Mnemonic::Pushfq => Op::Pushfq,
        Mnemonic::Popfq => Op::Popfq,
        Mnemonic::Xlatb => Op::Xlat,
        Mnemonic::Pause => Op::Pause,
        Mnemonic::Cpuid => Op::Cpuid,
        Mnemonic::Rdtsc => Op::Rdtsc { with_pid: false },
        Mnemonic::Rdtscp => Op::Rdtsc { with_pid: true },
        Mnemonic::Xgetbv => Op::Xgetbv,
        Mnemonic::Ret | Mnemonic::Retf => Op::Ret,
        _ => unsupported(instr),
    }
}

/// Extract the memory operand as a [`MemRef`], or `None` for an unmappable
/// base/index register.  RIP-relative is supported: iced resolves the
/// displacement to an absolute address during decode, so we represent it as
/// `base: None` with the absolute target in `disp`.
fn mem_ref(instr: &Instruction) -> Option<MemRef> {
    let base = match instr.memory_base() {
        Register::RIP | Register::None => None,
        r => Some(map_reg(r)?.idx),
    };
    let index = match instr.memory_index() {
        Register::None => None,
        r => Some(map_reg(r)?.idx),
    };
    Some(MemRef {
        base,
        index,
        scale: instr.memory_index_scale() as u8,
        disp: instr.memory_displacement64() as i64,
    })
}

/// Resolve a near-branch target to an op index within the lifted function.
/// Returns `None` for indirect branches or a target outside this function.
fn resolve_near_target(
    instr: &Instruction,
    idx_of: &std::collections::HashMap<u64, usize>,
) -> Option<usize> {
    match instr.op_kind(0) {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            idx_of.get(&instr.near_branch_target()).copied()
        }
        _ => None,
    }
}

/// The width of a memory operand, from iced's memory-size metadata.
fn mem_width(instr: &Instruction) -> Option<Width> {
    match instr.memory_size().size() {
        1 => Some(Width::W8),
        2 => Some(Width::W16),
        4 => Some(Width::W32),
        8 => Some(Width::W64),
        _ => None,
    }
}

/// Lift a MOV: register/immediate → register, memory → register (load),
/// register/immediate → memory (store).
fn lift_mov(instr: &Instruction) -> Op {
    let k0 = instr.op_kind(0);
    let k1 = instr.op_kind(1);
    match (k0, k1) {
        // reg <- reg/imm
        (OpKind::Register, _) if k1 != OpKind::Memory => {
            match (dst_reg(instr), operand_of(instr, 1)) {
                (Some(dst), Some(src)) => Op::Mov { dst, src },
                _ => unsupported(instr),
            }
        }
        // reg <- [mem]  (load)
        (OpKind::Register, OpKind::Memory) => match (dst_reg(instr), mem_ref(instr)) {
            (Some(dst), Some(mem)) => Op::Load { dst, mem },
            _ => unsupported(instr),
        },
        // [mem] <- reg/imm  (store)
        (OpKind::Memory, _) => match (mem_ref(instr), operand_of(instr, 1), mem_width(instr)) {
            (Some(mem), Some(src), Some(width)) => Op::Store { mem, src, width },
            _ => unsupported(instr),
        },
        _ => unsupported(instr),
    }
}

// ---------------------------------------------------------------------------
// Interpreter (reference semantics)
// ---------------------------------------------------------------------------

/// A minimal x86-64 integer machine: 16 GPRs and the arithmetic flags.
#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub gpr: [u64; 16],
    /// The 16 XMM registers, each a full 128-bit value.
    pub xmm: [u128; 16],
    pub cf: bool,
    pub pf: bool,
    pub af: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
    /// Byte-addressable memory. Sparse: unseeded addresses read as 0. Absolute
    /// addresses are used so the differential tests can share a real buffer's
    /// address space with the native CPU.
    pub mem: std::collections::HashMap<u64, u8>,
    /// Set by `CallExt` before halting: the resolved native target address.
    pub call_ext_target: Option<u64>,
    /// Set by `JmpExt` before halting: the resolved native target address.
    pub jmp_ext_target: Option<u64>,
    /// Set by `Cpuid` before halting: always `true` when it fired.
    pub cpuid_exit: bool,
    /// Set by `Rdtsc` before halting: `Some(with_pid)`.
    pub rdtsc_exit: Option<bool>,
    /// Set by `Xgetbv` before halting: always `true` when it fired.
    pub xgetbv_exit: bool,
}

impl Machine {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self, g: Gpr) -> u64 {
        self.gpr[g.idx as usize] & g.width.mask()
    }

    fn write(&mut self, g: Gpr, val: u64) {
        let slot = &mut self.gpr[g.idx as usize];
        match g.width {
            Width::W64 => *slot = val,
            // 32-bit writes zero the upper 32 bits.
            Width::W32 => *slot = val & 0xFFFF_FFFF,
            // 16/8-bit writes preserve the upper bits.
            Width::W16 => *slot = (*slot & !0xFFFF) | (val & 0xFFFF),
            Width::W8 => *slot = (*slot & !0xFF) | (val & 0xFF),
        }
    }

    fn operand(&self, op: Operand, width: Width) -> u64 {
        match op {
            Operand::Reg(g) => self.read(g),
            Operand::Imm(v) => v & width.mask(),
        }
    }

    fn read_rm(&self, rm: Rm, width: Width) -> u64 {
        match rm {
            Rm::Reg(g) => self.read(g),
            Rm::Mem(m) => self.load(self.ea(&m), width),
        }
    }
    fn read_alusrc(&self, src: AluSrc, width: Width) -> u64 {
        match src {
            AluSrc::Reg(g) => self.read(g),
            AluSrc::Imm(v) => v & width.mask(),
            AluSrc::Mem(m) => self.load(self.ea(&m), width),
        }
    }
    fn write_rm(&mut self, rm: Rm, width: Width, val: u64) {
        match rm {
            Rm::Reg(g) => self.write(g, val),
            Rm::Mem(m) => self.store(self.ea(&m), width, val),
        }
    }

    /// Compute the effective address `base + index*scale + disp` (mod 2^64).
    fn ea(&self, m: &MemRef) -> u64 {
        let base = m.base.map(|i| self.gpr[i as usize]).unwrap_or(0);
        let index = m.index.map(|i| self.gpr[i as usize]).unwrap_or(0);
        base.wrapping_add(index.wrapping_mul(m.scale as u64))
            .wrapping_add(m.disp as u64)
    }

    /// Read `width` little-endian bytes from `addr` (unseeded bytes = 0).
    pub fn load(&self, addr: u64, width: Width) -> u64 {
        let mut v = 0u64;
        for i in 0..(width.bits() / 8) as u64 {
            let b = *self.mem.get(&addr.wrapping_add(i)).unwrap_or(&0);
            v |= (b as u64) << (8 * i);
        }
        v
    }

    /// Write `width` little-endian bytes of `val` to `addr`.
    pub fn store(&mut self, addr: u64, width: Width, val: u64) {
        for i in 0..(width.bits() / 8) as u64 {
            let b = (val >> (8 * i)) as u8;
            self.mem.insert(addr.wrapping_add(i), b);
        }
    }

    /// Read `nbytes` (1..=16) little-endian bytes from `addr` into a u128.
    fn load_n(&self, addr: u64, nbytes: u8) -> u128 {
        let mut v = 0u128;
        for i in 0..nbytes as u64 {
            let b = *self.mem.get(&addr.wrapping_add(i)).unwrap_or(&0);
            v |= (b as u128) << (8 * i);
        }
        v
    }

    /// Write the low `nbytes` (1..=16) little-endian bytes of `val` to `addr`.
    fn store_n(&mut self, addr: u64, nbytes: u8, val: u128) {
        for i in 0..nbytes as u64 {
            let b = (val >> (8 * i)) as u8;
            self.mem.insert(addr.wrapping_add(i), b);
        }
    }

    /// Seed a contiguous memory region (used by tests to mirror a real buffer).
    pub fn seed_mem(&mut self, addr: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            self.mem.insert(addr.wrapping_add(i as u64), b);
        }
    }

    /// Low-byte parity, as x86 defines PF.
    fn parity(v: u64) -> bool {
        ((v as u8).count_ones() & 1) == 0
    }

    fn set_szp(&mut self, result: u64, width: Width) {
        self.zf = (result & width.mask()) == 0;
        self.sf = (result & width.sign_bit()) != 0;
        self.pf = Self::parity(result);
    }

    /// Execute a lifted function to completion (until Ret, end of ops, an
    /// unsupported op, or the step guard). Returns `false` if an unsupported
    /// op was hit or the step guard tripped. Supports forward/backward
    /// `Jmp`/`Jcc`, so loops and conditionals run correctly.
    pub fn run(&mut self, ops: &[Op]) -> bool {
        // Generous ceiling so a buggy lift of a loop cannot hang a test.
        const MAX_STEPS: u64 = 50_000_000;
        let mut pc: usize = 0;
        let mut steps: u64 = 0;
        while pc < ops.len() {
            steps += 1;
            if steps > MAX_STEPS {
                return false;
            }
            match &ops[pc] {
                Op::Jmp { target } => {
                    pc = *target;
                    continue;
                }
                Op::Jcc { cc, target } => {
                    if cc.eval(self) {
                        pc = *target;
                    } else {
                        pc += 1;
                    }
                    continue;
                }
                Op::Loop { cc, target } => {
                    self.gpr[RCX as usize] = self.gpr[RCX as usize].wrapping_sub(1);
                    let take = self.gpr[RCX as usize] != 0 && cc.is_none_or(|c| c.eval(self));
                    if take {
                        pc = *target;
                    } else {
                        pc += 1;
                    }
                    continue;
                }
                Op::Ret => return true,
                Op::Unsupported(_) => return false,
                Op::DivRem { signed, src, width } => {
                    if !self.divrem(*signed, *src, *width) {
                        return false; // #DE: divide-by-zero or quotient overflow
                    }
                }
                Op::CallExt { target } => {
                    let addr = self.read_alusrc(*target, Width::W64);
                    self.call_ext_target = Some(addr);
                    return false;
                }
                Op::JmpExt { target } => {
                    let addr = self.read_alusrc(*target, Width::W64);
                    self.jmp_ext_target = Some(addr);
                    return false;
                }
                Op::Cpuid => {
                    self.cpuid_exit = true;
                    return false;
                }
                Op::Rdtsc { with_pid } => {
                    self.rdtsc_exit = Some(*with_pid);
                    return false;
                }
                Op::Xgetbv => {
                    self.xgetbv_exit = true;
                    return false;
                }
                op => self.exec_simple(op),
            }
            pc += 1;
        }
        true
    }

    /// Execute one non-control-flow op in place.
    fn exec_simple(&mut self, op: &Op) {
        match op {
                Op::Mov { dst, src } => {
                    let v = self.operand(*src, dst.width);
                    self.write(*dst, v);
                }
                Op::Alu {
                    kind,
                    dst,
                    src,
                    writeback,
                } => {
                    let a = self.read(*dst);
                    let b = self.operand(*src, dst.width);
                    let r = self.alu(*kind, a, b, dst.width);
                    if *writeback {
                        self.write(*dst, r);
                    }
                }
                Op::AluMem { kind, dst, src, width, writeback } => {
                    let a = self.read_rm(*dst, *width);
                    let b = self.read_alusrc(*src, *width);
                    let r = self.alu(*kind, a, b, *width);
                    if *writeback {
                        self.write_rm(*dst, *width, r);
                    }
                }
                Op::Unary { kind, dst } => {
                    let a = self.read(*dst);
                    let r = self.unary(*kind, a, dst.width);
                    self.write(*dst, r);
                }
                Op::UnaryMem { kind, mem, width } => {
                    let ea = self.ea(mem);
                    let nbytes = (width.bits() / 8) as u8;
                    let a = self.load_n(ea, nbytes) as u64;
                    let r = self.unary(*kind, a, *width);
                    self.store_n(ea, nbytes, r as u128);
                }
                Op::Andn { dst, src1, src2, width } => {
                    let mask = width.mask();
                    let a = self.read(*src1) & mask;
                    let b = self.read_alusrc(*src2, *width) & mask;
                    let r = (!a & b) & mask;
                    self.cf = false;
                    self.of = false;
                    self.af = false;
                    self.set_szp(r, *width);
                    self.write(*dst, r);
                }
                Op::Bls { kind, dst, src, width } => {
                    let mask = width.mask();
                    let s = self.read_alusrc(*src, *width) & mask;
                    let (r, cf) = match kind {
                        BlsKind::Blsi => ((s & s.wrapping_neg()) & mask, s != 0),
                        BlsKind::Blsr => ((s & s.wrapping_sub(1)) & mask, s == 0),
                        BlsKind::Blsmsk => ((s ^ s.wrapping_sub(1)) & mask, s == 0),
                    };
                    self.cf = cf;
                    self.of = false;
                    self.af = false;
                    self.set_szp(r, *width);
                    self.write(*dst, r);
                }
                Op::ShiftX { kind, dst, src, count, width } => {
                    // Flag-free: dst = src <shift> (count & (bits-1)).
                    let mask = width.mask();
                    let a = self.read_alusrc(*src, *width) & mask;
                    let n = (self.read(*count) & shift_count_mask(*width)) as u32;
                    let r = match kind {
                        ShiftKind::Shl => a.wrapping_shl(n) & mask,
                        ShiftKind::Shr => a >> n,
                        ShiftKind::Sar => (((sign_extend(a, *width) as i64) >> n) as u64) & mask,
                    };
                    self.write(*dst, r);
                }
                Op::Rorx { dst, src, imm, width } => {
                    let mask = width.mask();
                    let bits = width.bits();
                    let a = self.read_alusrc(*src, *width) & mask;
                    let n = (*imm as u32) & (bits - 1);
                    let r = if n == 0 { a } else { ((a >> n) | (a << (bits - n))) & mask };
                    self.write(*dst, r);
                }
                Op::Bextr { dst, src, control, width } => {
                    let s = self.read_alusrc(*src, *width);
                    let ctl = self.read(*control);
                    let nbytes = width.bits() / 8;
                    let r = bextr_extract(s, ctl, nbytes);
                    self.write(*dst, r);
                    self.zf = r == 0;
                    self.cf = false;
                    self.of = false;
                    self.sf = false;
                    self.af = false;
                    self.pf = false;
                }
                Op::BitDeposit { kind, dst, src, mask, width } => {
                    let s = self.read(*src);
                    let m = self.read_alusrc(*mask, *width);
                    let nbytes = width.bits() / 8;
                    let r = match kind {
                        DepKind::Pdep => pdep_bits(s, m, nbytes),
                        DepKind::Pext => pext_bits(s, m, nbytes),
                    };
                    self.write(*dst, r);
                }
                Op::Bzhi { dst, src, index, width } => {
                    let s = self.read_alusrc(*src, *width);
                    let idx = self.read(*index);
                    let nbytes = width.bits() / 8;
                    let (r, carry) = bzhi_compute(s, idx, nbytes);
                    self.write(*dst, r);
                    self.cf = carry;
                    self.zf = r == 0;
                    self.sf = (r >> (width.bits() - 1)) & 1 != 0;
                    self.of = false;
                    self.af = false;
                    self.pf = false;
                }
                Op::Mulx { dst_hi, dst_lo, src, width } => {
                    let w = *width;
                    let m = w.mask();
                    let bits = w.bits();
                    let a = self.read(Gpr { idx: RDX, width: w }) & m; // implicit rDX
                    let b = self.read_alusrc(*src, w) & m;
                    let full = (a as u128) * (b as u128);
                    let lo = (full as u64) & m;
                    let hi = ((full >> bits) as u64) & m;
                    // Write lo then hi: if dst_hi == dst_lo, the high half wins (per SDM).
                    self.write(*dst_lo, lo);
                    self.write(*dst_hi, hi);
                }
                Op::Shift { kind, dst, count } => {
                    let w = dst.width;
                    let a = self.read(*dst);
                    let cnt = self.operand(*count, w);
                    let r = self.shift(*kind, a, cnt, w);
                    self.write(*dst, r);
                }
                Op::Rotate { kind, dst, count } => {
                    let w = dst.width;
                    let a = self.read(*dst);
                    let cnt = self.operand(*count, w);
                    let r = self.rotate(*kind, a, cnt, w);
                    self.write(*dst, r);
                }
                Op::RotateCarry { kind, dst, count } => {
                    let w = dst.width;
                    let a = self.read(*dst);
                    let cnt = self.operand(*count, w);
                    let r = self.rotate_carry(*kind, a, cnt, w);
                    self.write(*dst, r);
                }
                Op::Imul { dst, a, b } => {
                    let w = dst.width;
                    let av = self.operand(*a, w);
                    let bv = self.operand(*b, w);
                    let r = self.imul(av, bv, w);
                    self.write(*dst, r);
                }
                Op::ImulMem { dst, mem, other, width } => {
                    let w = *width;
                    let nbytes = (w.bits() / 8) as u8;
                    let av = self.load_n(self.ea(mem), nbytes) as u64;
                    let bv = self.operand(*other, w);
                    let r = self.imul(av, bv, w);
                    self.write(*dst, r);
                }
                Op::MulWide { signed, src, width } => {
                    let w = *width;
                    let rax = Gpr { idx: RAX, width: w };
                    let a = self.read(rax);
                    let b = self.read_alusrc(*src, w);
                    let (low, high) = self.mulwide(*signed, a, b, w);
                    self.write(rax, low);
                    self.write(Gpr { idx: RDX, width: w }, high);
                }
                Op::ExtendRdx { width } => {
                    let w = *width;
                    let a = self.read(Gpr { idx: RAX, width: w });
                    let v = if a & w.sign_bit() != 0 { w.mask() } else { 0 };
                    self.write(Gpr { idx: RDX, width: w }, v);
                }
                Op::Push { src } => {
                    let v = self.operand(*src, Width::W64);
                    let sp = self.gpr[RSP as usize].wrapping_sub(8);
                    self.gpr[RSP as usize] = sp;
                    self.store(sp, Width::W64, v);
                }
                Op::Pop { dst } => {
                    let sp = self.gpr[RSP as usize];
                    let v = self.load(sp, Width::W64);
                    self.gpr[RSP as usize] = sp.wrapping_add(8);
                    self.write(*dst, v);
                }
                Op::Leave => {
                    self.gpr[RSP as usize] = self.gpr[RBP as usize];
                    let sp = self.gpr[RSP as usize];
                    self.gpr[RBP as usize] = self.load(sp, Width::W64);
                    self.gpr[RSP as usize] = sp.wrapping_add(8);
                }
                Op::Enter { size } => {
                    self.gpr[RSP as usize] = self.gpr[RSP as usize].wrapping_sub(8);
                    self.store(self.gpr[RSP as usize], Width::W64, self.gpr[RBP as usize]);
                    self.gpr[RBP as usize] = self.gpr[RSP as usize];
                    self.gpr[RSP as usize] = self.gpr[RSP as usize].wrapping_sub(*size as u64);
                }
                Op::Lea { dst, mem } => {
                    let addr = self.ea(mem);
                    self.write(*dst, addr);
                }
                Op::Load { dst, mem } => {
                    let addr = self.ea(mem);
                    let v = self.load(addr, dst.width);
                    self.write(*dst, v);
                }
                Op::Store { mem, src, width } => {
                    let addr = self.ea(mem);
                    let v = self.operand(*src, *width);
                    self.store(addr, *width, v);
                }
                Op::Ext {
                    dst,
                    src,
                    src_width,
                    signed,
                } => {
                    let raw = match src {
                        ExtSrc::Reg(g) => self.gpr[g.idx as usize] & src_width.mask(),
                        ExtSrc::Mem(m) => {
                            let addr = self.ea(m);
                            self.load(addr, *src_width)
                        }
                    };
                    let v = if *signed {
                        sign_extend(raw, *src_width)
                    } else {
                        raw & src_width.mask()
                    };
                    self.write(*dst, v);
                }
                Op::Setcc { cc, dst } => {
                    let v = cc.eval(self) as u64;
                    self.write(*dst, v);
                }
                Op::SetccMem { cc, mem } => {
                    let v = cc.eval(self) as u64;
                    let addr = self.ea(mem);
                    self.store(addr, Width::W8, v);
                }
                Op::Cmov { cc, dst, src } => {
                    // Always write: a 32-bit CMOV zero-extends even when the
                    // condition is false (verified against the CPU).
                    let v = if cc.eval(self) {
                        self.operand(*src, dst.width)
                    } else {
                        self.read(*dst)
                    };
                    self.write(*dst, v);
                }
                Op::Xchg { a, b } => {
                    let (va, vb) = (self.read(*a), self.read(*b));
                    self.write(*a, vb);
                    self.write(*b, va);
                }
                Op::XchgMem { reg, mem, width } => {
                    // Capture the address first, then swap register ↔ memory.
                    let addr = self.ea(mem);
                    let vmem = self.load(addr, *width);
                    let vreg = self.read(*reg);
                    self.store(addr, *width, vreg);
                    self.write(*reg, vmem);
                }
                Op::Movbe { reg, mem, width, load } => {
                    let addr = self.ea(mem);
                    if *load {
                        let v = self.load(addr, *width);
                        self.write(*reg, bswap_width(v, *width));
                    } else {
                        let v = self.read(*reg);
                        self.store(addr, *width, bswap_width(v, *width));
                    }
                }
                Op::Xadd { dst, src, width } => {
                    // temp = dst + src (ADD flags); src = old dst; dst = temp.
                    let a = self.read_rm(*dst, *width);
                    let b = self.read(*src);
                    let r = self.alu(AluKind::Add, a, b, *width);
                    match dst {
                        // Register dst: write src first, then dst, so an aliased
                        // destination (XADD eax, eax) ends holding the sum.
                        Rm::Reg(_) => {
                            self.write(*src, a);
                            self.write_rm(*dst, *width, r);
                        }
                        // Memory dst: store first (its address is computed from the
                        // original registers), then overwrite src with old dst.
                        Rm::Mem(_) => {
                            self.write_rm(*dst, *width, r);
                            self.write(*src, a);
                        }
                    }
                }
                Op::Cmpxchg { dst, src, width } => {
                    // Flags are set like `CMP acc, dst` (all six). Equal → dst =
                    // src (accumulator untouched); else accumulator = dst (dst
                    // written back unchanged).
                    let acc = Gpr { idx: RAX, width: *width };
                    let temp = self.read_rm(*dst, *width);
                    let accv = self.read(acc);
                    let _ = self.alu(AluKind::Sub, accv, temp, *width); // flags only
                    if accv == temp {
                        let srcv = self.read(*src);
                        self.write_rm(*dst, *width, srcv);
                    } else {
                        // Memory dst's address uses the original registers, so store
                        // the write-back before the accumulator is overwritten.
                        self.write_rm(*dst, *width, temp);
                        self.write(acc, temp);
                    }
                }
                Op::CmpxchgPair { mem, wide } => {
                    // CMPXCHG8B/16B: compare the acc pair with memory; equal →
                    // ZF=1 and store the new pair; else ZF=0 and load memory into
                    // the acc pair. Only ZF changes.
                    let ea = self.ea(mem);
                    if *wide {
                        let memval = self.load_n(ea, 16);
                        let acc = ((self.gpr[RDX as usize] as u128) << 64)
                            | self.gpr[RAX as usize] as u128;
                        if memval == acc {
                            let new = ((self.gpr[RCX as usize] as u128) << 64)
                                | self.gpr[RBX as usize] as u128;
                            self.store_n(ea, 16, new);
                            self.zf = true;
                        } else {
                            self.write(Gpr { idx: RAX, width: Width::W64 }, memval as u64);
                            self.write(Gpr { idx: RDX, width: Width::W64 }, (memval >> 64) as u64);
                            self.zf = false;
                        }
                    } else {
                        let memval = self.load_n(ea, 8) as u64;
                        let lo = self.gpr[RAX as usize] & 0xFFFF_FFFF;
                        let hi = self.gpr[RDX as usize] & 0xFFFF_FFFF;
                        let acc = (hi << 32) | lo;
                        if memval == acc {
                            let nlo = self.gpr[RBX as usize] & 0xFFFF_FFFF;
                            let nhi = self.gpr[RCX as usize] & 0xFFFF_FFFF;
                            self.store_n(ea, 8, (((nhi << 32) | nlo) as u128) & 0xFFFF_FFFF_FFFF_FFFF);
                            self.zf = true;
                        } else {
                            self.write(Gpr { idx: RAX, width: Width::W32 }, memval & 0xFFFF_FFFF);
                            self.write(Gpr { idx: RDX, width: Width::W32 }, memval >> 32);
                            self.zf = false;
                        }
                    }
                }
                Op::AddCarryX { use_of, dst, src, width } => {
                    // dst = dst + src + flag; only the chosen flag (OF or CF) is
                    // updated with the carry-out, all others preserved.
                    let mask = width.mask();
                    let a = self.read(*dst) & mask;
                    let b = self.read_alusrc(*src, *width) & mask;
                    let cin = (if *use_of { self.of } else { self.cf }) as u64;
                    let r = a.wrapping_add(b).wrapping_add(cin) & mask;
                    let carry = (a as u128 + b as u128 + cin as u128) > mask as u128;
                    if *use_of {
                        self.of = carry;
                    } else {
                        self.cf = carry;
                    }
                    self.write(*dst, r);
                }
                Op::ShiftDouble { right, dst, src, count, width } => {
                    let w = *width;
                    let wb = w.bits();
                    let cnt = (self.operand(*count, Width::W8) % (wb as u64)) as u32;
                    if cnt != 0 {
                        let mask = w.mask();
                        let d = self.read(*dst) & mask;
                        let s = self.read(*src) & mask;
                        let result = if *right {
                            // SHRD: shift dst right, fill from src
                            (d >> cnt) | (s << (wb - cnt))
                        } else {
                            // SHLD: shift dst left, fill from src
                            (d << cnt) | (s >> (wb - cnt))
                        };
                        let r = result & mask;
                        self.write(*dst, r);
                        self.cf = if *right {
                            (d >> (cnt - 1)) & 1 != 0
                        } else {
                            (d >> (wb - cnt)) & 1 != 0
                        };
                        self.sf = (r >> (wb - 1)) & 1 != 0;
                        self.zf = r == 0;
                        self.pf = (r as u8).count_ones().is_multiple_of(2);
                    }
                }
                Op::Crc32 { dst, src, src_width } => {
                    let data = self.read_alusrc(*src, *src_width) & src_width.mask();
                    let crc_in = (self.read(*dst) & 0xFFFF_FFFF) as u32;
                    let nbytes = src_width.bits() / 8;
                    let r = crc32_accumulate(crc_in, data, nbytes) as u64;
                    self.write(*dst, r);
                }
                Op::BitCount { kind, dst, src, width } => {
                    let v = self.read_alusrc(*src, *width) & width.mask();
                    let result = match kind {
                        BitCountKind::Pop => v.count_ones() as u64,
                        BitCountKind::LeadZ => {
                            if v == 0 { width.bits() as u64 }
                            else { (v.leading_zeros() - (64 - width.bits())) as u64 }
                        }
                        BitCountKind::TrailZ => {
                            if v == 0 { width.bits() as u64 }
                            else { v.trailing_zeros() as u64 }
                        }
                    };
                    self.write(*dst, result);
                    match kind {
                        BitCountKind::Pop => {
                            self.zf = result == 0;
                            self.cf = false;
                            self.of = false;
                            self.sf = false;
                            self.pf = false;
                            self.af = false;
                        }
                        BitCountKind::LeadZ | BitCountKind::TrailZ => {
                            self.cf = v == 0;
                            self.zf = result == 0;
                        }
                    }
                }
                Op::BitTest { kind, dst, idx } => {
                    let w = dst.width;
                    let bit_idx = (self.operand(*idx, w) % (w.bits() as u64)) as u32;
                    let val = self.read(*dst);
                    self.cf = (val >> bit_idx) & 1 != 0;
                    match kind {
                        BitTestKind::None => {}
                        BitTestKind::Set => self.write(*dst, val | (1u64 << bit_idx)),
                        BitTestKind::Reset => self.write(*dst, val & !(1u64 << bit_idx)),
                        BitTestKind::Complement => self.write(*dst, val ^ (1u64 << bit_idx)),
                    }
                }
                Op::BitTestMem { kind, mem, width, idx } => {
                    let ea = self.ea(mem);
                    let nbytes = (width.bits() / 8) as u8;
                    let bit_idx = (*idx % (width.bits() as u64)) as u32;
                    let val = self.load_n(ea, nbytes) as u64;
                    self.cf = (val >> bit_idx) & 1 != 0;
                    let newval = match kind {
                        BitTestKind::None => None,
                        BitTestKind::Set => Some(val | (1u64 << bit_idx)),
                        BitTestKind::Reset => Some(val & !(1u64 << bit_idx)),
                        BitTestKind::Complement => Some(val ^ (1u64 << bit_idx)),
                    };
                    if let Some(nv) = newval {
                        self.store_n(ea, nbytes, nv as u128);
                    }
                }
                Op::BitTestMemReg { kind, mem, width, idx } => {
                    let base = self.ea(mem);
                    let r = sign_extend(self.read(*idx) & width.mask(), *width) as i64;
                    let byte_addr = base.wrapping_add(r.div_euclid(8) as u64);
                    let bit = r.rem_euclid(8) as u32;
                    let val = self.load_n(byte_addr, 1) as u64;
                    self.cf = (val >> bit) & 1 != 0;
                    let newval = match kind {
                        BitTestKind::None => None,
                        BitTestKind::Set => Some(val | (1u64 << bit)),
                        BitTestKind::Reset => Some(val & !(1u64 << bit)),
                        BitTestKind::Complement => Some(val ^ (1u64 << bit)),
                    };
                    if let Some(nv) = newval {
                        self.store_n(byte_addr, 1, nv as u128);
                    }
                }
                Op::BitScan { reverse, dst, src, width } => {
                    let v = self.read_alusrc(*src, *width) & width.mask();
                    if v == 0 {
                        self.zf = true;
                    } else {
                        self.zf = false;
                        let bit = if *reverse {
                            63 - v.leading_zeros()
                        } else {
                            v.trailing_zeros()
                        };
                        self.write(*dst, bit as u64);
                    }
                }
                Op::String { kind, width, prefix } => {
                    let step = width.bits() as u64 / 8;
                    let mask = width.mask();
                    let w = *width;
                    let has_rep = *prefix != RepPrefix::None;
                    let max_count = if has_rep { self.gpr[RCX as usize] } else { 1 };
                    for i in 0..max_count {
                        match kind {
                            StringKind::Movs => {
                                let v = self.load(self.gpr[RSI as usize], w);
                                self.store(self.gpr[RDI as usize], w, v);
                                self.gpr[RSI as usize] = self.gpr[RSI as usize].wrapping_add(step);
                                self.gpr[RDI as usize] = self.gpr[RDI as usize].wrapping_add(step);
                            }
                            StringKind::Stos => {
                                let v = self.gpr[RAX as usize] & mask;
                                self.store(self.gpr[RDI as usize], w, v);
                                self.gpr[RDI as usize] = self.gpr[RDI as usize].wrapping_add(step);
                            }
                            StringKind::Lods => {
                                let v = self.load(self.gpr[RSI as usize], w);
                                self.write(Gpr { idx: RAX, width: w }, v);
                                self.gpr[RSI as usize] = self.gpr[RSI as usize].wrapping_add(step);
                            }
                            StringKind::Cmps => {
                                let a = self.load(self.gpr[RSI as usize], w) & mask;
                                let b = self.load(self.gpr[RDI as usize], w) & mask;
                                let r = a.wrapping_sub(b) & mask;
                                self.cf = a < b;
                                self.af = ((a ^ b ^ r) & 0x10) != 0;
                                self.of = sub_overflow(a, b, r, w);
                                self.set_szp(r, w);
                                self.gpr[RSI as usize] = self.gpr[RSI as usize].wrapping_add(step);
                                self.gpr[RDI as usize] = self.gpr[RDI as usize].wrapping_add(step);
                            }
                            StringKind::Scas => {
                                let a = self.gpr[RAX as usize] & mask;
                                let b = self.load(self.gpr[RDI as usize], w) & mask;
                                let r = a.wrapping_sub(b) & mask;
                                self.cf = a < b;
                                self.af = ((a ^ b ^ r) & 0x10) != 0;
                                self.of = sub_overflow(a, b, r, w);
                                self.set_szp(r, w);
                                self.gpr[RDI as usize] = self.gpr[RDI as usize].wrapping_add(step);
                            }
                        }
                        if has_rep {
                            self.gpr[RCX as usize] = max_count - i - 1;
                            match prefix {
                                RepPrefix::Repe if !self.zf => break,
                                RepPrefix::Repne if self.zf => break,
                                _ => {}
                            }
                        }
                    }
                    if *prefix == RepPrefix::Rep {
                        self.gpr[RCX as usize] = 0;
                    }
                }
                Op::Nop | Op::Cld | Op::Pause => {}
                Op::XmmMov { dst, src, width } => {
                    let nbytes = width.bytes();
                    // Read the source value (low `nbytes` meaningful).
                    let sval: u128 = match src {
                        XmmMem::Xmm(s) => {
                            let mask = xmm_mask(nbytes);
                            self.xmm[*s as usize] & mask
                        }
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes),
                    };
                    match dst {
                        XmmMem::Xmm(d) => {
                            let di = *d as usize;
                            if nbytes == 16 {
                                self.xmm[di] = sval;
                            } else if matches!(src, XmmMem::Xmm(_)) {
                                // reg→reg scalar: preserve dst upper bits.
                                let mask = xmm_mask(nbytes);
                                self.xmm[di] = (self.xmm[di] & !mask) | (sval & mask);
                            } else {
                                // mem→reg scalar: zero dst upper bits.
                                self.xmm[di] = sval & xmm_mask(nbytes);
                            }
                        }
                        XmmMem::Mem(m) => {
                            self.store_n(self.ea(m), nbytes, sval);
                        }
                    }
                }
                Op::XmmArith { kind, dst, src, double } => {
                    let nbytes = if *double { 8 } else { 4 };
                    let mask = xmm_mask(nbytes);
                    let a = (self.xmm[*dst as usize] & mask) as u64;
                    let b = match src {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & mask) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes) as u64,
                    };
                    let r = fp_scalar(a, b, *kind, *double);
                    let di = *dst as usize;
                    self.xmm[di] = (self.xmm[di] & !mask) | ((r as u128) & mask);
                }
                Op::XmmArith3 { kind, dst, src1, src2, double } => {
                    let nbytes = if *double { 8 } else { 4 };
                    let mask = xmm_mask(nbytes);
                    let upper = self.xmm[*src1 as usize]; // upper lanes come from src1
                    let a = (upper & mask) as u64;
                    let b = match src2 {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & mask) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes) as u64,
                    };
                    let r = fp_scalar(a, b, *kind, *double);
                    self.xmm[*dst as usize] = (upper & !mask) | ((r as u128) & mask);
                }
                Op::XmmArithPacked { kind, dst, src, double } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_arith_packed(a, b, *kind, *double);
                }
                Op::XmmArithPacked3 { kind, dst, src1, src2, double } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_arith_packed(a, b, *kind, *double);
                }
                Op::XmmCompare { src1, src2, double } => {
                    let nbytes = if *double { 8 } else { 4 };
                    let mask = xmm_mask(nbytes);
                    let a_bits = (self.xmm[*src1 as usize] & mask) as u64;
                    let b_bits = match src2 {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & mask) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes) as u64,
                    };
                    let (zf, pf, cf) = fp_compare(a_bits, b_bits, *double);
                    self.zf = zf;
                    self.pf = pf;
                    self.cf = cf;
                    self.of = false;
                    self.sf = false;
                    self.af = false;
                }
                Op::CvtI2F { dst, src, src64, to_double } => {
                    let raw = self.read_rm(*src, if *src64 { Width::W64 } else { Width::W32 });
                    let ival: i64 = if *src64 {
                        raw as i64
                    } else {
                        (raw as u32) as i32 as i64
                    };
                    let (bits, nbytes) = if *to_double {
                        ((ival as f64).to_bits(), 8u8)
                    } else {
                        ((ival as f32).to_bits() as u64, 4u8)
                    };
                    let mask = xmm_mask(nbytes);
                    let di = *dst as usize;
                    self.xmm[di] = (self.xmm[di] & !mask) | ((bits as u128) & mask);
                }
                Op::CvtF2F { dst, src, to_double } => {
                    // Source width is the opposite of the destination.
                    let src_bytes: u8 = if *to_double { 4 } else { 8 };
                    let src_bits = match src {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & xmm_mask(src_bytes)) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), src_bytes) as u64,
                    };
                    let (bits, dst_bytes) = if *to_double {
                        (f64::from(f32::from_bits(src_bits as u32)).to_bits(), 8u8)
                    } else {
                        ((f64::from_bits(src_bits) as f32).to_bits() as u64, 4u8)
                    };
                    let mask = xmm_mask(dst_bytes);
                    let di = *dst as usize;
                    self.xmm[di] = (self.xmm[di] & !mask) | ((bits as u128) & mask);
                }
                Op::CvtF2F3 { dst, src1, src2, to_double } => {
                    let src_bytes: u8 = if *to_double { 4 } else { 8 };
                    let src_bits = match src2 {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & xmm_mask(src_bytes)) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), src_bytes) as u64,
                    };
                    let (bits, dst_bytes) = if *to_double {
                        (f64::from(f32::from_bits(src_bits as u32)).to_bits(), 8u8)
                    } else {
                        ((f64::from_bits(src_bits) as f32).to_bits() as u64, 4u8)
                    };
                    let mask = xmm_mask(dst_bytes);
                    let upper = self.xmm[*src1 as usize]; // upper lanes from src1
                    self.xmm[*dst as usize] = (upper & !mask) | ((bits as u128) & mask);
                }
                Op::CvtI2F3 { dst, src1, src, src64, to_double } => {
                    let raw = self.read_rm(*src, if *src64 { Width::W64 } else { Width::W32 });
                    let ival: i64 = if *src64 {
                        raw as i64
                    } else {
                        (raw as u32) as i32 as i64
                    };
                    let (bits, nbytes) = if *to_double {
                        ((ival as f64).to_bits(), 8u8)
                    } else {
                        ((ival as f32).to_bits() as u64, 4u8)
                    };
                    let mask = xmm_mask(nbytes);
                    let upper = self.xmm[*src1 as usize]; // upper lanes from src1
                    self.xmm[*dst as usize] = (upper & !mask) | ((bits as u128) & mask);
                }
                Op::CvtF2I { dst, src, from_double, truncate } => {
                    let src_bytes: u8 = if *from_double { 8 } else { 4 };
                    let bits = match src {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & xmm_mask(src_bytes)) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), src_bytes) as u64,
                    };
                    let val = if *from_double {
                        f64::from_bits(bits)
                    } else {
                        f32::from_bits(bits as u32) as f64
                    };
                    let dst64 = dst.width == Width::W64;
                    let res = fp_to_int(val, *truncate, dst64);
                    self.write(*dst, res);
                }
                Op::XmmCvtPacked { kind, dst, src } => {
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_cvt_packed(s, *kind);
                }
                Op::XmmSqrt { dst, src, double } => {
                    let nbytes: u8 = if *double { 8 } else { 4 };
                    let mask = xmm_mask(nbytes);
                    let src_bits = match src {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & mask) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes) as u64,
                    };
                    let bits = if *double {
                        f64::from_bits(src_bits).sqrt().to_bits()
                    } else {
                        f32::from_bits(src_bits as u32).sqrt().to_bits() as u64
                    };
                    let di = *dst as usize;
                    self.xmm[di] = (self.xmm[di] & !mask) | ((bits as u128) & mask);
                }
                Op::XmmMinMax { dst, src, is_max, double } => {
                    let nbytes: u8 = if *double { 8 } else { 4 };
                    let mask = xmm_mask(nbytes);
                    let a = (self.xmm[*dst as usize] & mask) as u64;
                    let b = match src {
                        XmmMem::Xmm(s) => (self.xmm[*s as usize] & mask) as u64,
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes) as u64,
                    };
                    let bits = fp_minmax(a, b, *is_max, *double);
                    let di = *dst as usize;
                    self.xmm[di] = (self.xmm[di] & !mask) | ((bits as u128) & mask);
                }
                Op::XmmFpSqrtPacked { dst, src, double } => {
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_packed_sqrt(b, *double);
                }
                Op::XmmFpMinMaxPacked { dst, src, is_max, double } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_packed_minmax(a, b, *is_max, *double);
                }
                Op::XmmFpCmp { dst, src, imm, double, scalar } => {
                    let a = self.xmm[*dst as usize];
                    let nbytes: u8 = if *scalar {
                        if *double { 8 } else { 4 }
                    } else {
                        16
                    };
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), nbytes),
                    };
                    self.xmm[*dst as usize] = fp_cmp_mask(a, b, *imm, *double, *scalar);
                }
                Op::MaskMovDqu { data, mask } => {
                    let base = self.gpr[RDI as usize];
                    let d = self.xmm[*data as usize];
                    let mk = self.xmm[*mask as usize];
                    for i in 0..16u64 {
                        if (mk >> (8 * i + 7)) & 1 != 0 {
                            let byte = (d >> (8 * i)) & 0xFF;
                            self.store_n(base.wrapping_add(i), 1, byte);
                        }
                    }
                }
                Op::XmmBitwise { kind, dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = match kind {
                        XmmBitKind::And => a & b,
                        XmmBitKind::Or => a | b,
                        XmmBitKind::Xor => a ^ b,
                        XmmBitKind::AndNot => !a & b,
                    };
                }
                Op::XmmBitwise3 { kind, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = match kind {
                        XmmBitKind::And => a & b,
                        XmmBitKind::Or => a | b,
                        XmmBitKind::Xor => a ^ b,
                        XmmBitKind::AndNot => !a & b,
                    };
                }
                Op::XmmPackedAddSub3 { sub, lane_bytes, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_addsub(a, b, *sub, *lane_bytes);
                }
                Op::XmmPackedAddSub { sub, dst, src, lane_bytes } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_addsub(a, b, *sub, *lane_bytes);
                }
                Op::XmmPackedSat { sub, signed, dst, src, lane_bytes } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_sat(a, b, *sub, *signed, *lane_bytes);
                }
                Op::XmmPackedSat3 { sub, signed, lane_bytes, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_sat(a, b, *sub, *signed, *lane_bytes);
                }
                Op::XmmPackedCmp { gt, dst, src, lane_bytes } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_cmp(a, b, *gt, *lane_bytes);
                }
                Op::XmmPackedCmp3 { gt, lane_bytes, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_cmp(a, b, *gt, *lane_bytes);
                }
                Op::XmmPackedMul { kind, dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_mul(a, b, *kind);
                }
                Op::XmmPackedMul3 { kind, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_mul(a, b, *kind);
                }
                Op::XmmPack { signed_out, src_bits, dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_pack(a, b, *src_bits, *signed_out);
                }
                Op::XmmPack3 { signed_out, src_bits, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_pack(a, b, *src_bits, *signed_out);
                }
                Op::XmmPackedMinMax { max, signed, dst, src, lane_bytes } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_minmax(a, b, *max, *signed, *lane_bytes);
                }
                Op::XmmPackedMinMax3 { max, signed, lane_bytes, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_minmax(a, b, *max, *signed, *lane_bytes);
                }
                Op::XmmPackedAvg { dst, src, lane_bytes } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_avg(a, b, *lane_bytes);
                }
                Op::XmmPackedAvg3 { dst, src1, src2, lane_bytes } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_avg(a, b, *lane_bytes);
                }
                Op::XmmPackedMaddWd { dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_madd_wd(a, b);
                }
                Op::XmmPackedMulUdq { dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_muludq(a, b);
                }
                Op::XmmPackedMulDq { dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_muldq(a, b);
                }
                Op::XmmAesEnc { dst, src, last } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = aes_enc_round(a, b, *last);
                }
                Op::XmmAesDec { dst, src, last } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = aes_dec_round(a, b, *last);
                }
                Op::XmmAesImc { dst, src } => {
                    let v = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = aes_imc(v);
                }
                Op::XmmAesKeygen { dst, src, rcon } => {
                    let v = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = aes_keygenassist(v, *rcon);
                }
                Op::XmmInsertps { dst, src, imm } => {
                    let sel = match src {
                        XmmMem::Xmm(s) => {
                            let v = self.xmm[*s as usize];
                            let count_s = ((*imm >> 6) & 3) as u32;
                            (v >> (32 * count_s)) as u32
                        }
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 4) as u32,
                    };
                    self.xmm[*dst as usize] = insertps_place(self.xmm[*dst as usize], sel, *imm);
                }
                Op::XmmPcmpistri { src1, src2, imm } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let (ir2, l1, l2) = pcmpistr_core(a, b, *imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, *imm);
                    let idx = pcmpstr_index_of(ir2, *imm);
                    self.write(Gpr { idx: RCX, width: Width::W32 }, idx as u64);
                    self.cf = fc;
                    self.zf = fz;
                    self.sf = fs;
                    self.of = fo;
                    self.af = false;
                }
                Op::XmmPcmpistrm { src1, src2, imm } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let (ir2, l1, l2) = pcmpistr_core(a, b, *imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, *imm);
                    self.xmm[0] = pcmpstr_mask_of(ir2, *imm);
                    self.cf = fc;
                    self.zf = fz;
                    self.sf = fs;
                    self.of = fo;
                    self.af = false;
                }
                Op::XmmPcmpestri { src1, src2, imm } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let eax = self.gpr[RAX as usize];
                    let edx = self.gpr[RDX as usize];
                    let (ir2, l1, l2) = pcmpestr_core(a, b, eax, edx, *imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, *imm);
                    let idx = pcmpstr_index_of(ir2, *imm);
                    self.write(Gpr { idx: RCX, width: Width::W32 }, idx as u64);
                    self.cf = fc;
                    self.zf = fz;
                    self.sf = fs;
                    self.of = fo;
                    self.af = false;
                }
                Op::XmmPcmpestrm { src1, src2, imm } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let eax = self.gpr[RAX as usize];
                    let edx = self.gpr[RDX as usize];
                    let (ir2, l1, l2) = pcmpestr_core(a, b, eax, edx, *imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, *imm);
                    self.xmm[0] = pcmpstr_mask_of(ir2, *imm);
                    self.cf = fc;
                    self.zf = fz;
                    self.sf = fs;
                    self.of = fo;
                    self.af = false;
                }
                Op::XmmPackedSadbw { dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_sadbw(a, b);
                }
                Op::XmmPackedMaddWd3 { dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_madd_wd(a, b);
                }
                Op::XmmPackedMulUdq3 { dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_muludq(a, b);
                }
                Op::XmmPackedMulDq3 { dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_muldq(a, b);
                }
                Op::XmmPackedSadbw3 { dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_sadbw(a, b);
                }
                Op::XmmShuffleBytes { dst, src } => {
                    let data = self.xmm[*dst as usize];
                    let ctrl = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = shuffle_pshufb(data, ctrl);
                }
                Op::XmmShuffleBytes3 { dst, src1, src2 } => {
                    let data = self.xmm[*src1 as usize];
                    let ctrl = match src2 {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = shuffle_pshufb(data, ctrl);
                }
                Op::XmmPackedAbs { dst, src, lane_bytes } => {
                    let v = match src {
                        XmmMem::Xmm(s) => self.xmm[*s as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_abs(v, *lane_bytes);
                }
                Op::XmmAlignr { dst, src, shift } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = palignr(d, s, *shift);
                }
                Op::XmmAlignr3 { dst, src1, src2, shift } => {
                    let d = self.xmm[*src1 as usize]; // high half of the concat
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // low half
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = palignr(d, s, *shift);
                }
                Op::XmmPackedWiden { dst, src, src_bytes, dst_bytes, signed } => {
                    let v = self.xmm[*src as usize];
                    self.xmm[*dst as usize] = packed_widen(v, *src_bytes, *dst_bytes, *signed);
                }
                Op::XmmInsert { dst, src, elem_bytes, index } => {
                    let bits = *elem_bytes as u32 * 8;
                    let mask: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
                    let v = (self.read(*src) as u128) & mask;
                    let shift = *index as u32 * bits;
                    let cur = self.xmm[*dst as usize];
                    self.xmm[*dst as usize] = (cur & !(mask << shift)) | (v << shift);
                }
                Op::XmmExtract { dst, src, elem_bytes, index } => {
                    let bits = *elem_bytes as u32 * 8;
                    let mask: u128 = (1u128 << bits) - 1;
                    let shift = *index as u32 * bits;
                    let v = ((self.xmm[*src as usize] >> shift) & mask) as u64;
                    self.write(*dst, v);
                }
                Op::XmmPtest { dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = self.xmm[*src as usize];
                    self.zf = (d & s) == 0;
                    self.cf = (s & !d) == 0;
                    self.of = false;
                    self.sf = false;
                    self.pf = false;
                    self.af = false;
                }
                Op::XmmHAddSub { sub, sat, lane_bytes, dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_haddsub(d, s, *sub, *sat, *lane_bytes);
                }
                Op::XmmHAddSub3 { sub, sat, lane_bytes, dst, src1, src2 } => {
                    let d = self.xmm[*src1 as usize]; // low result lanes
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // high result lanes
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_haddsub(d, s, *sub, *sat, *lane_bytes);
                }
                Op::XmmFpHAddSub { sub, double, dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_haddsub_packed(d, s, *sub, *double);
                }
                Op::XmmFpHAddSub3 { sub, double, dst, src1, src2 } => {
                    let d = self.xmm[*src1 as usize]; // low result lanes
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // high result lanes
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_haddsub_packed(d, s, *sub, *double);
                }
                Op::XmmPackedSign { lane_bytes, dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_sign(d, s, *lane_bytes);
                }
                Op::XmmPackedMaddUbsw { dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_madd_ubsw(d, s);
                }
                Op::XmmPackedMulHrsw { dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_mulhrsw(d, s);
                }
                Op::XmmPackedSign3 { lane_bytes, dst, src1, src2 } => {
                    let d = self.xmm[*src1 as usize]; // data
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // sign control
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_sign(d, s, *lane_bytes);
                }
                Op::XmmPackedMaddUbsw3 { dst, src1, src2 } => {
                    let d = self.xmm[*src1 as usize]; // unsigned bytes
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // signed bytes
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_madd_ubsw(d, s);
                }
                Op::XmmPackedMulHrsw3 { dst, src1, src2 } => {
                    let d = self.xmm[*src1 as usize];
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = packed_mulhrsw(d, s);
                }
                Op::XmmBlendImm { lane_bytes, imm, dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = blend_imm(d, s, *imm, *lane_bytes);
                }
                Op::XmmBlendImm3 { lane_bytes, imm, dst, src1, src2 } => {
                    let d = self.xmm[*src1 as usize]; // imm bit 0 → src1
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // imm bit 1 → src2
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = blend_imm(d, s, *imm, *lane_bytes);
                }
                Op::XmmBlendVar { lane_bytes, dst, src } => {
                    let d = self.xmm[*dst as usize];
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let mask = self.xmm[0]; // implicit XMM0
                    self.xmm[*dst as usize] = blend_var(d, s, mask, *lane_bytes);
                }
                Op::XmmBlendVar3 { lane_bytes, dst, src1, src2, mask } => {
                    let d = self.xmm[*src1 as usize]; // mask bit 0 → src1
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize], // mask bit 1 → src2
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let mv = self.xmm[*mask as usize]; // explicit mask register
                    self.xmm[*dst as usize] = blend_var(d, s, mv, *lane_bytes);
                }
                Op::XmmRound { double, packed, mode, dst, src } => {
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let di = *dst as usize;
                    if *packed {
                        self.xmm[di] = fp_round_packed(s, *double, *mode);
                    } else {
                        let nbytes = if *double { 8 } else { 4 };
                        let mask = xmm_mask(nbytes);
                        let r = fp_round_one((s & mask) as u64, *double, *mode);
                        self.xmm[di] = (self.xmm[di] & !mask) | ((r as u128) & mask);
                    }
                }
                Op::XmmRound3 { double, mode, dst, src1, src2 } => {
                    // low lane = round(src2.low); upper lanes from src1.
                    let upper = self.xmm[*src1 as usize];
                    let s = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    let nbytes = if *double { 8 } else { 4 };
                    let mask = xmm_mask(nbytes);
                    let r = fp_round_one((s & mask) as u64, *double, *mode);
                    self.xmm[*dst as usize] = (upper & !mask) | ((r as u128) & mask);
                }
                Op::XmmDotProduct3 { double, imm, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_dot_product(a, b, *imm, *double);
                }
                Op::XmmDotProduct { double, imm, dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = fp_dot_product(a, b, *imm, *double);
                }
                Op::XmmClmul { imm, dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = clmul_select(a, b, *imm);
                }
                Op::XmmClmul3 { imm, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = clmul_select(a, b, *imm);
                }
                Op::XmmPhMinPos { dst, src } => {
                    let s = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = phminposuw(s);
                }
                Op::XmmMpsadbw { imm, dst, src } => {
                    let a = self.xmm[*dst as usize];
                    let b = match src {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = mpsadbw(a, b, *imm);
                }
                Op::XmmMpsadbw3 { imm, dst, src1, src2 } => {
                    let a = self.xmm[*src1 as usize];
                    let b = match src2 {
                        XmmMem::Xmm(r) => self.xmm[*r as usize],
                        XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                    };
                    self.xmm[*dst as usize] = mpsadbw(a, b, *imm);
                }
                Op::XmmMoveMask { dst, src, kind } => {
                    let v = self.xmm[*src as usize];
                    self.write(*dst, xmm_movemask(v, *kind));
                }
                Op::XmmShift { kind, dst, count, lane_bytes } => {
                    let cnt: u64 = match count {
                        XmmShiftCount::Imm(i) => *i as u64,
                        XmmShiftCount::Xmm(s) => (self.xmm[*s as usize] & u64::MAX as u128) as u64,
                        XmmShiftCount::Mem(m) => self.load_n(self.ea(m), 8) as u64,
                    };
                    let a = self.xmm[*dst as usize];
                    self.xmm[*dst as usize] = packed_shift(a, *kind, cnt, *lane_bytes);
                }
                Op::XmmShift3 { kind, dst, src1, count, lane_bytes } => {
                    let cnt: u64 = match count {
                        XmmShiftCount::Imm(i) => *i as u64,
                        XmmShiftCount::Xmm(s) => (self.xmm[*s as usize] & u64::MAX as u128) as u64,
                        XmmShiftCount::Mem(m) => self.load_n(self.ea(m), 8) as u64,
                    };
                    let a = self.xmm[*src1 as usize];
                    self.xmm[*dst as usize] = packed_shift(a, *kind, cnt, *lane_bytes);
                }
                Op::XmmByteShift { dst, left, count } => {
                    let v = self.xmm[*dst as usize];
                    let n = (*count as u32).min(16) * 8;
                    self.xmm[*dst as usize] = if n >= 128 {
                        0
                    } else if *left {
                        v << n
                    } else {
                        v >> n
                    };
                }
                Op::MovToXmm { dst, src, width } => {
                    let w = if *width == 8 { Width::W64 } else { Width::W32 };
                    let v = self.read_rm(*src, w) & w.mask();
                    self.xmm[*dst as usize] = v as u128;
                }
                Op::MovFromXmm { dst, src, width } => {
                    let w = if *width == 8 { Width::W64 } else { Width::W32 };
                    let v = (self.xmm[*src as usize] & (w.mask() as u128)) as u64;
                    self.write_rm(*dst, w, v);
                }
                Op::Pshufd { dst, src, imm } => {
                    self.xmm[*dst as usize] = shuffle_pshufd(self.xmm[*src as usize], *imm);
                }
                Op::Shufp { dst, src, imm, double } => {
                    let d = self.xmm[*dst as usize];
                    let s = self.xmm[*src as usize];
                    self.xmm[*dst as usize] = shuffle_shufp(d, s, *imm, *double);
                }
                Op::Shufp3 { dst, src1, src2, imm, double } => {
                    let d = self.xmm[*src1 as usize]; // low lanes selected from src1
                    let s = self.xmm[*src2 as usize]; // high lanes selected from src2
                    self.xmm[*dst as usize] = shuffle_shufp(d, s, *imm, *double);
                }
                Op::XmmUnpack { high, dst, src, lane_bytes } => {
                    let d = self.xmm[*dst as usize];
                    let s = self.xmm[*src as usize];
                    self.xmm[*dst as usize] = unpack_lanes(d, s, *high, *lane_bytes);
                }
                Op::XmmUnpack3 { high, dst, src1, src2, lane_bytes } => {
                    let d = self.xmm[*src1 as usize];
                    let s = self.xmm[*src2 as usize];
                    self.xmm[*dst as usize] = unpack_lanes(d, s, *high, *lane_bytes);
                }
                Op::XmmLaneMove { kind, dst, src } => {
                    let lo_mask = u64::MAX as u128;
                    let di = *dst as usize;
                    let d = self.xmm[di];
                    match kind {
                        XmmLaneKind::MovqZx => {
                            let s = match src {
                                XmmMem::Xmm(s) => self.xmm[*s as usize] & lo_mask,
                                XmmMem::Mem(m) => self.load_n(self.ea(m), 8),
                            };
                            self.xmm[di] = s & lo_mask;
                        }
                        XmmLaneKind::LowToHigh => {
                            let s = match src {
                                XmmMem::Xmm(s) => self.xmm[*s as usize],
                                XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                            };
                            self.xmm[di] = (d & lo_mask) | ((s & lo_mask) << 64);
                        }
                        XmmLaneKind::HighToLow => {
                            let s = match src {
                                XmmMem::Xmm(s) => self.xmm[*s as usize],
                                XmmMem::Mem(m) => self.load_n(self.ea(m), 16),
                            };
                            self.xmm[di] = (d & (lo_mask << 64)) | (s >> 64);
                        }
                    }
                }
                Op::SignExtendAx { dst_width } => {
                    let src_width = match dst_width {
                        Width::W16 => Width::W8,
                        Width::W32 => Width::W16,
                        Width::W64 => Width::W32,
                        Width::W8 => unreachable!(),
                    };
                    let val = self.gpr[RAX as usize] & src_width.mask();
                    let sign = val & src_width.sign_bit();
                    let extended = if sign != 0 {
                        val | !src_width.mask()
                    } else {
                        val
                    } & dst_width.mask();
                    self.write(Gpr { idx: RAX, width: *dst_width }, extended);
                }
                Op::CarryFlag { op } => match op {
                    CarryOp::Set => self.cf = true,
                    CarryOp::Clear => self.cf = false,
                    CarryOp::Complement => self.cf = !self.cf,
                },
                Op::Lahf => {
                    let byte = (self.sf as u64) << 7
                        | (self.zf as u64) << 6
                        | (self.af as u64) << 4
                        | (self.pf as u64) << 2
                        | 1u64 << 1
                        | (self.cf as u64);
                    self.gpr[RAX as usize] =
                        (self.gpr[RAX as usize] & !0xFF00) | (byte << 8);
                }
                Op::Sahf => {
                    let ah = (self.gpr[RAX as usize] >> 8) & 0xFF;
                    self.cf = ah & 1 != 0;
                    self.pf = (ah >> 2) & 1 != 0;
                    self.af = (ah >> 4) & 1 != 0;
                    self.zf = (ah >> 6) & 1 != 0;
                    self.sf = (ah >> 7) & 1 != 0;
                }
                Op::Pushfq => {
                    let flags = (self.cf as u64)
                        | 1u64 << 1
                        | (self.pf as u64) << 2
                        | (self.af as u64) << 4
                        | (self.zf as u64) << 6
                        | (self.sf as u64) << 7
                        | (self.of as u64) << 11;
                    let sp = self.gpr[RSP as usize].wrapping_sub(8);
                    self.gpr[RSP as usize] = sp;
                    self.store(sp, Width::W64, flags);
                }
                Op::Popfq => {
                    let sp = self.gpr[RSP as usize];
                    let v = self.load(sp, Width::W64);
                    self.gpr[RSP as usize] = sp.wrapping_add(8);
                    self.cf = v & 1 != 0;
                    self.pf = (v >> 2) & 1 != 0;
                    self.af = (v >> 4) & 1 != 0;
                    self.zf = (v >> 6) & 1 != 0;
                    self.sf = (v >> 7) & 1 != 0;
                    self.of = (v >> 11) & 1 != 0;
                }
                Op::Xlat => {
                    let al = self.gpr[RAX as usize] & 0xFF;
                    let addr = self.gpr[RBX as usize].wrapping_add(al);
                    let b = self.load_n(addr, 1) as u64;
                    self.write(Gpr { idx: RAX, width: Width::W8 }, b);
                }
                // Control-flow and terminators are handled by `run`.
                Op::Jmp { .. } | Op::Jcc { .. } | Op::Loop { .. } | Op::Ret | Op::Unsupported(_)
                | Op::DivRem { .. } | Op::CallExt { .. } | Op::JmpExt { .. }
                | Op::Cpuid | Op::Rdtsc { .. } | Op::Xgetbv => {
                    unreachable!("control-flow op routed to exec_simple")
                }
            }
    }

    fn alu(&mut self, kind: AluKind, a: u64, b: u64, w: Width) -> u64 {
        let mask = w.mask();
        match kind {
            AluKind::Add => {
                let full = (a & mask).wrapping_add(b & mask);
                let r = full & mask;
                self.cf = full_carry_add(a & mask, b & mask, w);
                self.af = ((a ^ b ^ r) & 0x10) != 0;
                self.of = add_overflow(a & mask, b & mask, r, w);
                self.set_szp(r, w);
                r
            }
            AluKind::Sub => {
                let r = (a & mask).wrapping_sub(b & mask) & mask;
                self.cf = (a & mask) < (b & mask);
                self.af = ((a ^ b ^ r) & 0x10) != 0;
                self.of = sub_overflow(a & mask, b & mask, r, w);
                self.set_szp(r, w);
                r
            }
            AluKind::Adc => {
                let (a, b) = (a & mask, b & mask);
                let cin = self.cf as u64;
                let r = a.wrapping_add(b).wrapping_add(cin) & mask;
                // Carry out of a + b + cin, computed in 128 bits to be exact
                // at every width including 64.
                self.cf = (a as u128 + b as u128 + cin as u128) > mask as u128;
                self.af = ((a ^ b ^ r) & 0x10) != 0;
                self.of = add_overflow(a, b, r, w);
                self.set_szp(r, w);
                r
            }
            AluKind::Sbb => {
                let (a, b) = (a & mask, b & mask);
                let cin = self.cf as u64;
                let r = a.wrapping_sub(b).wrapping_sub(cin) & mask;
                self.cf = (a as u128) < (b as u128 + cin as u128);
                self.af = ((a ^ b ^ r) & 0x10) != 0;
                self.of = sub_overflow(a, b, r, w);
                self.set_szp(r, w);
                r
            }
            AluKind::And => {
                let r = (a & b) & mask;
                self.cf = false;
                self.of = false;
                self.af = false;
                self.set_szp(r, w);
                r
            }
            AluKind::Or => {
                let r = (a | b) & mask;
                self.cf = false;
                self.of = false;
                self.af = false;
                self.set_szp(r, w);
                r
            }
            AluKind::Xor => {
                let r = (a ^ b) & mask;
                self.cf = false;
                self.of = false;
                self.af = false;
                self.set_szp(r, w);
                r
            }
        }
    }

    fn unary(&mut self, kind: UnKind, a: u64, w: Width) -> u64 {
        let mask = w.mask();
        match kind {
            // INC/DEC set OF/SF/ZF/AF/PF but leave CF untouched.
            UnKind::Inc => {
                let r = (a.wrapping_add(1)) & mask;
                self.af = ((a ^ 1 ^ r) & 0x10) != 0;
                self.of = add_overflow(a & mask, 1, r, w);
                self.set_szp(r, w);
                r
            }
            UnKind::Dec => {
                let r = (a.wrapping_sub(1)) & mask;
                self.af = ((a ^ 1 ^ r) & 0x10) != 0;
                self.of = sub_overflow(a & mask, 1, r, w);
                self.set_szp(r, w);
                r
            }
            // NEG == 0 - a: CF set unless a==0; other flags like SUB from 0.
            UnKind::Neg => {
                let r = (0u64.wrapping_sub(a)) & mask;
                self.cf = (a & mask) != 0;
                self.af = ((a ^ r) & 0x10) != 0;
                self.of = sub_overflow(0, a & mask, r, w);
                self.set_szp(r, w);
                r
            }
            // NOT affects no flags.
            UnKind::Not => (!a) & mask,
            // BSWAP reverses byte order; sets no flags. (Lift restricts to 32/64.)
            UnKind::Bswap => match w {
                Width::W64 => a.swap_bytes(),
                _ => ((a as u32).swap_bytes() as u64) & mask,
            },
        }
    }

    /// SHL/SHR/SAR with exact x86 flag semantics. `cnt` is the raw count value
    /// (immediate or CL); it is masked to 5/6 bits. A zero masked count leaves
    /// the operand and **all flags** unchanged. OF is defined only for a count
    /// of 1 (left unchanged otherwise); AF is always left undefined (unchanged).
    fn shift(&mut self, kind: ShiftKind, a: u64, cnt: u64, w: Width) -> u64 {
        let bits = w.bits();
        let m = w.mask();
        let a = a & m;
        let n = cnt & shift_count_mask(w);
        if n == 0 {
            return a; // no operand change, no flag change
        }
        let n = n as u32;
        let (r, cf) = match kind {
            ShiftKind::Shl => {
                let r = a.wrapping_shl(n) & m;
                (r, (a >> (bits - n)) & 1) // last bit shifted out of the top
            }
            ShiftKind::Shr => (a >> n, (a >> (n - 1)) & 1),
            ShiftKind::Sar => {
                let sx = sign_extend(a, w) as i64;
                ((sx >> n) as u64 & m, (a >> (n - 1)) & 1)
            }
        };
        self.cf = cf != 0;
        if n == 1 {
            self.of = match kind {
                ShiftKind::Shl => (((r >> (bits - 1)) & 1) ^ cf) != 0,
                ShiftKind::Shr => (a >> (bits - 1)) & 1 != 0,
                ShiftKind::Sar => false,
            };
        }
        self.set_szp(r, w);
        r
    }

    /// ROL/ROR with exact x86 flag semantics. Rotates affect **only CF and
    /// OF** (SF/ZF/PF/AF are untouched). Count masked to 5/6 bits; a zero count
    /// changes nothing. CF = the bit rotated into the end (LSB for ROL, MSB for
    /// ROR); OF is defined only for a count of 1.
    fn rotate(&mut self, kind: RotKind, a: u64, cnt: u64, w: Width) -> u64 {
        let bits = w.bits();
        let m = w.mask();
        let a = a & m;
        let n = cnt & shift_count_mask(w);
        if n == 0 {
            return a; // no operand or flag change
        }
        let n = n as u32;
        let r = match kind {
            RotKind::Rol => ((a << n) | (a >> (bits - n))) & m,
            RotKind::Ror => ((a >> n) | (a << (bits - n))) & m,
        };
        let cf = match kind {
            RotKind::Rol => r & 1,              // LSB of result
            RotKind::Ror => (r >> (bits - 1)) & 1, // MSB of result
        };
        self.cf = cf != 0;
        if n == 1 {
            self.of = match kind {
                RotKind::Rol => (((r >> (bits - 1)) & 1) ^ cf) != 0,
                RotKind::Ror => (((r >> (bits - 1)) & 1) ^ ((r >> (bits - 2)) & 1)) != 0,
            };
        }
        // SF/ZF/PF/AF unchanged.
        r
    }

    /// RCL/RCR with exact x86 "rotate through carry" semantics: CF is one
    /// extra bit beyond the `width`-bit operand, so together they form a
    /// `width+1`-bit ring. Affects only CF and, for a count of 1, OF
    /// (SF/ZF/PF/AF untouched). The count mask (5/6 bits, same as ROL/ROR)
    /// is always `< width+1`, so unlike 8/16-bit RCL/RCR there is no further
    /// `MOD (width+1)` reduction to do for the W32/W64 operands this lifter
    /// supports.
    fn rotate_carry(&mut self, kind: RotKind, a: u64, cnt: u64, w: Width) -> u64 {
        let bits = w.bits();
        let m = w.mask();
        let mut a = a & m;
        let n = cnt & shift_count_mask(w);
        if n == 0 {
            return a; // no operand or flag change
        }
        let mut cf = self.cf as u64;
        for _ in 0..n {
            let new_cf = match kind {
                RotKind::Rol => (a >> (bits - 1)) & 1,
                RotKind::Ror => a & 1,
            };
            a = match kind {
                RotKind::Rol => ((a << 1) | cf) & m,
                RotKind::Ror => (a >> 1) | (cf << (bits - 1)),
            };
            cf = new_cf;
        }
        self.cf = cf != 0;
        if n == 1 {
            self.of = match kind {
                RotKind::Rol => (((a >> (bits - 1)) & 1) ^ cf) != 0,
                RotKind::Ror => (((a >> (bits - 1)) & 1) ^ ((a >> (bits - 2)) & 1)) != 0,
            };
        }
        a
    }

    /// Two-/three-operand IMUL: `dst = a * b` (low `w` bits). CF=OF iff the
    /// signed product does not fit in `w` bits; SF/ZF/PF/AF undefined (left
    /// unchanged).
    fn imul(&mut self, a: u64, b: u64, w: Width) -> u64 {
        let m = w.mask();
        let r = a.wrapping_mul(b) & m;
        let pa = sign_extend(a & m, w) as i64 as i128;
        let pb = sign_extend(b & m, w) as i64 as i128;
        let p = pa * pb;
        let lo_sext = sign_extend(r, w) as i64 as i128;
        let overflow = p != lo_sext;
        self.cf = overflow;
        self.of = overflow;
        // SF/ZF/PF/AF unchanged.
        r
    }

    /// 1-operand MUL/IMUL: returns `(low, high)` of `a * b` at `width`. Sets
    /// CF=OF when the high half is significant (MUL: high != 0; IMUL: the
    /// product does not fit in `width`); SF/ZF/PF/AF undefined.
    fn mulwide(&mut self, signed: bool, a: u64, b: u64, w: Width) -> (u64, u64) {
        let m = w.mask();
        let bits = w.bits();
        let (low, high, overflow) = if signed {
            let full = (sign_extend(a & m, w) as i64 as i128) * (sign_extend(b & m, w) as i64 as i128);
            let low = (full as u64) & m;
            let high = ((full >> bits) as u64) & m;
            let overflow = full != sign_extend(low, w) as i64 as i128;
            (low, high, overflow)
        } else {
            let full = ((a & m) as u128) * ((b & m) as u128);
            let low = (full as u64) & m;
            let high = ((full >> bits) as u64) & m;
            (low, high, high != 0)
        };
        self.cf = overflow;
        self.of = overflow;
        (low, high)
    }

    /// 1-operand DIV/IDIV: `RDX:RAX / src`, quotient → RAX, remainder → RDX.
    /// All flags are undefined (left unchanged) on success. Returns `false`
    /// — like an unsupported op — on divide-by-zero or a quotient that does
    /// not fit back into `width` bits: the real CPU's `#DE` fault, which
    /// this interpreter does not model as a catchable exception (documented
    /// debt, like SEH generally — legitimate compiler-generated code checks
    /// the divisor first, so this path is not expected to be hit in
    /// practice). RAX/RDX are left untouched when it returns `false`,
    /// matching the real CPU aborting the instruction before any write.
    fn divrem(&mut self, signed: bool, src: AluSrc, width: Width) -> bool {
        let bits = width.bits();
        let m = width.mask();
        let hi = self.read(Gpr { idx: RDX, width }) & m;
        let lo = self.read(Gpr { idx: RAX, width }) & m;
        let divisor = self.read_alusrc(src, width);
        let combined: u128 = ((hi as u128) << bits) | (lo as u128);
        let (q, r) = if signed {
            if divisor == 0 {
                return false;
            }
            let dividend = sign_extend_128(combined, bits * 2);
            let divisor_s = sign_extend(divisor, width) as i64 as i128;
            if dividend == i128::MIN && divisor_s == -1 {
                return false; // overflows even a 128-bit result
            }
            let q = dividend / divisor_s;
            let r = dividend % divisor_s;
            let qmin = -(1i128 << (bits - 1));
            let qmax = (1i128 << (bits - 1)) - 1;
            if q < qmin || q > qmax {
                return false;
            }
            (q as u64 & m, r as u64 & m)
        } else {
            if divisor == 0 {
                return false;
            }
            let divisor_u = divisor as u128;
            let q = combined / divisor_u;
            let r = combined % divisor_u;
            if q > m as u128 {
                return false;
            }
            (q as u64, r as u64)
        };
        self.write(Gpr { idx: RAX, width }, q);
        self.write(Gpr { idx: RDX, width }, r);
        true
    }
}

/// Reinterpret the low `bits` bits of `v` as a signed two's-complement value,
/// sign-extended to a full `i128`.
fn sign_extend_128(v: u128, bits: u32) -> i128 {
    if bits == 128 {
        return v as i128;
    }
    let shift = 128 - bits;
    ((v << shift) as i128) >> shift
}

/// Sign-extend the low `from.bits()` bits of `v` to a full 64 bits.
fn sign_extend(v: u64, from: Width) -> u64 {
    let bits = from.bits();
    if bits == 64 {
        return v;
    }
    let shift = 64 - bits;
    (((v << shift) as i64) >> shift) as u64
}

fn full_carry_add(a: u64, b: u64, w: Width) -> bool {
    match w {
        Width::W64 => a.checked_add(b).is_none(),
        _ => (a + b) > w.mask(),
    }
}

fn add_overflow(a: u64, b: u64, r: u64, w: Width) -> bool {
    let s = w.sign_bit();
    // Overflow iff operands share a sign that differs from the result's.
    ((a ^ r) & (b ^ r) & s) != 0
}

fn sub_overflow(a: u64, b: u64, r: u64, w: Width) -> bool {
    let s = w.sign_bit();
    // Overflow iff minuend and subtrahend differ in sign and result's sign
    // differs from the minuend's.
    ((a ^ b) & (a ^ r) & s) != 0
}

/// Low-`nbytes*8`-bit mask as a u128 (16 bytes → all ones).
fn xmm_mask(nbytes: u8) -> u128 {
    if nbytes >= 16 {
        u128::MAX
    } else {
        (1u128 << (nbytes as u32 * 8)) - 1
    }
}

/// Scalar IEEE-754 arithmetic on raw bit patterns. `double` selects f64 (the
/// low 64 bits of `a`/`b`) vs f32 (the low 32 bits); the result is returned
/// as its bit pattern. Rust's f64/f32 ops lower to the exact SSE scalar
/// instructions on x86-64, so this matches hardware bit-for-bit.
fn fp_scalar(a: u64, b: u64, kind: FpArithKind, double: bool) -> u64 {
    if double {
        let x = f64::from_bits(a);
        let y = f64::from_bits(b);
        let r = match kind {
            FpArithKind::Add => x + y,
            FpArithKind::Sub => x - y,
            FpArithKind::Mul => x * y,
            FpArithKind::Div => x / y,
        };
        r.to_bits()
    } else {
        let x = f32::from_bits(a as u32);
        let y = f32::from_bits(b as u32);
        let r = match kind {
            FpArithKind::Add => x + y,
            FpArithKind::Sub => x - y,
            FpArithKind::Mul => x * y,
            FpArithKind::Div => x / y,
        };
        r.to_bits() as u64
    }
}

/// Packed IEEE-754 arithmetic (ADDPS/…/DIVPD): applies `fp_scalar` to every
/// lane — 2×f64 or 4×f32 per `double`. Mirrored in vm-core.
fn fp_arith_packed(a: u128, b: u128, kind: FpArithKind, double: bool) -> u128 {
    let nbytes = if double { 8u32 } else { 4 };
    let bits = nbytes * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / nbytes;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = ((a >> shift) & lane_mask) as u64;
        let bv = ((b >> shift) & lane_mask) as u64;
        let r = fp_scalar(av, bv, kind, double);
        out |= ((r as u128) & lane_mask) << shift;
    }
    out
}

/// Packed horizontal FP add/sub (HADDPS/HADDPD/HSUBPS/HSUBPD). The result's low
/// half pairs adjacent lanes of `a`, the high half pairs adjacent lanes of `b`;
/// each output lane is `lo (op) hi` where `op` subtracts when `sub`. Exact per
/// `fp_scalar`, and mirrored bit-for-bit in vm-core.
fn fp_haddsub_packed(a: u128, b: u128, sub: bool, double: bool) -> u128 {
    let nbytes = if double { 8u32 } else { 4 };
    let bits = nbytes * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / nbytes;
    let half = lanes / 2;
    let kind = if sub { FpArithKind::Sub } else { FpArithKind::Add };
    let lane = |x: u128, i: u32| ((x >> (i * bits)) & lane_mask) as u64;
    let mut out = 0u128;
    for j in 0..lanes {
        let (src, pair) = if j < half { (a, j) } else { (b, j - half) };
        let lo = lane(src, pair * 2);
        let hi = lane(src, pair * 2 + 1);
        let r = fp_scalar(lo, hi, kind, double);
        out |= ((r as u128) & lane_mask) << (j * bits);
    }
    out
}

/// Scalar FP → signed-integer conversion matching x86 CVT(T)SS/SD2SI. `val`
/// is the source already widened to f64; `truncate` picks round-toward-zero
/// (the CVTT forms) vs round-to-nearest-even (the default MXCSR rounding of
/// the plain forms). The result is the destination-width integer's bit
/// pattern; NaN, ±∞ and out-of-range values yield the x86 "integer
/// indefinite" — INT_MIN of the destination width — which is where Rust's
/// saturating `as` would otherwise diverge from the hardware.
fn fp_to_int(val: f64, truncate: bool, dst64: bool) -> u64 {
    if val.is_nan() {
        return if dst64 { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    }
    let rounded = if truncate { val.trunc() } else { val.round_ties_even() };
    if dst64 {
        // i64::MIN (-2^63) is representable and valid; 2^63 and above overflow.
        const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
        if !(-TWO_POW_63..TWO_POW_63).contains(&rounded) {
            0x8000_0000_0000_0000
        } else {
            (rounded as i64) as u64
        }
    } else {
        const TWO_POW_31: f64 = 2_147_483_648.0;
        if !(-TWO_POW_31..TWO_POW_31).contains(&rounded) {
            0x8000_0000
        } else {
            (rounded as i32) as u32 as u64
        }
    }
}

/// Packed 32-bit lane conversion (CVTDQ2PS / CVTPS2DQ / CVTTPS2DQ): four 32-bit
/// lanes, no width change. `kind` 0 = i32→f32, 1 = f32→i32 (round), 2 = f32→i32
/// (truncate). Out-of-range/NaN → 0x8000_0000. Mirrored bit-for-bit in vm-core.
fn fp_cvt_packed(s: u128, kind: u8) -> u128 {
    let lane = |i: u32| ((s >> (i * 32)) & 0xFFFF_FFFF) as u32;
    let qword = |i: u32| ((s >> (i * 64)) & (u64::MAX as u128)) as u64;
    match kind {
        // Same-width 32-bit lane conversions (4 lanes).
        0..=2 => {
            let mut out = 0u128;
            for i in 0..4u32 {
                let r: u32 = if kind == 0 {
                    (lane(i) as i32 as f32).to_bits()
                } else {
                    fp_to_int(f32::from_bits(lane(i)) as f64, kind == 2, false) as u32
                };
                out |= (r as u128) << (i * 32);
            }
            out
        }
        // PS2PD: low 2 f32 → 2 f64 (widen).
        3 => {
            let d0 = f64::to_bits(f32::from_bits(lane(0)) as f64) as u128;
            let d1 = f64::to_bits(f32::from_bits(lane(1)) as f64) as u128;
            d0 | (d1 << 64)
        }
        // PD2PS: 2 f64 → 2 f32 in the low 64 bits, upper 64 zeroed.
        4 => {
            let f0 = f32::to_bits(f64::from_bits(qword(0)) as f32) as u128;
            let f1 = f32::to_bits(f64::from_bits(qword(1)) as f32) as u128;
            f0 | (f1 << 32)
        }
        // DQ2PD: low 2 i32 → 2 f64.
        5 => {
            let d0 = f64::to_bits(lane(0) as i32 as f64) as u128;
            let d1 = f64::to_bits(lane(1) as i32 as f64) as u128;
            d0 | (d1 << 64)
        }
        // PD2DQ (round) / TTPD2DQ (truncate): 2 f64 → 2 i32 low 64, upper zeroed.
        6..=7 => {
            let trunc = kind == 7;
            let r0 = fp_to_int(f64::from_bits(qword(0)), trunc, false) as u32 as u128;
            let r1 = fp_to_int(f64::from_bits(qword(1)), trunc, false) as u32 as u128;
            r0 | (r1 << 32)
        }
        _ => 0,
    }
}

/// Carry-less (GF(2)) product of two 64-bit values into a 128-bit result:
/// XOR together `x << i` for every set bit `i` of `y`. Mirrored bit-for-bit in
/// vm-core.
fn clmul64(x: u64, y: u64) -> u128 {
    let mut out = 0u128;
    for i in 0..64u32 {
        if (y >> i) & 1 != 0 {
            out ^= (x as u128) << i;
        }
    }
    out
}

/// PCLMULQDQ lane selection: imm bit 0 picks `a`'s qword, bit 4 picks `b`'s
/// qword, then carry-less-multiply them. Mirrored in vm-core.
fn clmul_select(a: u128, b: u128, imm: u8) -> u128 {
    let qa = (a >> (64 * (imm & 1) as u32)) as u64;
    let qb = (b >> (64 * ((imm >> 4) & 1) as u32)) as u64;
    clmul64(qa, qb)
}

/// PHMINPOSUW: minimum unsigned 16-bit word of `s` (lowest index wins ties) in
/// result word 0, its index (0–7) in word 1, the rest zeroed. Mirrored in vm-core.
fn phminposuw(s: u128) -> u128 {
    let word = |i: u32| ((s >> (i * 16)) & 0xFFFF) as u16;
    let mut min = word(0);
    let mut idx = 0u16;
    for i in 1..8u32 {
        let w = word(i);
        if w < min {
            min = w;
            idx = i as u16;
        }
    }
    (min as u128) | ((idx as u128) << 16)
}

/// MPSADBW: eight sliding sums-of-absolute-differences. `a` is dst/src1, `b` is
/// src/src2; imm[1:0] selects b's 4-byte reference block (×4), imm[2] selects
/// a's starting byte offset (0/4). Mirrored bit-for-bit in vm-core.
fn mpsadbw(a: u128, b: u128, imm: u8) -> u128 {
    let abyte = |i: u32| ((a >> (i * 8)) & 0xFF) as i32;
    let bbyte = |i: u32| ((b >> (i * 8)) & 0xFF) as i32;
    let a_off = if imm & 0b100 != 0 { 4u32 } else { 0 };
    let b_off = (imm & 0b11) as u32 * 4;
    let mut out = 0u128;
    for i in 0..8u32 {
        let mut sad = 0i32;
        for k in 0..4u32 {
            sad += (abyte(a_off + i + k) - bbyte(b_off + k)).abs();
        }
        out |= ((sad as u16) as u128) << (i * 16);
    }
    out
}

/// Reverse the byte order of the low bytes of `v` for a MOVBE/BSWAP of the given
/// width (2/4/8 bytes). Mirrors the VM's BSWAP opcode.
fn bswap_width(v: u64, w: Width) -> u64 {
    match w {
        Width::W16 => ((v & 0xFF) << 8) | ((v >> 8) & 0xFF),
        Width::W32 => (v as u32).swap_bytes() as u64,
        Width::W64 => v.swap_bytes(),
        Width::W8 => v & 0xFF,
    }
}

/// BMI1 BEXTR: extract `len` bits of `src` starting at bit `start`, where
/// `start = control[7:0]` and `len = control[15:8]`, over an `nbytes`-byte
/// operand. A start past the operand size yields 0; a len >= operand size keeps
/// all remaining bits. Mirrored bit-for-bit in vm-core.
/// BMI2 PDEP: scatter the low bits of `src` into the set positions of `mask`
/// (over an `nbytes`-byte operand). Mirrored bit-for-bit in vm-core.
fn pdep_bits(src: u64, mask: u64, nbytes: u32) -> u64 {
    let wmask = if nbytes >= 8 { u64::MAX } else { (1u64 << (nbytes * 8)) - 1 };
    let mut m = mask & wmask;
    let mut r = 0u64;
    let mut k = 0u32;
    while m != 0 {
        let lsb = m & m.wrapping_neg();
        if (src >> k) & 1 != 0 {
            r |= lsb;
        }
        m &= m - 1;
        k += 1;
    }
    r
}

/// BMI2 PEXT: gather the `src` bits at the set positions of `mask` into the low
/// bits of the result (over an `nbytes`-byte operand). Mirrored in vm-core.
fn pext_bits(src: u64, mask: u64, nbytes: u32) -> u64 {
    let wmask = if nbytes >= 8 { u64::MAX } else { (1u64 << (nbytes * 8)) - 1 };
    let mut m = mask & wmask;
    let s = src & wmask;
    let mut r = 0u64;
    let mut k = 0u32;
    while m != 0 {
        let lsb = m & m.wrapping_neg();
        if s & lsb != 0 {
            r |= 1u64 << k;
        }
        m &= m - 1;
        k += 1;
    }
    r
}

fn bextr_extract(src: u64, control: u64, nbytes: u32) -> u64 {
    let opsize = nbytes * 8;
    let mask = if opsize >= 64 { u64::MAX } else { (1u64 << opsize) - 1 };
    let s = src & mask;
    let start = (control & 0xFF) as u32;
    let len = ((control >> 8) & 0xFF) as u32;
    let temp = if start >= opsize { 0 } else { s >> start };
    if len >= opsize {
        temp & mask
    } else {
        temp & ((1u64 << len) - 1)
    }
}

/// BMI2 BZHI: zero bits `[N..)` of `src`, where `N = index[7:0]`, over an
/// `nbytes`-byte operand. Returns `(result, carry)` where `carry` is set when
/// `N >= operand size` (the source is then kept unchanged). Mirrored bit-for-bit
/// in vm-core.
fn bzhi_compute(src: u64, index: u64, nbytes: u32) -> (u64, bool) {
    let opsize = nbytes * 8;
    let mask = if opsize >= 64 { u64::MAX } else { (1u64 << opsize) - 1 };
    let s = src & mask;
    let n = (index & 0xFF) as u32;
    if n >= opsize {
        (s, true)
    } else {
        (s & ((1u64 << n) - 1), false)
    }
}

/// The bare x86 CRC32 instruction: fold `nbytes` low bytes of `data` (LSB
/// first) into `crc` with the reflected Castagnoli polynomial 0x82F63B78 and no
/// pre/post complement. Mirrored bit-for-bit in vm-core. (Anchor:
/// `crc32_accumulate(0, 0x80, 1) == 0x82F63B78`, one poly XOR at the last round.)
fn crc32_accumulate(mut crc: u32, data: u64, nbytes: u32) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    for b in 0..nbytes {
        crc ^= ((data >> (b * 8)) & 0xFF) as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ POLY } else { crc >> 1 };
        }
    }
    crc
}

/// Packed integer add/sub over `16 / lane_bytes` lanes, each modulo
/// `2^(lane_bytes*8)` (wraparound, no saturation). Mirrored in vm-core.
fn packed_addsub(a: u128, b: u128, sub: bool, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let lanes = 16 / lane_bytes as u32;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let rv = if sub {
            av.wrapping_sub(bv)
        } else {
            av.wrapping_add(bv)
        } & lane_mask;
        out |= rv << shift;
    }
    out
}

/// PUNPCK/UNPCK interleave: take the low (or `high`) half of `d` and `s`'s
/// lanes and interleave them (result lane 2i ← d, 2i+1 ← s). Mirrored in
/// vm-core.
fn unpack_lanes(d: u128, s: u128, high: bool, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let lanes = 16 / lane_bytes as u32;
    let half = lanes / 2;
    let base = if high { half } else { 0 };
    let mut out = 0u128;
    for i in 0..half {
        let dv = (d >> ((base + i) * bits)) & lane_mask;
        let sv = (s >> ((base + i) * bits)) & lane_mask;
        out |= dv << ((2 * i) * bits);
        out |= sv << ((2 * i + 1) * bits);
    }
    out
}

/// PSHUFD: permute the four 32-bit lanes of `s` by the 2-bit fields of `imm`.
/// Mirrored in vm-core.
fn shuffle_pshufd(s: u128, imm: u8) -> u128 {
    let dw = |i: u32| (s >> (i * 32)) & 0xFFFF_FFFF;
    let mut out = 0u128;
    for i in 0..4u32 {
        let sel = ((imm >> (2 * i)) & 3) as u32;
        out |= dw(sel) << (i * 32);
    }
    out
}

/// SHUFPS (`double`=false) / SHUFPD (`double`=true): low half from `d`, high
/// half from `s`, selected by `imm`. Mirrored in vm-core.
fn shuffle_shufp(d: u128, s: u128, imm: u8, double: bool) -> u128 {
    if double {
        let qw = |x: u128, i: u32| (x >> (i * 64)) & (u64::MAX as u128);
        let lo = qw(d, (imm & 1) as u32);
        let hi = qw(s, ((imm >> 1) & 1) as u32);
        lo | (hi << 64)
    } else {
        let dw = |x: u128, i: u32| (x >> (i * 32)) & 0xFFFF_FFFF;
        let l0 = dw(d, (imm & 3) as u32);
        let l1 = dw(d, ((imm >> 2) & 3) as u32);
        let l2 = dw(s, ((imm >> 4) & 3) as u32);
        let l3 = dw(s, ((imm >> 6) & 3) as u32);
        l0 | (l1 << 32) | (l2 << 64) | (l3 << 96)
    }
}

/// Packed integer shift over `16 / lane_bytes` lanes by `count` (clamped: a
/// count ≥ the lane width yields 0 for logical shifts, or the replicated sign
/// for arithmetic). `kind` is Shl/Shr (logical)/Sar (arithmetic). Mirrored in
/// vm-core.
fn packed_shift(a: u128, kind: ShiftKind, count: u64, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let sign_bit = 1u128 << (bits - 1);
    let lanes = 16 / lane_bytes as u32;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let v = (a >> shift) & lane_mask;
        let r = if count >= bits as u64 {
            match kind {
                ShiftKind::Sar if v & sign_bit != 0 => lane_mask,
                _ => 0,
            }
        } else {
            let c = count as u32;
            match kind {
                ShiftKind::Shl => (v << c) & lane_mask,
                ShiftKind::Shr => v >> c,
                ShiftKind::Sar => {
                    // Sign-extend to i128, arithmetic-shift, re-mask.
                    let s = 128 - bits;
                    let sx = ((v << s) as i128) >> s;
                    ((sx >> c) as u128) & lane_mask
                }
            }
        };
        out |= r << shift;
    }
    out
}

/// Sign-mask extraction (MOVMSKPS/PD, PMOVMSKB): gather one bit per lane into
/// the low bits of a u64. Mirrored in vm-core.
fn xmm_movemask(v: u128, kind: MaskKind) -> u64 {
    let (lanes, stride, bit) = match kind {
        MaskKind::Byte => (16u32, 8u32, 7u32),
        MaskKind::Ps => (4, 32, 31),
        MaskKind::Pd => (2, 64, 63),
    };
    let mut mask = 0u64;
    for i in 0..lanes {
        if (v >> (i * stride + bit)) & 1 != 0 {
            mask |= 1u64 << i;
        }
    }
    mask
}

/// Packed integer multiply. PMULLW (16-bit low), PMULLD (32-bit low),
/// PMULHW (signed 16-bit high), PMULHUW (unsigned 16-bit high). Mirrored in
/// vm-core.
fn packed_mul(a: u128, b: u128, kind: MulKind) -> u128 {
    let (bits, high, signed) = match kind {
        MulKind::LowW => (16u32, false, false),
        MulKind::LowD => (32, false, false),
        MulKind::HighW => (16, true, true),
        MulKind::HighUw => (16, true, false),
    };
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 128 / bits;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let prod: i128 = if signed {
            let smax = (1i128 << (bits - 1)) - 1;
            let sx = |v: u128| -> i128 {
                let v = v as i128;
                if v > smax { v - (1i128 << bits) } else { v }
            };
            sx(av) * sx(bv)
        } else {
            (av as i128) * (bv as i128)
        };
        let lane = if high {
            ((prod >> bits) as u128) & lane_mask
        } else {
            (prod as u128) & lane_mask
        };
        out |= lane << shift;
    }
    out
}

/// Pack-with-saturation. Narrows the `src_bits`-wide (16 or 32) signed
/// lanes of `a` (low half of the result) then `b` (high half) into
/// half-width lanes, saturating each to the signed (`signed_out`) or
/// unsigned output range. Implements PACKSSWB/PACKSSDW/PACKUSWB. Mirrored
/// in vm-core.
fn packed_pack(a: u128, b: u128, src_bits: u8, signed_out: bool) -> u128 {
    let in_bits = src_bits as u32;
    let out_bits = in_bits / 2;
    let in_lanes = 128 / in_bits;
    let in_mask: u128 = (1u128 << in_bits) - 1;
    let out_mask: u128 = (1u128 << out_bits) - 1;
    let (omin, omax): (i128, i128) = if signed_out {
        (-(1i128 << (out_bits - 1)), (1i128 << (out_bits - 1)) - 1)
    } else {
        (0, (1i128 << out_bits) - 1)
    };
    let smax_in = (1i128 << (in_bits - 1)) - 1;
    let mut out = 0u128;
    for (reg_idx, reg) in [a, b].into_iter().enumerate() {
        for i in 0..in_lanes {
            let raw = (reg >> (i * in_bits)) & in_mask;
            // Inputs are always interpreted signed.
            let sv = {
                let v = raw as i128;
                if v > smax_in { v - (1i128 << in_bits) } else { v }
            };
            let clamped = sv.clamp(omin, omax);
            let lane_idx = reg_idx as u32 * in_lanes + i;
            out |= ((clamped as u128) & out_mask) << (lane_idx * out_bits);
        }
    }
    out
}

/// Packed integer min/max over `16/lane_bytes` lanes (1/2/4 bytes).
/// `max` selects max vs min; `signed` selects the per-lane comparison.
/// Mirrored in vm-core.
fn packed_minmax(a: u128, b: u128, max: bool, signed: bool, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / lane_bytes as u32;
    let sign_bit = 1u128 << (bits - 1);
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let pick_a = if signed {
            // Compare as signed by flipping the sign bit into an unsigned order.
            let sa = av ^ sign_bit;
            let sb = bv ^ sign_bit;
            if max { sa >= sb } else { sa <= sb }
        } else if max {
            av >= bv
        } else {
            av <= bv
        };
        let lane = if pick_a { av } else { bv };
        out |= lane << shift;
    }
    out
}

/// Packed unsigned rounding average (PAVGB/PAVGW) over `16/lane_bytes`
/// lanes (1 or 2 bytes): `(a + b + 1) >> 1` per lane, computed in u128 so
/// the carry cannot overflow. Mirrored in vm-core.
fn packed_avg(a: u128, b: u128, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / lane_bytes as u32;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let avg = (av + bv + 1) >> 1;
        out |= (avg & lane_mask) << shift;
    }
    out
}

/// PMADDWD — multiply eight signed 16-bit lanes pairwise, add adjacent
/// products into four signed 32-bit dwords. The add is performed in i64 and
/// truncated to 32 bits, matching x86's wrap (no saturation). Mirrored in
/// vm-core.
fn packed_madd_wd(a: u128, b: u128) -> u128 {
    let sx = |v: u128, lane: u32| -> i64 { ((v >> (lane * 16)) & 0xFFFF) as u16 as i16 as i64 };
    let mut out = 0u128;
    for j in 0..4u32 {
        let lo = sx(a, 2 * j) * sx(b, 2 * j);
        let hi = sx(a, 2 * j + 1) * sx(b, 2 * j + 1);
        let sum = lo.wrapping_add(hi);
        out |= ((sum as u32) as u128) << (j * 32);
    }
    out
}

/// PMULUDQ — multiply the low unsigned 32 bits of each 64-bit lane (dwords
/// 0 and 2) into two 64-bit products. Each factor is < 2^32 so each product
/// fits in 64 bits. Mirrored in vm-core.
fn packed_muludq(a: u128, b: u128) -> u128 {
    let a0 = a & 0xFFFF_FFFF;
    let b0 = b & 0xFFFF_FFFF;
    let a1 = (a >> 64) & 0xFFFF_FFFF;
    let b1 = (b >> 64) & 0xFFFF_FFFF;
    let r0 = a0 * b0;
    let r1 = a1 * b1;
    (r0 & u64::MAX as u128) | ((r1 & u64::MAX as u128) << 64)
}

/// PMULDQ — multiply the low *signed* 32 bits of each 64-bit lane (dwords 0 and
/// 2) into two signed 64-bit products. Mirrors vm-core.
fn packed_muldq(a: u128, b: u128) -> u128 {
    let a0 = (a as u32) as i32 as i64;
    let b0 = (b as u32) as i32 as i64;
    let a1 = ((a >> 64) as u32) as i32 as i64;
    let b1 = ((b >> 64) as u32) as i32 as i64;
    let r0 = a0.wrapping_mul(b0) as u64;
    let r1 = a1.wrapping_mul(b1) as u64;
    (r0 as u128) | ((r1 as u128) << 64)
}

// --- AES-NI round primitives (FIPS-197). The S-box is generated from its
// GF(2^8) definition (multiplicative inverse + affine map); the generator and
// round functions are verified against the canonical AES-128 KAT (plaintext
// 00112233…ff under key 000102…0f → 69c4e0d8…). Mirrored bit-for-bit in vm-core.
const fn aes_gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    p
}
const fn aes_gf_inv(x: u8) -> u8 {
    if x == 0 {
        return 0;
    }
    let mut r = 1u8;
    let mut base = x;
    let mut e = 254u32;
    while e > 0 {
        if e & 1 != 0 {
            r = aes_gf_mul(r, base);
        }
        base = aes_gf_mul(base, base);
        e >>= 1;
    }
    r
}
const fn aes_sbox_of(x: u8) -> u8 {
    let b = aes_gf_inv(x);
    b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
}
const fn build_aes_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        s[i] = aes_sbox_of(i as u8);
        i += 1;
    }
    s
}
static AES_SBOX: [u8; 256] = build_aes_sbox();

/// One AES encryption round on a 128-bit state: ShiftRows, SubBytes, optionally
/// MixColumns (`last` omits it, for AESENCLAST), then XOR the round key.
/// Byte `i` = `(v >> 8i) & 0xFF`; the AES matrix is column-major. Mirrors vm-core.
fn aes_enc_round(state: u128, rk: u128, last: bool) -> u128 {
    let mut b = [0u8; 16];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = (state >> (8 * i)) as u8;
    }
    let mut sr = [0u8; 16];
    for row in 0..4usize {
        for col in 0..4usize {
            sr[row + 4 * col] = b[row + 4 * ((col + row) % 4)];
        }
    }
    for x in sr.iter_mut() {
        *x = AES_SBOX[*x as usize];
    }
    let mixed = if last {
        sr
    } else {
        let mut o = [0u8; 16];
        for c in 0..4usize {
            let s0 = sr[4 * c];
            let s1 = sr[4 * c + 1];
            let s2 = sr[4 * c + 2];
            let s3 = sr[4 * c + 3];
            o[4 * c] = aes_gf_mul(s0, 2) ^ aes_gf_mul(s1, 3) ^ s2 ^ s3;
            o[4 * c + 1] = s0 ^ aes_gf_mul(s1, 2) ^ aes_gf_mul(s2, 3) ^ s3;
            o[4 * c + 2] = s0 ^ s1 ^ aes_gf_mul(s2, 2) ^ aes_gf_mul(s3, 3);
            o[4 * c + 3] = aes_gf_mul(s0, 3) ^ s1 ^ s2 ^ aes_gf_mul(s3, 2);
        }
        o
    };
    let mut out = 0u128;
    for (i, &byte) in mixed.iter().enumerate() {
        out |= (byte as u128) << (8 * i);
    }
    out ^ rk
}

const fn build_aes_inv_sbox() -> [u8; 256] {
    let fwd = build_aes_sbox();
    let mut inv = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        inv[fwd[x] as usize] = x as u8;
        x += 1;
    }
    inv
}
static AES_INV_SBOX: [u8; 256] = build_aes_inv_sbox();

fn aes_bytes(v: u128) -> [u8; 16] {
    let mut b = [0u8; 16];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = (v >> (8 * i)) as u8;
    }
    b
}
fn aes_pack(b: &[u8; 16]) -> u128 {
    let mut out = 0u128;
    for (i, &byte) in b.iter().enumerate() {
        out |= (byte as u128) << (8 * i);
    }
    out
}
fn aes_inv_mix_columns(sr: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for c in 0..4usize {
        let s0 = sr[4 * c];
        let s1 = sr[4 * c + 1];
        let s2 = sr[4 * c + 2];
        let s3 = sr[4 * c + 3];
        o[4 * c] = aes_gf_mul(s0, 14) ^ aes_gf_mul(s1, 11) ^ aes_gf_mul(s2, 13) ^ aes_gf_mul(s3, 9);
        o[4 * c + 1] = aes_gf_mul(s0, 9) ^ aes_gf_mul(s1, 14) ^ aes_gf_mul(s2, 11) ^ aes_gf_mul(s3, 13);
        o[4 * c + 2] = aes_gf_mul(s0, 13) ^ aes_gf_mul(s1, 9) ^ aes_gf_mul(s2, 14) ^ aes_gf_mul(s3, 11);
        o[4 * c + 3] = aes_gf_mul(s0, 11) ^ aes_gf_mul(s1, 13) ^ aes_gf_mul(s2, 9) ^ aes_gf_mul(s3, 14);
    }
    o
}

/// One AES decryption round: InvShiftRows, InvSubBytes, optionally InvMixColumns
/// (`last` omits it), then XOR the round key. Mirrors vm-core.
fn aes_dec_round(state: u128, rk: u128, last: bool) -> u128 {
    let b = aes_bytes(state);
    let mut sr = [0u8; 16];
    for row in 0..4usize {
        for col in 0..4usize {
            sr[row + 4 * col] = b[row + 4 * ((col + 4 - row) % 4)];
        }
    }
    for x in sr.iter_mut() {
        *x = AES_INV_SBOX[*x as usize];
    }
    let mixed = if last { sr } else { aes_inv_mix_columns(&sr) };
    aes_pack(&mixed) ^ rk
}

/// AESIMC: InvMixColumns of a 128-bit value (no round-key XOR). Mirrors vm-core.
fn aes_imc(v: u128) -> u128 {
    aes_pack(&aes_inv_mix_columns(&aes_bytes(v)))
}

fn aes_sub_word(w: u32) -> u32 {
    let b = w.to_le_bytes();
    u32::from_le_bytes([
        AES_SBOX[b[0] as usize],
        AES_SBOX[b[1] as usize],
        AES_SBOX[b[2] as usize],
        AES_SBOX[b[3] as usize],
    ])
}

/// AESKEYGENASSIST: `[SubWord(X1), RotWord(SubWord(X1))^rcon, SubWord(X3),
/// RotWord(SubWord(X3))^rcon]` over `src`'s dwords, with RotWord(w) =
/// `w.rotate_right(8)`. Mirrors vm-core.
fn aes_keygenassist(src: u128, rcon: u8) -> u128 {
    let x1 = (src >> 32) as u32;
    let x3 = (src >> 96) as u32;
    let d0 = aes_sub_word(x1);
    let d1 = aes_sub_word(x1).rotate_right(8) ^ (rcon as u32);
    let d2 = aes_sub_word(x3);
    let d3 = aes_sub_word(x3).rotate_right(8) ^ (rcon as u32);
    (d0 as u128) | ((d1 as u128) << 32) | ((d2 as u128) << 64) | ((d3 as u128) << 96)
}

/// INSERTPS: place `sel` into `dst` dword `imm[5:4]`, then zero each dword
/// flagged by `imm[3:0]`. (Register-form source select `imm[7:6]` is applied by
/// the caller.) Mirrors vm-core.
fn insertps_place(dst: u128, sel: u32, imm: u8) -> u128 {
    let count_d = ((imm >> 4) & 3) as u32;
    let mut res =
        (dst & !(0xFFFF_FFFFu128 << (32 * count_d))) | ((sel as u128) << (32 * count_d));
    for i in 0..4u32 {
        if (imm >> i) & 1 != 0 {
            res &= !(0xFFFF_FFFFu128 << (32 * i));
        }
    }
    res
}

/// SSE4.2 implicit-length string compare core, verified bit-for-bit against the
/// real PCMPISTRI/PCMPISTRM hardware. Returns `(IntRes2, len1, len2)`. Mirrors
/// vm-core.
/// Aggregation shared by PCMPISTR* (implicit length) and PCMPESTR* (explicit
/// length from EAX/EDX). Given the two operands and the valid element counts
/// `len1`/`len2`, returns IntRes2 (post-polarity). Mirrored in vm-core.
fn pcmpstr_aggregate(op1: u128, op2: u128, len1: usize, len2: usize, imm: u8) -> u16 {
    let word = imm & 1 != 0;
    let n: usize = if word { 8 } else { 16 };
    let agg = (imm >> 2) & 3;
    let signed = imm & 2 != 0;
    let elem = |v: u128, i: usize| -> i32 {
        if word {
            let w = ((v >> (16 * i)) & 0xFFFF) as u16;
            if signed { (w as i16) as i32 } else { w as i32 }
        } else {
            let by = ((v >> (8 * i)) & 0xFF) as u8;
            if signed { (by as i8) as i32 } else { by as i32 }
        }
    };
    let cmp = |j: usize, i: usize| -> bool {
        if agg == 1 {
            if j.is_multiple_of(2) { elem(op1, j) <= elem(op2, i) } else { elem(op2, i) <= elem(op1, j) }
        } else {
            elem(op1, j) == elem(op2, i)
        }
    };
    let mut ir1: u16 = 0;
    for i in 0..n {
        let bit = match agg {
            0 => (0..len1).any(|j| i < len2 && cmp(j, i)),
            1 => {
                let mut r = false;
                let mut k = 0;
                while k + 1 < len1 {
                    if i < len2 && cmp(k, i) && cmp(k + 1, i) {
                        r = true;
                    }
                    k += 2;
                }
                r
            }
            2 => {
                let (v1, v2) = (i < len1, i < len2);
                if v1 && v2 { elem(op1, i) == elem(op2, i) } else { !v1 && !v2 }
            }
            _ => {
                let mut r = true;
                for j in 0..n {
                    if i + j >= n {
                        break;
                    }
                    let (v1, v2) = (j < len1, (i + j) < len2);
                    let b = if v1 && v2 { elem(op1, j) == elem(op2, i + j) } else { !v1 };
                    if !b {
                        r = false;
                        break;
                    }
                }
                r
            }
        };
        if bit {
            ir1 |= 1 << i;
        }
    }
    let full: u16 = if word { 0xFF } else { 0xFFFF };
    let validmask: u16 = if len2 >= n { full } else { (1u16 << len2) - 1 };
    match (imm >> 4) & 3 {
        1 => (!ir1) & full,
        3 => (ir1 ^ validmask) & full,
        _ => ir1 & full,
    }
}

/// Implicit length (PCMPISTR*): length = index of the first null element.
fn pcmpistr_core(op1: u128, op2: u128, imm: u8) -> (u16, u32, u32) {
    let word = imm & 1 != 0;
    let n: usize = if word { 8 } else { 16 };
    let is_null = |v: u128, i: usize| -> bool {
        if word { ((v >> (16 * i)) & 0xFFFF) == 0 } else { ((v >> (8 * i)) & 0xFF) == 0 }
    };
    let len1 = (0..n).find(|&i| is_null(op1, i)).unwrap_or(n);
    let len2 = (0..n).find(|&i| is_null(op2, i)).unwrap_or(n);
    let ir2 = pcmpstr_aggregate(op1, op2, len1, len2, imm);
    (ir2, len1 as u32, len2 as u32)
}

/// Explicit length (PCMPESTR*): lengths come from EAX/EDX, interpreted as the
/// absolute value of the signed 32-bit register, saturated to N. Mirrored in
/// vm-core.
fn pcmpestr_len(reg: u64, imm: u8) -> usize {
    let n: usize = if imm & 1 != 0 { 8 } else { 16 };
    let a = ((reg as u32) as i32 as i64).unsigned_abs() as usize;
    a.min(n)
}

fn pcmpestr_core(op1: u128, op2: u128, eax: u64, edx: u64, imm: u8) -> (u16, u32, u32) {
    let len1 = pcmpestr_len(eax, imm);
    let len2 = pcmpestr_len(edx, imm);
    let ir2 = pcmpstr_aggregate(op1, op2, len1, len2, imm);
    (ir2, len1 as u32, len2 as u32)
}

/// ECX index from IntRes2: LSB (imm[6]=0) or MSB (imm[6]=1) set-bit position,
/// or N when IntRes2 is zero. Shared by PCMPISTRI / PCMPESTRI.
fn pcmpstr_index_of(ir2: u16, imm: u8) -> u32 {
    let n: u32 = if imm & 1 != 0 { 8 } else { 16 };
    if ir2 == 0 {
        n
    } else if imm & 0x40 != 0 {
        (n - 1) - (ir2.leading_zeros() - (16 - n))
    } else {
        ir2.trailing_zeros()
    }
}

/// (CF, ZF, SF, OF) from IntRes2 and lengths. Shared by the I/E variants.
fn pcmpstr_flags_of(ir2: u16, len1: u32, len2: u32, imm: u8) -> (bool, bool, bool, bool) {
    let n: u32 = if imm & 1 != 0 { 8 } else { 16 };
    (ir2 != 0, len2 < n, len1 < n, ir2 & 1 != 0)
}

/// Mask (→ XMM0) from IntRes2: imm[6]=0 → bit mask zero-extended; imm[6]=1 →
/// each set bit expanded to an all-ones element. Shared by PCMPISTRM/PCMPESTRM.
fn pcmpstr_mask_of(ir2: u16, imm: u8) -> u128 {
    let word = imm & 1 != 0;
    let n = if word { 8 } else { 16 };
    if imm & 0x40 != 0 {
        let mut m = 0u128;
        let lanebits: u128 = if word { 0xFFFF } else { 0xFF };
        let shift = if word { 16 } else { 8 };
        for i in 0..n {
            if (ir2 >> i) & 1 != 0 {
                m |= lanebits << (shift * i);
            }
        }
        m
    } else {
        ir2 as u128
    }
}

/// PSADBW — sum of absolute differences of unsigned bytes. Each 64-bit half
/// contributes `sum(|a[i]-b[i]|)` over its eight bytes, placed in the low
/// word of that qword (max 8·255 = 2040, well within 16 bits); the rest of
/// each qword is zero. Mirrored in vm-core.
fn packed_sadbw(a: u128, b: u128) -> u128 {
    let mut out = 0u128;
    for half in 0..2u32 {
        let base = half * 64;
        let mut sad = 0u128;
        for i in 0..8u32 {
            let shift = base + i * 8;
            let av = (a >> shift) & 0xFF;
            let bv = (b >> shift) & 0xFF;
            sad += av.abs_diff(bv);
        }
        out |= sad << base;
    }
    out
}

/// PSHUFB — for each of 16 output bytes, the control byte in `ctrl` either
/// zeroes the output (high bit set) or selects a byte of `data` by its low
/// 4 bits. Mirrored in vm-core.
fn shuffle_pshufb(data: u128, ctrl: u128) -> u128 {
    let mut out = 0u128;
    for i in 0..16u32 {
        let cb = (ctrl >> (i * 8)) & 0xFF;
        if cb & 0x80 == 0 {
            let idx = (cb & 0x0F) as u32;
            let byte = (data >> (idx * 8)) & 0xFF;
            out |= byte << (i * 8);
        }
    }
    out
}

/// PHADD*/PHSUB* — horizontal add/subtract of adjacent lane pairs over
/// `lane_bytes` (2 or 4) lanes. The low half of the result is `d`'s pairs,
/// the high half is `s`'s. Wrapping within the lane width. Mirrored in
/// vm-core.
fn packed_haddsub(d: u128, s: u128, sub: bool, sat: bool, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes_per = 16 / lane_bytes as u32; // lanes in one 128-bit reg
    let sign_bit = 1u128 << (bits - 1);
    let sx = |v: u128| -> i64 {
        if v & sign_bit != 0 { (v | !lane_mask) as i64 } else { v as i64 }
    };
    let mut out = 0u128;
    let mut out_idx = 0u32;
    for reg in [d, s] {
        for pair in 0..(lanes_per / 2) {
            let lo = (reg >> (2 * pair * bits)) & lane_mask;
            let hi = (reg >> ((2 * pair + 1) * bits)) & lane_mask;
            let v = if sat {
                // Signed-word saturating add/sub (PHADDSW/PHSUBSW).
                let r = if sub { sx(lo) - sx(hi) } else { sx(lo) + sx(hi) };
                (r.clamp(i16::MIN as i64, i16::MAX as i64) as u128) & lane_mask
            } else if sub {
                lo.wrapping_sub(hi) & lane_mask
            } else {
                lo.wrapping_add(hi) & lane_mask
            };
            out |= v << (out_idx * bits);
            out_idx += 1;
        }
    }
    out
}

/// DPPS/DPPD — dot product. `imm` high nibble selects which lane products
/// enter the sum; low nibble selects which result lanes receive the sum
/// (others zero). Sums in the hardware's `(p0+p1)+(p2+p3)` tree order (DPPS)
/// or `p0+p1` (DPPD) so the FP rounding matches. Mirrored in vm-core.
fn fp_dot_product(a: u128, b: u128, imm: u8, double: bool) -> u128 {
    if double {
        let lane = |v: u128, i: u32| f64::from_bits(((v >> (i * 64)) & u64::MAX as u128) as u64);
        let p = |i: u32| -> f64 {
            if imm & (1 << (4 + i)) != 0 { lane(a, i) * lane(b, i) } else { 0.0 }
        };
        let s = p(0) + p(1);
        let mut out = 0u128;
        for i in 0..2u32 {
            let r = if imm & (1 << i) != 0 { s } else { 0.0 };
            out |= (r.to_bits() as u128) << (i * 64);
        }
        out
    } else {
        let lane = |v: u128, i: u32| f32::from_bits(((v >> (i * 32)) & 0xFFFF_FFFF) as u32);
        let p = |i: u32| -> f32 {
            if imm & (1 << (4 + i)) != 0 { lane(a, i) * lane(b, i) } else { 0.0 }
        };
        let s = (p(0) + p(1)) + (p(2) + p(3));
        let mut out = 0u128;
        for i in 0..4u32 {
            let r = if imm & (1 << i) != 0 { s } else { 0.0 };
            out |= (r.to_bits() as u128) << (i * 32);
        }
        out
    }
}

/// Round one FP value (held as raw bits) to an integer value by `mode`
/// (0 nearest-even, 1 floor, 2 ceil, 3 truncate). `double` selects f64 vs
/// f32. NaN/inf/±0 pass through unchanged. Mirrored in vm-core.
fn fp_round_one(bits: u64, double: bool, mode: u8) -> u64 {
    if double {
        let x = f64::from_bits(bits);
        let r = match mode {
            0 => x.round_ties_even(),
            1 => x.floor(),
            2 => x.ceil(),
            _ => x.trunc(),
        };
        r.to_bits()
    } else {
        let x = f32::from_bits(bits as u32);
        let r = match mode {
            0 => x.round_ties_even(),
            1 => x.floor(),
            2 => x.ceil(),
            _ => x.trunc(),
        };
        r.to_bits() as u64
    }
}

/// ROUNDPS/ROUNDPD — round every FP lane of `v` by `mode`. Mirrored in vm-core.
fn fp_round_packed(v: u128, double: bool, mode: u8) -> u128 {
    let nbytes = if double { 8 } else { 4 };
    let bits = nbytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / nbytes as u32;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let r = fp_round_one(((v >> shift) & lane_mask) as u64, double, mode);
        out |= ((r as u128) & lane_mask) << shift;
    }
    out
}

/// PBLENDVB/BLENDVPS/BLENDVPD — per `lane_bytes` (1/4/8) lane, the high bit
/// of the `mask` lane selects `s` (1) or `d` (0). Mirrored in vm-core.
fn blend_var(d: u128, s: u128, mask: u128, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let lanes = 16 / lane_bytes as u32;
    let msb = 1u128 << (bits - 1);
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let take_src = (mask >> shift) & msb != 0;
        let lane = if take_src { (s >> shift) & lane_mask } else { (d >> shift) & lane_mask };
        out |= lane << shift;
    }
    out
}

/// PBLENDW/BLENDPS/BLENDPD — per `lane_bytes` (2/4/8) lane, bit `i` of
/// `imm` selects `s` (1) or `d` (0). Mirrored in vm-core.
fn blend_imm(d: u128, s: u128, imm: u8, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let lanes = 16 / lane_bytes as u32;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let take_src = (imm >> i) & 1 != 0;
        let lane = if take_src { (s >> shift) & lane_mask } else { (d >> shift) & lane_mask };
        out |= lane << shift;
    }
    out
}

/// PMULHRSW — packed Q15 rounded multiply-high: per signed word,
/// `((a*b >> 14) + 1) >> 1`, truncated to 16 bits. Mirrored in vm-core.
fn packed_mulhrsw(d: u128, s: u128) -> u128 {
    let sw = |v: u128, i: u32| -> i32 { ((v >> (i * 16)) & 0xFFFF) as u16 as i16 as i32 };
    let mut out = 0u128;
    for w in 0..8u32 {
        let p = sw(d, w) * sw(s, w);
        let r = ((p >> 14) + 1) >> 1;
        out |= ((r as u16) as u128) << (w * 16);
    }
    out
}

/// PMADDUBSW — for each of 8 word lanes, multiply the unsigned byte of `d`
/// by the signed byte of `s` for the two adjacent byte positions, add the
/// two products, and saturate to a signed 16-bit word. Mirrored in vm-core.
fn packed_madd_ubsw(d: u128, s: u128) -> u128 {
    let ub = |v: u128, i: u32| -> i32 { ((v >> (i * 8)) & 0xFF) as i32 }; // unsigned byte
    let sb = |v: u128, i: u32| -> i32 { ((v >> (i * 8)) & 0xFF) as u8 as i8 as i32 }; // signed byte
    let mut out = 0u128;
    for w in 0..8u32 {
        let lo = ub(d, 2 * w) * sb(s, 2 * w);
        let hi = ub(d, 2 * w + 1) * sb(s, 2 * w + 1);
        let sum = (lo + hi).clamp(i16::MIN as i32, i16::MAX as i32);
        out |= ((sum as u16) as u128) << (w * 16);
    }
    out
}

/// PSIGNB/PSIGNW/PSIGND — for each `lane_bytes` (1/2/4) lane, negate the `d`
/// lane when the `s` lane is negative, zero it when `s` is zero, else keep
/// it. Negation wraps within the lane (INT_MIN stays INT_MIN). Mirrored in
/// vm-core.
fn packed_sign(d: u128, s: u128, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / lane_bytes as u32;
    let sign_bit = 1u128 << (bits - 1);
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let dv = (d >> shift) & lane_mask;
        let sv = (s >> shift) & lane_mask;
        let lane = if sv == 0 {
            0
        } else if sv & sign_bit != 0 {
            0u128.wrapping_sub(dv) & lane_mask
        } else {
            dv
        };
        out |= lane << shift;
    }
    out
}

/// PABSB/PABSW/PABSD — packed absolute value over `16/lane_bytes` lanes
/// (1/2/4). Negative lanes are two's-complement negated within the lane,
/// so `abs(INT_MIN)` wraps back to INT_MIN. Mirrored in vm-core.
fn packed_abs(v: u128, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / lane_bytes as u32;
    let sign_bit = 1u128 << (bits - 1);
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let x = (v >> shift) & lane_mask;
        let abs = if x & sign_bit != 0 { 0u128.wrapping_sub(x) & lane_mask } else { x };
        out |= abs << shift;
    }
    out
}

/// PALIGNR — the concatenation `dst:src` (dst high, src low) forms a 32-byte
/// value; output byte `j` is byte `j + shift` of it, or 0 once the index
/// reaches 32. Mirrored in vm-core.
fn palignr(dst: u128, src: u128, shift: u8) -> u128 {
    let mut out = 0u128;
    for j in 0..16u32 {
        let k = j + shift as u32;
        let byte = if k < 16 {
            (src >> (k * 8)) & 0xFF
        } else if k < 32 {
            (dst >> ((k - 16) * 8)) & 0xFF
        } else {
            0
        };
        out |= byte << (j * 8);
    }
    out
}

/// PMOVSX*/PMOVZX* — widen the low `16/dst_bytes` elements of `v` (each
/// `src_bytes` wide) to `dst_bytes`, sign- or zero-extending. Mirrored in
/// vm-core.
fn packed_widen(v: u128, src_bytes: u8, dst_bytes: u8, signed: bool) -> u128 {
    let sbits = src_bytes as u32 * 8;
    let dbits = dst_bytes as u32 * 8;
    let smask: u128 = (1u128 << sbits) - 1;
    let dmask: u128 = if dbits == 128 { u128::MAX } else { (1u128 << dbits) - 1 };
    let sign_bit = 1u128 << (sbits - 1);
    let elems = 16 / dst_bytes as u32;
    let mut out = 0u128;
    for i in 0..elems {
        let e = (v >> (i * sbits)) & smask;
        let ext = if signed && e & sign_bit != 0 {
            // Sign-extend: fill the high bits above the source width.
            (e | !smask) & dmask
        } else {
            e
        };
        out |= (ext & dmask) << (i * dbits);
    }
    out
}

/// Saturating packed integer add/sub over `16/lane_bytes` lanes (1 or 2
/// bytes). `signed` selects signed vs unsigned saturation. Mirrored in
/// vm-core.
fn packed_sat(a: u128, b: u128, sub: bool, signed: bool, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / lane_bytes as u32;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = ((a >> shift) & lane_mask) as i64;
        let bv = ((b >> shift) & lane_mask) as i64;
        let lane: i64 = if signed {
            let smin = -(1i64 << (bits - 1));
            let smax = (1i64 << (bits - 1)) - 1;
            let sa = if av > smax { av - (1i64 << bits) } else { av };
            let sb = if bv > smax { bv - (1i64 << bits) } else { bv };
            let r = if sub { sa - sb } else { sa + sb };
            r.clamp(smin, smax)
        } else {
            let umax = lane_mask as i64;
            let r = if sub { av - bv } else { av + bv };
            r.clamp(0, umax)
        };
        out |= ((lane as u128) & lane_mask) << shift;
    }
    out
}

/// Packed integer compare over `16 / lane_bytes` lanes. `gt`=false → equality
/// (PCMPEQ), `gt`=true → signed greater-than (PCMPGT). Each lane becomes
/// all-ones when the predicate holds, else all-zeros. Mirrored in vm-core.
fn packed_cmp(a: u128, b: u128, gt: bool, lane_bytes: u8) -> u128 {
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 };
    let lanes = 16 / lane_bytes as u32;
    let sxt = |v: u128| -> i128 {
        let s = 128 - bits;
        ((v << s) as i128) >> s
    };
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = (a >> shift) & lane_mask;
        let bv = (b >> shift) & lane_mask;
        let cond = if gt { sxt(av) > sxt(bv) } else { av == bv };
        if cond {
            out |= lane_mask << shift;
        }
    }
    out
}

/// Scalar FP min/max (MINSS/SD, MAXSS/SD) on raw bits. Intel semantics:
/// `(a OP b) ? a : b` with OP `<` (min) or `>` (max). Returns the chosen
/// operand's *exact bits* (so signed zeros and NaN payloads are whatever the
/// kept operand held). Because the comparison is false whenever a NaN is
/// involved or the values are equal, those cases return `b` (the src), which
/// is exactly what the hardware does.
fn fp_minmax(a: u64, b: u64, is_max: bool, double: bool) -> u64 {
    let take_a = if double {
        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
        if is_max { x > y } else { x < y }
    } else {
        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
        if is_max { x > y } else { x < y }
    };
    if take_a { a } else { b }
}

/// Packed FP square root (SQRTPS/SQRTPD): sqrt each lane of `src`. Mirrored in
/// vm-core.
fn fp_packed_sqrt(src: u128, double: bool) -> u128 {
    let (lanes, bits) = if double { (2u32, 64u32) } else { (4u32, 32u32) };
    let lane_mask: u128 = (1u128 << bits) - 1;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let s = ((src >> shift) & lane_mask) as u64;
        let r = if double {
            f64::from_bits(s).sqrt().to_bits()
        } else {
            f32::from_bits(s as u32).sqrt().to_bits() as u64
        };
        out |= ((r as u128) & lane_mask) << shift;
    }
    out
}

/// Packed FP min/max (MINPS/MAXPS/MINPD/MAXPD): per lane, the same
/// `(dst OP src) ? dst : src` rule as [`fp_minmax`]. Mirrored in vm-core.
fn fp_packed_minmax(a: u128, b: u128, is_max: bool, double: bool) -> u128 {
    let (lanes, bits) = if double { (2u32, 64u32) } else { (4u32, 32u32) };
    let lane_mask: u128 = (1u128 << bits) - 1;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = ((a >> shift) & lane_mask) as u64;
        let bv = ((b >> shift) & lane_mask) as u64;
        out |= ((fp_minmax(av, bv, is_max, double) as u128) & lane_mask) << shift;
    }
    out
}

/// One lane of a CMPPS/CMPPD-style predicate compare. `imm[2:0]` selects
/// EQ/LT/LE/UNORD/NEQ/NLT/NLE/ORD; the unordered (NaN) results follow x86
/// exactly (Rust's `<`, `<=`, `==` are false for NaN; `!=` is true). Mirrored
/// in vm-core.
#[allow(clippy::neg_cmp_op_on_partial_ord)] // NLT/NLE are deliberately !(x<y)/!(x<=y): true for NaN, matching x86.
fn fp_cmp_lane(a: u64, b: u64, imm: u8, double: bool) -> bool {
    if double {
        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
        match imm & 7 {
            0 => x == y,
            1 => x < y,
            2 => x <= y,
            3 => x.is_nan() || y.is_nan(),
            4 => x != y,
            5 => !(x < y),
            6 => !(x <= y),
            _ => !(x.is_nan() || y.is_nan()),
        }
    } else {
        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
        match imm & 7 {
            0 => x == y,
            1 => x < y,
            2 => x <= y,
            3 => x.is_nan() || y.is_nan(),
            4 => x != y,
            5 => !(x < y),
            6 => !(x <= y),
            _ => !(x.is_nan() || y.is_nan()),
        }
    }
}

/// CMPPS/CMPPD/CMPSS/CMPSD: each compared lane → all-ones/all-zero per the
/// predicate. `scalar` compares only the low lane and preserves `dst`'s upper
/// bits. Mirrored in vm-core.
fn fp_cmp_mask(dst: u128, src: u128, imm: u8, double: bool, scalar: bool) -> u128 {
    let bits = if double { 64u32 } else { 32 };
    let lane_mask: u128 = if double { u64::MAX as u128 } else { 0xFFFF_FFFF };
    if scalar {
        let t = fp_cmp_lane((dst & lane_mask) as u64, (src & lane_mask) as u64, imm, double);
        let low = if t { lane_mask } else { 0 };
        return (dst & !lane_mask) | low;
    }
    let lanes = 128 / bits;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let x = ((dst >> shift) & lane_mask) as u64;
        let y = ((src >> shift) & lane_mask) as u64;
        if fp_cmp_lane(x, y, imm, double) {
            out |= lane_mask << shift;
        }
    }
    out
}

/// Scalar FP compare (UCOMIS/COMIS) → `(ZF, PF, CF)`. Unordered (either
/// operand NaN) sets all three; `a < b` sets CF; `a == b` sets ZF; `a > b`
/// sets none. Matches x86 exactly (IEEE comparisons, `+0.0 == -0.0`).
fn fp_compare(a: u64, b: u64, double: bool) -> (bool, bool, bool) {
    let (unordered, lt, eq) = if double {
        let x = f64::from_bits(a);
        let y = f64::from_bits(b);
        (x.is_nan() || y.is_nan(), x < y, x == y)
    } else {
        let x = f32::from_bits(a as u32);
        let y = f32::from_bits(b as u32);
        (x.is_nan() || y.is_nan(), x < y, x == y)
    };
    if unordered {
        (true, true, true)
    } else if lt {
        (false, false, true)
    } else if eq {
        (true, false, false)
    } else {
        (false, false, false)
    }
}
