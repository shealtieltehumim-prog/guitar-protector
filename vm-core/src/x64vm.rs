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
/// `ip = off32` — unconditional jump to a bytecode offset.
pub const JMP: u8 = 0x08;
/// `ip = reg[r]` — computed (indirect) jump. Conditional branches are built
/// from this plus arithmetic; there is deliberately **no** conditional-jump
/// opcode (AGENT_MANDATE 2C.2).
pub const JMP_REG: u8 = 0x09;

// Flag-producing opcodes. Each writes 0 or 1 into `dst`. Together they let the
// compiler reproduce exact RFLAGS without any flag register in the VM: flags
// are ordinary register values, which is also what makes a computed
// conditional branch possible.
/// `dst = (reg[v] & mask(width)) == 0`.
pub const FZERO: u8 = 0x0A;
/// `dst = top bit of (reg[v] & mask(width))`.
pub const FSIGN: u8 = 0x0B;
/// `dst = even parity of the low 8 bits of reg[v]`.
pub const FPARITY: u8 = 0x0C;
/// `dst = carry out of reg[a] + reg[b] at width`.
pub const FCARRY_ADD: u8 = 0x0D;
/// `dst = borrow of reg[a] - reg[b] at width`.
pub const FCARRY_SUB: u8 = 0x0E;
/// `dst = signed overflow of reg[a] + reg[b] = reg[res] at width`.
pub const FOVF_ADD: u8 = 0x0F;
/// `dst = signed overflow of reg[a] - reg[b] = reg[res] at width`.
pub const FOVF_SUB: u8 = 0x10;
/// `dst = nibble carry of reg[a] + reg[b]`.
pub const FAUX_ADD: u8 = 0x11;
/// `dst = nibble borrow of reg[a] - reg[b]`.
pub const FAUX_SUB: u8 = 0x12;
/// `dst = carry out of reg[a] + reg[b] + reg[cin] at width` (ADC).
pub const FCARRY_ADDC: u8 = 0x13;
/// `dst = borrow of reg[a] - reg[b] - reg[cin] at width` (SBB).
pub const FCARRY_SUBC: u8 = 0x14;
/// `dst = nibble carry of reg[a] + reg[b] + reg[cin]` (ADC).
pub const FAUX_ADDC: u8 = 0x15;
/// `dst = nibble borrow of reg[a] - reg[b] - reg[cin]` (SBB).
pub const FAUX_SUBC: u8 = 0x16;
/// `dst = (reg[src] << (reg[cnt] & cmask(width))) & mask(width)` — logical left.
pub const SHL: u8 = 0x17;
/// `dst = (reg[src] & mask(width)) >> (reg[cnt] & cmask(width))` — logical right.
pub const SHR: u8 = 0x18;
/// `dst = sign(reg[src], width) >> (reg[cnt] & cmask(width))` — arithmetic right.
pub const SAR: u8 = 0x19;
/// `dst = (reg[a] * reg[b]) & mask(width)` — low half of the product (the
/// result is sign-agnostic, so one opcode serves both MUL and IMUL low parts).
pub const MUL_LO: u8 = 0x1A;
/// `dst = 1` iff the signed product `reg[a] * reg[b]` does not fit in a
/// `width`-bit result (the CF/OF condition for 2-/3-operand IMUL).
pub const IMUL_OVF: u8 = 0x1B;
/// `dst = high `width` bits of the UNSIGNED product `reg[a] * reg[b]` (the RDX
/// half of a 1-operand MUL).
pub const MUL_HI: u8 = 0x1C;
/// `dst = high `width` bits of the SIGNED product `reg[a] * reg[b]` (the RDX
/// half of a 1-operand IMUL).
pub const IMUL_HI: u8 = 0x1D;
/// `dst = UNSIGNED quotient of (reg[hi]:reg[lo]) / reg[divisor]` at `width`
/// (the RAX half of a 1-operand DIV). Errors — aborting the whole run, like
/// the real CPU's `#DE` — on divisor 0 or a quotient that does not fit back
/// in `width` bits.
pub const DIV_Q: u8 = 0x1E;
/// `dst = UNSIGNED remainder of (reg[hi]:reg[lo]) / reg[divisor]` at `width`
/// (the RDX half of a 1-operand DIV). Same error condition as [`DIV_Q`].
pub const DIV_R: u8 = 0x1F;
/// `dst = SIGNED quotient of (reg[hi]:reg[lo]) / reg[divisor]` at `width`
/// (the RAX half of a 1-operand IDIV). Errors on divisor 0 or a quotient
/// that does not fit back in `width` bits (`#DE`, as [`DIV_Q`]).
pub const IDIV_Q: u8 = 0x20;
/// `dst = SIGNED remainder of (reg[hi]:reg[lo]) / reg[divisor]` at `width`
/// (the RDX half of a 1-operand IDIV). Same error condition as [`IDIV_Q`].
pub const IDIV_R: u8 = 0x21;
/// `CALL_NATIVE reg` — halt execution with `VmError::CallNative(reg[r])`.
/// The outer stub reads the address and performs the native call.
pub const CALL_NATIVE: u8 = 0x22;
/// `JMP_NATIVE reg` — halt execution with `VmError::JmpNative(reg[r])`.
/// Tail-call / indirect jump to external code; the VM does not resume.
pub const JMP_NATIVE: u8 = 0x23;
/// `BSF dst, src, width` — bit scan forward: dst = trailing_zeros(src)
/// masked to `width` bits. If src==0: dst=src unchanged, zf_reg=1;
/// else zf_reg=0.
pub const BSF: u8 = 0x24;
/// `BSR dst, src, width` — bit scan reverse: dst = (width_bits-1) - leading_zeros.
/// Same zero semantics as BSF.
pub const BSR: u8 = 0x25;
/// `POPCNT dst, src, zf, width` — population count: dst = popcount(src).
/// zf_reg = 1 if result==0, else 0.
pub const POPCNT: u8 = 0x26;
/// `LZCNT dst, src, cf, zf, width` — leading zero count within `width` bits.
/// cf_reg = 1 if src==0; zf_reg = 1 if result==0.
pub const LZCNT: u8 = 0x27;
/// `TZCNT dst, src, cf, zf, width` — trailing zero count within `width` bits.
/// cf_reg = 1 if src==0; zf_reg = 1 if result==0.
pub const TZCNT: u8 = 0x28;
/// `SHLD dst, src, count, cf, sf, zf, pf, width` — shift dst left by count,
/// filling with bits from src. If count==0, no change.
pub const SHLD: u8 = 0x29;
/// `SHRD dst, src, count, cf, sf, zf, pf, width` — shift dst right by count,
/// filling with bits from src. If count==0, no change.
pub const SHRD: u8 = 0x2A;
/// `CPUID` — halt execution with `VmError::CpuidNative`. The outer stub
/// reads EAX/ECX from the VM's register file, executes the real `cpuid`,
/// writes EAX/EBX/ECX/EDX back, and re-enters the VM.
pub const CPUID: u8 = 0x2B;
/// `RDTSC with_pid` — halt execution with `VmError::RdtscNative(with_pid)`.
/// The outer stub executes the real `rdtsc`/`rdtscp`, writes EDX:EAX (and
/// ECX when `with_pid`) back, and re-enters the VM.
pub const RDTSC: u8 = 0x2C;
/// `XGETBV` — halt execution with `VmError::XgetbvNative`. The outer stub
/// reads ECX, executes the real `xgetbv`, writes EDX:EAX back, and
/// re-enters the VM.
pub const XGETBV: u8 = 0x2D;
/// `XMM_MOV_RR dst_xmm, src_xmm, fpw` — register-to-register XMM move.
/// `fpw` is 4/8/16 bytes. For 16 the whole 128 bits are copied; for 4/8 the
/// low bits are copied and the destination's upper bits are preserved
/// (Intel MOVSS/MOVSD reg-reg semantics). `dst_xmm`/`src_xmm` are single
/// bytes naming an XMM register (0..=15).
pub const XMM_MOV_RR: u8 = 0x2E;
/// `XMM_LOAD dst_xmm, addr_reg, fpw` — load `fpw` bytes from memory at
/// `reg[addr_reg]` into `dst_xmm`. For 4/8 the destination's upper bits are
/// zeroed (Intel MOVSS/MOVSD mem-reg semantics); 16 fills the register.
pub const XMM_LOAD: u8 = 0x2F;
/// `XMM_STORE addr_reg, src_xmm, fpw` — store the low `fpw` bytes of
/// `src_xmm` to memory at `reg[addr_reg]`.
pub const XMM_STORE: u8 = 0x30;
/// `XMM_ARITH_RR dst_xmm, src_xmm, kind, dbl` — scalar FP arithmetic
/// `dst = dst OP src` on the low 64 (`dbl`=1) or 32 (`dbl`=0) bits,
/// preserving dst's upper bits. `kind` is 0=add, 1=sub, 2=mul, 3=div.
pub const XMM_ARITH_RR: u8 = 0x31;
/// `XMM_ARITH_RM dst_xmm, addr_reg, kind, dbl` — same as `XMM_ARITH_RR` but
/// the right operand is loaded from memory at `reg[addr_reg]`.
pub const XMM_ARITH_RM: u8 = 0x32;
/// `XMM_CMP_RR cf_reg, pf_reg, zf_reg, src1_xmm, src2_xmm, dbl` — scalar FP
/// ordered/unordered compare (UCOMIS/COMIS). Writes `reg[cf_reg]`/
/// `reg[pf_reg]`/`reg[zf_reg]` to 0/1 per the result; the compiler clears
/// AF/SF/OF separately. `dbl`=1 selects f64 (low 64), 0 selects f32 (low 32).
pub const XMM_CMP_RR: u8 = 0x33;
/// `XMM_CMP_RM cf_reg, pf_reg, zf_reg, src1_xmm, addr_reg, dbl` — same as
/// `XMM_CMP_RR` but the right operand is loaded from memory.
pub const XMM_CMP_RM: u8 = 0x34;
/// `XMM_CVT_I2F dst_xmm, src_reg, src64, to_double` — convert the signed
/// integer in `reg[src_reg]` (low 32 bits unless `src64`) to f64/f32 and
/// write it to `dst_xmm`'s low bits, preserving the upper bits. The compiler
/// loads a memory source into a scratch register first.
pub const XMM_CVT_I2F: u8 = 0x35;
/// `XMM_CVT_F2F_RR dst_xmm, src_xmm, to_double` — convert `src_xmm`'s low
/// bits (the opposite width) to `dst_xmm`'s low bits, preserving upper bits.
pub const XMM_CVT_F2F_RR: u8 = 0x36;
/// `XMM_CVT_F2F_RM dst_xmm, addr_reg, to_double` — same but the source float
/// is loaded from memory at `reg[addr_reg]`.
pub const XMM_CVT_F2F_RM: u8 = 0x37;
/// `XMM_CVT_F2I_RR dst_reg, src_xmm, from_double, truncate, dst64` — convert
/// `src_xmm`'s low float to a signed integer (x86 CVT(T)SS/SD2SI semantics,
/// incl. the "integer indefinite" for NaN/∞/overflow) and write it to
/// `reg[dst_reg]` masked to the destination width. The compiler then applies
/// GPR-width semantics.
pub const XMM_CVT_F2I_RR: u8 = 0x38;
/// `XMM_CVT_F2I_RM dst_reg, addr_reg, from_double, truncate, dst64` — same but
/// the source float is loaded from memory at `reg[addr_reg]`.
pub const XMM_CVT_F2I_RM: u8 = 0x39;
/// `XMM_SQRT_RR dst_xmm, src_xmm, dbl` — `dst[low] = sqrt(src[low])` on the
/// low 64/32 bits, preserving dst's upper bits.
pub const XMM_SQRT_RR: u8 = 0x3A;
/// `XMM_SQRT_RM dst_xmm, addr_reg, dbl` — same but the source is loaded from
/// memory at `reg[addr_reg]`.
pub const XMM_SQRT_RM: u8 = 0x3B;
/// `XMM_MINMAX_RR dst_xmm, src_xmm, is_max, dbl` — scalar FP min/max with
/// Intel `(dst OP src) ? dst : src` semantics (returns src on NaN/equal).
pub const XMM_MINMAX_RR: u8 = 0x3C;
/// `XMM_MINMAX_RM dst_xmm, addr_reg, is_max, dbl` — same but src from memory.
pub const XMM_MINMAX_RM: u8 = 0x3D;
/// `XMM_BIT_RR dst_xmm, src_xmm, kind` — 128-bit packed bitwise logic
/// `dst = dst OP src`; `kind` is 0=and, 1=or, 2=xor, 3=andn (`!dst & src`).
pub const XMM_BIT_RR: u8 = 0x3E;
/// `XMM_BIT_RM dst_xmm, addr_reg, kind` — same but src is a 128-bit memory
/// operand at `reg[addr_reg]`.
pub const XMM_BIT_RM: u8 = 0x3F;
/// `XMM_PADD_RR dst_xmm, src_xmm, sub, lane_bytes` — packed integer add/sub
/// over `16/lane_bytes` lanes (`lane_bytes` ∈ {1,2,4,8}), wraparound.
pub const XMM_PADD_RR: u8 = 0x40;
/// `XMM_PADD_RM dst_xmm, addr_reg, sub, lane_bytes` — same with a 128-bit
/// memory source.
pub const XMM_PADD_RM: u8 = 0x41;
/// `XMM_PCMP_RR dst_xmm, src_xmm, gt, lane_bytes` — packed integer compare;
/// `gt`=0 equality (PCMPEQ), `gt`=1 signed greater-than (PCMPGT). Each lane
/// becomes all-ones when the predicate holds, else all-zeros.
pub const XMM_PCMP_RR: u8 = 0x42;
/// `XMM_PCMP_RM dst_xmm, addr_reg, gt, lane_bytes` — same with a 128-bit
/// memory source.
pub const XMM_PCMP_RM: u8 = 0x43;
/// `XMM_MOVMSK dst_reg, src_xmm, kind` — sign-mask extraction (MOVMSKPS/PD,
/// PMOVMSKB); `kind` is 0=byte(16 lanes), 1=ps(4), 2=pd(2). Writes the mask
/// to `reg[dst_reg]`.
pub const XMM_MOVMSK: u8 = 0x44;
/// `XMM_PSHIFT_IMM dst_xmm, kind, lane_bytes, count` — packed shift by an
/// immediate `count` (one byte). `kind` 0=shl, 1=shr(logical), 2=sar.
pub const XMM_PSHIFT_IMM: u8 = 0x45;
/// `XMM_PSHIFT_RR dst_xmm, count_xmm, kind, lane_bytes` — packed shift whose
/// count is the low 64 bits of `count_xmm`.
pub const XMM_PSHIFT_RR: u8 = 0x46;
/// `XMM_PSHIFT_RM dst_xmm, addr_reg, kind, lane_bytes` — packed shift whose
/// count is the low 64 bits of the m128 at `reg[addr_reg]`.
pub const XMM_PSHIFT_RM: u8 = 0x47;
/// `XMM_FROM_GPR dst_xmm, src_reg, width` — MOVD/MOVQ GPR→XMM: write the low
/// `width` (4/8) bytes of `reg[src_reg]` into `dst_xmm`, zeroing the rest.
pub const XMM_FROM_GPR: u8 = 0x48;
/// `XMM_TO_GPR dst_reg, src_xmm, width` — MOVD/MOVQ XMM→GPR: `reg[dst_reg]` =
/// the low `width` (4/8) bytes of `src_xmm` (zero-extended to 64).
pub const XMM_TO_GPR: u8 = 0x49;
/// `XMM_PSHUFD dst_xmm, src_xmm, imm` — permute the four 32-bit lanes of
/// `src_xmm` into `dst_xmm` by the 2-bit fields of `imm`.
pub const XMM_PSHUFD: u8 = 0x4A;
/// `XMM_SHUFP dst_xmm, src_xmm, imm, double` — SHUFPS/SHUFPD: low half from
/// `dst_xmm`, high half from `src_xmm`, selected by `imm`.
pub const XMM_SHUFP: u8 = 0x4B;
/// `XMM_UNPCK dst_xmm, src_xmm, high, lane_bytes` — PUNPCK/UNPCK interleave of
/// the low (`high`=0) or high (`high`=1) halves of dst/src.
pub const XMM_UNPCK: u8 = 0x4C;
/// `XMM_LANEMOVE dst_xmm, src_xmm, kind` — 64-bit lane move: 0=MOVQ zero-extend
/// low 64, 1=MOVLHPS (dst high ← src low), 2=MOVHLPS (dst low ← src high).
pub const XMM_LANEMOVE: u8 = 0x4D;
/// `XMM_PSAT_RR dst_xmm, src_xmm, flags, lane_bytes` — saturating packed
/// add/sub; `flags` bit0 = sub, bit1 = signed. Lanes of 1 or 2 bytes.
pub const XMM_PSAT_RR: u8 = 0x4E;
/// `XMM_PSAT_RM dst_xmm, addr_reg, flags, lane_bytes` — same, src from memory.
pub const XMM_PSAT_RM: u8 = 0x4F;
/// `XMM_PMUL_RR dst_xmm, src_xmm, kind` — packed multiply; `kind` 0=PMULLW,
/// 1=PMULLD, 2=PMULHW (signed high), 3=PMULHUW (unsigned high).
pub const XMM_PMUL_RR: u8 = 0x50;
/// `XMM_PMUL_RM dst_xmm, addr_reg, kind` — same, src from memory.
pub const XMM_PMUL_RM: u8 = 0x51;
/// `XMM_PACK_RR dst_xmm, src_xmm, flags` — pack-with-saturation. `flags`
/// bit0 = signed output (PACKSS*), bit1 = 32-bit input lanes (PACKSSDW);
/// clear = 16-bit input lanes. Narrows dst (low half) then src (high half).
pub const XMM_PACK_RR: u8 = 0x52;
/// `XMM_PACK_RM dst_xmm, addr_reg, flags` — same, src from memory.
pub const XMM_PACK_RM: u8 = 0x53;
/// `XMM_PMINMAX_RR dst_xmm, src_xmm, flags, lane_bytes` — packed integer
/// min/max; `flags` bit0 = max (else min), bit1 = signed comparison.
pub const XMM_PMINMAX_RR: u8 = 0x54;
/// `XMM_PMINMAX_RM dst_xmm, addr_reg, flags, lane_bytes` — same, src from memory.
pub const XMM_PMINMAX_RM: u8 = 0x55;
/// `XMM_PAVG_RR dst_xmm, src_xmm, lane_bytes` — packed unsigned rounding
/// average (PAVGB/PAVGW); `(a + b + 1) >> 1` per lane.
pub const XMM_PAVG_RR: u8 = 0x56;
/// `XMM_PAVG_RM dst_xmm, addr_reg, lane_bytes` — same, src from memory.
pub const XMM_PAVG_RM: u8 = 0x57;
/// `XMM_PMADDWD_RR dst_xmm, src_xmm` — PMADDWD: multiply signed words
/// pairwise, add adjacent products into four signed dwords (wrapping).
pub const XMM_PMADDWD_RR: u8 = 0x58;
/// `XMM_PMADDWD_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PMADDWD_RM: u8 = 0x59;
/// `XMM_PMULUDQ_RR dst_xmm, src_xmm` — PMULUDQ: multiply the low unsigned
/// 32 bits of each 64-bit lane (dwords 0 and 2) into two 64-bit products.
pub const XMM_PMULUDQ_RR: u8 = 0x5A;
/// `XMM_PMULUDQ_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PMULUDQ_RM: u8 = 0x5B;
/// `XMM_PSADBW_RR dst_xmm, src_xmm` — PSADBW: per 64-bit half, sum of
/// absolute byte differences, placed in the low word of that qword.
pub const XMM_PSADBW_RR: u8 = 0x5C;
/// `XMM_PSADBW_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PSADBW_RM: u8 = 0x5D;
/// `XMM_PSHUFB_RR dst_xmm, src_xmm` — PSHUFB byte shuffle: each control
/// byte in src selects a byte of dst (low 4 bits) or zeroes (high bit set).
pub const XMM_PSHUFB_RR: u8 = 0x5E;
/// `XMM_PSHUFB_RM dst_xmm, addr_reg` — same, control vector from memory.
pub const XMM_PSHUFB_RM: u8 = 0x5F;
/// `XMM_PABS_RR dst_xmm, src_xmm, lane_bytes` — packed absolute value
/// (PABSB/PABSW/PABSD); dst = abs(src) per lane.
pub const XMM_PABS_RR: u8 = 0x60;
/// `XMM_PABS_RM dst_xmm, addr_reg, lane_bytes` — same, src from memory.
pub const XMM_PABS_RM: u8 = 0x61;
/// `XMM_PALIGNR_RR dst_xmm, src_xmm, shift` — PALIGNR: concatenate dst:src
/// (dst high), shift right `shift` bytes, keep the low 16 bytes in dst.
pub const XMM_PALIGNR_RR: u8 = 0x62;
/// `XMM_PALIGNR_RM dst_xmm, addr_reg, shift` — same, src from memory.
pub const XMM_PALIGNR_RM: u8 = 0x63;
/// `XMM_PMOVX_RR dst_xmm, src_xmm, src_bytes, dst_bytes, signed` — packed
/// widen (PMOVSX*/PMOVZX*): widen the low `16/dst_bytes` elements of src.
pub const XMM_PMOVX_RR: u8 = 0x64;
/// `XMM_INSERT dst_xmm, src_reg, elem_bytes, index` — PINSR: insert the low
/// `elem_bytes` of a GPR into XMM lane `index`, other lanes unchanged.
pub const XMM_INSERT: u8 = 0x65;
/// `XMM_EXTRACT dst_reg, src_xmm, elem_bytes, index` — PEXTR: extract XMM
/// lane `index` into a GPR (the caller applies the GPR write width).
pub const XMM_EXTRACT: u8 = 0x66;
/// `XMM_PTEST dst_xmm, src_xmm, zf_reg, cf_reg` — PTEST: set `zf_reg` to
/// `(dst & src)==0` and `cf_reg` to `(src & !dst)==0` over all 128 bits.
/// The caller clears OF/AF/PF/SF separately.
pub const XMM_PTEST: u8 = 0x67;
/// `XMM_HADDSUB_RR dst_xmm, src_xmm, flags, lane_bytes` — PHADD/PHSUB:
/// horizontal add/sub of adjacent lane pairs; `flags` bit0 = subtract.
pub const XMM_HADDSUB_RR: u8 = 0x68;
/// `XMM_HADDSUB_RM dst_xmm, addr_reg, flags, lane_bytes` — same, src from memory.
pub const XMM_HADDSUB_RM: u8 = 0x69;
/// `XMM_PSIGN_RR dst_xmm, src_xmm, lane_bytes` — PSIGN: per lane, negate dst
/// if src<0, zero if src==0, else keep.
pub const XMM_PSIGN_RR: u8 = 0x6A;
/// `XMM_PSIGN_RM dst_xmm, addr_reg, lane_bytes` — same, src from memory.
pub const XMM_PSIGN_RM: u8 = 0x6B;
/// `XMM_PMADDUBSW_RR dst_xmm, src_xmm` — PMADDUBSW: unsigned(dst)×signed(src)
/// bytes, add adjacent products, saturate each to a signed word.
pub const XMM_PMADDUBSW_RR: u8 = 0x6C;
/// `XMM_PMADDUBSW_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PMADDUBSW_RM: u8 = 0x6D;
/// `XMM_PMULHRSW_RR dst_xmm, src_xmm` — PMULHRSW: packed Q15 rounded
/// multiply-high of signed words, `((a*b>>14)+1)>>1` per word.
pub const XMM_PMULHRSW_RR: u8 = 0x70;
/// `XMM_PMULHRSW_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PMULHRSW_RM: u8 = 0x71;
/// `XMM_BLENDIMM_RR dst_xmm, src_xmm, imm, lane_bytes` — immediate blend
/// (PBLENDW/BLENDPS/BLENDPD): per lane, imm bit i selects src (1) or dst (0).
pub const XMM_BLENDIMM_RR: u8 = 0x72;
/// `XMM_BLENDIMM_RM dst_xmm, addr_reg, imm, lane_bytes` — same, src from memory.
pub const XMM_BLENDIMM_RM: u8 = 0x73;
/// `XMM_BLENDVAR_RR dst_xmm, src_xmm, mask_xmm, lane_bytes` — variable blend
/// (PBLENDVB/BLENDVPS/BLENDVPD): per lane, the mask lane's high bit selects
/// src (1) or dst (0).
pub const XMM_BLENDVAR_RR: u8 = 0x74;
/// `XMM_BLENDVAR_RM dst_xmm, addr_reg, mask_xmm, lane_bytes` — same, src from memory.
pub const XMM_BLENDVAR_RM: u8 = 0x75;
/// `XMM_ROUND_RR dst_xmm, src_xmm, flags, mode` — ROUNDPS/PD/SS/SD; `flags`
/// bit0 = double, bit1 = packed; `mode` 0 nearest-even/1 floor/2 ceil/3 trunc.
pub const XMM_ROUND_RR: u8 = 0x76;
/// `XMM_ROUND_RM dst_xmm, addr_reg, flags, mode` — same, src from memory.
pub const XMM_ROUND_RM: u8 = 0x77;
/// `XMM_DP_RR dst_xmm, src_xmm, imm, double` — DPPS/DPPD dot product; `imm`
/// high nibble = product mask, low nibble = result mask; `double` = DPPD.
pub const XMM_DP_RR: u8 = 0x78;
/// `XMM_DP_RM dst_xmm, addr_reg, imm, double` — same, src from memory.
pub const XMM_DP_RM: u8 = 0x79;
/// `XMM_FARITH_P_RR dst_xmm, src_xmm, kind, dbl` — packed FP arithmetic
/// (ADDPS/…/DIVPD); applies `kind` (0 add/1 sub/2 mul/3 div) to every lane.
pub const XMM_FARITH_P_RR: u8 = 0x7A;
/// `XMM_FARITH_P_RM dst_xmm, addr_reg, kind, dbl` — same, src from memory.
pub const XMM_FARITH_P_RM: u8 = 0x7B;
/// `XMM_FHADDSUB_RR dst_xmm, src_xmm, sub, dbl` — packed horizontal FP add/sub
/// (HADDPS/HADDPD/HSUBPS/HSUBPD): the result's low half pairs adjacent lanes of
/// `dst`, the high half pairs adjacent lanes of `src`. `sub` picks subtract.
pub const XMM_FHADDSUB_RR: u8 = 0x7C;
/// `XMM_FHADDSUB_RM dst_xmm, addr_reg, sub, dbl` — same, src from memory.
pub const XMM_FHADDSUB_RM: u8 = 0x7D;
/// `XMM_CVT_PACKED_RR dst_xmm, src_xmm, kind` — packed lane conversion. `kind`:
/// 0 = CVTDQ2PS (4×i32→f32), 1 = CVTPS2DQ (4×f32→i32, round), 2 = CVTTPS2DQ
/// (4×f32→i32, truncate). Out-of-range/NaN → 0x8000_0000 ("integer indefinite").
pub const XMM_CVT_PACKED_RR: u8 = 0x7E;
/// `XMM_CVT_PACKED_RM dst_xmm, addr_reg, kind` — same, src from memory.
pub const XMM_CVT_PACKED_RM: u8 = 0x7F;
/// `XMM_CLMUL_RR dst_xmm, src_xmm, imm` — carry-less multiply (PCLMULQDQ):
/// imm bit 0 selects dst's qword, bit 4 selects src's qword; their carry-less
/// product fills the 128-bit result.
pub const XMM_CLMUL_RR: u8 = 0x80;
/// `XMM_CLMUL_RM dst_xmm, addr_reg, imm` — same, src from memory.
pub const XMM_CLMUL_RM: u8 = 0x81;
/// `XMM_PHMINPOS_RR dst_xmm, src_xmm` — PHMINPOSUW: find the minimum unsigned
/// 16-bit word of `src` (lowest index wins ties); result word0 = that value,
/// word1 = its index (0–7), words 2–7 = 0.
pub const XMM_PHMINPOS_RR: u8 = 0x82;
/// `XMM_PHMINPOS_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PHMINPOS_RM: u8 = 0x83;
/// `XMM_MPSADBW_RR dst_xmm, src_xmm, imm` — MPSADBW: eight sliding 4-byte
/// sums-of-absolute-differences. imm[1:0] picks the src 4-byte block (×4),
/// imm[2] picks the dst byte offset (0/4); eight u16 results.
pub const XMM_MPSADBW_RR: u8 = 0x84;
/// `XMM_MPSADBW_RM dst_xmm, addr_reg, imm` — same, src from memory.
pub const XMM_MPSADBW_RM: u8 = 0x85;
/// `CRC32 dst_reg, src_reg, nbytes` — accumulate `nbytes` low bytes of `src`
/// into `dst`'s CRC (reflected Castagnoli poly 0x82F63B78, no pre/post XOR —
/// the bare x86 CRC32 instruction). Result is the 32-bit CRC, high bits zeroed.
pub const CRC32: u8 = 0x86;
/// `BSWAP dst_reg, src_reg, nbytes` — reverse the byte order of `src`'s low
/// `nbytes` (2, 4 or 8) bytes into `dst`. Sets no flags. (The x86 BSWAP uses
/// 4/8; MOVBE also uses the 2-byte reversal.)
pub const BSWAP: u8 = 0x87;
/// `BEXTR dst_reg, src_reg, control_reg, nbytes` — extract `control[15:8]` bits
/// of `src` starting at bit `control[7:0]`, over an `nbytes`-byte operand. Sets
/// no flags (the caller models ZF and clears the rest).
pub const BEXTR: u8 = 0x88;
/// `BZHI dst_reg, src_reg, index_reg, cf_reg, nbytes` — zero bits `[N..)` of
/// `src`, where `N = index[7:0]`, over an `nbytes`-byte operand. Writes the
/// result to `dst` and `N >= operand size` (as 0/1) to `cf_reg`; the caller
/// models ZF/SF and clears the rest.
pub const BZHI: u8 = 0x89;
/// `PDEP dst_reg, src_reg, mask_reg, nbytes` — BMI2 parallel bit deposit:
/// scatter the low bits of `src` into the positions set in `mask`. No flags.
pub const PDEP: u8 = 0x8A;
/// `PEXT dst_reg, src_reg, mask_reg, nbytes` — BMI2 parallel bit extract:
/// gather the `src` bits at the positions set in `mask` into the low bits of
/// `dst`. No flags.
pub const PEXT: u8 = 0x8B;
/// `XMM_PMULDQ_RR dst_xmm, src_xmm` — PMULDQ: multiply the low *signed* 32 bits
/// of each 64-bit lane (dwords 0 and 2) into two signed 64-bit products.
pub const XMM_PMULDQ_RR: u8 = 0x8C;
/// `XMM_PMULDQ_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_PMULDQ_RM: u8 = 0x8D;
/// `XMM_AESENC_RR dst_xmm, src_xmm` — AES-NI AESENC: one AES encryption round
/// (ShiftRows, SubBytes, MixColumns) on `dst`, then XOR the round key `src`.
pub const XMM_AESENC_RR: u8 = 0x8E;
/// `XMM_AESENC_RM dst_xmm, addr_reg` — same, round key from memory.
pub const XMM_AESENC_RM: u8 = 0x8F;
/// `XMM_AESENCLAST_RR dst_xmm, src_xmm` — AESENCLAST: last round (ShiftRows,
/// SubBytes, no MixColumns), then XOR the round key `src`.
pub const XMM_AESENCLAST_RR: u8 = 0x90;
/// `XMM_AESENCLAST_RM dst_xmm, addr_reg` — same, round key from memory.
pub const XMM_AESENCLAST_RM: u8 = 0x91;
/// `XMM_AESDEC_RR dst_xmm, src_xmm` — AES-NI AESDEC: one AES decryption round
/// (InvShiftRows, InvSubBytes, InvMixColumns) on `dst`, then XOR round key `src`.
pub const XMM_AESDEC_RR: u8 = 0x92;
/// `XMM_AESDEC_RM dst_xmm, addr_reg` — same, round key from memory.
pub const XMM_AESDEC_RM: u8 = 0x93;
/// `XMM_AESDECLAST_RR dst_xmm, src_xmm` — AESDECLAST: last decryption round
/// (InvShiftRows, InvSubBytes, no InvMixColumns), then XOR round key `src`.
pub const XMM_AESDECLAST_RR: u8 = 0x94;
/// `XMM_AESDECLAST_RM dst_xmm, addr_reg` — same, round key from memory.
pub const XMM_AESDECLAST_RM: u8 = 0x95;
/// `XMM_AESIMC_RR dst_xmm, src_xmm` — AESIMC: InvMixColumns(`src`) → `dst`
/// (no round-key XOR), used to derive the decryption round keys.
pub const XMM_AESIMC_RR: u8 = 0x96;
/// `XMM_AESIMC_RM dst_xmm, addr_reg` — same, src from memory.
pub const XMM_AESIMC_RM: u8 = 0x97;
/// `XMM_AESKEYGEN_RR dst_xmm, src_xmm, imm8` — AESKEYGENASSIST: the AES key
/// schedule assist (SubWord/RotWord of dwords 1 and 3, with `imm8` as RCON).
pub const XMM_AESKEYGEN_RR: u8 = 0x98;
/// `XMM_AESKEYGEN_RM dst_xmm, addr_reg, imm8` — same, src from memory.
pub const XMM_AESKEYGEN_RM: u8 = 0x99;
/// `XMM_INSERTPS_RR dst_xmm, src_xmm, imm8` — INSERTPS: copy `src` dword
/// `imm[7:6]` into `dst` dword `imm[5:4]`, then zero each `dst` dword whose
/// `imm[3:0]` bit is set.
pub const XMM_INSERTPS_RR: u8 = 0x9A;
/// `XMM_INSERTPS_RM dst_xmm, addr_reg, imm8` — same, source dword from m32.
pub const XMM_INSERTPS_RM: u8 = 0x9B;
/// `XMM_PCMPISTRI_RR dst_gpr, s1_xmm, s2_xmm, cf, zf, sf, of, imm8` — SSE4.2
/// PCMPISTRI (implicit-length string compare, index result). Writes the index
/// to `dst_gpr` and CF/ZF/SF/OF to the given flag regs (AF cleared by caller).
pub const XMM_PCMPISTRI_RR: u8 = 0x9C;
/// `XMM_PCMPISTRI_RM dst_gpr, s1_xmm, addr_reg, cf, zf, sf, of, imm8` — same,
/// second string from memory.
pub const XMM_PCMPISTRI_RM: u8 = 0x9D;
/// `XMM_PCMPISTRM_RR s1_xmm, s2_xmm, cf, zf, sf, of, imm8` — SSE4.2 PCMPISTRM
/// (implicit-length string compare, mask result → XMM0). Writes the mask to
/// XMM0 and CF/ZF/SF/OF to the flag regs (AF cleared by caller).
pub const XMM_PCMPISTRM_RR: u8 = 0x9E;
/// `XMM_PCMPISTRM_RM s1_xmm, addr_reg, cf, zf, sf, of, imm8` — same, second
/// string from memory.
pub const XMM_PCMPISTRM_RM: u8 = 0x9F;
/// `XMM_PCMPESTRI_RR dst_gpr, s1_xmm, s2_xmm, eax, edx, cf, zf, sf, of, imm8` —
/// SSE4.2 PCMPESTRI (explicit-length string compare, index result). Lengths
/// come from the `eax`/`edx` regs (abs value saturated to N). Writes the index
/// to `dst_gpr` and CF/ZF/SF/OF to the flag regs (AF cleared by caller).
pub const XMM_PCMPESTRI_RR: u8 = 0xA0;
/// `XMM_PCMPESTRI_RM dst_gpr, s1_xmm, addr_reg, eax, edx, cf, zf, sf, of, imm8`
/// — same, second string from memory.
pub const XMM_PCMPESTRI_RM: u8 = 0xA1;
/// `XMM_PCMPESTRM_RR s1_xmm, s2_xmm, eax, edx, cf, zf, sf, of, imm8` — SSE4.2
/// PCMPESTRM (explicit-length string compare, mask result → XMM0). Writes the
/// mask to XMM0 and CF/ZF/SF/OF to the flag regs (AF cleared by caller).
pub const XMM_PCMPESTRM_RR: u8 = 0xA2;
/// `XMM_PCMPESTRM_RM s1_xmm, addr_reg, eax, edx, cf, zf, sf, of, imm8` — same,
/// second string from memory.
pub const XMM_PCMPESTRM_RM: u8 = 0xA3;
/// `CMPXCHG8B addr_reg, rax, rbx, rcx, rdx, zf` — compare the 64-bit value at
/// `[addr]` with `EDX:EAX`. Equal → ZF=1 and store `ECX:EBX`; else ZF=0 and load
/// `[addr]` into `EDX:EAX` (32-bit writes zero-extend). Only `zf` is written.
pub const CMPXCHG8B: u8 = 0xA4;
/// `CMPXCHG16B addr_reg, rax, rbx, rcx, rdx, zf` — the 128-bit form against
/// `RDX:RAX` / `RCX:RBX`. Equal → ZF=1 and store `RCX:RBX`; else ZF=0 and load
/// `[addr]` into `RDX:RAX`. Only `zf` is written.
pub const CMPXCHG16B: u8 = 0xA5;
/// `XMM_FSQRT_P_RR dst_xmm, src_xmm, dbl` — packed FP sqrt (SQRTPS/SQRTPD):
/// each lane of `dst` ← sqrt of the matching `src` lane.
pub const XMM_FSQRT_P_RR: u8 = 0xA6;
/// `XMM_FSQRT_P_RM dst_xmm, addr_reg, dbl` — same, source from memory.
pub const XMM_FSQRT_P_RM: u8 = 0xA7;
/// `XMM_FMINMAX_P_RR dst_xmm, src_xmm, is_max, dbl` — packed FP min/max
/// (MINPS/MAXPS/MINPD/MAXPD), per-lane `(dst OP src) ? dst : src`.
pub const XMM_FMINMAX_P_RR: u8 = 0xA8;
/// `XMM_FMINMAX_P_RM dst_xmm, addr_reg, is_max, dbl` — same, src from memory.
pub const XMM_FMINMAX_P_RM: u8 = 0xA9;
/// `XMM_FCMP_RR dst_xmm, src_xmm, imm, dbl, scalar` — FP compare with predicate
/// (CMPPS/CMPPD/CMPSS/CMPSD): each compared lane → all-ones/all-zero per
/// `imm[2:0]`; `scalar` compares only the low lane, preserving `dst`'s upper.
pub const XMM_FCMP_RR: u8 = 0xAA;
/// `XMM_FCMP_RM dst_xmm, addr_reg, imm, dbl, scalar` — same, src from memory.
pub const XMM_FCMP_RM: u8 = 0xAB;
/// `BT_MEM_REG addr_reg, idx_reg, wbytes, kind, cf` — BT/BTS/BTR/BTC on a
/// memory bit-base with a register index (bit-string). The index is read as a
/// signed `wbytes`-wide value; the addressed byte is `[addr] + floor(idx/8)`
/// and the bit is `idx mod 8`. `kind`: 0=BT, 1=BTS, 2=BTR, 3=BTC. CF ← old bit.
pub const BT_MEM_REG: u8 = 0xAC;
/// `MASKMOVDQU data_xmm, mask_xmm, rdi_reg` — byte-granular masked store of
/// `data` to `[rdi]`: byte `i` is written iff the MSB of `mask` byte `i` is
/// set; unselected bytes are left unchanged.
pub const MASKMOVDQU: u8 = 0xAD;
/// `XMM_BYTESHIFT dst_xmm, left, count` — PSLLDQ/PSRLDQ: shift the whole 128-bit
/// register by `count` bytes (saturated to 16), zero-filling. `left`=1 → PSLLDQ.
pub const XMM_BYTESHIFT: u8 = 0xAE;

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

/// Byte-count → bit-count for a flag-op width operand (1/2/4/8 only).
fn wbits(bytes: u8) -> u32 {
    bytes as u32 * 8
}
/// Low-`bytes*8`-bit mask.
fn wmask(bytes: u8) -> u64 {
    if bytes >= 8 {
        u64::MAX
    } else {
        (1u64 << wbits(bytes)) - 1
    }
}
/// Sign bit for a `bytes`-wide value.
fn wsign(bytes: u8) -> u64 {
    1u64 << (wbits(bytes) - 1)
}
/// Low-`nbytes*8`-bit mask as a u128 (16 bytes → all ones).
fn xmm_mask128(nbytes: u8) -> u128 {
    if nbytes >= 16 {
        u128::MAX
    } else {
        (1u128 << (nbytes as u32 * 8)) - 1
    }
}

/// Scalar IEEE-754 arithmetic on raw bit patterns: `kind` is 0=add, 1=sub,
/// 2=mul, 3=div; `dbl` selects f64 (low 64 bits) vs f32 (low 32 bits). The
/// result is returned as its bit pattern. `None` for an out-of-range `kind`
/// (malformed bytecode). Rust's f64/f32 ops lower to the exact SSE scalar
/// instructions on x86-64, matching the lifter's reference `Machine`.
fn fp_scalar(a: u64, b: u64, kind: u8, dbl: bool) -> Option<u64> {
    Some(if dbl {
        let x = f64::from_bits(a);
        let y = f64::from_bits(b);
        let r = match kind {
            0 => x + y,
            1 => x - y,
            2 => x * y,
            3 => x / y,
            _ => return None,
        };
        r.to_bits()
    } else {
        let x = f32::from_bits(a as u32);
        let y = f32::from_bits(b as u32);
        let r = match kind {
            0 => x + y,
            1 => x - y,
            2 => x * y,
            3 => x / y,
            _ => return None,
        };
        r.to_bits() as u64
    })
}

/// Packed IEEE-754 arithmetic (ADDPS/…/DIVPD): applies `fp_scalar` to every
/// lane (2×f64 or 4×f32 per `dbl`). `None` for a bad `kind`. Mirrors the
/// lifter's `fp_arith_packed`.
fn fp_arith_packed(a: u128, b: u128, kind: u8, dbl: bool) -> Option<u128> {
    let nbytes = if dbl { 8u32 } else { 4 };
    let bits = nbytes * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / nbytes;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = ((a >> shift) & lane_mask) as u64;
        let bv = ((b >> shift) & lane_mask) as u64;
        let r = fp_scalar(av, bv, kind, dbl)?;
        out |= ((r as u128) & lane_mask) << shift;
    }
    Some(out)
}

/// Packed horizontal FP add/sub (HADDPS/HADDPD/HSUBPS/HSUBPD). The result's
/// low half pairs adjacent lanes of `a`, the high half pairs adjacent lanes of
/// `b`; each pair is `lo (op) hi` where `op` is subtract when `sub`. Mirrored in
/// vmguard-lift's reference interpreter.
fn fp_haddsub_packed(a: u128, b: u128, sub: bool, dbl: bool) -> u128 {
    let nbytes = if dbl { 8u32 } else { 4 };
    let bits = nbytes * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes = 16 / nbytes;
    let half = lanes / 2;
    let kind = if sub { 1u8 } else { 0 };
    let lane = |x: u128, i: u32| ((x >> (i * bits)) & lane_mask) as u64;
    let mut out = 0u128;
    for j in 0..lanes {
        let (src, pair) = if j < half { (a, j) } else { (b, j - half) };
        let lo = lane(src, pair * 2);
        let hi = lane(src, pair * 2 + 1);
        // kind is 0/1 (add/sub), always valid, so fp_scalar never returns None.
        let r = fp_scalar(lo, hi, kind, dbl).unwrap_or(0);
        out |= ((r as u128) & lane_mask) << (j * bits);
    }
    out
}

/// Packed lane conversion (CVTDQ2PS / CVTPS2DQ / CVTTPS2DQ): four 32-bit lanes,
/// no width change. `kind` 0 = i32→f32, 1 = f32→i32 (round), 2 = f32→i32
/// (truncate). Out-of-range/NaN → 0x8000_0000. Mirrored in vmguard-lift.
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
        // PS2PD: low 2 f32 → 2 f64 (widen, fills the full 128 bits).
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
/// XOR together `x << i` for every set bit `i` of `y`. Mirrored in vmguard-lift.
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
/// qword, then carry-less-multiply them. Mirrored in vmguard-lift.
fn clmul_select(a: u128, b: u128, imm: u8) -> u128 {
    let qa = (a >> (64 * (imm & 1) as u32)) as u64;
    let qb = (b >> (64 * ((imm >> 4) & 1) as u32)) as u64;
    clmul64(qa, qb)
}

/// PHMINPOSUW: minimum unsigned 16-bit word of `s` (lowest index wins ties) in
/// result word 0, its index (0–7) in word 1, the rest zeroed. Mirrored in
/// vmguard-lift.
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

/// MPSADBW: eight sliding sums-of-absolute-differences. `a` is the dst/src1
/// vector, `b` the src/src2 vector. imm[1:0] selects b's 4-byte reference block
/// (×4), imm[2] selects a's starting byte offset (0 or 4). Result word i is
/// `sum_{k=0..4} |a[a_off+i+k] - b[b_off+k]|`. Mirrored in vmguard-lift.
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

/// The bare x86 CRC32 instruction: fold `nbytes` low bytes of `data` (LSB
/// first) into `crc` using the reflected Castagnoli polynomial 0x82F63B78, with
/// no pre/post complement. Mirrored in vmguard-lift. (Sanity anchor:
/// `crc32_accumulate(0, 0x80, 1) == 0x82F63B78`.)
/// BMI1 BEXTR: extract `len` bits of `src` starting at bit `start`, where
/// `start = control[7:0]` and `len = control[15:8]`, over an `nbytes`-byte
/// operand. A start past the operand size yields 0; a len >= operand size keeps
/// all remaining bits. Mirrored bit-for-bit in vmguard-lift.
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
/// in vmguard-lift.
/// BMI2 PDEP: scatter the low bits of `src` into the set positions of `mask`
/// (over an `nbytes`-byte operand). Mirrored bit-for-bit in vmguard-lift.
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
/// bits of the result (over an `nbytes`-byte operand). Mirrored in vmguard-lift.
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

/// Scalar FP → signed-integer conversion matching x86 CVT(T)SS/SD2SI,
/// including the "integer indefinite" (INT_MIN of the destination width) for
/// NaN/∞/out-of-range. Mirrors the lifter's `fp_to_int`.
fn fp_to_int(val: f64, truncate: bool, dst64: bool) -> u64 {
    if val.is_nan() {
        return if dst64 { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    }
    let rounded = if truncate { val.trunc() } else { val.round_ties_even() };
    if dst64 {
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

/// Packed integer multiply. `kind` 0=PMULLW, 1=PMULLD, 2=PMULHW (signed high),
/// 3=PMULHUW (unsigned high). `None` for a bad `kind`. Mirrors the lifter.
fn packed_mul(a: u128, b: u128, kind: u8) -> Option<u128> {
    let (bits, high, signed) = match kind {
        0 => (16u32, false, false),
        1 => (32, false, false),
        2 => (16, true, true),
        3 => (16, true, false),
        _ => return None,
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
    Some(out)
}

/// Pack-with-saturation (PACKSSWB/PACKSSDW/PACKUSWB). `flags` bit0 = signed
/// output, bit1 = 32-bit input lanes (else 16-bit). Narrows the signed input
/// lanes of `a` (low half) then `b` (high half) to half-width, saturating to
/// the signed or unsigned output range. Mirrors the lifter.
fn packed_pack(a: u128, b: u128, flags: u8) -> u128 {
    let signed_out = flags & 1 != 0;
    let in_bits: u32 = if flags & 2 != 0 { 32 } else { 16 };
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

/// Packed integer min/max over `16/lane_bytes` lanes (1/2/4 bytes). `flags`
/// bit0 = max (else min), bit1 = signed comparison. Mirrors the lifter.
fn packed_minmax(a: u128, b: u128, flags: u8, lane_bytes: u8) -> u128 {
    let max = flags & 1 != 0;
    let signed = flags & 2 != 0;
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

/// Packed unsigned rounding average (PAVGB/PAVGW): `(a + b + 1) >> 1` per
/// `lane_bytes`-wide (1 or 2) lane, in u128 so the carry cannot overflow.
/// Mirrors the lifter.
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
/// products into four signed 32-bit dwords (i64 add truncated to 32 bits,
/// matching x86's wrap). Mirrors the lifter.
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
/// 0 and 2) into two 64-bit products. Mirrors the lifter.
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
/// 2) into two signed 64-bit products. Mirrors the lifter.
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
// GF(2^8) definition (multiplicative inverse + affine map); both the generator
// and the round functions below are verified against the canonical AES-128 KAT
// (plaintext 00112233…ff under key 000102…0f → 69c4e0d8…). Mirrored in the lifter.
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
    // x^254 == x^-1 in GF(2^8).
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

/// One AES encryption round on a 128-bit state (byte `i` = `(v >> 8i) & 0xFF`,
/// column-major AES matrix): ShiftRows, SubBytes, optionally MixColumns, then
/// XOR the round key. `last` omits MixColumns (AESENCLAST). Mirrors the lifter.
fn aes_enc_round(state: u128, rk: u128, last: bool) -> u128 {
    let mut b = [0u8; 16];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = (state >> (8 * i)) as u8;
    }
    // ShiftRows: row r rotates left by r (new[r+4c] = old[r + 4*((c+r)%4)]).
    let mut sr = [0u8; 16];
    for row in 0..4usize {
        for col in 0..4usize {
            sr[row + 4 * col] = b[row + 4 * ((col + row) % 4)];
        }
    }
    // SubBytes.
    for x in sr.iter_mut() {
        *x = AES_SBOX[*x as usize];
    }
    // MixColumns (skipped for the last round).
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

/// One AES decryption round: InvShiftRows, InvSubBytes, optionally
/// InvMixColumns (`last` omits it), then XOR the round key. Mirrors the lifter.
fn aes_dec_round(state: u128, rk: u128, last: bool) -> u128 {
    let b = aes_bytes(state);
    // InvShiftRows: row r rotates right by r.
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

/// AESIMC: InvMixColumns of a 128-bit value (no round-key XOR). Mirrors the lifter.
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

/// AESKEYGENASSIST: with `src` dwords X0..X3, produce
/// `[SubWord(X1), RotWord(SubWord(X1))^rcon, SubWord(X3), RotWord(SubWord(X3))^rcon]`,
/// where RotWord(w) = `w.rotate_right(8)`. Mirrors the lifter.
fn aes_keygenassist(src: u128, rcon: u8) -> u128 {
    let x1 = (src >> 32) as u32;
    let x3 = (src >> 96) as u32;
    let d0 = aes_sub_word(x1);
    let d1 = aes_sub_word(x1).rotate_right(8) ^ (rcon as u32);
    let d2 = aes_sub_word(x3);
    let d3 = aes_sub_word(x3).rotate_right(8) ^ (rcon as u32);
    (d0 as u128) | ((d1 as u128) << 32) | ((d2 as u128) << 64) | ((d3 as u128) << 96)
}

/// SSE4.2 implicit-length string compare core (FIPS-less; verified bit-for-bit
/// against the real PCMPISTRI/PCMPISTRM hardware on this x86-64 host). Returns
/// `(IntRes2 bitmask, len1, len2)` for operand element-count `N` (16 bytes or 8
/// words). Mirrored in the lifter. The index/mask/flags derive from this.
/// PCMPxSTRx aggregation given the two operands and the valid element counts.
/// Returns IntRes2 (post-polarity). Shared by the implicit-length (PCMPISTR*)
/// and explicit-length (PCMPESTR*) cores. Mirrored in the lifter.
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
    // bool compare of op1[j] against op2[i]; ranges use even j = lo, odd j = hi.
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
            0 => (0..len1).any(|j| i < len2 && cmp(j, i)), // EqualAny
            1 => {
                // Ranges: op1 holds (lo,hi) pairs.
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
                // EqualEach: diagonal, with invalid/invalid → true.
                let (v1, v2) = (i < len1, i < len2);
                if v1 && v2 {
                    elem(op1, i) == elem(op2, i)
                } else {
                    !v1 && !v2
                }
            }
            _ => {
                // EqualOrdered: op1 occurs as a substring of op2 at position i.
                let mut r = true;
                for j in 0..n {
                    if i + j >= n {
                        break;
                    }
                    let (v1, v2) = (j < len1, (i + j) < len2);
                    let b = if v1 && v2 {
                        elem(op1, j) == elem(op2, i + j)
                    } else {
                        !v1 // op1 exhausted → match; op1 valid but op2 invalid → fail
                    };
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
        1 => (!ir1) & full,       // negate all
        3 => (ir1 ^ validmask) & full, // negate over valid range only
        _ => ir1 & full,
    }
}

/// Implicit-length core (PCMPISTR*): lengths = index of the first null element.
/// Returns `(IntRes2, len1, len2)`. Mirrored in the lifter.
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

/// Explicit length from EAX/EDX (PCMPESTR*): absolute value of the signed
/// 32-bit register, saturated to N. Mirrored in the lifter.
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

/// ECX index from IntRes2: LSB (imm[6]=0) or MSB (imm[6]=1) set-bit position, or
/// the element count when IntRes2 is zero. Shared by PCMPISTRI/PCMPESTRI.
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

/// (CF, ZF, SF, OF) from IntRes2 and lengths: CF=IntRes2!=0, ZF=len2<N,
/// SF=len1<N, OF=IntRes2[0]. (AF is cleared by the caller.) Shared by I/E.
fn pcmpstr_flags_of(ir2: u16, len1: u32, len2: u32, imm: u8) -> (bool, bool, bool, bool) {
    let n: u32 = if imm & 1 != 0 { 8 } else { 16 };
    (ir2 != 0, len2 < n, len1 < n, ir2 & 1 != 0)
}

/// Mask (→ XMM0) from IntRes2: imm[6]=0 gives the bit mask zero-extended in the
/// low bits; imm[6]=1 expands each set bit to an all-ones element (byte or word)
/// in place. Shared by PCMPISTRM/PCMPESTRM. Mirrored in the lifter.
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

/// INSERTPS: place the already-selected `sel` dword into `dst` dword `imm[5:4]`,
/// then zero each dword whose `imm[3:0]` bit is set. (Source-dword selection
/// `imm[7:6]` for the register form is done by the caller.) Mirrors the lifter.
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

/// PSADBW — per 64-bit half, sum of absolute unsigned-byte differences,
/// placed in the low word of that qword (rest zeroed). Mirrors the lifter.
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

/// PSHUFB — each control byte in `ctrl` selects a byte of `data` (low 4
/// bits) or zeroes the output lane (high bit set). Mirrors the lifter.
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

/// PHADD*/PHSUB* — horizontal add/sub of adjacent lane pairs over
/// `lane_bytes` (2 or 4) lanes; low half from `d`, high half from `s`.
/// `flags` bit0 = subtract. Wrapping. Mirrors the lifter.
fn packed_haddsub(d: u128, s: u128, flags: u8, lane_bytes: u8) -> u128 {
    let sub = flags & 1 != 0;
    let sat = flags & 2 != 0; // PHADDSW/PHSUBSW (word-only)
    let bits = lane_bytes as u32 * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    let lanes_per = 16 / lane_bytes as u32;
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

/// DPPS/DPPD — dot product. `imm` high nibble selects product lanes, low
/// nibble selects result lanes. Sums in the hardware tree order so the FP
/// rounding matches. Mirrors the lifter.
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

/// Round one FP value (raw bits) to an integer value by `mode` (0 nearest-
/// even, 1 floor, 2 ceil, 3 truncate). `double` selects f64 vs f32. Mirrors
/// the lifter.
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

/// ROUNDPS/PD/SS/SD — `flags` bit0 = double, bit1 = packed. Packed rounds
/// every lane of `src`; scalar rounds only `src`'s low lane and keeps the
/// rest of `dst`. Mirrors the lifter.
fn round_xmm(dst: u128, src: u128, flags: u8, mode: u8) -> u128 {
    let double = flags & 1 != 0;
    let packed = flags & 2 != 0;
    let nbytes = if double { 8u32 } else { 4 };
    let bits = nbytes * 8;
    let lane_mask: u128 = (1u128 << bits) - 1;
    if packed {
        let lanes = 16 / nbytes;
        let mut out = 0u128;
        for i in 0..lanes {
            let shift = i * bits;
            let r = fp_round_one(((src >> shift) & lane_mask) as u64, double, mode);
            out |= ((r as u128) & lane_mask) << shift;
        }
        out
    } else {
        let r = fp_round_one((src & lane_mask) as u64, double, mode);
        (dst & !lane_mask) | ((r as u128) & lane_mask)
    }
}

/// PBLENDVB/BLENDVPS/BLENDVPD — per `lane_bytes` (1/4/8) lane, the high bit of
/// the `mask` lane selects `s` (1) or `d` (0). Mirrors the lifter.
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

/// PBLENDW/BLENDPS/BLENDPD — per `lane_bytes` (2/4/8) lane, imm bit i selects
/// `s` (1) or `d` (0). Mirrors the lifter.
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
/// `((a*b >> 14) + 1) >> 1`, truncated to 16 bits. Mirrors the lifter.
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

/// PMADDUBSW — unsigned(d) × signed(s) bytes, add adjacent products, saturate
/// each to a signed 16-bit word. Mirrors the lifter.
fn packed_madd_ubsw(d: u128, s: u128) -> u128 {
    let ub = |v: u128, i: u32| -> i32 { ((v >> (i * 8)) & 0xFF) as i32 };
    let sb = |v: u128, i: u32| -> i32 { ((v >> (i * 8)) & 0xFF) as u8 as i8 as i32 };
    let mut out = 0u128;
    for w in 0..8u32 {
        let lo = ub(d, 2 * w) * sb(s, 2 * w);
        let hi = ub(d, 2 * w + 1) * sb(s, 2 * w + 1);
        let sum = (lo + hi).clamp(i16::MIN as i32, i16::MAX as i32);
        out |= ((sum as u16) as u128) << (w * 16);
    }
    out
}

/// PSIGNB/PSIGNW/PSIGND — per `lane_bytes` (1/2/4) lane: negate `d` if `s`<0,
/// zero if `s`==0, else keep. Negation wraps within the lane. Mirrors the
/// lifter.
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
/// (1/2/4). Negative lanes are two's-complement negated within the lane
/// (abs(INT_MIN) wraps to INT_MIN). Mirrors the lifter.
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

/// PALIGNR — concatenation `dst:src` (dst high, src low) forms a 32-byte
/// value; output byte `j` is byte `j + shift` of it, or 0 at index >= 32.
/// Mirrors the lifter.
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
/// `src_bytes` wide) to `dst_bytes`, sign- or zero-extending. Mirrors the
/// lifter.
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
        let ext = if signed && e & sign_bit != 0 { (e | !smask) & dmask } else { e };
        out |= (ext & dmask) << (i * dbits);
    }
    out
}

/// Saturating packed integer add/sub (1- or 2-byte lanes). `flags` bit0=sub,
/// bit1=signed. Mirrors the lifter's `packed_sat`.
fn packed_sat(a: u128, b: u128, flags: u8, lane_bytes: u8) -> u128 {
    let sub = flags & 1 != 0;
    let signed = flags & 2 != 0;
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

/// Packed integer add/sub over `16/lane_bytes` lanes, each modulo
/// `2^(lane_bytes*8)` (wraparound). Mirrors the lifter's `packed_addsub`.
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

/// 64-bit lane move: `kind` 0=MOVQ zero-extend, 1=MOVLHPS, 2=MOVHLPS. `None`
/// for a bad `kind`. Mirrors the lifter's `XmmLaneMove` semantics.
fn lane_move(d: u128, s: u128, kind: u8) -> Option<u128> {
    let lo = u64::MAX as u128;
    Some(match kind {
        0 => s & lo,
        1 => (d & lo) | ((s & lo) << 64),
        2 => (d & (lo << 64)) | (s >> 64),
        _ => return None,
    })
}

/// PUNPCK/UNPCK interleave of the low/high halves of `d` and `s`. Mirrors the
/// lifter's `unpack_lanes`.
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

/// PSHUFD: permute the four 32-bit lanes of `s` by `imm`. Mirrors the lifter.
fn shuffle_pshufd(s: u128, imm: u8) -> u128 {
    let dw = |i: u32| (s >> (i * 32)) & 0xFFFF_FFFF;
    let mut out = 0u128;
    for i in 0..4u32 {
        let sel = ((imm >> (2 * i)) & 3) as u32;
        out |= dw(sel) << (i * 32);
    }
    out
}

/// SHUFPS/SHUFPD: low half from `d`, high half from `s`, selected by `imm`.
/// Mirrors the lifter's `shuffle_shufp`.
fn shuffle_shufp(d: u128, s: u128, imm: u8, double: bool) -> u128 {
    if double {
        let qw = |x: u128, i: u32| (x >> (i * 64)) & (u64::MAX as u128);
        qw(d, (imm & 1) as u32) | (qw(s, ((imm >> 1) & 1) as u32) << 64)
    } else {
        let dw = |x: u128, i: u32| (x >> (i * 32)) & 0xFFFF_FFFF;
        dw(d, (imm & 3) as u32)
            | (dw(d, ((imm >> 2) & 3) as u32) << 32)
            | (dw(s, ((imm >> 4) & 3) as u32) << 64)
            | (dw(s, ((imm >> 6) & 3) as u32) << 96)
    }
}

/// Packed integer shift over `16/lane_bytes` lanes by `count` (clamped).
/// `kind` 0=shl, 1=shr(logical), 2=sar(arithmetic). `None` for a bad `kind`.
/// Mirrors the lifter's `packed_shift`.
fn packed_shift(a: u128, kind: u8, count: u64, lane_bytes: u8) -> Option<u128> {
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
                2 => {
                    if v & sign_bit != 0 { lane_mask } else { 0 }
                }
                0 | 1 => 0,
                _ => return None,
            }
        } else {
            let c = count as u32;
            match kind {
                0 => (v << c) & lane_mask,
                1 => v >> c,
                2 => {
                    let s = 128 - bits;
                    let sx = ((v << s) as i128) >> s;
                    ((sx >> c) as u128) & lane_mask
                }
                _ => return None,
            }
        };
        out |= r << shift;
    }
    Some(out)
}

/// Sign-mask extraction (MOVMSKPS/PD, PMOVMSKB): `kind` 0=byte, 1=ps, 2=pd.
/// `None` for an out-of-range `kind`. Mirrors the lifter's `xmm_movemask`.
fn xmm_movemask(v: u128, kind: u8) -> Option<u64> {
    let (lanes, stride, bit) = match kind {
        0 => (16u32, 8u32, 7u32),
        1 => (4, 32, 31),
        2 => (2, 64, 63),
        _ => return None,
    };
    let mut mask = 0u64;
    for i in 0..lanes {
        if (v >> (i * stride + bit)) & 1 != 0 {
            mask |= 1u64 << i;
        }
    }
    Some(mask)
}

/// Packed integer compare over `16/lane_bytes` lanes. `gt`=false equality,
/// `gt`=true signed greater-than; each lane → all-ones or all-zeros. Mirrors
/// the lifter's `packed_cmp`.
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

/// 128-bit packed bitwise op: `kind` 0=and, 1=or, 2=xor, 3=andn (`!a & b`).
/// `None` for an out-of-range `kind` (malformed bytecode).
fn xmm_bitop(a: u128, b: u128, kind: u8) -> Option<u128> {
    Some(match kind {
        0 => a & b,
        1 => a | b,
        2 => a ^ b,
        3 => !a & b,
        _ => return None,
    })
}

/// Scalar FP min/max on raw bits (MINSS/SD, MAXSS/SD). Intel `(a OP b)?a:b`
/// semantics; returns the chosen operand's exact bits. Mirrors the lifter.
fn fp_minmax(a: u64, b: u64, is_max: bool, dbl: bool) -> u64 {
    let take_a = if dbl {
        let (x, y) = (f64::from_bits(a), f64::from_bits(b));
        if is_max { x > y } else { x < y }
    } else {
        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
        if is_max { x > y } else { x < y }
    };
    if take_a { a } else { b }
}

/// Scalar square root on raw bits (SQRTSD/SQRTSS). Rust's `sqrt` lowers to
/// the SSE instruction on x86-64, so NaN/negative results match the hardware.
fn fp_sqrt(src_bits: u64, dbl: bool) -> u64 {
    if dbl {
        f64::from_bits(src_bits).sqrt().to_bits()
    } else {
        f32::from_bits(src_bits as u32).sqrt().to_bits() as u64
    }
}

/// Packed FP sqrt (SQRTPS/SQRTPD): sqrt each lane. Mirrors the lifter.
fn fp_packed_sqrt(src: u128, dbl: bool) -> u128 {
    let (lanes, bits) = if dbl { (2u32, 64u32) } else { (4u32, 32u32) };
    let lane_mask: u128 = (1u128 << bits) - 1;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let s = ((src >> shift) & lane_mask) as u64;
        out |= ((fp_sqrt(s, dbl) as u128) & lane_mask) << shift;
    }
    out
}

/// Packed FP min/max (MINPS/MAXPS/MINPD/MAXPD): per-lane [`fp_minmax`].
/// Mirrors the lifter.
fn fp_packed_minmax(a: u128, b: u128, is_max: bool, dbl: bool) -> u128 {
    let (lanes, bits) = if dbl { (2u32, 64u32) } else { (4u32, 32u32) };
    let lane_mask: u128 = (1u128 << bits) - 1;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let av = ((a >> shift) & lane_mask) as u64;
        let bv = ((b >> shift) & lane_mask) as u64;
        out |= ((fp_minmax(av, bv, is_max, dbl) as u128) & lane_mask) << shift;
    }
    out
}

/// One lane of a CMPPS/CMPPD-style predicate compare (`imm[2:0]`:
/// EQ/LT/LE/UNORD/NEQ/NLT/NLE/ORD). Mirrors the lifter.
#[allow(clippy::neg_cmp_op_on_partial_ord)] // NLT/NLE are deliberately !(x<y)/!(x<=y): true for NaN, matching x86.
fn fp_cmp_lane(a: u64, b: u64, imm: u8, dbl: bool) -> bool {
    if dbl {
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

/// CMPPS/CMPPD/CMPSS/CMPSD mask. `scalar` compares only the low lane and
/// preserves `dst`'s upper bits. Mirrors the lifter.
fn fp_cmp_mask(dst: u128, src: u128, imm: u8, dbl: bool, scalar: bool) -> u128 {
    let bits = if dbl { 64u32 } else { 32 };
    let lane_mask: u128 = if dbl { u64::MAX as u128 } else { 0xFFFF_FFFF };
    if scalar {
        let t = fp_cmp_lane((dst & lane_mask) as u64, (src & lane_mask) as u64, imm, dbl);
        let low = if t { lane_mask } else { 0 };
        return (dst & !lane_mask) | low;
    }
    let lanes = 128 / bits;
    let mut out = 0u128;
    for i in 0..lanes {
        let shift = i * bits;
        let x = ((dst >> shift) & lane_mask) as u64;
        let y = ((src >> shift) & lane_mask) as u64;
        if fp_cmp_lane(x, y, imm, dbl) {
            out |= lane_mask << shift;
        }
    }
    out
}

/// Scalar FP→FP conversion on raw bits → `(result_bits, dst_bytes)`.
/// `to_double`=true widens single→double (exact); false narrows double→single
/// (round-to-nearest). Matches the lifter's `Machine`.
fn fp_cvt_f2f(src_bits: u64, to_double: bool) -> (u64, u8) {
    if to_double {
        (f64::from(f32::from_bits(src_bits as u32)).to_bits(), 8)
    } else {
        ((f64::from_bits(src_bits) as f32).to_bits() as u64, 4)
    }
}

/// Scalar FP compare (UCOMIS/COMIS) → `(zf, pf, cf)` as 0/1 words. Matches
/// the lifter's `fp_compare`: unordered→all set, a<b→cf, a==b→zf, else none.
fn fp_compare(a: u64, b: u64, dbl: bool) -> (u64, u64, u64) {
    let (unordered, lt, eq) = if dbl {
        let x = f64::from_bits(a);
        let y = f64::from_bits(b);
        (x.is_nan() || y.is_nan(), x < y, x == y)
    } else {
        let x = f32::from_bits(a as u32);
        let y = f32::from_bits(b as u32);
        (x.is_nan() || y.is_nan(), x < y, x == y)
    };
    if unordered {
        (1, 1, 1)
    } else if lt {
        (0, 0, 1)
    } else if eq {
        (1, 0, 0)
    } else {
        (0, 0, 0)
    }
}
/// x86 shift-count mask: 6 bits for 64-bit operands, 5 bits otherwise.
fn cmask(bytes: u8) -> u64 {
    if bytes >= 8 {
        0x3F
    } else {
        0x1F
    }
}
/// Sign-extend the low `bytes*8` bits of `v` to a 128-bit signed integer.
fn sxt128(v: u64, bytes: u8) -> i128 {
    let bits = wbits(bytes);
    if bits == 64 {
        (v as i64) as i128
    } else {
        let s = 64 - bits;
        (((v << s) as i64) >> s) as i128
    }
}
/// Reinterpret the low `bits` bits of a `u128` as signed two's complement,
/// sign-extended to a full `i128` (for the `2*width`-bit DIV/IDIV dividend,
/// which can span the full 128 bits at `width` = 8 bytes).
fn sxt128_wide(v: u128, bits: u32) -> i128 {
    if bits >= 128 {
        v as i128
    } else {
        let s = 128 - bits;
        ((v << s) as i128) >> s
    }
}
/// Unsigned `(hi:lo) / divisor` at `width` bytes: `(quotient, remainder)`, or
/// `None` on divisor 0 or a quotient that does not fit back in `width` bits
/// (`#DE`).
fn udivrem(hi: u64, lo: u64, divisor: u64, w: u8) -> Option<(u64, u64)> {
    if divisor == 0 {
        return None;
    }
    let combined = ((hi as u128) << wbits(w)) | (lo as u128);
    let d = divisor as u128;
    let q = combined / d;
    let r = combined % d;
    if q > wmask(w) as u128 {
        return None;
    }
    Some((q as u64, r as u64))
}
/// Signed `(hi:lo) / divisor` at `width` bytes: `(quotient, remainder)`, or
/// `None` on divisor 0, the `i128::MIN / -1` degenerate case (which would
/// overflow even a 128-bit division), or a quotient that does not fit back
/// in `width` bits (`#DE`).
fn sdivrem(hi: u64, lo: u64, divisor: u64, w: u8) -> Option<(u64, u64)> {
    if divisor == 0 {
        return None;
    }
    let combined = ((hi as u128) << wbits(w)) | (lo as u128);
    let dividend = sxt128_wide(combined, wbits(w) * 2);
    let divisor_s = sxt128(divisor, w);
    if dividend == i128::MIN && divisor_s == -1 {
        return None;
    }
    let q = dividend / divisor_s;
    let r = dividend % divisor_s;
    let bits = wbits(w);
    let qmin = -(1i128 << (bits - 1));
    let qmax = (1i128 << (bits - 1)) - 1;
    if q < qmin || q > qmax {
        return None;
    }
    Some((q as u64 & wmask(w), r as u64 & wmask(w)))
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

/// A forward/backward jump destination, resolved to a bytecode offset by
/// [`Builder::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(usize);

#[derive(Debug, Clone, Copy)]
enum FixupKind {
    /// A 4-byte offset (a direct `JMP`).
    U32,
    /// An 8-byte offset stored in a `MOV_IMM` immediate (a label address).
    U64,
}

/// Emits [`Program`] bytecode and hands out fresh virtual registers.
#[derive(Debug, Default)]
pub struct Builder {
    code: Vec<u8>,
    next_reg: u16,
    /// `labels[id]` is the bound offset, or `None` until [`Builder::bind`].
    labels: Vec<Option<usize>>,
    /// Pending patches: `(byte position, label id, width)`.
    fixups: Vec<(usize, usize, FixupKind)>,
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
    pub fn call_native(&mut self, addr_reg: Reg) {
        self.u8(CALL_NATIVE);
        self.r(addr_reg);
    }
    pub fn jmp_native(&mut self, addr_reg: Reg) {
        self.u8(JMP_NATIVE);
        self.r(addr_reg);
    }
    pub fn cpuid_native(&mut self) {
        self.u8(CPUID);
    }
    pub fn rdtsc_native(&mut self, with_pid: bool) {
        self.u8(RDTSC);
        self.u8(with_pid as u8);
    }
    pub fn xgetbv_native(&mut self) {
        self.u8(XGETBV);
    }
    pub fn xmm_mov_rr(&mut self, dst: u8, src: u8, fpw: u8) {
        self.u8(XMM_MOV_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(fpw);
    }
    pub fn xmm_load(&mut self, dst: u8, addr: Reg, fpw: u8) {
        self.u8(XMM_LOAD);
        self.u8(dst);
        self.r(addr);
        self.u8(fpw);
    }
    pub fn xmm_store(&mut self, addr: Reg, src: u8, fpw: u8) {
        self.u8(XMM_STORE);
        self.r(addr);
        self.u8(src);
        self.u8(fpw);
    }
    pub fn xmm_arith_rr(&mut self, dst: u8, src: u8, kind: u8, dbl: bool) {
        self.u8(XMM_ARITH_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(kind);
        self.u8(dbl as u8);
    }
    pub fn xmm_arith_rm(&mut self, dst: u8, addr: Reg, kind: u8, dbl: bool) {
        self.u8(XMM_ARITH_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(kind);
        self.u8(dbl as u8);
    }
    pub fn xmm_farith_p_rr(&mut self, dst: u8, src: u8, kind: u8, dbl: bool) {
        self.u8(XMM_FARITH_P_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(kind);
        self.u8(dbl as u8);
    }
    pub fn xmm_farith_p_rm(&mut self, dst: u8, addr: Reg, kind: u8, dbl: bool) {
        self.u8(XMM_FARITH_P_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(kind);
        self.u8(dbl as u8);
    }
    pub fn xmm_fhaddsub_rr(&mut self, dst: u8, src: u8, sub: bool, dbl: bool) {
        self.u8(XMM_FHADDSUB_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(sub as u8);
        self.u8(dbl as u8);
    }
    pub fn xmm_fhaddsub_rm(&mut self, dst: u8, addr: Reg, sub: bool, dbl: bool) {
        self.u8(XMM_FHADDSUB_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(sub as u8);
        self.u8(dbl as u8);
    }
    pub fn xmm_cvt_packed_rr(&mut self, dst: u8, src: u8, kind: u8) {
        self.u8(XMM_CVT_PACKED_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(kind);
    }
    pub fn xmm_cvt_packed_rm(&mut self, dst: u8, addr: Reg, kind: u8) {
        self.u8(XMM_CVT_PACKED_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(kind);
    }
    pub fn xmm_clmul_rr(&mut self, dst: u8, src: u8, imm: u8) {
        self.u8(XMM_CLMUL_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
    }
    pub fn xmm_clmul_rm(&mut self, dst: u8, addr: Reg, imm: u8) {
        self.u8(XMM_CLMUL_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
    }
    pub fn xmm_phminpos_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PHMINPOS_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_phminpos_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PHMINPOS_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_mpsadbw_rr(&mut self, dst: u8, src: u8, imm: u8) {
        self.u8(XMM_MPSADBW_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
    }
    pub fn xmm_mpsadbw_rm(&mut self, dst: u8, addr: Reg, imm: u8) {
        self.u8(XMM_MPSADBW_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
    }
    pub fn crc32(&mut self, dst: Reg, src: Reg, nbytes: u8) {
        self.u8(CRC32);
        self.r(dst);
        self.r(src);
        self.u8(nbytes);
    }
    pub fn bswap(&mut self, dst: Reg, src: Reg, nbytes: u8) {
        self.u8(BSWAP);
        self.r(dst);
        self.r(src);
        self.u8(nbytes);
    }
    pub fn bextr(&mut self, dst: Reg, src: Reg, control: Reg, nbytes: u8) {
        self.u8(BEXTR);
        self.r(dst);
        self.r(src);
        self.r(control);
        self.u8(nbytes);
    }
    pub fn bzhi(&mut self, dst: Reg, src: Reg, index: Reg, cf: Reg, nbytes: u8) {
        self.u8(BZHI);
        self.r(dst);
        self.r(src);
        self.r(index);
        self.r(cf);
        self.u8(nbytes);
    }
    pub fn pdep(&mut self, dst: Reg, src: Reg, mask: Reg, nbytes: u8) {
        self.u8(PDEP);
        self.r(dst);
        self.r(src);
        self.r(mask);
        self.u8(nbytes);
    }
    pub fn pext(&mut self, dst: Reg, src: Reg, mask: Reg, nbytes: u8) {
        self.u8(PEXT);
        self.r(dst);
        self.r(src);
        self.r(mask);
        self.u8(nbytes);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_cmp_rr(&mut self, cf: Reg, pf: Reg, zf: Reg, src1: u8, src2: u8, dbl: bool) {
        self.u8(XMM_CMP_RR);
        self.r(cf);
        self.r(pf);
        self.r(zf);
        self.u8(src1);
        self.u8(src2);
        self.u8(dbl as u8);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_cmp_rm(&mut self, cf: Reg, pf: Reg, zf: Reg, src1: u8, addr: Reg, dbl: bool) {
        self.u8(XMM_CMP_RM);
        self.r(cf);
        self.r(pf);
        self.r(zf);
        self.u8(src1);
        self.r(addr);
        self.u8(dbl as u8);
    }
    pub fn xmm_cvt_i2f(&mut self, dst: u8, src: Reg, src64: bool, to_double: bool) {
        self.u8(XMM_CVT_I2F);
        self.u8(dst);
        self.r(src);
        self.u8(src64 as u8);
        self.u8(to_double as u8);
    }
    pub fn xmm_cvt_f2f_rr(&mut self, dst: u8, src: u8, to_double: bool) {
        self.u8(XMM_CVT_F2F_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(to_double as u8);
    }
    pub fn xmm_cvt_f2f_rm(&mut self, dst: u8, addr: Reg, to_double: bool) {
        self.u8(XMM_CVT_F2F_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(to_double as u8);
    }
    pub fn xmm_cvt_f2i_rr(&mut self, dst: Reg, src: u8, from_double: bool, truncate: bool, dst64: bool) {
        self.u8(XMM_CVT_F2I_RR);
        self.r(dst);
        self.u8(src);
        self.u8(from_double as u8);
        self.u8(truncate as u8);
        self.u8(dst64 as u8);
    }
    pub fn xmm_cvt_f2i_rm(&mut self, dst: Reg, addr: Reg, from_double: bool, truncate: bool, dst64: bool) {
        self.u8(XMM_CVT_F2I_RM);
        self.r(dst);
        self.r(addr);
        self.u8(from_double as u8);
        self.u8(truncate as u8);
        self.u8(dst64 as u8);
    }
    pub fn xmm_sqrt_rr(&mut self, dst: u8, src: u8, dbl: bool) {
        self.u8(XMM_SQRT_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(dbl as u8);
    }
    pub fn xmm_sqrt_rm(&mut self, dst: u8, addr: Reg, dbl: bool) {
        self.u8(XMM_SQRT_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(dbl as u8);
    }
    pub fn xmm_minmax_rr(&mut self, dst: u8, src: u8, is_max: bool, dbl: bool) {
        self.u8(XMM_MINMAX_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(is_max as u8);
        self.u8(dbl as u8);
    }
    pub fn xmm_minmax_rm(&mut self, dst: u8, addr: Reg, is_max: bool, dbl: bool) {
        self.u8(XMM_MINMAX_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(is_max as u8);
        self.u8(dbl as u8);
    }
    pub fn xmm_fsqrt_p_rr(&mut self, dst: u8, src: u8, dbl: bool) {
        self.u8(XMM_FSQRT_P_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(dbl as u8);
    }
    pub fn xmm_fsqrt_p_rm(&mut self, dst: u8, addr: Reg, dbl: bool) {
        self.u8(XMM_FSQRT_P_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(dbl as u8);
    }
    pub fn xmm_fminmax_p_rr(&mut self, dst: u8, src: u8, is_max: bool, dbl: bool) {
        self.u8(XMM_FMINMAX_P_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(is_max as u8);
        self.u8(dbl as u8);
    }
    pub fn xmm_fminmax_p_rm(&mut self, dst: u8, addr: Reg, is_max: bool, dbl: bool) {
        self.u8(XMM_FMINMAX_P_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(is_max as u8);
        self.u8(dbl as u8);
    }
    pub fn xmm_fcmp_rr(&mut self, dst: u8, src: u8, imm: u8, dbl: bool, scalar: bool) {
        self.u8(XMM_FCMP_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
        self.u8(dbl as u8);
        self.u8(scalar as u8);
    }
    pub fn xmm_fcmp_rm(&mut self, dst: u8, addr: Reg, imm: u8, dbl: bool, scalar: bool) {
        self.u8(XMM_FCMP_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
        self.u8(dbl as u8);
        self.u8(scalar as u8);
    }
    pub fn bt_mem_reg(&mut self, addr: Reg, idx: Reg, wbytes: u8, kind: u8, cf: Reg) {
        self.u8(BT_MEM_REG);
        self.r(addr);
        self.r(idx);
        self.u8(wbytes);
        self.u8(kind);
        self.r(cf);
    }
    pub fn maskmovdqu(&mut self, data: u8, mask: u8, rdi: Reg) {
        self.u8(MASKMOVDQU);
        self.u8(data);
        self.u8(mask);
        self.r(rdi);
    }
    pub fn xmm_byteshift(&mut self, dst: u8, left: bool, count: u8) {
        self.u8(XMM_BYTESHIFT);
        self.u8(dst);
        self.u8(left as u8);
        self.u8(count);
    }
    pub fn xmm_bit_rr(&mut self, dst: u8, src: u8, kind: u8) {
        self.u8(XMM_BIT_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(kind);
    }
    pub fn xmm_bit_rm(&mut self, dst: u8, addr: Reg, kind: u8) {
        self.u8(XMM_BIT_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(kind);
    }
    pub fn xmm_padd_rr(&mut self, dst: u8, src: u8, sub: bool, lane_bytes: u8) {
        self.u8(XMM_PADD_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(sub as u8);
        self.u8(lane_bytes);
    }
    pub fn xmm_padd_rm(&mut self, dst: u8, addr: Reg, sub: bool, lane_bytes: u8) {
        self.u8(XMM_PADD_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(sub as u8);
        self.u8(lane_bytes);
    }
    pub fn xmm_pcmp_rr(&mut self, dst: u8, src: u8, gt: bool, lane_bytes: u8) {
        self.u8(XMM_PCMP_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(gt as u8);
        self.u8(lane_bytes);
    }
    pub fn xmm_pcmp_rm(&mut self, dst: u8, addr: Reg, gt: bool, lane_bytes: u8) {
        self.u8(XMM_PCMP_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(gt as u8);
        self.u8(lane_bytes);
    }
    pub fn xmm_movmsk(&mut self, dst: Reg, src: u8, kind: u8) {
        self.u8(XMM_MOVMSK);
        self.r(dst);
        self.u8(src);
        self.u8(kind);
    }
    pub fn xmm_pshift_imm(&mut self, dst: u8, kind: u8, lane_bytes: u8, count: u8) {
        self.u8(XMM_PSHIFT_IMM);
        self.u8(dst);
        self.u8(kind);
        self.u8(lane_bytes);
        self.u8(count);
    }
    pub fn xmm_pshift_rr(&mut self, dst: u8, count_xmm: u8, kind: u8, lane_bytes: u8) {
        self.u8(XMM_PSHIFT_RR);
        self.u8(dst);
        self.u8(count_xmm);
        self.u8(kind);
        self.u8(lane_bytes);
    }
    pub fn xmm_pshift_rm(&mut self, dst: u8, addr: Reg, kind: u8, lane_bytes: u8) {
        self.u8(XMM_PSHIFT_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(kind);
        self.u8(lane_bytes);
    }
    pub fn xmm_from_gpr(&mut self, dst: u8, src: Reg, width: u8) {
        self.u8(XMM_FROM_GPR);
        self.u8(dst);
        self.r(src);
        self.u8(width);
    }
    pub fn xmm_to_gpr(&mut self, dst: Reg, src: u8, width: u8) {
        self.u8(XMM_TO_GPR);
        self.r(dst);
        self.u8(src);
        self.u8(width);
    }
    pub fn xmm_pshufd(&mut self, dst: u8, src: u8, imm: u8) {
        self.u8(XMM_PSHUFD);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
    }
    pub fn xmm_shufp(&mut self, dst: u8, src: u8, imm: u8, double: bool) {
        self.u8(XMM_SHUFP);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
        self.u8(double as u8);
    }
    pub fn xmm_unpck(&mut self, dst: u8, src: u8, high: bool, lane_bytes: u8) {
        self.u8(XMM_UNPCK);
        self.u8(dst);
        self.u8(src);
        self.u8(high as u8);
        self.u8(lane_bytes);
    }
    pub fn xmm_lanemove(&mut self, dst: u8, src: u8, kind: u8) {
        self.u8(XMM_LANEMOVE);
        self.u8(dst);
        self.u8(src);
        self.u8(kind);
    }
    pub fn xmm_psat_rr(&mut self, dst: u8, src: u8, flags: u8, lane_bytes: u8) {
        self.u8(XMM_PSAT_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(flags);
        self.u8(lane_bytes);
    }
    pub fn xmm_psat_rm(&mut self, dst: u8, addr: Reg, flags: u8, lane_bytes: u8) {
        self.u8(XMM_PSAT_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(flags);
        self.u8(lane_bytes);
    }
    pub fn xmm_pmul_rr(&mut self, dst: u8, src: u8, kind: u8) {
        self.u8(XMM_PMUL_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(kind);
    }
    pub fn xmm_pmul_rm(&mut self, dst: u8, addr: Reg, kind: u8) {
        self.u8(XMM_PMUL_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(kind);
    }
    pub fn xmm_pack_rr(&mut self, dst: u8, src: u8, flags: u8) {
        self.u8(XMM_PACK_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(flags);
    }
    pub fn xmm_pack_rm(&mut self, dst: u8, addr: Reg, flags: u8) {
        self.u8(XMM_PACK_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(flags);
    }
    pub fn xmm_pminmax_rr(&mut self, dst: u8, src: u8, flags: u8, lane_bytes: u8) {
        self.u8(XMM_PMINMAX_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(flags);
        self.u8(lane_bytes);
    }
    pub fn xmm_pminmax_rm(&mut self, dst: u8, addr: Reg, flags: u8, lane_bytes: u8) {
        self.u8(XMM_PMINMAX_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(flags);
        self.u8(lane_bytes);
    }
    pub fn xmm_pavg_rr(&mut self, dst: u8, src: u8, lane_bytes: u8) {
        self.u8(XMM_PAVG_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(lane_bytes);
    }
    pub fn xmm_pavg_rm(&mut self, dst: u8, addr: Reg, lane_bytes: u8) {
        self.u8(XMM_PAVG_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(lane_bytes);
    }
    pub fn xmm_pmaddwd_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PMADDWD_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_pmaddwd_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PMADDWD_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_pmuludq_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PMULUDQ_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_pmuludq_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PMULUDQ_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_pmuldq_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PMULDQ_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_pmuldq_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PMULDQ_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_aesenc_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_AESENC_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_aesenc_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_AESENC_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_aesenclast_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_AESENCLAST_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_aesenclast_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_AESENCLAST_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_aesdec_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_AESDEC_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_aesdec_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_AESDEC_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_aesdeclast_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_AESDECLAST_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_aesdeclast_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_AESDECLAST_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_aesimc_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_AESIMC_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_aesimc_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_AESIMC_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_aeskeygen_rr(&mut self, dst: u8, src: u8, imm: u8) {
        self.u8(XMM_AESKEYGEN_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
    }
    pub fn xmm_aeskeygen_rm(&mut self, dst: u8, addr: Reg, imm: u8) {
        self.u8(XMM_AESKEYGEN_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
    }
    pub fn xmm_insertps_rr(&mut self, dst: u8, src: u8, imm: u8) {
        self.u8(XMM_INSERTPS_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
    }
    pub fn xmm_insertps_rm(&mut self, dst: u8, addr: Reg, imm: u8) {
        self.u8(XMM_INSERTPS_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpistri_rr(&mut self, dst: Reg, s1: u8, s2: u8, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPISTRI_RR);
        self.r(dst);
        self.u8(s1);
        self.u8(s2);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpistri_rm(&mut self, dst: Reg, s1: u8, addr: Reg, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPISTRI_RM);
        self.r(dst);
        self.u8(s1);
        self.r(addr);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpistrm_rr(&mut self, s1: u8, s2: u8, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPISTRM_RR);
        self.u8(s1);
        self.u8(s2);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpistrm_rm(&mut self, s1: u8, addr: Reg, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPISTRM_RM);
        self.u8(s1);
        self.r(addr);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpestri_rr(&mut self, dst: Reg, s1: u8, s2: u8, eax: Reg, edx: Reg, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPESTRI_RR);
        self.r(dst);
        self.u8(s1);
        self.u8(s2);
        self.r(eax);
        self.r(edx);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpestri_rm(&mut self, dst: Reg, s1: u8, addr: Reg, eax: Reg, edx: Reg, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPESTRI_RM);
        self.r(dst);
        self.u8(s1);
        self.r(addr);
        self.r(eax);
        self.r(edx);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpestrm_rr(&mut self, s1: u8, s2: u8, eax: Reg, edx: Reg, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPESTRM_RR);
        self.u8(s1);
        self.u8(s2);
        self.r(eax);
        self.r(edx);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn xmm_pcmpestrm_rm(&mut self, s1: u8, addr: Reg, eax: Reg, edx: Reg, cf: Reg, zf: Reg, sf: Reg, of: Reg, imm: u8) {
        self.u8(XMM_PCMPESTRM_RM);
        self.u8(s1);
        self.r(addr);
        self.r(eax);
        self.r(edx);
        self.r(cf);
        self.r(zf);
        self.r(sf);
        self.r(of);
        self.u8(imm);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn cmpxchg8b(&mut self, addr: Reg, rax: Reg, rbx: Reg, rcx: Reg, rdx: Reg, zf: Reg) {
        self.u8(CMPXCHG8B);
        self.r(addr);
        self.r(rax);
        self.r(rbx);
        self.r(rcx);
        self.r(rdx);
        self.r(zf);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn cmpxchg16b(&mut self, addr: Reg, rax: Reg, rbx: Reg, rcx: Reg, rdx: Reg, zf: Reg) {
        self.u8(CMPXCHG16B);
        self.r(addr);
        self.r(rax);
        self.r(rbx);
        self.r(rcx);
        self.r(rdx);
        self.r(zf);
    }
    pub fn xmm_psadbw_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PSADBW_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_psadbw_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PSADBW_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_pshufb_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PSHUFB_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_pshufb_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PSHUFB_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_pabs_rr(&mut self, dst: u8, src: u8, lane_bytes: u8) {
        self.u8(XMM_PABS_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(lane_bytes);
    }
    pub fn xmm_pabs_rm(&mut self, dst: u8, addr: Reg, lane_bytes: u8) {
        self.u8(XMM_PABS_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(lane_bytes);
    }
    pub fn xmm_palignr_rr(&mut self, dst: u8, src: u8, shift: u8) {
        self.u8(XMM_PALIGNR_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(shift);
    }
    pub fn xmm_palignr_rm(&mut self, dst: u8, addr: Reg, shift: u8) {
        self.u8(XMM_PALIGNR_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(shift);
    }
    pub fn xmm_pmovx_rr(&mut self, dst: u8, src: u8, src_bytes: u8, dst_bytes: u8, signed: bool) {
        self.u8(XMM_PMOVX_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(src_bytes);
        self.u8(dst_bytes);
        self.u8(signed as u8);
    }
    pub fn xmm_insert(&mut self, dst: u8, src: Reg, elem_bytes: u8, index: u8) {
        self.u8(XMM_INSERT);
        self.u8(dst);
        self.r(src);
        self.u8(elem_bytes);
        self.u8(index);
    }
    pub fn xmm_extract(&mut self, dst: Reg, src: u8, elem_bytes: u8, index: u8) {
        self.u8(XMM_EXTRACT);
        self.r(dst);
        self.u8(src);
        self.u8(elem_bytes);
        self.u8(index);
    }
    pub fn xmm_ptest(&mut self, dst: u8, src: u8, zf: Reg, cf: Reg) {
        self.u8(XMM_PTEST);
        self.u8(dst);
        self.u8(src);
        self.r(zf);
        self.r(cf);
    }
    pub fn xmm_haddsub_rr(&mut self, dst: u8, src: u8, flags: u8, lane_bytes: u8) {
        self.u8(XMM_HADDSUB_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(flags);
        self.u8(lane_bytes);
    }
    pub fn xmm_haddsub_rm(&mut self, dst: u8, addr: Reg, flags: u8, lane_bytes: u8) {
        self.u8(XMM_HADDSUB_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(flags);
        self.u8(lane_bytes);
    }
    pub fn xmm_psign_rr(&mut self, dst: u8, src: u8, lane_bytes: u8) {
        self.u8(XMM_PSIGN_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(lane_bytes);
    }
    pub fn xmm_psign_rm(&mut self, dst: u8, addr: Reg, lane_bytes: u8) {
        self.u8(XMM_PSIGN_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(lane_bytes);
    }
    pub fn xmm_pmaddubsw_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PMADDUBSW_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_pmaddubsw_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PMADDUBSW_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_pmulhrsw_rr(&mut self, dst: u8, src: u8) {
        self.u8(XMM_PMULHRSW_RR);
        self.u8(dst);
        self.u8(src);
    }
    pub fn xmm_pmulhrsw_rm(&mut self, dst: u8, addr: Reg) {
        self.u8(XMM_PMULHRSW_RM);
        self.u8(dst);
        self.r(addr);
    }
    pub fn xmm_blendimm_rr(&mut self, dst: u8, src: u8, imm: u8, lane_bytes: u8) {
        self.u8(XMM_BLENDIMM_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
        self.u8(lane_bytes);
    }
    pub fn xmm_blendimm_rm(&mut self, dst: u8, addr: Reg, imm: u8, lane_bytes: u8) {
        self.u8(XMM_BLENDIMM_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
        self.u8(lane_bytes);
    }
    pub fn xmm_blendvar_rr(&mut self, dst: u8, src: u8, mask: u8, lane_bytes: u8) {
        self.u8(XMM_BLENDVAR_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(mask);
        self.u8(lane_bytes);
    }
    pub fn xmm_blendvar_rm(&mut self, dst: u8, addr: Reg, mask: u8, lane_bytes: u8) {
        self.u8(XMM_BLENDVAR_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(mask);
        self.u8(lane_bytes);
    }
    pub fn xmm_round_rr(&mut self, dst: u8, src: u8, flags: u8, mode: u8) {
        self.u8(XMM_ROUND_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(flags);
        self.u8(mode);
    }
    pub fn xmm_round_rm(&mut self, dst: u8, addr: Reg, flags: u8, mode: u8) {
        self.u8(XMM_ROUND_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(flags);
        self.u8(mode);
    }
    pub fn xmm_dp_rr(&mut self, dst: u8, src: u8, imm: u8, double: bool) {
        self.u8(XMM_DP_RR);
        self.u8(dst);
        self.u8(src);
        self.u8(imm);
        self.u8(double as u8);
    }
    pub fn xmm_dp_rm(&mut self, dst: u8, addr: Reg, imm: u8, double: bool) {
        self.u8(XMM_DP_RM);
        self.u8(dst);
        self.r(addr);
        self.u8(imm);
        self.u8(double as u8);
    }
    pub fn bsf(&mut self, dst: Reg, src: Reg, zf: Reg, width: MemWidth) {
        self.u8(BSF);
        self.r(dst);
        self.r(src);
        self.r(zf);
        self.u8(width as u8);
    }
    pub fn bsr(&mut self, dst: Reg, src: Reg, zf: Reg, width: MemWidth) {
        self.u8(BSR);
        self.r(dst);
        self.r(src);
        self.r(zf);
        self.u8(width as u8);
    }
    pub fn popcnt(&mut self, dst: Reg, src: Reg, zf: Reg, width: MemWidth) {
        self.u8(POPCNT);
        self.r(dst);
        self.r(src);
        self.r(zf);
        self.u8(width as u8);
    }
    pub fn lzcnt(&mut self, dst: Reg, src: Reg, cf: Reg, zf: Reg, width: MemWidth) {
        self.u8(LZCNT);
        self.r(dst);
        self.r(src);
        self.r(cf);
        self.r(zf);
        self.u8(width as u8);
    }
    pub fn tzcnt(&mut self, dst: Reg, src: Reg, cf: Reg, zf: Reg, width: MemWidth) {
        self.u8(TZCNT);
        self.r(dst);
        self.r(src);
        self.r(cf);
        self.r(zf);
        self.u8(width as u8);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn shld(
        &mut self, dst: Reg, src: Reg, count: Reg,
        cf: Reg, sf: Reg, zf: Reg, pf: Reg, width: MemWidth,
    ) {
        self.u8(SHLD);
        self.r(dst); self.r(src); self.r(count);
        self.r(cf); self.r(sf); self.r(zf); self.r(pf);
        self.u8(width as u8);
    }
    #[allow(clippy::too_many_arguments)]
    pub fn shrd(
        &mut self, dst: Reg, src: Reg, count: Reg,
        cf: Reg, sf: Reg, zf: Reg, pf: Reg, width: MemWidth,
    ) {
        self.u8(SHRD);
        self.r(dst); self.r(src); self.r(count);
        self.r(cf); self.r(sf); self.r(zf); self.r(pf);
        self.u8(width as u8);
    }

    // --- labels + jumps ---

    /// Create an unbound label.
    pub fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }
    /// Bind `label` to the current position.
    pub fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.code.len());
    }
    /// Emit `MOV_IMM dst, <offset of label>` (offset patched in `finish`).
    pub fn mov_label(&mut self, dst: Reg, label: Label) {
        self.u8(MOV_IMM);
        self.r(dst);
        let pos = self.code.len();
        self.u64v(0);
        self.fixups.push((pos, label.0, FixupKind::U64));
    }
    /// Unconditional direct jump to `label`.
    pub fn jmp(&mut self, label: Label) {
        self.u8(JMP);
        let pos = self.code.len();
        self.code.extend_from_slice(&0u32.to_le_bytes());
        self.fixups.push((pos, label.0, FixupKind::U32));
    }
    /// Computed (indirect) jump: `ip = reg[target]`.
    pub fn jmp_reg(&mut self, target: Reg) {
        self.u8(JMP_REG);
        self.r(target);
    }

    /// Conditional branch **without a conditional-jump opcode**: if the 0/1
    /// value in `cond` is 1, jump to `taken`, else fall through. Built as
    /// `target = fallthrough + (NEG(cond) & (taken - fallthrough))` followed by
    /// a computed `JMP_REG` — the decomposition the mandate (2C.2) calls for.
    pub fn jcc(&mut self, cond: Reg, taken: Label) {
        let fallthrough = self.new_label();
        let rft = self.reg();
        let rlt = self.reg();
        let rdelta = self.reg();
        let rmask = self.reg();
        let rsel = self.reg();
        let rtarget = self.reg();
        self.mov_label(rft, fallthrough);
        self.mov_label(rlt, taken);
        self.sub(rdelta, rlt, rft); // delta = taken - fallthrough
        self.neg(rmask, cond); // cond 0 -> 0, 1 -> all-ones
        self.and(rsel, rmask, rdelta); // delta if taken, else 0
        self.add(rtarget, rft, rsel);
        self.jmp_reg(rtarget);
        self.bind(fallthrough);
    }

    // --- flag producers (write 0/1) ---

    fn flag3(&mut self, op: u8, dst: Reg, a: Reg, b: Reg) {
        self.u8(op);
        self.r(dst);
        self.r(a);
        self.r(b);
    }
    pub fn fzero(&mut self, dst: Reg, v: Reg, width: MemWidth) {
        self.u8(FZERO);
        self.r(dst);
        self.r(v);
        self.u8(width as u8);
    }
    pub fn fsign(&mut self, dst: Reg, v: Reg, width: MemWidth) {
        self.u8(FSIGN);
        self.r(dst);
        self.r(v);
        self.u8(width as u8);
    }
    pub fn fparity(&mut self, dst: Reg, v: Reg) {
        self.u8(FPARITY);
        self.r(dst);
        self.r(v);
    }
    pub fn fcarry_add(&mut self, dst: Reg, a: Reg, b: Reg, width: MemWidth) {
        self.flag3(FCARRY_ADD, dst, a, b);
        self.u8(width as u8);
    }
    pub fn fcarry_sub(&mut self, dst: Reg, a: Reg, b: Reg, width: MemWidth) {
        self.flag3(FCARRY_SUB, dst, a, b);
        self.u8(width as u8);
    }
    pub fn fovf_add(&mut self, dst: Reg, a: Reg, b: Reg, res: Reg, width: MemWidth) {
        self.u8(FOVF_ADD);
        self.r(dst);
        self.r(a);
        self.r(b);
        self.r(res);
        self.u8(width as u8);
    }
    pub fn fovf_sub(&mut self, dst: Reg, a: Reg, b: Reg, res: Reg, width: MemWidth) {
        self.u8(FOVF_SUB);
        self.r(dst);
        self.r(a);
        self.r(b);
        self.r(res);
        self.u8(width as u8);
    }
    pub fn faux_add(&mut self, dst: Reg, a: Reg, b: Reg) {
        self.flag3(FAUX_ADD, dst, a, b);
    }
    pub fn faux_sub(&mut self, dst: Reg, a: Reg, b: Reg) {
        self.flag3(FAUX_SUB, dst, a, b);
    }
    pub fn fcarry_addc(&mut self, dst: Reg, a: Reg, b: Reg, cin: Reg, width: MemWidth) {
        self.u8(FCARRY_ADDC);
        self.r(dst);
        self.r(a);
        self.r(b);
        self.r(cin);
        self.u8(width as u8);
    }
    pub fn fcarry_subc(&mut self, dst: Reg, a: Reg, b: Reg, cin: Reg, width: MemWidth) {
        self.u8(FCARRY_SUBC);
        self.r(dst);
        self.r(a);
        self.r(b);
        self.r(cin);
        self.u8(width as u8);
    }
    pub fn faux_addc(&mut self, dst: Reg, a: Reg, b: Reg, cin: Reg) {
        self.u8(FAUX_ADDC);
        self.r(dst);
        self.r(a);
        self.r(b);
        self.r(cin);
    }
    pub fn faux_subc(&mut self, dst: Reg, a: Reg, b: Reg, cin: Reg) {
        self.u8(FAUX_SUBC);
        self.r(dst);
        self.r(a);
        self.r(b);
        self.r(cin);
    }
    fn shift(&mut self, op: u8, dst: Reg, src: Reg, cnt: Reg, width: MemWidth) {
        self.u8(op);
        self.r(dst);
        self.r(src);
        self.r(cnt);
        self.u8(width as u8);
    }
    pub fn shl(&mut self, dst: Reg, src: Reg, cnt: Reg, width: MemWidth) {
        self.shift(SHL, dst, src, cnt, width);
    }
    pub fn shr(&mut self, dst: Reg, src: Reg, cnt: Reg, width: MemWidth) {
        self.shift(SHR, dst, src, cnt, width);
    }
    pub fn sar(&mut self, dst: Reg, src: Reg, cnt: Reg, width: MemWidth) {
        self.shift(SAR, dst, src, cnt, width);
    }
    pub fn mul_lo(&mut self, dst: Reg, a: Reg, b: Reg, width: MemWidth) {
        self.flag3(MUL_LO, dst, a, b);
        self.u8(width as u8);
    }
    pub fn imul_ovf(&mut self, dst: Reg, a: Reg, b: Reg, width: MemWidth) {
        self.flag3(IMUL_OVF, dst, a, b);
        self.u8(width as u8);
    }
    pub fn mul_hi(&mut self, dst: Reg, a: Reg, b: Reg, width: MemWidth) {
        self.flag3(MUL_HI, dst, a, b);
        self.u8(width as u8);
    }
    pub fn imul_hi(&mut self, dst: Reg, a: Reg, b: Reg, width: MemWidth) {
        self.flag3(IMUL_HI, dst, a, b);
        self.u8(width as u8);
    }
    fn divop(&mut self, op: u8, dst: Reg, hi: Reg, lo: Reg, divisor: Reg, width: MemWidth) {
        self.u8(op);
        self.r(dst);
        self.r(hi);
        self.r(lo);
        self.r(divisor);
        self.u8(width as u8);
    }
    pub fn div_q(&mut self, dst: Reg, hi: Reg, lo: Reg, divisor: Reg, width: MemWidth) {
        self.divop(DIV_Q, dst, hi, lo, divisor, width);
    }
    pub fn div_r(&mut self, dst: Reg, hi: Reg, lo: Reg, divisor: Reg, width: MemWidth) {
        self.divop(DIV_R, dst, hi, lo, divisor, width);
    }
    pub fn idiv_q(&mut self, dst: Reg, hi: Reg, lo: Reg, divisor: Reg, width: MemWidth) {
        self.divop(IDIV_Q, dst, hi, lo, divisor, width);
    }
    pub fn idiv_r(&mut self, dst: Reg, hi: Reg, lo: Reg, divisor: Reg, width: MemWidth) {
        self.divop(IDIV_R, dst, hi, lo, divisor, width);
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

    /// Finish, producing a [`Program`]. Resolves all label fixups and appends a
    /// `HALT` if the last op was not already one.
    ///
    /// Panics if a referenced label was never bound — a construction bug, not a
    /// runtime condition.
    pub fn finish(mut self) -> Program {
        if self.code.last() != Some(&HALT) {
            self.u8(HALT);
        }
        for (pos, label, kind) in &self.fixups {
            let off = self.labels[*label]
                .unwrap_or_else(|| panic!("label {label} referenced but never bound"));
            match kind {
                FixupKind::U32 => {
                    self.code[*pos..*pos + 4].copy_from_slice(&(off as u32).to_le_bytes());
                }
                FixupKind::U64 => {
                    self.code[*pos..*pos + 8].copy_from_slice(&(off as u64).to_le_bytes());
                }
            }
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
    /// The 16 XMM registers, each a full 128-bit value. A separate bank from
    /// the integer `regs` file (FP opcodes address it by a 0..=15 index).
    pub xmm: Vec<u128>,
    pub mem: HashMap<u64, u8>,
    /// When `true`, `LOAD`/`STORE` hit **real process memory** at the absolute
    /// address (raw pointer access) instead of the sparse `mem` map. This is
    /// the mode the embedded runtime uses so a virtualized function reads and
    /// writes its actual stack and data; the default (`false`) keeps the
    /// isolated sparse model used for differential testing.
    pub raw_memory: bool,
    /// Bytecode offset to resume from after a serviceable VM-exit (CPUID,
    /// RDTSC, XGETBV, CALL_NATIVE). Set to the instruction *after* the exiting
    /// one just before `run`/`resume` returns the exit error, so the outer
    /// loop can service the exit and call [`Vm::resume`] to continue.
    pub resume_ip: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    BadOpcode(u8),
    BadWidth(u8),
    Truncated,
    BadRegister(Reg),
    StepLimit,
    /// `DIV_Q`/`DIV_R`/`IDIV_Q`/`IDIV_R` hit divisor 0 or a quotient that
    /// does not fit back in the operand width — the real CPU's `#DE` fault,
    /// which aborts the run the same way a real divide-by-zero or overflow
    /// aborts execution.
    DivideFault,
    /// The bytecode executed a `CALL_NATIVE` instruction. The outer stub
    /// should perform a native call to the given address and re-enter the VM.
    CallNative(u64),
    /// The bytecode executed a `JMP_NATIVE` instruction — tail-call /
    /// indirect jump to external code. The VM does not resume.
    JmpNative(u64),
    /// The bytecode executed a `CPUID` instruction. The outer stub should
    /// read EAX/ECX, execute the real `cpuid`, write EAX/EBX/ECX/EDX back,
    /// and re-enter the VM.
    CpuidNative,
    /// The bytecode executed an `RDTSC`/`RDTSCP` instruction (`true` =
    /// RDTSCP). The outer stub should execute the real instruction, write
    /// EDX:EAX (and ECX for RDTSCP) back, and re-enter the VM.
    RdtscNative(bool),
    /// The bytecode executed an `XGETBV` instruction. The outer stub should
    /// read ECX, execute the real `xgetbv`, write EDX:EAX back, and
    /// re-enter the VM.
    XgetbvNative,
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VmError::BadOpcode(b) => write!(f, "bad opcode 0x{b:02X}"),
            VmError::BadWidth(b) => write!(f, "bad memory width {b}"),
            VmError::Truncated => write!(f, "bytecode truncated mid-instruction"),
            VmError::BadRegister(r) => write!(f, "register {r} out of range"),
            VmError::StepLimit => write!(f, "exceeded step limit"),
            VmError::DivideFault => write!(f, "divide fault (#DE): divisor 0 or quotient overflow"),
            VmError::CallNative(a) => write!(f, "call native 0x{a:016X}"),
            VmError::JmpNative(a) => write!(f, "jmp native 0x{a:016X}"),
            VmError::CpuidNative => write!(f, "cpuid native"),
            VmError::RdtscNative(p) => write!(f, "rdtsc{} native", if *p { "p" } else { "" }),
            VmError::XgetbvNative => write!(f, "xgetbv native"),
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
    fn u32(&mut self) -> Result<u32, VmError> {
        let mut v = 0u32;
        for i in 0..4 {
            v |= (self.u8()? as u32) << (8 * i);
        }
        Ok(v)
    }
    fn u64v(&mut self) -> Result<u64, VmError> {
        let mut v = 0u64;
        for i in 0..8 {
            v |= (self.u8()? as u64) << (8 * i);
        }
        Ok(v)
    }
    fn width(&mut self) -> Result<u8, VmError> {
        let b = self.u8()?;
        if matches!(b, 1 | 2 | 4 | 8) {
            Ok(b)
        } else {
            Err(VmError::BadWidth(b))
        }
    }
    /// Read a single-byte XMM register index. 0..=15 are the architectural
    /// XMM registers; 16 is a transient scratch the compiler uses to lower
    /// VEX 3-operand (non-destructive) ops without clobbering an input. The
    /// scratch is never transferred to/from the native `Ctx`.
    fn xmm(&mut self) -> Result<u8, VmError> {
        let b = self.u8()?;
        if b < 17 {
            Ok(b)
        } else {
            Err(VmError::BadRegister(b as Reg))
        }
    }
    /// Read a floating-point / packed move width byte (4, 8, or 16 bytes).
    fn fpw(&mut self) -> Result<u8, VmError> {
        let b = self.u8()?;
        if matches!(b, 4 | 8 | 16) {
            Ok(b)
        } else {
            Err(VmError::BadWidth(b))
        }
    }
    /// Read a packed-integer lane-width byte (1, 2, 4, or 8 bytes).
    fn lane(&mut self) -> Result<u8, VmError> {
        let b = self.u8()?;
        if matches!(b, 1 | 2 | 4 | 8) {
            Ok(b)
        } else {
            Err(VmError::BadWidth(b))
        }
    }
}

impl Vm {
    /// A machine with `n_regs` zeroed registers and empty memory.
    pub fn new(n_regs: usize) -> Self {
        Vm {
            regs: vec![0; n_regs],
            xmm: vec![0u128; 17], // 0..=15 arch + 16 = VEX scratch
            mem: HashMap::new(),
            raw_memory: false,
            resume_ip: 0,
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
            let a = addr.wrapping_add(i);
            let b = if self.raw_memory {
                // SAFETY: in raw mode the VM runs as the real function, so `a`
                // is an address that function would itself access; the embedded
                // runtime only enables this when that invariant holds.
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::read(a as *const u8)
                }
            } else {
                *self.mem.get(&a).unwrap_or(&0)
            };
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
            let a = addr.wrapping_add(i);
            let byte = (val >> (8 * i)) as u8;
            if self.raw_memory {
                // SAFETY: see `load_mem`.
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::write(a as *mut u8, byte);
                }
            } else {
                self.mem.insert(a, byte);
            }
        }
    }

    fn get_xmm(&self, x: u8) -> u128 {
        self.xmm.get(x as usize).copied().unwrap_or(0)
    }
    fn set_xmm(&mut self, x: u8, v: u128) {
        if let Some(slot) = self.xmm.get_mut(x as usize) {
            *slot = v;
        }
    }

    /// Read `nbytes` (1..=16) little-endian bytes from `addr` into a u128.
    fn load_mem128(&self, addr: u64, nbytes: u8) -> u128 {
        let mut v = 0u128;
        for i in 0..nbytes as u64 {
            let a = addr.wrapping_add(i);
            let b = if self.raw_memory {
                // SAFETY: see `load_mem`.
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::read(a as *const u8)
                }
            } else {
                *self.mem.get(&a).unwrap_or(&0)
            };
            v |= (b as u128) << (8 * i);
        }
        v
    }

    /// Write the low `nbytes` (1..=16) little-endian bytes of `val` to `addr`.
    fn store_mem128(&mut self, addr: u64, nbytes: u8, val: u128) {
        for i in 0..nbytes as u64 {
            let a = addr.wrapping_add(i);
            let byte = (val >> (8 * i)) as u8;
            if self.raw_memory {
                // SAFETY: see `load_mem`.
                #[allow(unsafe_code)]
                unsafe {
                    core::ptr::write(a as *mut u8, byte);
                }
            } else {
                self.mem.insert(a, byte);
            }
        }
    }

    /// Run `prog` to completion (HALT, end of code, or the step guard), from
    /// the start. On a serviceable VM-exit the returned error
    /// leaves [`Vm::resume_ip`] pointing at the next instruction; the caller
    /// services the exit and calls [`Vm::resume`] to continue.
    pub fn run(&mut self, prog: &Program) -> Result<(), VmError> {
        self.resume_ip = 0;
        self.run_from(prog, 0)
    }

    /// Continue a program previously stopped by a serviceable VM-exit, from
    /// the saved [`Vm::resume_ip`]. Register/XMM/memory state persists in
    /// `self`, so only the instruction pointer is restored.
    pub fn resume(&mut self, prog: &Program) -> Result<(), VmError> {
        let ip = self.resume_ip;
        self.run_from(prog, ip)
    }

    fn run_from(&mut self, prog: &Program, start_ip: usize) -> Result<(), VmError> {
        if self.regs.len() < prog.n_regs {
            self.regs.resize(prog.n_regs, 0);
        }
        if self.xmm.len() < 17 {
            self.xmm.resize(17, 0); // 0..=15 arch + 16 = VEX 3-operand scratch
        }
        const MAX_STEPS: u64 = 100_000_000;
        let mut c = Cursor {
            code: &prog.code,
            ip: start_ip,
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
                JMP => {
                    let off = c.u32()? as usize;
                    c.ip = off;
                }
                JMP_REG => {
                    let r = c.reg()?;
                    c.ip = self.get(r)? as usize;
                }
                FZERO => {
                    let (d, v, w) = (c.reg()?, c.reg()?, c.width()?);
                    let z = (self.get(v)? & wmask(w)) == 0;
                    self.set(d, z as u64)?;
                }
                FSIGN => {
                    let (d, v, w) = (c.reg()?, c.reg()?, c.width()?);
                    let s = (self.get(v)? & wsign(w)) != 0;
                    self.set(d, s as u64)?;
                }
                FPARITY => {
                    let (d, v) = (c.reg()?, c.reg()?);
                    let p = (self.get(v)? & 0xFF).count_ones().is_multiple_of(2);
                    self.set(d, p as u64)?;
                }
                FCARRY_ADD => {
                    let (d, a, b, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let (a, b) = (self.get(a)? & wmask(w), self.get(b)? & wmask(w));
                    let carry = ((a as u128 + b as u128) >> wbits(w)) & 1;
                    self.set(d, carry as u64)?;
                }
                FCARRY_SUB => {
                    let (d, a, b, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let (a, b) = (self.get(a)? & wmask(w), self.get(b)? & wmask(w));
                    self.set(d, (a < b) as u64)?;
                }
                FOVF_ADD => {
                    let (d, a, b, res, w) =
                        (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let s = wsign(w);
                    let (sa, sb, sr) = (
                        self.get(a)? & s != 0,
                        self.get(b)? & s != 0,
                        self.get(res)? & s != 0,
                    );
                    self.set(d, ((sa == sb) && (sr != sa)) as u64)?;
                }
                FOVF_SUB => {
                    let (d, a, b, res, w) =
                        (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let s = wsign(w);
                    let (sa, sb, sr) = (
                        self.get(a)? & s != 0,
                        self.get(b)? & s != 0,
                        self.get(res)? & s != 0,
                    );
                    self.set(d, ((sa != sb) && (sr != sa)) as u64)?;
                }
                FAUX_ADD => {
                    let (d, a, b) = (c.reg()?, c.reg()?, c.reg()?);
                    let (a, b) = (self.get(a)? & 0xF, self.get(b)? & 0xF);
                    self.set(d, ((a + b) > 0xF) as u64)?;
                }
                FAUX_SUB => {
                    let (d, a, b) = (c.reg()?, c.reg()?, c.reg()?);
                    let (a, b) = (self.get(a)? & 0xF, self.get(b)? & 0xF);
                    self.set(d, (a < b) as u64)?;
                }
                FCARRY_ADDC => {
                    let (d, a, b, cin, w) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let (a, b) = (self.get(a)? & wmask(w), self.get(b)? & wmask(w));
                    let cin = self.get(cin)? & 1;
                    let carry = ((a as u128 + b as u128 + cin as u128) >> wbits(w)) & 1;
                    self.set(d, carry as u64)?;
                }
                FCARRY_SUBC => {
                    let (d, a, b, cin, w) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let (a, b) = (self.get(a)? & wmask(w), self.get(b)? & wmask(w));
                    let cin = self.get(cin)? & 1;
                    self.set(d, ((a as u128) < (b as u128 + cin as u128)) as u64)?;
                }
                FAUX_ADDC => {
                    let (d, a, b, cin) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let (a, b) = (self.get(a)? & 0xF, self.get(b)? & 0xF);
                    let cin = self.get(cin)? & 1;
                    self.set(d, ((a + b + cin) > 0xF) as u64)?;
                }
                FAUX_SUBC => {
                    let (d, a, b, cin) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let (a, b) = (self.get(a)? & 0xF, self.get(b)? & 0xF);
                    let cin = self.get(cin)? & 1;
                    self.set(d, (a < (b + cin)) as u64)?;
                }
                SHL => {
                    let (d, s, cnt, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let n = (self.get(cnt)? & cmask(w)) as u32;
                    let sm = self.get(s)? & wmask(w);
                    self.set(d, sm.wrapping_shl(n) & wmask(w))?;
                }
                SHR => {
                    let (d, s, cnt, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let n = (self.get(cnt)? & cmask(w)) as u32;
                    let sm = self.get(s)? & wmask(w);
                    self.set(d, sm.wrapping_shr(n))?;
                }
                SAR => {
                    let (d, s, cnt, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let n = (self.get(cnt)? & cmask(w)) as u32;
                    // sign-extend the width-bit value, arithmetic-shift, re-mask.
                    let bits = wbits(w);
                    let sm = self.get(s)? & wmask(w);
                    let sx = ((sm << (64 - bits)) as i64) >> (64 - bits);
                    let r = (sx >> n.min(63)) as u64;
                    self.set(d, r & wmask(w))?;
                }
                MUL_LO => {
                    let (d, a, b, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let p = self.get(a)?.wrapping_mul(self.get(b)?);
                    self.set(d, p & wmask(w))?;
                }
                IMUL_OVF => {
                    let (d, a, b, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let pa = sxt128(self.get(a)?, w);
                    let pb = sxt128(self.get(b)?, w);
                    let p = pa * pb;
                    let lo = (p as u64) & wmask(w);
                    let fits = p == sxt128(lo, w);
                    self.set(d, (!fits) as u64)?;
                }
                MUL_HI => {
                    let (d, a, b, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let a = (self.get(a)? & wmask(w)) as u128;
                    let b = (self.get(b)? & wmask(w)) as u128;
                    let hi = ((a * b) >> wbits(w)) as u64 & wmask(w);
                    self.set(d, hi)?;
                }
                IMUL_HI => {
                    let (d, a, b, w) = (c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let a = sxt128(self.get(a)?, w);
                    let b = sxt128(self.get(b)?, w);
                    let hi = ((a * b) >> wbits(w)) as u64 & wmask(w);
                    self.set(d, hi)?;
                }
                DIV_Q => {
                    let (d, hi, lo, dv, w) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let hi = self.get(hi)? & wmask(w);
                    let lo = self.get(lo)? & wmask(w);
                    let dv = self.get(dv)? & wmask(w);
                    match udivrem(hi, lo, dv, w) {
                        Some((q, _)) => self.set(d, q)?,
                        None => return Err(VmError::DivideFault),
                    }
                }
                DIV_R => {
                    let (d, hi, lo, dv, w) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let hi = self.get(hi)? & wmask(w);
                    let lo = self.get(lo)? & wmask(w);
                    let dv = self.get(dv)? & wmask(w);
                    match udivrem(hi, lo, dv, w) {
                        Some((_, r)) => self.set(d, r)?,
                        None => return Err(VmError::DivideFault),
                    }
                }
                IDIV_Q => {
                    let (d, hi, lo, dv, w) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let hi = self.get(hi)? & wmask(w);
                    let lo = self.get(lo)? & wmask(w);
                    let dv = self.get(dv)? & wmask(w);
                    match sdivrem(hi, lo, dv, w) {
                        Some((q, _)) => self.set(d, q)?,
                        None => return Err(VmError::DivideFault),
                    }
                }
                IDIV_R => {
                    let (d, hi, lo, dv, w) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.width()?);
                    let hi = self.get(hi)? & wmask(w);
                    let lo = self.get(lo)? & wmask(w);
                    let dv = self.get(dv)? & wmask(w);
                    match sdivrem(hi, lo, dv, w) {
                        Some((_, r)) => self.set(d, r)?,
                        None => return Err(VmError::DivideFault),
                    }
                }
                CALL_NATIVE => {
                    let addr = self.get(c.reg()?)?;
                    self.resume_ip = c.ip;
                    return Err(VmError::CallNative(addr));
                }
                JMP_NATIVE => {
                    let addr = self.get(c.reg()?)?;
                    return Err(VmError::JmpNative(addr));
                }
                CPUID => {
                    self.resume_ip = c.ip;
                    return Err(VmError::CpuidNative);
                }
                RDTSC => {
                    let with_pid = c.u8()? != 0;
                    self.resume_ip = c.ip;
                    return Err(VmError::RdtscNative(with_pid));
                }
                XGETBV => {
                    self.resume_ip = c.ip;
                    return Err(VmError::XgetbvNative);
                }
                XMM_MOV_RR => {
                    let (d, s, w) = (c.xmm()?, c.xmm()?, c.fpw()?);
                    let mask = xmm_mask128(w);
                    let sval = self.get_xmm(s) & mask;
                    if w == 16 {
                        self.set_xmm(d, sval);
                    } else {
                        // reg-reg scalar: preserve destination's upper bits.
                        let cur = self.get_xmm(d);
                        self.set_xmm(d, (cur & !mask) | sval);
                    }
                }
                XMM_LOAD => {
                    let (d, addr_reg, w) = (c.xmm()?, c.reg()?, c.fpw()?);
                    let addr = self.get(addr_reg)?;
                    let val = self.load_mem128(addr, w);
                    // mem→reg: upper bits are zeroed for scalar, full for 16.
                    self.set_xmm(d, val & xmm_mask128(w));
                }
                XMM_STORE => {
                    let (addr_reg, s, w) = (c.reg()?, c.xmm()?, c.fpw()?);
                    let addr = self.get(addr_reg)?;
                    let val = self.get_xmm(s);
                    self.store_mem128(addr, w, val);
                }
                XMM_ARITH_RR => {
                    let (d, s, kind, dbl) = (c.xmm()?, c.xmm()?, c.u8()?, c.u8()? != 0);
                    let nbytes = if dbl { 8 } else { 4 };
                    let mask = xmm_mask128(nbytes);
                    let a = (self.get_xmm(d) & mask) as u64;
                    let b = (self.get_xmm(s) & mask) as u64;
                    let r = fp_scalar(a, b, kind, dbl).ok_or(VmError::BadOpcode(kind))?;
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((r as u128) & mask));
                }
                XMM_ARITH_RM => {
                    let (d, addr_reg, kind, dbl) = (c.xmm()?, c.reg()?, c.u8()?, c.u8()? != 0);
                    let nbytes = if dbl { 8 } else { 4 };
                    let addr = self.get(addr_reg)?;
                    let mask = xmm_mask128(nbytes);
                    let a = (self.get_xmm(d) & mask) as u64;
                    let b = (self.load_mem128(addr, nbytes) & mask) as u64;
                    let r = fp_scalar(a, b, kind, dbl).ok_or(VmError::BadOpcode(kind))?;
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((r as u128) & mask));
                }
                XMM_FARITH_P_RR => {
                    let (d, s, kind, dbl) = (c.xmm()?, c.xmm()?, c.u8()?, c.u8()? != 0);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, fp_arith_packed(a, b, kind, dbl).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_FARITH_P_RM => {
                    let (d, addr_reg, kind, dbl) = (c.xmm()?, c.reg()?, c.u8()?, c.u8()? != 0);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, fp_arith_packed(a, b, kind, dbl).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_FHADDSUB_RR => {
                    let (d, s, sub, dbl) = (c.xmm()?, c.xmm()?, c.u8()? != 0, c.u8()? != 0);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, fp_haddsub_packed(a, b, sub, dbl));
                }
                XMM_FHADDSUB_RM => {
                    let (d, addr_reg, sub, dbl) = (c.xmm()?, c.reg()?, c.u8()? != 0, c.u8()? != 0);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, fp_haddsub_packed(a, b, sub, dbl));
                }
                XMM_CVT_PACKED_RR => {
                    let (d, s, kind) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, fp_cvt_packed(sv, kind));
                }
                XMM_CVT_PACKED_RM => {
                    let (d, addr_reg, kind) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, fp_cvt_packed(sv, kind));
                }
                XMM_CLMUL_RR => {
                    let (d, s, imm) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, clmul_select(a, b, imm));
                }
                XMM_CLMUL_RM => {
                    let (d, addr_reg, imm) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, clmul_select(a, b, imm));
                }
                XMM_PHMINPOS_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, phminposuw(sv));
                }
                XMM_PHMINPOS_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, phminposuw(sv));
                }
                XMM_MPSADBW_RR => {
                    let (d, s, imm) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, mpsadbw(a, b, imm));
                }
                XMM_MPSADBW_RM => {
                    let (d, addr_reg, imm) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, mpsadbw(a, b, imm));
                }
                CRC32 => {
                    let dst = c.reg()?;
                    let data = self.get(c.reg()?)?;
                    let nbytes = c.u8()?;
                    let crc_in = (self.get(dst)? & 0xFFFF_FFFF) as u32;
                    self.set(dst, crc32_accumulate(crc_in, data, nbytes as u32) as u64)?;
                }
                BSWAP => {
                    let dst = c.reg()?;
                    let src = self.get(c.reg()?)?;
                    let nbytes = c.u8()?;
                    let r = match nbytes {
                        8 => src.swap_bytes(),
                        2 => ((src & 0xFF) << 8) | ((src >> 8) & 0xFF),
                        _ => (src as u32).swap_bytes() as u64, // 4
                    };
                    self.set(dst, r)?;
                }
                BEXTR => {
                    let dst = c.reg()?;
                    let src = self.get(c.reg()?)?;
                    let control = self.get(c.reg()?)?;
                    let nbytes = c.u8()?;
                    self.set(dst, bextr_extract(src, control, nbytes as u32))?;
                }
                BZHI => {
                    let dst = c.reg()?;
                    let src = self.get(c.reg()?)?;
                    let index = self.get(c.reg()?)?;
                    let cf = c.reg()?;
                    let nbytes = c.u8()?;
                    let (r, carry) = bzhi_compute(src, index, nbytes as u32);
                    self.set(dst, r)?;
                    self.set(cf, carry as u64)?;
                }
                PDEP => {
                    let dst = c.reg()?;
                    let src = self.get(c.reg()?)?;
                    let mask = self.get(c.reg()?)?;
                    let nbytes = c.u8()?;
                    self.set(dst, pdep_bits(src, mask, nbytes as u32))?;
                }
                PEXT => {
                    let dst = c.reg()?;
                    let src = self.get(c.reg()?)?;
                    let mask = self.get(c.reg()?)?;
                    let nbytes = c.u8()?;
                    self.set(dst, pext_bits(src, mask, nbytes as u32))?;
                }
                XMM_CMP_RR => {
                    let (cf, pf, zf) = (c.reg()?, c.reg()?, c.reg()?);
                    let (s1, s2, dbl) = (c.xmm()?, c.xmm()?, c.u8()? != 0);
                    let mask = xmm_mask128(if dbl { 8 } else { 4 });
                    let a = (self.get_xmm(s1) & mask) as u64;
                    let b = (self.get_xmm(s2) & mask) as u64;
                    let (z, p, cy) = fp_compare(a, b, dbl);
                    self.set(zf, z)?;
                    self.set(pf, p)?;
                    self.set(cf, cy)?;
                }
                XMM_CMP_RM => {
                    let (cf, pf, zf) = (c.reg()?, c.reg()?, c.reg()?);
                    let (s1, addr_reg, dbl) = (c.xmm()?, c.reg()?, c.u8()? != 0);
                    let nbytes = if dbl { 8 } else { 4 };
                    let addr = self.get(addr_reg)?;
                    let mask = xmm_mask128(nbytes);
                    let a = (self.get_xmm(s1) & mask) as u64;
                    let b = (self.load_mem128(addr, nbytes) & mask) as u64;
                    let (z, p, cy) = fp_compare(a, b, dbl);
                    self.set(zf, z)?;
                    self.set(pf, p)?;
                    self.set(cf, cy)?;
                }
                XMM_CVT_I2F => {
                    let (d, src_reg, src64, to_double) =
                        (c.xmm()?, c.reg()?, c.u8()? != 0, c.u8()? != 0);
                    let raw = self.get(src_reg)?;
                    let ival: i64 = if src64 {
                        raw as i64
                    } else {
                        (raw as u32) as i32 as i64
                    };
                    let (bits, nbytes) = if to_double {
                        ((ival as f64).to_bits(), 8u8)
                    } else {
                        ((ival as f32).to_bits() as u64, 4u8)
                    };
                    let mask = xmm_mask128(nbytes);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_CVT_F2F_RR => {
                    let (d, s, to_double) = (c.xmm()?, c.xmm()?, c.u8()? != 0);
                    let src_bytes = if to_double { 4 } else { 8 };
                    let src_bits = (self.get_xmm(s) & xmm_mask128(src_bytes)) as u64;
                    let (bits, dst_bytes) = fp_cvt_f2f(src_bits, to_double);
                    let mask = xmm_mask128(dst_bytes);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_CVT_F2F_RM => {
                    let (d, addr_reg, to_double) = (c.xmm()?, c.reg()?, c.u8()? != 0);
                    let src_bytes = if to_double { 4 } else { 8 };
                    let addr = self.get(addr_reg)?;
                    let src_bits = self.load_mem128(addr, src_bytes) as u64;
                    let (bits, dst_bytes) = fp_cvt_f2f(src_bits, to_double);
                    let mask = xmm_mask128(dst_bytes);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_CVT_F2I_RR => {
                    let d = c.reg()?;
                    let (s, from_double, truncate, dst64) =
                        (c.xmm()?, c.u8()? != 0, c.u8()? != 0, c.u8()? != 0);
                    let src_bytes = if from_double { 8 } else { 4 };
                    let bits = (self.get_xmm(s) & xmm_mask128(src_bytes)) as u64;
                    let val = if from_double {
                        f64::from_bits(bits)
                    } else {
                        f32::from_bits(bits as u32) as f64
                    };
                    self.set(d, fp_to_int(val, truncate, dst64))?;
                }
                XMM_CVT_F2I_RM => {
                    let d = c.reg()?;
                    let (addr_reg, from_double, truncate, dst64) =
                        (c.reg()?, c.u8()? != 0, c.u8()? != 0, c.u8()? != 0);
                    let src_bytes = if from_double { 8 } else { 4 };
                    let addr = self.get(addr_reg)?;
                    let bits = self.load_mem128(addr, src_bytes) as u64;
                    let val = if from_double {
                        f64::from_bits(bits)
                    } else {
                        f32::from_bits(bits as u32) as f64
                    };
                    self.set(d, fp_to_int(val, truncate, dst64))?;
                }
                XMM_SQRT_RR => {
                    let (d, s, dbl) = (c.xmm()?, c.xmm()?, c.u8()? != 0);
                    let mask = xmm_mask128(if dbl { 8 } else { 4 });
                    let src_bits = (self.get_xmm(s) & mask) as u64;
                    let bits = fp_sqrt(src_bits, dbl);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_SQRT_RM => {
                    let (d, addr_reg, dbl) = (c.xmm()?, c.reg()?, c.u8()? != 0);
                    let nbytes = if dbl { 8 } else { 4 };
                    let addr = self.get(addr_reg)?;
                    let src_bits = self.load_mem128(addr, nbytes) as u64;
                    let bits = fp_sqrt(src_bits, dbl);
                    let mask = xmm_mask128(nbytes);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_MINMAX_RR => {
                    let (d, s, is_max, dbl) = (c.xmm()?, c.xmm()?, c.u8()? != 0, c.u8()? != 0);
                    let mask = xmm_mask128(if dbl { 8 } else { 4 });
                    let a = (self.get_xmm(d) & mask) as u64;
                    let b = (self.get_xmm(s) & mask) as u64;
                    let bits = fp_minmax(a, b, is_max, dbl);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_MINMAX_RM => {
                    let (d, addr_reg, is_max, dbl) = (c.xmm()?, c.reg()?, c.u8()? != 0, c.u8()? != 0);
                    let nbytes = if dbl { 8 } else { 4 };
                    let addr = self.get(addr_reg)?;
                    let mask = xmm_mask128(nbytes);
                    let a = (self.get_xmm(d) & mask) as u64;
                    let b = (self.load_mem128(addr, nbytes) & mask) as u64;
                    let bits = fp_minmax(a, b, is_max, dbl);
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !mask) | ((bits as u128) & mask));
                }
                XMM_FSQRT_P_RR => {
                    let (d, s, dbl) = (c.xmm()?, c.xmm()?, c.u8()? != 0);
                    self.set_xmm(d, fp_packed_sqrt(self.get_xmm(s), dbl));
                }
                XMM_FSQRT_P_RM => {
                    let (d, addr_reg, dbl) = (c.xmm()?, c.reg()?, c.u8()? != 0);
                    let addr = self.get(addr_reg)?;
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, fp_packed_sqrt(b, dbl));
                }
                XMM_FMINMAX_P_RR => {
                    let (d, s, is_max, dbl) = (c.xmm()?, c.xmm()?, c.u8()? != 0, c.u8()? != 0);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, fp_packed_minmax(a, b, is_max, dbl));
                }
                XMM_FMINMAX_P_RM => {
                    let (d, addr_reg, is_max, dbl) =
                        (c.xmm()?, c.reg()?, c.u8()? != 0, c.u8()? != 0);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, fp_packed_minmax(a, b, is_max, dbl));
                }
                XMM_FCMP_RR => {
                    let (d, s, imm, dbl, scalar) =
                        (c.xmm()?, c.xmm()?, c.u8()?, c.u8()? != 0, c.u8()? != 0);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, fp_cmp_mask(a, b, imm, dbl, scalar));
                }
                XMM_FCMP_RM => {
                    let (d, addr_reg, imm, dbl, scalar) =
                        (c.xmm()?, c.reg()?, c.u8()?, c.u8()? != 0, c.u8()? != 0);
                    let addr = self.get(addr_reg)?;
                    let nbytes = if scalar {
                        if dbl { 8 } else { 4 }
                    } else {
                        16
                    };
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, nbytes);
                    self.set_xmm(d, fp_cmp_mask(a, b, imm, dbl, scalar));
                }
                BT_MEM_REG => {
                    let (addr_reg, idx_reg, wbytes, kind, cf) =
                        (c.reg()?, c.reg()?, c.u8()?, c.u8()?, c.reg()?);
                    let base = self.get(addr_reg)?;
                    let raw = self.get(idx_reg)?;
                    let shift = 64 - (wbytes as u32 * 8);
                    let r = ((raw << shift) as i64) >> shift; // sign-extend to i64
                    let byte_addr = base.wrapping_add(r.div_euclid(8) as u64);
                    let bit = r.rem_euclid(8) as u32;
                    let val = self.load_mem(byte_addr, MemWidth::B1, false);
                    self.set(cf, (val >> bit) & 1)?;
                    let newval = match kind {
                        1 => Some(val | (1u64 << bit)),
                        2 => Some(val & !(1u64 << bit)),
                        3 => Some(val ^ (1u64 << bit)),
                        _ => None,
                    };
                    if let Some(nv) = newval {
                        self.store_mem(byte_addr, MemWidth::B1, nv);
                    }
                }
                MASKMOVDQU => {
                    let (data_x, mask_x, rdi) = (c.xmm()?, c.xmm()?, c.reg()?);
                    let base = self.get(rdi)?;
                    let d = self.get_xmm(data_x);
                    let mk = self.get_xmm(mask_x);
                    for i in 0..16u64 {
                        if (mk >> (8 * i + 7)) & 1 != 0 {
                            let byte = ((d >> (8 * i)) & 0xFF) as u64;
                            self.store_mem(base.wrapping_add(i), MemWidth::B1, byte);
                        }
                    }
                }
                XMM_BYTESHIFT => {
                    let (dst, left, count) = (c.xmm()?, c.u8()? != 0, c.u8()?);
                    let v = self.get_xmm(dst);
                    let n = (count as u32).min(16) * 8;
                    let r = if n >= 128 {
                        0
                    } else if left {
                        v << n
                    } else {
                        v >> n
                    };
                    self.set_xmm(dst, r);
                }
                XMM_BIT_RR => {
                    let (d, s, kind) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, xmm_bitop(a, b, kind).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_BIT_RM => {
                    let (d, addr_reg, kind) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, xmm_bitop(a, b, kind).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_PADD_RR => {
                    let (d, s, sub, lane) = (c.xmm()?, c.xmm()?, c.u8()? != 0, c.lane()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_addsub(a, b, sub, lane));
                }
                XMM_PADD_RM => {
                    let (d, addr_reg, sub, lane) = (c.xmm()?, c.reg()?, c.u8()? != 0, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_addsub(a, b, sub, lane));
                }
                XMM_PCMP_RR => {
                    let (d, s, gt, lane) = (c.xmm()?, c.xmm()?, c.u8()? != 0, c.lane()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_cmp(a, b, gt, lane));
                }
                XMM_PCMP_RM => {
                    let (d, addr_reg, gt, lane) = (c.xmm()?, c.reg()?, c.u8()? != 0, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_cmp(a, b, gt, lane));
                }
                XMM_MOVMSK => {
                    let (d, s, kind) = (c.reg()?, c.xmm()?, c.u8()?);
                    let v = self.get_xmm(s);
                    self.set(d, xmm_movemask(v, kind).ok_or(VmError::BadOpcode(kind))?)?;
                }
                XMM_PSHIFT_IMM => {
                    let (d, kind, lane, count) = (c.xmm()?, c.u8()?, c.lane()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let r = packed_shift(a, kind, count as u64, lane).ok_or(VmError::BadOpcode(kind))?;
                    self.set_xmm(d, r);
                }
                XMM_PSHIFT_RR => {
                    let (d, cx, kind, lane) = (c.xmm()?, c.xmm()?, c.u8()?, c.lane()?);
                    let count = (self.get_xmm(cx) & u64::MAX as u128) as u64;
                    let a = self.get_xmm(d);
                    let r = packed_shift(a, kind, count, lane).ok_or(VmError::BadOpcode(kind))?;
                    self.set_xmm(d, r);
                }
                XMM_PSHIFT_RM => {
                    let (d, addr_reg, kind, lane) = (c.xmm()?, c.reg()?, c.u8()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let count = (self.load_mem128(addr, 8) & u64::MAX as u128) as u64;
                    let a = self.get_xmm(d);
                    let r = packed_shift(a, kind, count, lane).ok_or(VmError::BadOpcode(kind))?;
                    self.set_xmm(d, r);
                }
                XMM_FROM_GPR => {
                    let (d, src, width) = (c.xmm()?, c.reg()?, c.u8()?);
                    let mask = if width >= 8 { u64::MAX } else { (1u64 << (width as u32 * 8)) - 1 };
                    let v = self.get(src)? & mask;
                    self.set_xmm(d, v as u128);
                }
                XMM_TO_GPR => {
                    let (d, src, width) = (c.reg()?, c.xmm()?, c.u8()?);
                    let mask: u128 = if width >= 8 { u64::MAX as u128 } else { (1u128 << (width as u32 * 8)) - 1 };
                    let v = (self.get_xmm(src) & mask) as u64;
                    self.set(d, v)?;
                }
                XMM_PSHUFD => {
                    let (d, s, imm) = (c.xmm()?, c.xmm()?, c.u8()?);
                    self.set_xmm(d, shuffle_pshufd(self.get_xmm(s), imm));
                }
                XMM_SHUFP => {
                    let (d, s, imm, double) = (c.xmm()?, c.xmm()?, c.u8()?, c.u8()? != 0);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, shuffle_shufp(dv, sv, imm, double));
                }
                XMM_UNPCK => {
                    let (d, s, high, lane) = (c.xmm()?, c.xmm()?, c.u8()? != 0, c.lane()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, unpack_lanes(dv, sv, high, lane));
                }
                XMM_LANEMOVE => {
                    let (d, s, kind) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, lane_move(dv, sv, kind).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_PSAT_RR => {
                    let (d, s, flags, lane) = (c.xmm()?, c.xmm()?, c.u8()?, c.lane()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_sat(a, b, flags, lane));
                }
                XMM_PSAT_RM => {
                    let (d, addr_reg, flags, lane) = (c.xmm()?, c.reg()?, c.u8()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_sat(a, b, flags, lane));
                }
                XMM_PMUL_RR => {
                    let (d, s, kind) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_mul(a, b, kind).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_PMUL_RM => {
                    let (d, addr_reg, kind) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_mul(a, b, kind).ok_or(VmError::BadOpcode(kind))?);
                }
                XMM_PACK_RR => {
                    let (d, s, flags) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_pack(a, b, flags));
                }
                XMM_PACK_RM => {
                    let (d, addr_reg, flags) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_pack(a, b, flags));
                }
                XMM_PMINMAX_RR => {
                    let (d, s, flags, lane) = (c.xmm()?, c.xmm()?, c.u8()?, c.lane()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_minmax(a, b, flags, lane));
                }
                XMM_PMINMAX_RM => {
                    let (d, addr_reg, flags, lane) = (c.xmm()?, c.reg()?, c.u8()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_minmax(a, b, flags, lane));
                }
                XMM_PAVG_RR => {
                    let (d, s, lane) = (c.xmm()?, c.xmm()?, c.lane()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_avg(a, b, lane));
                }
                XMM_PAVG_RM => {
                    let (d, addr_reg, lane) = (c.xmm()?, c.reg()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_avg(a, b, lane));
                }
                XMM_PMADDWD_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_madd_wd(a, b));
                }
                XMM_PMADDWD_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_madd_wd(a, b));
                }
                XMM_PMULUDQ_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_muludq(a, b));
                }
                XMM_PMULUDQ_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_muludq(a, b));
                }
                XMM_PMULDQ_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_muldq(a, b));
                }
                XMM_PMULDQ_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_muldq(a, b));
                }
                XMM_AESENC_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, aes_enc_round(a, b, false));
                }
                XMM_AESENC_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, aes_enc_round(a, b, false));
                }
                XMM_AESENCLAST_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, aes_enc_round(a, b, true));
                }
                XMM_AESENCLAST_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, aes_enc_round(a, b, true));
                }
                XMM_AESDEC_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, aes_dec_round(a, b, false));
                }
                XMM_AESDEC_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, aes_dec_round(a, b, false));
                }
                XMM_AESDECLAST_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, aes_dec_round(a, b, true));
                }
                XMM_AESDECLAST_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, aes_dec_round(a, b, true));
                }
                XMM_AESIMC_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let v = self.get_xmm(s);
                    self.set_xmm(d, aes_imc(v));
                }
                XMM_AESIMC_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let v = self.load_mem128(addr, 16);
                    self.set_xmm(d, aes_imc(v));
                }
                XMM_AESKEYGEN_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let imm = c.u8()?;
                    let v = self.get_xmm(s);
                    self.set_xmm(d, aes_keygenassist(v, imm));
                }
                XMM_AESKEYGEN_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let imm = c.u8()?;
                    let v = self.load_mem128(addr, 16);
                    self.set_xmm(d, aes_keygenassist(v, imm));
                }
                XMM_INSERTPS_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let imm = c.u8()?;
                    let src = self.get_xmm(s);
                    let count_s = ((imm >> 6) & 3) as u32;
                    let sel = (src >> (32 * count_s)) as u32;
                    let dst = self.get_xmm(d);
                    self.set_xmm(d, insertps_place(dst, sel, imm));
                }
                XMM_INSERTPS_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let imm = c.u8()?;
                    let sel = self.load_mem128(addr, 4) as u32;
                    let dst = self.get_xmm(d);
                    self.set_xmm(d, insertps_place(dst, sel, imm));
                }
                XMM_PCMPISTRI_RR => {
                    let dst = c.reg()?;
                    let (s1, s2) = (c.xmm()?, c.xmm()?);
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let a = self.get_xmm(s1);
                    let b = self.get_xmm(s2);
                    let (ir2, l1, l2) = pcmpistr_core(a, b, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set(dst, pcmpstr_index_of(ir2, imm) as u64)?;
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPISTRI_RM => {
                    let dst = c.reg()?;
                    let s1 = c.xmm()?;
                    let addr_reg = c.reg()?;
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(s1);
                    let b = self.load_mem128(addr, 16);
                    let (ir2, l1, l2) = pcmpistr_core(a, b, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set(dst, pcmpstr_index_of(ir2, imm) as u64)?;
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPISTRM_RR => {
                    let (s1, s2) = (c.xmm()?, c.xmm()?);
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let a = self.get_xmm(s1);
                    let b = self.get_xmm(s2);
                    let (ir2, l1, l2) = pcmpistr_core(a, b, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set_xmm(0, pcmpstr_mask_of(ir2, imm));
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPISTRM_RM => {
                    let s1 = c.xmm()?;
                    let addr_reg = c.reg()?;
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(s1);
                    let b = self.load_mem128(addr, 16);
                    let (ir2, l1, l2) = pcmpistr_core(a, b, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set_xmm(0, pcmpstr_mask_of(ir2, imm));
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPESTRI_RR => {
                    let dst = c.reg()?;
                    let (s1, s2) = (c.xmm()?, c.xmm()?);
                    let (eax, edx) = (c.reg()?, c.reg()?);
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let a = self.get_xmm(s1);
                    let b = self.get_xmm(s2);
                    let (ir2, l1, l2) = pcmpestr_core(a, b, self.get(eax)?, self.get(edx)?, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set(dst, pcmpstr_index_of(ir2, imm) as u64)?;
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPESTRI_RM => {
                    let dst = c.reg()?;
                    let s1 = c.xmm()?;
                    let addr_reg = c.reg()?;
                    let (eax, edx) = (c.reg()?, c.reg()?);
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(s1);
                    let b = self.load_mem128(addr, 16);
                    let (ir2, l1, l2) = pcmpestr_core(a, b, self.get(eax)?, self.get(edx)?, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set(dst, pcmpstr_index_of(ir2, imm) as u64)?;
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPESTRM_RR => {
                    let (s1, s2) = (c.xmm()?, c.xmm()?);
                    let (eax, edx) = (c.reg()?, c.reg()?);
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let a = self.get_xmm(s1);
                    let b = self.get_xmm(s2);
                    let (ir2, l1, l2) = pcmpestr_core(a, b, self.get(eax)?, self.get(edx)?, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set_xmm(0, pcmpstr_mask_of(ir2, imm));
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                XMM_PCMPESTRM_RM => {
                    let s1 = c.xmm()?;
                    let addr_reg = c.reg()?;
                    let (eax, edx) = (c.reg()?, c.reg()?);
                    let (cf, zf, sf, of) = (c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let imm = c.u8()?;
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(s1);
                    let b = self.load_mem128(addr, 16);
                    let (ir2, l1, l2) = pcmpestr_core(a, b, self.get(eax)?, self.get(edx)?, imm);
                    let (fc, fz, fs, fo) = pcmpstr_flags_of(ir2, l1, l2, imm);
                    self.set_xmm(0, pcmpstr_mask_of(ir2, imm));
                    self.set(cf, fc as u64)?;
                    self.set(zf, fz as u64)?;
                    self.set(sf, fs as u64)?;
                    self.set(of, fo as u64)?;
                }
                CMPXCHG8B => {
                    let addr_reg = c.reg()?;
                    let (rax, rbx, rcx, rdx, zf) =
                        (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let memval = self.load_mem(addr, MemWidth::B8, false);
                    let acc = ((self.get(rdx)? & 0xFFFF_FFFF) << 32) | (self.get(rax)? & 0xFFFF_FFFF);
                    if memval == acc {
                        let new =
                            ((self.get(rcx)? & 0xFFFF_FFFF) << 32) | (self.get(rbx)? & 0xFFFF_FFFF);
                        self.store_mem(addr, MemWidth::B8, new);
                        self.set(zf, 1)?;
                    } else {
                        self.set(rax, memval & 0xFFFF_FFFF)?;
                        self.set(rdx, memval >> 32)?;
                        self.set(zf, 0)?;
                    }
                }
                CMPXCHG16B => {
                    let addr_reg = c.reg()?;
                    let (rax, rbx, rcx, rdx, zf) =
                        (c.reg()?, c.reg()?, c.reg()?, c.reg()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let lo = self.load_mem(addr, MemWidth::B8, false);
                    let hi = self.load_mem(addr.wrapping_add(8), MemWidth::B8, false);
                    if lo == self.get(rax)? && hi == self.get(rdx)? {
                        let nlo = self.get(rbx)?;
                        let nhi = self.get(rcx)?;
                        self.store_mem(addr, MemWidth::B8, nlo);
                        self.store_mem(addr.wrapping_add(8), MemWidth::B8, nhi);
                        self.set(zf, 1)?;
                    } else {
                        self.set(rax, lo)?;
                        self.set(rdx, hi)?;
                        self.set(zf, 0)?;
                    }
                }
                XMM_PSADBW_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, packed_sadbw(a, b));
                }
                XMM_PSADBW_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_sadbw(a, b));
                }
                XMM_PSHUFB_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let data = self.get_xmm(d);
                    let ctrl = self.get_xmm(s);
                    self.set_xmm(d, shuffle_pshufb(data, ctrl));
                }
                XMM_PSHUFB_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let data = self.get_xmm(d);
                    let ctrl = self.load_mem128(addr, 16);
                    self.set_xmm(d, shuffle_pshufb(data, ctrl));
                }
                XMM_PABS_RR => {
                    let (d, s, lane) = (c.xmm()?, c.xmm()?, c.lane()?);
                    let v = self.get_xmm(s);
                    self.set_xmm(d, packed_abs(v, lane));
                }
                XMM_PABS_RM => {
                    let (d, addr_reg, lane) = (c.xmm()?, c.reg()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let v = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_abs(v, lane));
                }
                XMM_PALIGNR_RR => {
                    let (d, s, shift) = (c.xmm()?, c.xmm()?, c.u8()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, palignr(dv, sv, shift));
                }
                XMM_PALIGNR_RM => {
                    let (d, addr_reg, shift) = (c.xmm()?, c.reg()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, palignr(dv, sv, shift));
                }
                XMM_PMOVX_RR => {
                    let (d, s, sb, db, sg) = (c.xmm()?, c.xmm()?, c.u8()?, c.u8()?, c.u8()?);
                    let v = self.get_xmm(s);
                    self.set_xmm(d, packed_widen(v, sb, db, sg != 0));
                }
                XMM_INSERT => {
                    let (d, src_reg, eb, idx) = (c.xmm()?, c.reg()?, c.u8()?, c.u8()?);
                    let bits = eb as u32 * 8;
                    let mask: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
                    let v = (self.get(src_reg)? as u128) & mask;
                    let shift = idx as u32 * bits;
                    let cur = self.get_xmm(d);
                    self.set_xmm(d, (cur & !(mask << shift)) | (v << shift));
                }
                XMM_EXTRACT => {
                    let (dst_reg, s, eb, idx) = (c.reg()?, c.xmm()?, c.u8()?, c.u8()?);
                    let bits = eb as u32 * 8;
                    let mask: u128 = (1u128 << bits) - 1;
                    let shift = idx as u32 * bits;
                    let v = ((self.get_xmm(s) >> shift) & mask) as u64;
                    self.set(dst_reg, v)?;
                }
                XMM_PTEST => {
                    let (d, s, zf, cf) = (c.xmm()?, c.xmm()?, c.reg()?, c.reg()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set(zf, ((dv & sv) == 0) as u64)?;
                    self.set(cf, ((sv & !dv) == 0) as u64)?;
                }
                XMM_HADDSUB_RR => {
                    let (d, s, flags, lane) = (c.xmm()?, c.xmm()?, c.u8()?, c.lane()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, packed_haddsub(dv, sv, flags, lane));
                }
                XMM_HADDSUB_RM => {
                    let (d, addr_reg, flags, lane) = (c.xmm()?, c.reg()?, c.u8()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_haddsub(dv, sv, flags, lane));
                }
                XMM_PSIGN_RR => {
                    let (d, s, lane) = (c.xmm()?, c.xmm()?, c.lane()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, packed_sign(dv, sv, lane));
                }
                XMM_PSIGN_RM => {
                    let (d, addr_reg, lane) = (c.xmm()?, c.reg()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_sign(dv, sv, lane));
                }
                XMM_PMADDUBSW_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, packed_madd_ubsw(dv, sv));
                }
                XMM_PMADDUBSW_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_madd_ubsw(dv, sv));
                }
                XMM_PMULHRSW_RR => {
                    let (d, s) = (c.xmm()?, c.xmm()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, packed_mulhrsw(dv, sv));
                }
                XMM_PMULHRSW_RM => {
                    let (d, addr_reg) = (c.xmm()?, c.reg()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, packed_mulhrsw(dv, sv));
                }
                XMM_BLENDIMM_RR => {
                    let (d, s, imm, lane) = (c.xmm()?, c.xmm()?, c.u8()?, c.lane()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, blend_imm(dv, sv, imm, lane));
                }
                XMM_BLENDIMM_RM => {
                    let (d, addr_reg, imm, lane) = (c.xmm()?, c.reg()?, c.u8()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, blend_imm(dv, sv, imm, lane));
                }
                XMM_BLENDVAR_RR => {
                    let (d, s, mask, lane) = (c.xmm()?, c.xmm()?, c.xmm()?, c.lane()?);
                    let dv = self.get_xmm(d);
                    let sv = self.get_xmm(s);
                    let mv = self.get_xmm(mask);
                    self.set_xmm(d, blend_var(dv, sv, mv, lane));
                }
                XMM_BLENDVAR_RM => {
                    let (d, addr_reg, mask, lane) = (c.xmm()?, c.reg()?, c.xmm()?, c.lane()?);
                    let addr = self.get(addr_reg)?;
                    let dv = self.get_xmm(d);
                    let sv = self.load_mem128(addr, 16);
                    let mv = self.get_xmm(mask);
                    self.set_xmm(d, blend_var(dv, sv, mv, lane));
                }
                XMM_ROUND_RR => {
                    let (d, s, flags, mode) = (c.xmm()?, c.xmm()?, c.u8()?, c.u8()?);
                    let sv = self.get_xmm(s);
                    self.set_xmm(d, round_xmm(self.get_xmm(d), sv, flags, mode));
                }
                XMM_ROUND_RM => {
                    let (d, addr_reg, flags, mode) = (c.xmm()?, c.reg()?, c.u8()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let sv = self.load_mem128(addr, 16);
                    self.set_xmm(d, round_xmm(self.get_xmm(d), sv, flags, mode));
                }
                XMM_DP_RR => {
                    let (d, s, imm, dbl) = (c.xmm()?, c.xmm()?, c.u8()?, c.u8()?);
                    let a = self.get_xmm(d);
                    let b = self.get_xmm(s);
                    self.set_xmm(d, fp_dot_product(a, b, imm, dbl != 0));
                }
                XMM_DP_RM => {
                    let (d, addr_reg, imm, dbl) = (c.xmm()?, c.reg()?, c.u8()?, c.u8()?);
                    let addr = self.get(addr_reg)?;
                    let a = self.get_xmm(d);
                    let b = self.load_mem128(addr, 16);
                    self.set_xmm(d, fp_dot_product(a, b, imm, dbl != 0));
                }
                BSF => {
                    let dst = c.reg()?;
                    let src_val = self.get(c.reg()?)?;
                    let zf = c.reg()?;
                    let w = c.width()?;
                    let masked = src_val & wmask(w);
                    if masked == 0 {
                        self.set(zf, 1)?;
                    } else {
                        self.set(zf, 0)?;
                        self.set(dst, masked.trailing_zeros() as u64)?;
                    }
                }
                BSR => {
                    let dst = c.reg()?;
                    let src_val = self.get(c.reg()?)?;
                    let zf = c.reg()?;
                    let w = c.width()?;
                    let masked = src_val & wmask(w);
                    if masked == 0 {
                        self.set(zf, 1)?;
                    } else {
                        self.set(zf, 0)?;
                        self.set(dst, 63 - masked.leading_zeros() as u64)?;
                    }
                }
                POPCNT => {
                    let dst = c.reg()?;
                    let src_val = self.get(c.reg()?)?;
                    let zf = c.reg()?;
                    let w = c.width()?;
                    let masked = src_val & wmask(w);
                    let result = masked.count_ones() as u64;
                    self.set(dst, result)?;
                    self.set(zf, if result == 0 { 1 } else { 0 })?;
                }
                LZCNT => {
                    let dst = c.reg()?;
                    let src_val = self.get(c.reg()?)?;
                    let cf = c.reg()?;
                    let zf = c.reg()?;
                    let w = c.width()?;
                    let masked = src_val & wmask(w);
                    let wb = wbits(w);
                    let result = if masked == 0 {
                        wb as u64
                    } else {
                        (masked.leading_zeros() - (64 - wb)) as u64
                    };
                    self.set(dst, result)?;
                    self.set(cf, if masked == 0 { 1 } else { 0 })?;
                    self.set(zf, if result == 0 { 1 } else { 0 })?;
                }
                TZCNT => {
                    let dst = c.reg()?;
                    let src_val = self.get(c.reg()?)?;
                    let cf = c.reg()?;
                    let zf = c.reg()?;
                    let w = c.width()?;
                    let masked = src_val & wmask(w);
                    let wb = wbits(w);
                    let result = if masked == 0 {
                        wb as u64
                    } else {
                        masked.trailing_zeros() as u64
                    };
                    self.set(dst, result)?;
                    self.set(cf, if masked == 0 { 1 } else { 0 })?;
                    self.set(zf, if result == 0 { 1 } else { 0 })?;
                }
                shd @ (SHLD | SHRD) => {
                    let dst = c.reg()?;
                    let src_val = self.get(c.reg()?)?;
                    let count_val = self.get(c.reg()?)?;
                    let cf = c.reg()?;
                    let sf = c.reg()?;
                    let zf = c.reg()?;
                    let pf = c.reg()?;
                    let w = c.width()?;
                    let wb = wbits(w);
                    let cnt = (count_val % (wb as u64)) as u32;
                    if cnt != 0 {
                        let mask = wmask(w);
                        let d = self.get(dst)? & mask;
                        let s = src_val & mask;
                        let is_right = shd == SHRD;
                        let result = if is_right {
                            (d >> cnt) | (s << (wb - cnt))
                        } else {
                            (d << cnt) | (s >> (wb - cnt))
                        };
                        let r = result & mask;
                        self.set(dst, r)?;
                        let cf_val = if is_right {
                            (d >> (cnt - 1)) & 1
                        } else {
                            (d >> (wb - cnt)) & 1
                        };
                        self.set(cf, cf_val)?;
                        self.set(sf, (r >> (wb - 1)) & 1)?;
                        self.set(zf, if r == 0 { 1 } else { 0 })?;
                        self.set(pf, if (r as u8).count_ones().is_multiple_of(2) { 1 } else { 0 })?;
                    }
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

    #[test]
    fn flag_ops_match_reference() {
        let widths = [MemWidth::B1, MemWidth::B2, MemWidth::B4, MemWidth::B8];
        let mut rng = Rng(0x5151_A7A7_3131_9090);
        for w in widths {
            let bytes = w as u8;
            let mask = if bytes >= 8 { u64::MAX } else { (1u64 << (bytes * 8)) - 1 };
            let sign = 1u64 << (bytes * 8 - 1);
            for _ in 0..1500 {
                let (a, b) = (rng.next() & mask, rng.next() & mask);
                let add = a.wrapping_add(b) & mask;
                let sub = a.wrapping_sub(b) & mask;

                let mut bld = Builder::new();
                let ra = bld.reg();
                let rb = bld.reg();
                let radd = bld.reg();
                let rsub = bld.reg();
                let (fz, fs, fp, fca, fcs, foa, fos, faa, fas) = (
                    bld.reg(), bld.reg(), bld.reg(), bld.reg(), bld.reg(),
                    bld.reg(), bld.reg(), bld.reg(), bld.reg(),
                );
                bld.mov_imm(radd, add);
                bld.mov_imm(rsub, sub);
                bld.fzero(fz, radd, w);
                bld.fsign(fs, radd, w);
                bld.fparity(fp, radd);
                bld.fcarry_add(fca, ra, rb, w);
                bld.fcarry_sub(fcs, ra, rb, w);
                bld.fovf_add(foa, ra, rb, radd, w);
                bld.fovf_sub(fos, ra, rb, rsub, w);
                bld.faux_add(faa, ra, rb);
                bld.faux_sub(fas, ra, rb);
                let prog = bld.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[ra as usize] = a;
                vm.regs[rb as usize] = b;
                vm.run(&prog).unwrap();

                assert_eq!(vm.regs[fz as usize], (add == 0) as u64, "ZF");
                assert_eq!(vm.regs[fs as usize], ((add & sign) != 0) as u64, "SF");
                assert_eq!(vm.regs[fp as usize], ((add & 0xFF).count_ones() % 2 == 0) as u64, "PF");
                assert_eq!(
                    vm.regs[fca as usize],
                    (((a as u128 + b as u128) >> (bytes * 8)) & 1) as u64,
                    "CF add"
                );
                assert_eq!(vm.regs[fcs as usize], (a < b) as u64, "CF sub");
                let (sa, sb, sadd, ssub) =
                    (a & sign != 0, b & sign != 0, add & sign != 0, sub & sign != 0);
                assert_eq!(vm.regs[foa as usize], ((sa == sb) && (sadd != sa)) as u64, "OF add");
                assert_eq!(vm.regs[fos as usize], ((sa != sb) && (ssub != sa)) as u64, "OF sub");
                assert_eq!(vm.regs[faa as usize], (((a & 0xF) + (b & 0xF)) > 0xF) as u64, "AF add");
                assert_eq!(vm.regs[fas as usize], ((a & 0xF) < (b & 0xF)) as u64, "AF sub");
            }
        }
    }

    #[test]
    fn conditional_branch_decomposition() {
        // r_out = cond ? 10 : 20, built with jcc (no conditional-jump opcode).
        for cond_val in [0u64, 1] {
            let mut b = Builder::new();
            let cond = b.reg();
            let out = b.reg();
            b.mov_imm(out, 20);
            let taken = b.new_label();
            let end = b.new_label();
            b.jcc(cond, taken);
            b.jmp(end); // fall-through path keeps 20
            b.bind(taken);
            b.mov_imm(out, 10);
            b.bind(end);
            b.halt();
            let prog = b.finish();
            let mut vm = Vm::new(prog.n_regs);
            vm.regs[cond as usize] = cond_val;
            vm.run(&prog).unwrap();
            assert_eq!(vm.regs[out as usize], if cond_val == 1 { 10 } else { 20 });
        }
    }

    #[test]
    fn loop_via_jcc() {
        // acc = sum(1..=n), looping with a backward jcc on (n != 0).
        for n in [1u64, 2, 5, 10, 50, 255, 1000] {
            let mut b = Builder::new();
            let rn = b.reg();
            let acc = b.reg();
            let one = b.reg();
            let zf = b.reg();
            let notzf = b.reg();
            b.mov_imm(acc, 0);
            b.mov_imm(one, 1);
            let top = b.new_label();
            b.bind(top);
            b.add(acc, acc, rn);
            b.sub(rn, rn, one);
            b.fzero(zf, rn, MemWidth::B8);
            b.xor(notzf, zf, one); // n != 0
            b.jcc(notzf, top);
            b.halt();
            let prog = b.finish();
            let mut vm = Vm::new(prog.n_regs);
            vm.regs[rn as usize] = n;
            vm.run(&prog).unwrap();
            let expected: u64 = (1..=n).sum();
            assert_eq!(vm.regs[acc as usize], expected, "sum 1..={n}");
        }
    }

    #[test]
    fn carry_in_flag_ops_match_reference() {
        let widths = [MemWidth::B1, MemWidth::B2, MemWidth::B4, MemWidth::B8];
        let mut rng = Rng(0x7A7A_3C3C_1D1D_8888);
        for w in widths {
            let bytes = w as u8;
            let mask = if bytes >= 8 { u64::MAX } else { (1u64 << (bytes * 8)) - 1 };
            for _ in 0..1500 {
                let (a, b) = (rng.next() & mask, rng.next() & mask);
                let cin = rng.next() & 1;
                let mut bld = Builder::new();
                let (ra, rb, rc) = (bld.reg(), bld.reg(), bld.reg());
                let (fca, fcs, faa, fas) = (bld.reg(), bld.reg(), bld.reg(), bld.reg());
                bld.fcarry_addc(fca, ra, rb, rc, w);
                bld.fcarry_subc(fcs, ra, rb, rc, w);
                bld.faux_addc(faa, ra, rb, rc);
                bld.faux_subc(fas, ra, rb, rc);
                let prog = bld.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[ra as usize] = a;
                vm.regs[rb as usize] = b;
                vm.regs[rc as usize] = cin;
                vm.run(&prog).unwrap();
                let exp_ca = (((a as u128 + b as u128 + cin as u128) >> (bytes * 8)) & 1) as u64;
                assert_eq!(vm.regs[fca as usize], exp_ca, "CF adc");
                assert_eq!(
                    vm.regs[fcs as usize],
                    ((a as u128) < (b as u128 + cin as u128)) as u64,
                    "CF sbb"
                );
                assert_eq!(vm.regs[faa as usize], (((a & 0xF) + (b & 0xF) + cin) > 0xF) as u64, "AF adc");
                assert_eq!(vm.regs[fas as usize], ((a & 0xF) < ((b & 0xF) + cin)) as u64, "AF sbb");
            }
        }
    }

    #[test]
    fn shift_ops_match_reference() {
        let mut rng = Rng(0x5A1F_7777_1234_5678);
        for w in [MemWidth::B4, MemWidth::B8] {
            let bytes = w as u8;
            let mask = if bytes >= 8 { u64::MAX } else { (1u64 << (bytes * 8)) - 1 };
            let cm = if bytes >= 8 { 0x3Fu64 } else { 0x1F };
            let bits = (bytes as u32) * 8;
            for _ in 0..2000 {
                let src = rng.next() & mask;
                let cnt = rng.next();
                let n = (cnt & cm) as u32;

                let mut b = Builder::new();
                let (rs, rc) = (b.reg(), b.reg());
                let (dl, dr, da) = (b.reg(), b.reg(), b.reg());
                b.shl(dl, rs, rc, w);
                b.shr(dr, rs, rc, w);
                b.sar(da, rs, rc, w);
                let prog = b.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[rs as usize] = src;
                vm.regs[rc as usize] = cnt;
                vm.run(&prog).unwrap();

                assert_eq!(vm.regs[dl as usize], src.wrapping_shl(n) & mask, "SHL");
                assert_eq!(vm.regs[dr as usize], src.wrapping_shr(n), "SHR");
                let sx = (((src << (64 - bits)) as i64) >> (64 - bits)) >> n.min(63);
                assert_eq!(vm.regs[da as usize], (sx as u64) & mask, "SAR");
            }
        }
    }

    #[test]
    fn imul_ops_match_reference() {
        let mut rng = Rng(0x1357_2468_ACE0_1111);
        for w in [MemWidth::B4, MemWidth::B8] {
            let bytes = w as u8;
            let mask = if bytes >= 8 { u64::MAX } else { (1u64 << (bytes * 8)) - 1 };
            let bits = (bytes as u32) * 8;
            let sxt = |v: u64| -> i128 {
                if bits == 64 {
                    (v as i64) as i128
                } else {
                    let s = 64 - bits;
                    (((v << s) as i64) >> s) as i128
                }
            };
            for _ in 0..3000 {
                // mix random with small values so overflow sometimes does NOT happen
                let a = if rng.next() & 3 == 0 { rng.next() & 0xFF } else { rng.next() } & mask;
                let b = if rng.next() & 3 == 0 { rng.next() & 0xFF } else { rng.next() } & mask;
                let mut bld = Builder::new();
                let (ra, rb) = (bld.reg(), bld.reg());
                let (lo, ov, mhi, ihi) = (bld.reg(), bld.reg(), bld.reg(), bld.reg());
                bld.mul_lo(lo, ra, rb, w);
                bld.imul_ovf(ov, ra, rb, w);
                bld.mul_hi(mhi, ra, rb, w);
                bld.imul_hi(ihi, ra, rb, w);
                let prog = bld.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[ra as usize] = a;
                vm.regs[rb as usize] = b;
                vm.run(&prog).unwrap();

                assert_eq!(vm.regs[lo as usize], a.wrapping_mul(b) & mask, "MUL_LO");
                let p = sxt(a) * sxt(b);
                let losext = sxt((p as u64) & mask);
                assert_eq!(vm.regs[ov as usize], (p != losext) as u64, "IMUL_OVF");
                let up = (a as u128) * (b as u128);
                assert_eq!(vm.regs[mhi as usize], ((up >> bits) as u64) & mask, "MUL_HI");
                assert_eq!(vm.regs[ihi as usize], ((p >> bits) as u64) & mask, "IMUL_HI");
            }
        }
    }

    #[test]
    fn divrem_ops_match_reference() {
        let mut rng = Rng(0x0ff1_ce0f_f1ce_0001);
        for w in [MemWidth::B4, MemWidth::B8] {
            let bytes = w as u8;
            let mask = wmask(bytes);
            for _ in 0..3000 {
                // Unsigned: zero-extend a width-bit dividend into (hi=0, lo)
                // — the DIV/IDIV setup `xor edx,edx` produces — divided by a
                // nonzero divisor. A zero-extended dividend divided by any
                // nonzero divisor always fits back in `width` bits, so this
                // can never fault.
                let lo = rng.next() & mask;
                let mut divisor = rng.next() & mask;
                if divisor == 0 {
                    divisor = 1;
                }
                let mut bld = Builder::new();
                let (rhi, rlo, rdv) = (bld.reg(), bld.reg(), bld.reg());
                let (q, r) = (bld.reg(), bld.reg());
                bld.div_q(q, rhi, rlo, rdv, w);
                bld.div_r(r, rhi, rlo, rdv, w);
                let prog = bld.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[rhi as usize] = 0;
                vm.regs[rlo as usize] = lo;
                vm.regs[rdv as usize] = divisor;
                vm.run(&prog).unwrap();
                assert_eq!(vm.regs[q as usize], lo / divisor, "DIV_Q");
                assert_eq!(vm.regs[r as usize], lo % divisor, "DIV_R");

                // Signed: sign-extend a width-bit dividend into (hi, lo) —
                // the CQO/CDQ setup — divided by a nonzero divisor that is
                // not -1 when the dividend is the width-minimum (the only
                // way this setup can overflow).
                let slo = rng.next() & mask;
                let shi = if slo & wsign(bytes) != 0 { mask } else { 0 };
                let dividend_is_min = slo == wsign(bytes);
                let mut sdv = sxt128(rng.next() & mask, bytes);
                while sdv == 0 || (dividend_is_min && sdv == -1) {
                    sdv = sxt128(rng.next() & mask, bytes);
                }
                let sdv_raw = (sdv as u64) & mask;
                let mut bld = Builder::new();
                let (rhi, rlo, rdv) = (bld.reg(), bld.reg(), bld.reg());
                let (q, r) = (bld.reg(), bld.reg());
                bld.idiv_q(q, rhi, rlo, rdv, w);
                bld.idiv_r(r, rhi, rlo, rdv, w);
                let prog = bld.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[rhi as usize] = shi;
                vm.regs[rlo as usize] = slo;
                vm.regs[rdv as usize] = sdv_raw;
                vm.run(&prog).unwrap();
                let dividend = sxt128(slo, bytes);
                assert_eq!(vm.regs[q as usize], (dividend / sdv) as u64 & mask, "IDIV_Q");
                assert_eq!(vm.regs[r as usize], (dividend % sdv) as u64 & mask, "IDIV_R");
            }
        }
    }

    #[test]
    fn divrem_faults_not_bad_opcode() {
        // Divisor 0 and quotient overflow must abort the run with
        // `VmError::DivideFault`, not panic and not fall through to
        // `BadOpcode` or any other error.
        for w in [MemWidth::B4, MemWidth::B8] {
            let mut bld = Builder::new();
            let (rhi, rlo, rdv) = (bld.reg(), bld.reg(), bld.reg());
            let q = bld.reg();
            bld.div_q(q, rhi, rlo, rdv, w);
            let prog = bld.finish();
            let mut vm = Vm::new(prog.n_regs);
            vm.regs[rdv as usize] = 0; // divisor 0
            assert_eq!(vm.run(&prog), Err(VmError::DivideFault), "unsigned /0");

            let mut bld = Builder::new();
            let (rhi, rlo, rdv) = (bld.reg(), bld.reg(), bld.reg());
            let q = bld.reg();
            bld.div_q(q, rhi, rlo, rdv, w);
            let prog = bld.finish();
            let mut vm = Vm::new(prog.n_regs);
            vm.regs[rhi as usize] = 1; // nonzero high half
            vm.regs[rdv as usize] = 1; // quotient >= 2^bits, overflows
            assert_eq!(vm.run(&prog), Err(VmError::DivideFault), "unsigned overflow");

            let mut bld = Builder::new();
            let (rhi, rlo, rdv) = (bld.reg(), bld.reg(), bld.reg());
            let q = bld.reg();
            bld.idiv_q(q, rhi, rlo, rdv, w);
            let prog = bld.finish();
            let mut vm = Vm::new(prog.n_regs);
            vm.regs[rdv as usize] = 0; // divisor 0
            assert_eq!(vm.run(&prog), Err(VmError::DivideFault), "signed /0");

            // The i128::MIN / -1 degenerate case (bytes=8 only; the real
            // regression this guards: it must not panic inside the division).
            if w == MemWidth::B8 {
                let mut bld = Builder::new();
                let (rhi, rlo, rdv) = (bld.reg(), bld.reg(), bld.reg());
                let q = bld.reg();
                bld.idiv_q(q, rhi, rlo, rdv, w);
                let prog = bld.finish();
                let mut vm = Vm::new(prog.n_regs);
                vm.regs[rhi as usize] = 0x8000_0000_0000_0000;
                vm.regs[rlo as usize] = 0;
                vm.regs[rdv as usize] = u64::MAX; // -1
                assert_eq!(vm.run(&prog), Err(VmError::DivideFault), "i128::MIN / -1");
            }
        }
    }
}
