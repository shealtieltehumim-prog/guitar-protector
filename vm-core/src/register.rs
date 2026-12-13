//! Phase 14c: a register-based execution model, as a pure `Chunk` ->
//! `Chunk` lowering pass over the existing stack-based encoding, plus
//! the interpreter that executes the result -- the real implementation
//! of the algorithm Phase 14b's standalone scratchpad prototype
//! verified first (see ROADMAP.md's Phase 14b entry for that
//! verification, including a real bug it caught: a hand-built test
//! chunk leaking a stack slot per loop iteration, invisible to any
//! test that only checks the final returned value).
//!
//! # The scheme
//!
//! Register index = 0-indexed stack position, *globally*, for the
//! whole function -- not reallocated per block, not liveness-based.
//! At any point where the (already verified, Phase 14b) stack depth
//! is `d`, the current top-of-stack value lives in register `d - 1`;
//! pushing a value writes register `d`; popping just stops referring
//! to register `d - 1` (no runtime action at all -- see `OP_POP`
//! below). The number of registers a chunk needs is the maximum depth
//! reached anywhere in it, computed once by the same path-independent
//! block-entry-depth walk Phase 14b prototyped, now graduated into
//! real code reusing `flatten.rs`'s own `decode`/`compute_blocks`
//! (`pub(crate)` since Phase 14c) rather than a second copy of them.
//!
//! # Correcting Phase 14a's own design note on `SWAP`
//!
//! Phase 14a's design doc (ROADMAP.md) floated `SWAP` as needing no
//! runtime instruction at all -- purely a lowering-time *rename* of
//! which physical register subsequent code refers to for a given
//! stack position. That idea is **not** adopted here, and the reason
//! is worth stating plainly rather than silently dropping: a rename-
//! only scheme would make the register *identity* at a given depth
//! path-dependent on how many swaps occurred on the way to a given
//! point -- exactly the kind of path-dependence Phase 14b's prototype
//! was built to catch for *depth itself*, just one level deeper, for
//! *naming*. Two branches of an `if`/`else` that swap a different
//! number of times before reconverging would need genuinely different
//! register names for "the same" logical slot at the merge point, with
//! no runtime operation to reconcile them -- unsound in general, and
//! no chunk in Phase 14b's test set happened to exercise a swap on a
//! path that reconverges, so the flaw was never forced to surface
//! there. The fix used here is the simple, fully general one: `SWAP`
//! lowers to a real runtime instruction, `R_SWAP`, that exchanges the
//! *contents* of two registers. This keeps "register `d` always means
//! stack position `d`" a global, context-free invariant -- the one
//! already proven path-independent for depth -- with nothing further
//! to prove for identity, since identity is fixed by construction.
//!
//! # Per-opcode lowering (0-indexed register positions, `d` = depth
//! *before* the instruction executes)
//!
//! - `LOAD_CONST`/`LOAD_LOCAL` (push 1): `dst = d`.
//! - `STORE_LOCAL` (pop 1): `src = d - 1`.
//! - `POP` (pop 1): dropped entirely -- no instruction emitted. A
//!   register's *contents* are never cleared on pop; nothing ever
//!   reads a stale one, because the next write to that same position
//!   is a new definition, not a read.
//! - `DUP` (peek + push): `R_MOV(dst = d, src = d - 1)`.
//! - `SWAP` (net 0, see above): `R_SWAP(d - 1, d - 2)`.
//! - int/float binary ops and comparisons (pop 2, push 1): `dst = d -
//!   2, a = d - 2, b = d - 1` -- `dst` always equals `a` by
//!   construction of this scheme, encoded anyway for a uniform 3-
//!   register instruction shape across every binary-ish op rather
//!   than special-casing one byte of savings.
//! - unary ops (`NEG`/`NOT`/`BITNOT`/`FNEG`, pop 1 push 1): `dst = src
//!   = d - 1`.
//! - `JMP_IF_FALSE`/`JMP_IF_TRUE` (pop 1): `cond = d - 1`.
//! - `CALL_HOST` (pop argc, push 1): `base = d - argc` (the argument
//!   list is registers `base ..= d - 1`, contiguous by construction;
//!   the result overwrites `base`).
//! - `RET`: `src = d - 1` -- resolved to a concrete register at
//!   *lowering* time, unlike stack mode's implicit "whatever's on
//!   top," which is arguably clearer, not just different.
//! - `NOP`/`JMP`/`JUNK_PUSH_POP`/`JUNK_ARITH`/`JUNK_LOCAL`: copied
//!   through byte-for-byte, unchanged. None of these six ever reads or
//!   writes an operand at an implicit stack position -- `JUNK_LOCAL`
//!   included, which touches only locals and an inline immediate, and
//!   `JMP` is unconditional and carries no value at all -- so none of
//!   them need a register-mode counterpart.
//! - `HALT`: also copied through unchanged, but given different
//!   *runtime* semantics in `run_register` below (always yields
//!   `Value::Unit`) rather than stack mode's "pop whatever's on top,
//!   or `Unit` if empty." This is a deliberate, narrow, documented
//!   divergence, not an oversight: `vm-macro` only ever emits `HALT`
//!   once, as a trailing fallthrough safety net for a function whose
//!   Rust source can fall off the end returning `()` (see that
//!   crate's own comment, "Implicit halt in case the virtualized body
//!   falls through without an explicit return on every path") -- at
//!   that specific point the stack is empty by construction in every
//!   real, well-formed chunk this project generates, so stack mode's
//!   "pop or Unit" and register mode's "always Unit" agree on every
//!   real input. The two modes would disagree only for a hand-built
//!   test chunk that deliberately leaves a non-Unit value on the stack
//!   and then hits `HALT` instead of `RET` -- not a real program this
//!   project would ever generate, and not a pattern this module's own
//!   tests rely on.
//!
//! # Register-encoded layout
//!
//! `lower()`'s output `code` starts with a 2-byte little-endian
//! register-count header (how many `Value` slots `run_register` must
//! allocate), followed by the instruction stream proper -- so `ip`
//! starts at 2 in register-encoded code, not 0. This is a self-
//! contained convention of the register encoding alone; `Chunk`
//! carries no separate field for it. Block order is **not** reshuffled
//! here -- that is `flatten()`'s job, already done upstream before
//! `lower()` ever runs (`flatten()` now asserts its input is
//! stack-encoded, and refuses a register-encoded one, to keep this
//! ordering from ever being gotten backwards) -- so any block that
//! implicitly fell through to its physical successor keeps doing
//! exactly that, with no inserted jump needed, unlike `flatten()`'s
//! own block-shuffling, which must insert one for exactly that reason.

use crate::flatten::{abs_jump_target, compute_blocks, decode, is_branch, is_unconditional_leave, Block, Instr};
use crate::*;
use std::collections::{HashMap, VecDeque};

/// Net (pop, push) effect of one instruction, in the *stack* encoding
/// -- the same table Phase 14b's prototype derived from reading
/// `run()`'s dispatch in full, graduated here unchanged. `CALL_HOST`'s
/// argc is read from its own encoded operand, so this is fully static
/// per instruction.
///
/// Phase 14d: this and the handful of functions below it up to and
/// including `lower()` used to carry `#[allow(dead_code)]`, back when
/// `lower()` was deliberately not yet wired into `flatten()`/`vm-macro`
/// ("get the real pass solid under its own dedicated tests before
/// wiring it into every build automatically" — Phase 14c's own staged-
/// rollout discipline). Now that `lower` is `pub` and `vm-macro` calls
/// it from every `#[virtualize]`'d function's generated code, and every
/// `obfuscate_str!`/`obfuscate_bytes!` per-byte decode chunk, whenever
/// its own per-call-site coin flip (or `VMG_FORCE_ARCH`) picks
/// `"register"` (see `vm-macro/src/lib.rs`'s `vmg_pick_arch` doc
/// comment for why that decision lives there, not in this crate's
/// `build.rs`), that attribute would now be false on its face — a
/// `pub` function is reachable from outside the crate by definition,
/// so dead-code analysis no longer has anything to say about it or
/// about anything this call graph reaches — and so it was removed
/// rather than left as a stale leftover.
fn stack_effect(op: u8, code: &[u8], instr: &Instr) -> (i32, i32) {
    match op {
        x if x == OP_NOP => (0, 0),
        x if x == OP_JUNK_PUSH_POP || x == OP_JUNK_ARITH || x == OP_JUNK_LOCAL => (0, 0),
        x if x == OP_HALT => (0, 0),
        x if x == OP_LOAD_CONST || x == OP_LOAD_LOCAL => (0, 1),
        x if x == OP_STORE_LOCAL => (1, 0),
        x if x == OP_POP => (1, 0),
        x if x == OP_DUP => (0, 1),
        x if x == OP_SWAP => (0, 0),
        x if x == OP_ADD || x == OP_SUB || x == OP_MUL || x == OP_DIV || x == OP_REM
            || x == OP_AND || x == OP_OR || x == OP_XOR || x == OP_SHL || x == OP_SHR => (2, 1),
        x if x == OP_NEG || x == OP_NOT || x == OP_BITNOT => (1, 1),
        x if x == OP_CMP_EQ || x == OP_CMP_NE || x == OP_CMP_LT || x == OP_CMP_LE
            || x == OP_CMP_GT || x == OP_CMP_GE => (2, 1),
        x if x == OP_FADD || x == OP_FSUB || x == OP_FMUL || x == OP_FDIV || x == OP_FREM => (2, 1),
        x if x == OP_FNEG => (1, 1),
        x if x == OP_FCMP_EQ || x == OP_FCMP_NE || x == OP_FCMP_LT || x == OP_FCMP_LE
            || x == OP_FCMP_GT || x == OP_FCMP_GE => (2, 1),
        x if x == OP_JMP => (0, 0),
        x if x == OP_JMP_IF_FALSE || x == OP_JMP_IF_TRUE => (1, 0),
        x if x == OP_CALL_HOST => {
            let argc = code[instr.offset + 3]; // op(1) + host_idx(2) + argc(1)
            (argc as i32, 1)
        }
        x if x == OP_RET => (0, 0),
        other => panic!("register::lower: unknown opcode byte {other} at offset {}", instr.offset),
    }
}

/// Walks the real, already-computed control-flow graph (fallthrough +
/// jump-target edges only) and returns each reachable block's entry
/// depth plus the maximum depth reached anywhere -- the exact
/// algorithm Phase 14b's prototype verified in isolation, graduated
/// here unchanged. Panics loudly on underflow or on a genuine path-
/// dependence (same two failure modes the prototype was built to
/// catch), rather than silently lowering a chunk that could never have
/// been executed correctly as a register program in the first place.
fn block_depths(code: &[u8], instrs: &[Instr], blocks: &[Block]) -> (HashMap<usize, i32>, i32) {
    let block_index_of_offset: HashMap<usize, usize> =
        blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let instrs_of_block: Vec<Vec<&Instr>> = blocks
        .iter()
        .map(|b| instrs.iter().filter(|i| i.offset >= b.start && i.offset < b.end).collect())
        .collect();

    let mut entry_depth: HashMap<usize, i32> = HashMap::new();
    let mut max_depth: i32 = 0;
    let mut queue: VecDeque<usize> = VecDeque::new();
    if !blocks.is_empty() {
        entry_depth.insert(0, 0);
        queue.push_back(0);
    }

    while let Some(bi) = queue.pop_front() {
        let d_in = entry_depth[&bi];
        let block_instrs = &instrs_of_block[bi];
        let mut d = d_in;
        for instr in block_instrs {
            let (pop, push) = stack_effect(instr.op, code, instr);
            if d < pop {
                panic!(
                    "register::lower: stack underflow simulating block starting at {} (offset {}): depth {d} < pop {pop}",
                    blocks[bi].start, instr.offset
                );
            }
            d = d - pop + push;
            max_depth = max_depth.max(d);
        }
        max_depth = max_depth.max(d_in);
        let d_out = d;

        let last = block_instrs.last().copied();
        let mut successors: Vec<usize> = Vec::new();
        if let Some(last) = last {
            if is_branch(last.op) {
                let target = abs_jump_target(last, code);
                let target_bi = *block_index_of_offset
                    .get(&target)
                    .unwrap_or_else(|| panic!("register::lower: jump target {target} is not a block boundary"));
                successors.push(target_bi);
                if !is_unconditional_leave(last.op) && bi + 1 < blocks.len() {
                    successors.push(bi + 1);
                }
            } else if is_unconditional_leave(last.op) {
                // terminator, no successors
            } else if bi + 1 < blocks.len() {
                successors.push(bi + 1);
            }
        } else if bi + 1 < blocks.len() {
            // empty block (shouldn't occur, but fall through defensively)
            successors.push(bi + 1);
        }

        for s in successors {
            match entry_depth.get(&s) {
                Some(&existing) => assert_eq!(
                    existing, d_out,
                    "register::lower: path-dependent stack depth reaching block at offset {} (got {d_out} from block at {}, already {existing} from another predecessor) -- this chunk cannot be lowered to a register program",
                    blocks[s].start, blocks[bi].start
                ),
                None => {
                    entry_depth.insert(s, d_out);
                    queue.push_back(s);
                }
            }
        }
    }

    (entry_depth, max_depth)
}

/// The real lowering pass. `chunk` must already be stack-encoded (and,
/// in practice, should already have gone through `flatten()`, though
/// nothing here actually requires that -- see the module doc comment
/// on why block order is preserved either way).
/// Converts a lowering-time depth-derived register index to the real
/// `u8` register index the encoded instruction carries, panicking
/// (rather than silently truncating via `as u8`) if a chunk ever
/// needs more than 256 simultaneous stack slots -- the same "guard
/// loudly, don't wrap" standard `u16::try_from` applies to the whole-
/// chunk register *count* just below, now applied to each individual
/// register *index* too.
fn reg_u8(d: i32) -> u8 {
    u8::try_from(d).unwrap_or_else(|_| {
        panic!("register::lower: register index {d} out of range (chunk needs more than 256 simultaneous stack slots)")
    })
}

/// Phase 14d: public (not `pub(crate)`) specifically so `vm-macro`'s
/// generated code -- living in whatever downstream crate actually
/// invokes `#[virtualize]` or `obfuscate_str!`/`obfuscate_bytes!`, a
/// different crate entirely from this one -- can call it directly as
/// `vm_core::lower` (re-exported at the crate root; see `lib.rs`'s
/// `pub use register::lower;`). The `register` module itself stays
/// private: only this one function, the real public surface this phase
/// needed to add, is exposed, not the lowering pass's internal helpers.
pub fn lower(chunk: Chunk) -> Chunk {
    assert_eq!(
        chunk.encoding,
        Encoding::Stack,
        "register::lower: input must be stack-encoded (called twice on the same chunk?)"
    );

    if chunk.code.is_empty() {
        let checksum = anti_tamper::compute_checksum(&chunk.code, &chunk.consts);
        return Chunk {
            encoding: Encoding::Register,
            checksum,
            ..chunk
        };
    }

    let code = chunk.code.clone();
    let instrs = decode(&code);
    let blocks = compute_blocks(&instrs, &code);
    let (entry_depth, max_depth) = block_depths(&code, &instrs, &blocks);

    let reg_count: u16 = u16::try_from(max_depth.max(0))
        .expect("register::lower: this function needs more than 65535 simultaneous registers");

    let mut out: Vec<u8> = Vec::with_capacity(code.len() * 2 + 2);
    out.extend_from_slice(&reg_count.to_le_bytes());

    let mut new_start: Vec<usize> = vec![0; blocks.len()];
    // (patch position of the i32 offset operand, target block index)
    let mut patches: Vec<(usize, usize)> = Vec::new();
    let block_index_of_offset: HashMap<usize, usize> =
        blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();

    for (bi, block) in blocks.iter().enumerate() {
        new_start[bi] = out.len();
        let mut d: i32 = *entry_depth.get(&bi).unwrap_or(&0);
        let block_instrs: Vec<&Instr> =
            instrs.iter().filter(|i| i.offset >= block.start && i.offset < block.end).collect();

        for instr in block_instrs {
            let op = instr.op;
            match op {
                x if x == OP_NOP
                    || x == OP_JMP
                    || x == OP_JUNK_PUSH_POP
                    || x == OP_JUNK_ARITH
                    || x == OP_JUNK_LOCAL
                    || x == OP_HALT =>
                {
                    if x == OP_JMP {
                        let target = abs_jump_target(instr, &code);
                        let target_bi = block_index_of_offset[&target];
                        out.push(OP_JMP);
                        patches.push((out.len(), target_bi));
                        out.extend_from_slice(&0i32.to_le_bytes());
                    } else {
                        out.extend_from_slice(&code[instr.offset..instr.offset + instr.len]);
                    }
                }
                x if x == OP_POP => {
                    d -= 1;
                }
                x if x == OP_LOAD_CONST => {
                    let idx = u16::from_le_bytes([code[instr.offset + 1], code[instr.offset + 2]]);
                    out.push(OP_R_LOAD_CONST);
                    out.push(reg_u8(d));
                    out.extend_from_slice(&idx.to_le_bytes());
                    d += 1;
                }
                x if x == OP_LOAD_LOCAL => {
                    let slot = code[instr.offset + 1];
                    out.push(OP_R_LOAD_LOCAL);
                    out.push(reg_u8(d));
                    out.push(slot);
                    d += 1;
                }
                x if x == OP_STORE_LOCAL => {
                    let slot = code[instr.offset + 1];
                    out.push(OP_R_STORE_LOCAL);
                    out.push(reg_u8(d - 1));
                    out.push(slot);
                    d -= 1;
                }
                x if x == OP_DUP => {
                    out.push(OP_R_MOV);
                    out.push(reg_u8(d)); // dst
                    out.push(reg_u8(d - 1)); // src
                    d += 1;
                }
                x if x == OP_SWAP => {
                    out.push(OP_R_SWAP);
                    out.push(reg_u8(d - 1));
                    out.push(reg_u8(d - 2));
                }
                x if is_binaryish(x) => {
                    let r_op = binary_reg_opcode(x);
                    out.push(r_op);
                    out.push(reg_u8(d - 2)); // dst
                    out.push(reg_u8(d - 2)); // a
                    out.push(reg_u8(d - 1)); // b
                    d -= 1;
                }
                x if is_unaryish(x) => {
                    let r_op = unary_reg_opcode(x);
                    out.push(r_op);
                    out.push(reg_u8(d - 1)); // dst
                    out.push(reg_u8(d - 1)); // src
                    // depth unchanged
                }
                x if x == OP_JMP_IF_FALSE || x == OP_JMP_IF_TRUE => {
                    let target = abs_jump_target(instr, &code);
                    let target_bi = block_index_of_offset[&target];
                    let r_op = if x == OP_JMP_IF_FALSE { OP_R_JMP_IF_FALSE } else { OP_R_JMP_IF_TRUE };
                    out.push(r_op);
                    out.push(reg_u8(d - 1)); // cond reg
                    patches.push((out.len(), target_bi));
                    out.extend_from_slice(&0i32.to_le_bytes());
                    d -= 1;
                }
                x if x == OP_CALL_HOST => {
                    let host_idx = u16::from_le_bytes([code[instr.offset + 1], code[instr.offset + 2]]);
                    let argc = code[instr.offset + 3];
                    let base = d - argc as i32;
                    out.push(OP_R_CALL_HOST);
                    out.push(reg_u8(base));
                    out.extend_from_slice(&host_idx.to_le_bytes());
                    out.push(argc);
                    d = base + 1;
                }
                x if x == OP_RET => {
                    out.push(OP_R_RET);
                    out.push(reg_u8(d - 1));
                }
                other => panic!("register::lower: unhandled opcode byte {other} at offset {}", instr.offset),
            }
        }
    }

    for (patch_pos, target_bi) in patches {
        let target = new_start[target_bi] as i64;
        let from = (patch_pos + 4) as i64;
        let rel = (target - from) as i32;
        out[patch_pos..patch_pos + 4].copy_from_slice(&rel.to_le_bytes());
    }

    let checksum = anti_tamper::compute_checksum(&out, &chunk.consts);
    Chunk {
        code: out,
        consts: chunk.consts,
        hosts: chunk.hosts,
        locals: chunk.locals,
        encoding: Encoding::Register,
        checksum,
    }
}

fn is_binaryish(op: u8) -> bool {
    op == OP_ADD
        || op == OP_SUB
        || op == OP_MUL
        || op == OP_DIV
        || op == OP_REM
        || op == OP_AND
        || op == OP_OR
        || op == OP_XOR
        || op == OP_SHL
        || op == OP_SHR
        || op == OP_CMP_EQ
        || op == OP_CMP_NE
        || op == OP_CMP_LT
        || op == OP_CMP_LE
        || op == OP_CMP_GT
        || op == OP_CMP_GE
        || op == OP_FADD
        || op == OP_FSUB
        || op == OP_FMUL
        || op == OP_FDIV
        || op == OP_FREM
        || op == OP_FCMP_EQ
        || op == OP_FCMP_NE
        || op == OP_FCMP_LT
        || op == OP_FCMP_LE
        || op == OP_FCMP_GT
        || op == OP_FCMP_GE
}

fn is_unaryish(op: u8) -> bool {
    op == OP_NEG || op == OP_NOT || op == OP_BITNOT || op == OP_FNEG
}

fn binary_reg_opcode(op: u8) -> u8 {
    match op {
        x if x == OP_ADD => OP_R_ADD,
        x if x == OP_SUB => OP_R_SUB,
        x if x == OP_MUL => OP_R_MUL,
        x if x == OP_DIV => OP_R_DIV,
        x if x == OP_REM => OP_R_REM,
        x if x == OP_AND => OP_R_AND,
        x if x == OP_OR => OP_R_OR,
        x if x == OP_XOR => OP_R_XOR,
        x if x == OP_SHL => OP_R_SHL,
        x if x == OP_SHR => OP_R_SHR,
        x if x == OP_CMP_EQ => OP_R_CMP_EQ,
        x if x == OP_CMP_NE => OP_R_CMP_NE,
        x if x == OP_CMP_LT => OP_R_CMP_LT,
        x if x == OP_CMP_LE => OP_R_CMP_LE,
        x if x == OP_CMP_GT => OP_R_CMP_GT,
        x if x == OP_CMP_GE => OP_R_CMP_GE,
        x if x == OP_FADD => OP_R_FADD,
        x if x == OP_FSUB => OP_R_FSUB,
        x if x == OP_FMUL => OP_R_FMUL,
        x if x == OP_FDIV => OP_R_FDIV,
        x if x == OP_FREM => OP_R_FREM,
        x if x == OP_FCMP_EQ => OP_R_FCMP_EQ,
        x if x == OP_FCMP_NE => OP_R_FCMP_NE,
        x if x == OP_FCMP_LT => OP_R_FCMP_LT,
        x if x == OP_FCMP_LE => OP_R_FCMP_LE,
        x if x == OP_FCMP_GT => OP_R_FCMP_GT,
        x if x == OP_FCMP_GE => OP_R_FCMP_GE,
        other => panic!("register::lower: {other} is not a binary-ish opcode"),
    }
}

fn unary_reg_opcode(op: u8) -> u8 {
    match op {
        x if x == OP_NEG => OP_R_NEG,
        x if x == OP_NOT => OP_R_NOT,
        x if x == OP_BITNOT => OP_R_BITNOT,
        x if x == OP_FNEG => OP_R_FNEG,
        other => panic!("register::lower: {other} is not a unary-ish opcode"),
    }
}

/// The register-mode interpreter. Shares `hardening_signals`/
/// `finalize_result` with `run_stack` (see those functions' own doc
/// comments in `lib.rs`) so the anti-debug/anti-tamper epilogue is
/// genuinely one piece of logic, not two drifting copies of it.
///
/// **Phase 14d**: replicated across all four `vmg_dispatch` shapes that
/// existed at the time, mirroring `run_stack`'s own four
/// `#[cfg(vmg_dispatch = "...")]` blocks exactly -- `jump_table` inline
/// here (the only shape that can use local macros closing over this
/// function's own variables), the other three sharing standalone
/// handler functions in `register_dispatch` below (this module's
/// counterpart to `lib.rs`'s `threaded_dispatch`), plus `meta`'s
/// existing per-build permutation chain (`meta::resolve`, completely
/// dispatch-encoding-agnostic, reused unchanged) indexing a second
/// table built from those same handlers (`meta::REGISTER_META_HANDLERS`).
/// **Phase 16c** added a fifth, `generated_tree`, below -- see its own
/// block comment further down for why it needed no new table of its
/// own, just a new way of confirming which index of the existing one
/// to call.
///
/// **The return-value hand-off convention.** Stack mode's five shapes
/// all share one `stack: Vec<Value>` and read its top after the loop
/// ends, regardless of which shape's code actually broke out of it.
/// Register mode has no single "top" by default, so every shape here
/// uses `regs[0]` as the agreed hand-off slot: `R_RET`'s handler
/// writes its (lowering-time-resolved) source register's value into
/// `regs[0]` before stopping, and `HALT`'s handler writes `Value::Unit`
/// into it (guarded by `!regs.is_empty()`, since a chunk needing zero
/// registers that hits `HALT` -- this module's own
/// `implicit_halt_returns_unit` test is exactly this case -- must not
/// index a register that was never allocated). The shared epilogue
/// below then uniformly reads `regs.first()`, however the loop ended,
/// so the one place deciding "what does this chunk actually return"
/// is written once, not once per dispatch shape.
pub(crate) fn run_register(chunk: &Chunk, args: &[Value]) -> Value {
    let (traced, tampered, control_tables_tampered) = hardening_signals(chunk);

    if chunk.code.is_empty() {
        return finalize_result(Value::Unit, traced, tampered, control_tables_tampered);
    }

    let code = &chunk.code;
    let reg_count = u16::from_le_bytes([code[0], code[1]]) as usize;
    let mut regs: Vec<Value> = vec![Value::Unit; reg_count];
    let mut locals: Vec<Value> = vec![Value::Unit; chunk.locals];
    for (i, a) in args.iter().enumerate() {
        if i < locals.len() {
            locals[i] = a.clone();
        }
    }

    let mut ip: usize = 2;

    // Read the dispatch byte itself -- used by all five shapes below,
    // exactly like `run_stack`'s own unconditional `read_u8!`.
    macro_rules! read_u8 {
        () => {{
            let b = code[ip];
            ip += 1;
            b
        }};
    }
    // Operand-reading macros: only the `jump_table` shape's own match
    // arms use these (its handlers close over this function's `ip`
    // directly); the other four shapes (including `generated_tree` as
    // of Phase 16c) read operands through `register_dispatch`'s own
    // `vm_read_u8`/`vm_read_u16`/
    // `vm_read_i32` instead, the same split `run_stack` already has
    // for exactly the same reason (a real standalone handler function
    // can't close over a caller's locals).
    //
    // Phase 16a left a note here explaining that `generated_tree` was
    // deliberately scoped to stack mode only, with this function's
    // `jump_table` block standing in for it via `any(...)` gates so a
    // `generated_tree` build wouldn't compile a `run_register` with no
    // loop at all. Phase 16c removes that stand-in: register mode now
    // has its own real `generated_tree` block (below, after `meta`),
    // so these three gates go back to plain `jump_table`-only, exactly
    // as they'd read if `generated_tree` had never needed a fallback
    // here in the first place.
    #[cfg(vmg_dispatch = "jump_table")]
    macro_rules! read_u16 {
        () => {{
            let v = u16::from_le_bytes([code[ip], code[ip + 1]]);
            ip += 2;
            v
        }};
    }
    #[cfg(vmg_dispatch = "jump_table")]
    macro_rules! read_i32 {
        () => {{
            let v = i32::from_le_bytes([code[ip], code[ip + 1], code[ip + 2], code[ip + 3]]);
            ip += 4;
            v
        }};
    }

    #[cfg(vmg_dispatch = "jump_table")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            ip = ip.wrapping_add(1);
            continue;
        }
        match op {
            x if x == OP_NOP => {}
            x if x == OP_JUNK_PUSH_POP => {
                let idx = read_u16!();
                let _ = &chunk.consts[idx as usize];
            }
            x if x == OP_JUNK_ARITH => {
                let a = i16::from_le_bytes([code[ip], code[ip + 1]]);
                let b = i16::from_le_bytes([code[ip + 2], code[ip + 3]]);
                ip += 4;
                let _ = std::hint::black_box(a.wrapping_mul(b).wrapping_add(a));
            }
            x if x == OP_JUNK_LOCAL => {
                let src = read_u8!();
                let filler = read_i32!();
                let dst = read_u8!();
                let v = locals[src as usize].as_i64();
                let computed = v.wrapping_mul(filler as i64).wrapping_add(v);
                locals[dst as usize] = Value::I64(computed);
            }
            x if x == OP_HALT => {
                if !regs.is_empty() {
                    regs[0] = Value::Unit;
                }
                break;
            }
            x if x == OP_R_LOAD_CONST => {
                let dst = read_u8!();
                let idx = read_u16!();
                regs[dst as usize] = chunk.consts[idx as usize].clone();
            }
            x if x == OP_R_LOAD_LOCAL => {
                let dst = read_u8!();
                let slot = read_u8!();
                regs[dst as usize] = locals[slot as usize].clone();
            }
            x if x == OP_R_STORE_LOCAL => {
                let src = read_u8!();
                let slot = read_u8!();
                locals[slot as usize] = regs[src as usize].clone();
            }
            x if x == OP_R_MOV => {
                let dst = read_u8!();
                let src = read_u8!();
                regs[dst as usize] = regs[src as usize].clone();
            }
            x if x == OP_R_SWAP => {
                let a = read_u8!() as usize;
                let b = read_u8!() as usize;
                regs.swap(a, b);
            }
            x if x == OP_R_ADD => reg_bin_i64(&mut regs, &mut ip, code, add_impl),
            x if x == OP_R_SUB => reg_bin_i64(&mut regs, &mut ip, code, sub_impl),
            x if x == OP_R_MUL => reg_bin_i64(&mut regs, &mut ip, code, mul_impl),
            x if x == OP_R_DIV => reg_bin_i64(&mut regs, &mut ip, code, div_impl),
            x if x == OP_R_REM => reg_bin_i64(&mut regs, &mut ip, code, rem_impl),
            x if x == OP_R_AND => reg_bin_i64(&mut regs, &mut ip, code, and_impl),
            x if x == OP_R_OR => reg_bin_i64(&mut regs, &mut ip, code, or_impl),
            x if x == OP_R_XOR => reg_bin_i64(&mut regs, &mut ip, code, xor_impl),
            x if x == OP_R_SHL => reg_bin_i64(&mut regs, &mut ip, code, shl_impl),
            x if x == OP_R_SHR => reg_bin_i64(&mut regs, &mut ip, code, shr_impl),
            x if x == OP_R_NEG => {
                let dst = read_u8!();
                let src = read_u8!();
                let v = regs[src as usize].as_i64();
                regs[dst as usize] = Value::I64(neg_impl(v));
            }
            x if x == OP_R_NOT => {
                let dst = read_u8!();
                let src = read_u8!();
                let v = regs[src as usize].as_bool();
                regs[dst as usize] = Value::Bool(not_impl(v));
            }
            x if x == OP_R_BITNOT => {
                let dst = read_u8!();
                let src = read_u8!();
                let v = regs[src as usize].as_i64();
                regs[dst as usize] = Value::I64(bitnot_impl(v));
            }
            x if x == OP_R_CMP_EQ => reg_bin_cmp(&mut regs, &mut ip, code, eq_impl),
            x if x == OP_R_CMP_NE => reg_bin_cmp(&mut regs, &mut ip, code, ne_impl),
            x if x == OP_R_CMP_LT => reg_bin_cmp(&mut regs, &mut ip, code, lt_impl),
            x if x == OP_R_CMP_LE => reg_bin_cmp(&mut regs, &mut ip, code, le_impl),
            x if x == OP_R_CMP_GT => reg_bin_cmp(&mut regs, &mut ip, code, gt_impl),
            x if x == OP_R_CMP_GE => reg_bin_cmp(&mut regs, &mut ip, code, ge_impl),
            x if x == OP_R_FADD => reg_bin_f64(&mut regs, &mut ip, code, fadd_impl),
            x if x == OP_R_FSUB => reg_bin_f64(&mut regs, &mut ip, code, fsub_impl),
            x if x == OP_R_FMUL => reg_bin_f64(&mut regs, &mut ip, code, fmul_impl),
            x if x == OP_R_FDIV => reg_bin_f64(&mut regs, &mut ip, code, fdiv_impl),
            x if x == OP_R_FREM => reg_bin_f64(&mut regs, &mut ip, code, frem_impl),
            x if x == OP_R_FNEG => {
                let dst = read_u8!();
                let src = read_u8!();
                let v = regs[src as usize].as_f64();
                regs[dst as usize] = Value::F64(fneg_impl(v));
            }
            x if x == OP_R_FCMP_EQ => reg_bin_fcmp(&mut regs, &mut ip, code, feq_impl),
            x if x == OP_R_FCMP_NE => reg_bin_fcmp(&mut regs, &mut ip, code, fne_impl),
            x if x == OP_R_FCMP_LT => reg_bin_fcmp(&mut regs, &mut ip, code, flt_impl),
            x if x == OP_R_FCMP_LE => reg_bin_fcmp(&mut regs, &mut ip, code, fle_impl),
            x if x == OP_R_FCMP_GT => reg_bin_fcmp(&mut regs, &mut ip, code, fgt_impl),
            x if x == OP_R_FCMP_GE => reg_bin_fcmp(&mut regs, &mut ip, code, fge_impl),
            x if x == OP_JMP => {
                let rel = read_i32!();
                ip = (ip as i64 + rel as i64) as usize;
            }
            x if x == OP_R_JMP_IF_FALSE => {
                let cond_reg = read_u8!();
                let rel = read_i32!();
                let cond = regs[cond_reg as usize].as_bool();
                if !cond {
                    ip = (ip as i64 + rel as i64) as usize;
                }
            }
            x if x == OP_R_JMP_IF_TRUE => {
                let cond_reg = read_u8!();
                let rel = read_i32!();
                let cond = regs[cond_reg as usize].as_bool();
                if cond {
                    ip = (ip as i64 + rel as i64) as usize;
                }
            }
            x if x == OP_R_CALL_HOST => {
                let base = read_u8!() as usize;
                let idx = read_u16!();
                let argc = read_u8!() as usize;
                let call_args: Vec<Value> = regs[base..base + argc].to_vec();
                let f = chunk.hosts[idx as usize];
                regs[base] = f(&call_args);
            }
            x if x == OP_R_RET => {
                // `read_u8!()` advances `ip` as always, but this arm
                // breaks immediately afterward, so that final value of
                // `ip` is never read again -- same harmless shape as
                // stack-mode's own trailing-operand arms.
                #[allow(unused_assignments)]
                let src = read_u8!();
                regs[0] = regs[src as usize].clone();
                break;
            }
            other => panic!("vm (register mode): illegal opcode byte {other} at ip {ip}"),
        }
    }

    // Second shape: binary-search cascade over `register_dispatch`'s
    // own sorted-at-runtime `(byte, handler)` table -- exactly
    // `run_stack`'s `binary_search` block, one level down.
    #[cfg(vmg_dispatch = "binary_search")]
    {
        let mut table = register_dispatch::RAW_HANDLER_PAIRS;
        table.sort_unstable_by_key(|&(byte, _)| byte);
        loop {
            if ip >= code.len() {
                break;
            }
            let op = read_u8!();
            let _ = native_junk::junk();
            if !native_junk::opaque() {
                ip = ip.wrapping_add(1);
                continue;
            }
            let idx = table
                .binary_search_by_key(&op, |&(byte, _)| byte)
                .unwrap_or_else(|_| panic!("vm (register mode): illegal opcode byte {op} at ip {ip}"));
            let (_, handler) = table[idx];
            if !handler(&mut regs, &mut locals, code, &mut ip, chunk) {
                break;
            }
        }
    }

    // Third shape: indirect threaded code through
    // `register_dispatch::HANDLERS`, indexed directly by opcode byte.
    #[cfg(vmg_dispatch = "threaded")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            ip = ip.wrapping_add(1);
            continue;
        }
        if !register_dispatch::HANDLERS[op as usize](&mut regs, &mut locals, code, &mut ip, chunk) {
            break;
        }
    }

    // Fourth shape: the same per-build permutation chain
    // (`meta::resolve`) stack mode's `meta` shape already uses --
    // completely agnostic to which encoding's handlers sit behind it
    // -- now indexing `meta::REGISTER_META_HANDLERS` instead of
    // `meta::META_HANDLERS`.
    #[cfg(vmg_dispatch = "meta")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            ip = ip.wrapping_add(1);
            continue;
        }
        let idx = meta::resolve(op) as usize;
        if !meta::REGISTER_META_HANDLERS[idx](&mut regs, &mut locals, code, &mut ip, chunk) {
            break;
        }
    }

    // Fifth shape (Phase 16c): register mode's own real `generated_tree`,
    // closing the gap Phase 16a named and deliberately left open (see the
    // comment this replaced, above the `read_u16!`/`read_i32!` macros and
    // the `jump_table` loop). No `build.rs` change was needed to get here
    // -- `generated_tree_lookup` was already a plain `pub fn`, written
    // unconditionally every build regardless of which `vmg_dispatch`
    // value ends up selected (see its call site in `lib.rs`'s `run`), so
    // it was already present and callable here; the only thing missing
    // was a block in *this* function that actually called it. Same
    // confirm-then-call split as `run_stack`'s own `generated_tree`
    // block: the generated tree confirms `op` is a real, in-range byte,
    // and `register_dispatch::HANDLERS[idx as usize]` is the exact same
    // indirect call the `threaded` shape above already makes -- this
    // shape changes only *how* `op` gets confirmed, not how the handler
    // is found or invoked once it has been.
    #[cfg(vmg_dispatch = "generated_tree")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            ip = ip.wrapping_add(1);
            continue;
        }
        let idx = generated_tree_lookup(op)
            .unwrap_or_else(|| panic!("vm (register mode): illegal opcode byte {op} at ip {ip}"));
        if !register_dispatch::HANDLERS[idx as usize](&mut regs, &mut locals, code, &mut ip, chunk)
        {
            break;
        }
    }

    let result = regs.first().cloned().unwrap_or(Value::Unit);
    finalize_result(result, traced, tampered, control_tables_tampered)
}

/// Phase 14d: the register-mode counterpart to `lib.rs`'s
/// `threaded_dispatch` -- one standalone function per opcode register
/// mode actually encodes, sharing exactly one copy of each opcode's
/// real behavior between the `binary_search`, `threaded`, and `meta`
/// shapes above, the same "never duplicated once per shape" reasoning
/// `threaded_dispatch`'s own module doc comment states. Only compiled
/// in for the shapes that need it, like `threaded_dispatch` itself --
/// a `jump_table` build carries none of this.
///
/// Phase 16c adds `generated_tree` to that list: it dispatches through
/// `HANDLERS` exactly like `threaded` does, just reached via
/// `generated_tree_lookup`'s per-build-random tree instead of a direct
/// array index, so it needs this same table and nothing additional.
#[cfg(any(
    vmg_dispatch = "binary_search",
    vmg_dispatch = "threaded",
    vmg_dispatch = "meta",
    vmg_dispatch = "generated_tree"
))]
pub(crate) mod register_dispatch {
    use super::*;

    #[inline]
    fn vm_read_u8(code: &[u8], ip: &mut usize) -> u8 {
        let b = code[*ip];
        *ip += 1;
        b
    }

    #[inline]
    fn vm_read_u16(code: &[u8], ip: &mut usize) -> u16 {
        let v = u16::from_le_bytes([code[*ip], code[*ip + 1]]);
        *ip += 2;
        v
    }

    #[inline]
    fn vm_read_i32(code: &[u8], ip: &mut usize) -> i32 {
        let v = i32::from_le_bytes([code[*ip], code[*ip + 1], code[*ip + 2], code[*ip + 3]]);
        *ip += 4;
        v
    }

    pub(crate) type HandlerFn =
        fn(&mut [Value], &mut [Value], &[u8], &mut usize, &Chunk) -> bool;

    fn rh_illegal(_r: &mut [Value], _l: &mut [Value], _c: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        panic!("vm (register mode): illegal opcode byte at ip {}", *ip)
    }
    fn rh_nop(_r: &mut [Value], _l: &mut [Value], _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        true
    }
    fn rh_halt(regs: &mut [Value], _l: &mut [Value], _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        if !regs.is_empty() {
            regs[0] = Value::Unit;
        }
        false
    }
    fn rh_junk_push_pop(_r: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, chunk: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let idx = vm_read_u16(code, ip);
        let _ = &chunk.consts[idx as usize];
        true
    }
    fn rh_junk_arith(_r: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let a = i16::from_le_bytes([code[*ip], code[*ip + 1]]);
        *ip += 2;
        let b = i16::from_le_bytes([code[*ip], code[*ip + 1]]);
        *ip += 2;
        let _ = std::hint::black_box(a.wrapping_mul(b).wrapping_add(a));
        true
    }
    fn rh_junk_local(_r: &mut [Value], locals: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let src = vm_read_u8(code, ip);
        let filler = vm_read_i32(code, ip);
        let dst = vm_read_u8(code, ip);
        let v = locals[src as usize].as_i64();
        let computed = v.wrapping_mul(filler as i64).wrapping_add(v);
        locals[dst as usize] = Value::I64(computed);
        true
    }
    fn rh_load_const(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, chunk: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let idx = vm_read_u16(code, ip);
        regs[dst as usize] = chunk.consts[idx as usize].clone();
        true
    }
    fn rh_load_local(regs: &mut [Value], locals: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let slot = vm_read_u8(code, ip);
        regs[dst as usize] = locals[slot as usize].clone();
        true
    }
    fn rh_store_local(regs: &mut [Value], locals: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let src = vm_read_u8(code, ip);
        let slot = vm_read_u8(code, ip);
        locals[slot as usize] = regs[src as usize].clone();
        true
    }
    fn rh_mov(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let src = vm_read_u8(code, ip);
        regs[dst as usize] = regs[src as usize].clone();
        true
    }
    fn rh_swap(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let a = vm_read_u8(code, ip) as usize;
        let b = vm_read_u8(code, ip) as usize;
        regs.swap(a, b);
        true
    }
    fn rh_add(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, add_impl);
        true
    }
    fn rh_sub(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, sub_impl);
        true
    }
    fn rh_mul(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, mul_impl);
        true
    }
    fn rh_div(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, div_impl);
        true
    }
    fn rh_rem(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, rem_impl);
        true
    }
    fn rh_and(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, and_impl);
        true
    }
    fn rh_or(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, or_impl);
        true
    }
    fn rh_xor(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, xor_impl);
        true
    }
    fn rh_shl(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, shl_impl);
        true
    }
    fn rh_shr(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_i64(regs, ip, code, shr_impl);
        true
    }
    fn rh_neg(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let src = vm_read_u8(code, ip);
        let v = regs[src as usize].as_i64();
        regs[dst as usize] = Value::I64(neg_impl(v));
        true
    }
    fn rh_not(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let src = vm_read_u8(code, ip);
        let v = regs[src as usize].as_bool();
        regs[dst as usize] = Value::Bool(not_impl(v));
        true
    }
    fn rh_bitnot(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let src = vm_read_u8(code, ip);
        let v = regs[src as usize].as_i64();
        regs[dst as usize] = Value::I64(bitnot_impl(v));
        true
    }
    fn rh_cmp_eq(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_cmp(regs, ip, code, eq_impl);
        true
    }
    fn rh_cmp_ne(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_cmp(regs, ip, code, ne_impl);
        true
    }
    fn rh_cmp_lt(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_cmp(regs, ip, code, lt_impl);
        true
    }
    fn rh_cmp_le(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_cmp(regs, ip, code, le_impl);
        true
    }
    fn rh_cmp_gt(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_cmp(regs, ip, code, gt_impl);
        true
    }
    fn rh_cmp_ge(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_cmp(regs, ip, code, ge_impl);
        true
    }
    fn rh_fadd(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_f64(regs, ip, code, fadd_impl);
        true
    }
    fn rh_fsub(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_f64(regs, ip, code, fsub_impl);
        true
    }
    fn rh_fmul(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_f64(regs, ip, code, fmul_impl);
        true
    }
    fn rh_fdiv(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_f64(regs, ip, code, fdiv_impl);
        true
    }
    fn rh_frem(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_f64(regs, ip, code, frem_impl);
        true
    }
    fn rh_fneg(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let dst = vm_read_u8(code, ip);
        let src = vm_read_u8(code, ip);
        let v = regs[src as usize].as_f64();
        regs[dst as usize] = Value::F64(fneg_impl(v));
        true
    }
    fn rh_fcmp_eq(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_fcmp(regs, ip, code, feq_impl);
        true
    }
    fn rh_fcmp_ne(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_fcmp(regs, ip, code, fne_impl);
        true
    }
    fn rh_fcmp_lt(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_fcmp(regs, ip, code, flt_impl);
        true
    }
    fn rh_fcmp_le(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_fcmp(regs, ip, code, fle_impl);
        true
    }
    fn rh_fcmp_gt(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_fcmp(regs, ip, code, fgt_impl);
        true
    }
    fn rh_fcmp_ge(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        reg_bin_fcmp(regs, ip, code, fge_impl);
        true
    }
    fn rh_jmp(_r: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let rel = vm_read_i32(code, ip);
        *ip = (*ip as i64 + rel as i64) as usize;
        true
    }
    fn rh_jmp_if_false(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let cond_reg = vm_read_u8(code, ip);
        let rel = vm_read_i32(code, ip);
        let cond = regs[cond_reg as usize].as_bool();
        if !cond {
            *ip = (*ip as i64 + rel as i64) as usize;
        }
        true
    }
    fn rh_jmp_if_true(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let cond_reg = vm_read_u8(code, ip);
        let rel = vm_read_i32(code, ip);
        let cond = regs[cond_reg as usize].as_bool();
        if cond {
            *ip = (*ip as i64 + rel as i64) as usize;
        }
        true
    }
    fn rh_call_host(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, chunk: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let base = vm_read_u8(code, ip) as usize;
        let idx = vm_read_u16(code, ip);
        let argc = vm_read_u8(code, ip) as usize;
        let call_args: Vec<Value> = regs[base..base + argc].to_vec();
        let f = chunk.hosts[idx as usize];
        regs[base] = f(&call_args);
        true
    }
    fn rh_ret(regs: &mut [Value], _l: &mut [Value], code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let src = vm_read_u8(code, ip);
        regs[0] = regs[src as usize].clone();
        false
    }

    /// Indexed directly by opcode byte value, same construction as
    /// `threaded_dispatch::HANDLERS` -- except only the 6 shared
    /// opcodes (`NOP`/`HALT`/`JMP`/the three `JUNK_*`s) plus the 40
    /// `R_*` opcodes ever get a real entry here; every *stack*-only
    /// opcode slot (`ADD`, `DUP`, `CALL_HOST`, ...) is never produced
    /// by `lower()` and is left at `rh_illegal` on purpose -- register-
    /// encoded code never contains one of those bytes, the same way
    /// `OPCODE_COUNT`-sized `threaded_dispatch::HANDLERS` itself now
    /// leaves every `R_*` slot at *its* `h_illegal` filler, for the
    /// mirror-image reason.
    pub(crate) const HANDLERS: [HandlerFn; OPCODE_COUNT] = {
        let mut t: [HandlerFn; OPCODE_COUNT] = [rh_illegal; OPCODE_COUNT];
        t[OP_NOP as usize] = rh_nop;
        t[OP_HALT as usize] = rh_halt;
        t[OP_JMP as usize] = rh_jmp;
        t[OP_JUNK_PUSH_POP as usize] = rh_junk_push_pop;
        t[OP_JUNK_ARITH as usize] = rh_junk_arith;
        t[OP_JUNK_LOCAL as usize] = rh_junk_local;
        t[OP_R_LOAD_CONST as usize] = rh_load_const;
        t[OP_R_LOAD_LOCAL as usize] = rh_load_local;
        t[OP_R_STORE_LOCAL as usize] = rh_store_local;
        t[OP_R_MOV as usize] = rh_mov;
        t[OP_R_SWAP as usize] = rh_swap;
        t[OP_R_ADD as usize] = rh_add;
        t[OP_R_SUB as usize] = rh_sub;
        t[OP_R_MUL as usize] = rh_mul;
        t[OP_R_DIV as usize] = rh_div;
        t[OP_R_REM as usize] = rh_rem;
        t[OP_R_AND as usize] = rh_and;
        t[OP_R_OR as usize] = rh_or;
        t[OP_R_XOR as usize] = rh_xor;
        t[OP_R_SHL as usize] = rh_shl;
        t[OP_R_SHR as usize] = rh_shr;
        t[OP_R_NEG as usize] = rh_neg;
        t[OP_R_NOT as usize] = rh_not;
        t[OP_R_BITNOT as usize] = rh_bitnot;
        t[OP_R_CMP_EQ as usize] = rh_cmp_eq;
        t[OP_R_CMP_NE as usize] = rh_cmp_ne;
        t[OP_R_CMP_LT as usize] = rh_cmp_lt;
        t[OP_R_CMP_LE as usize] = rh_cmp_le;
        t[OP_R_CMP_GT as usize] = rh_cmp_gt;
        t[OP_R_CMP_GE as usize] = rh_cmp_ge;
        t[OP_R_FADD as usize] = rh_fadd;
        t[OP_R_FSUB as usize] = rh_fsub;
        t[OP_R_FMUL as usize] = rh_fmul;
        t[OP_R_FDIV as usize] = rh_fdiv;
        t[OP_R_FREM as usize] = rh_frem;
        t[OP_R_FNEG as usize] = rh_fneg;
        t[OP_R_FCMP_EQ as usize] = rh_fcmp_eq;
        t[OP_R_FCMP_NE as usize] = rh_fcmp_ne;
        t[OP_R_FCMP_LT as usize] = rh_fcmp_lt;
        t[OP_R_FCMP_LE as usize] = rh_fcmp_le;
        t[OP_R_FCMP_GT as usize] = rh_fcmp_gt;
        t[OP_R_FCMP_GE as usize] = rh_fcmp_ge;
        t[OP_R_JMP_IF_FALSE as usize] = rh_jmp_if_false;
        t[OP_R_JMP_IF_TRUE as usize] = rh_jmp_if_true;
        t[OP_R_CALL_HOST as usize] = rh_call_host;
        t[OP_R_RET as usize] = rh_ret;
        t
    };

    /// `(byte, handler)` pairs derived mechanically from `HANDLERS`,
    /// same reasoning as `threaded_dispatch::RAW_HANDLER_PAIRS`. Narrowed
    /// to `binary_search` only, for the same `dead_code`-under-`threaded`
    /// reason that function's own doc comment gives.
    #[cfg(vmg_dispatch = "binary_search")]
    pub(crate) const RAW_HANDLER_PAIRS: [(u8, HandlerFn); OPCODE_COUNT] = {
        let mut t: [(u8, HandlerFn); OPCODE_COUNT] = [(0, rh_illegal); OPCODE_COUNT];
        let mut i = 0;
        while i < OPCODE_COUNT {
            t[i] = (i as u8, HANDLERS[i]);
            i += 1;
        }
        t
    };
}

fn reg_bin_i64(regs: &mut [Value], ip: &mut usize, code: &[u8], f: fn(i64, i64) -> i64) {
    let dst = code[*ip] as usize;
    let a = code[*ip + 1] as usize;
    let b = code[*ip + 2] as usize;
    *ip += 3;
    let av = regs[a].as_i64();
    let bv = regs[b].as_i64();
    regs[dst] = Value::I64(f(av, bv));
}

fn reg_bin_cmp(regs: &mut [Value], ip: &mut usize, code: &[u8], f: fn(i64, i64) -> bool) {
    let dst = code[*ip] as usize;
    let a = code[*ip + 1] as usize;
    let b = code[*ip + 2] as usize;
    *ip += 3;
    let av = regs[a].as_i64();
    let bv = regs[b].as_i64();
    regs[dst] = Value::Bool(f(av, bv));
}

fn reg_bin_f64(regs: &mut [Value], ip: &mut usize, code: &[u8], f: fn(f64, f64) -> f64) {
    let dst = code[*ip] as usize;
    let a = code[*ip + 1] as usize;
    let b = code[*ip + 2] as usize;
    *ip += 3;
    let av = regs[a].as_f64();
    let bv = regs[b].as_f64();
    regs[dst] = Value::F64(f(av, bv));
}

fn reg_bin_fcmp(regs: &mut [Value], ip: &mut usize, code: &[u8], f: fn(f64, f64) -> bool) {
    let dst = code[*ip] as usize;
    let a = code[*ip + 1] as usize;
    let b = code[*ip + 2] as usize;
    *ip += 3;
    let av = regs[a].as_f64();
    let bv = regs[b].as_f64();
    regs[dst] = Value::Bool(f(av, bv));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{flatten, ChunkBuilder};
    use rand::{Rng, SeedableRng};

    fn lowered(chunk: Chunk) -> Chunk {
        lower(flatten(chunk))
    }

    #[test]
    fn straight_line_arithmetic() {
        let mut b = ChunkBuilder::new(2);
        b.load_local(0)
            .load_local(1)
            .op(OP_ADD)
            .load_local(0)
            .load_local(1)
            .op(OP_SUB)
            .op(OP_MUL)
            .op(OP_RET);
        let chunk = lowered(b.finish());
        assert_eq!(chunk.encoding, Encoding::Register);
        for (a, c) in [(10i64, 3i64), (1, 1), (-5, 7)] {
            let want = Value::I64((a + c) * (a - c));
            let got = run_register(&chunk, &[Value::I64(a), Value::I64(c)]);
            assert_eq!(want, got, "mismatch for ({a}, {c})");
        }
    }

    #[test]
    fn if_else_both_branches() {
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_CMP_GT);
        let jf = b.jump(OP_JMP_IF_FALSE);
        b.load_local(0).op(OP_RET);
        b.patch_jump_here(jf);
        b.load_local(1).op(OP_RET);
        let chunk = lowered(b.finish());
        assert_eq!(run_register(&chunk, &[Value::I64(10), Value::I64(3)]), Value::I64(10));
        assert_eq!(run_register(&chunk, &[Value::I64(1), Value::I64(9)]), Value::I64(9));
    }

    #[test]
    fn while_loop_sum() {
        let mut b = ChunkBuilder::new(3);
        b.load_const(Value::I64(0)).store_local(1);
        b.load_const(Value::I64(0)).store_local(2);
        let loop_start = b.label();
        b.load_local(1).load_local(0).op(OP_CMP_LT);
        let exit = b.jump(OP_JMP_IF_FALSE);
        b.load_local(1).load_const(Value::I64(1)).op(OP_ADD).store_local(1);
        b.load_local(2).load_local(1).op(OP_ADD).store_local(2);
        b.jump_to(OP_JMP, loop_start);
        b.patch_jump_here(exit);
        b.load_local(2).op(OP_RET);
        let chunk = lowered(b.finish());
        for n in [0i64, 1, 5, 20] {
            let want = Value::I64((1..=n).sum());
            let got = run_register(&chunk, &[Value::I64(n), Value::Unit, Value::Unit]);
            assert_eq!(want, got, "mismatch for n={n}");
        }
    }

    #[test]
    fn dup_and_swap_are_exercised_correctly() {
        // (a, a, 99) -> swap top two -> (a, 99, a) -> pop,pop -> (a) -> dup -> (a, a) -> add -> (2a)
        let mut b = ChunkBuilder::new(1);
        b.load_local(0)
            .op(OP_DUP)
            .load_const(Value::I64(99))
            .op(OP_SWAP)
            .op(OP_POP)
            .op(OP_POP)
            .op(OP_DUP)
            .op(OP_ADD)
            .op(OP_RET);
        let chunk = lowered(b.finish());
        for a in [0i64, 1, -7, 1000] {
            assert_eq!(run_register(&chunk, &[Value::I64(a)]), Value::I64(a * 2), "mismatch for a={a}");
        }
    }

    #[test]
    fn nested_if_in_while_with_dup_swap() {
        let mut b = ChunkBuilder::new(3);
        b.load_const(Value::I64(0)).store_local(1);
        b.load_const(Value::I64(0)).store_local(2);
        let loop_start = b.label();
        b.load_local(1).load_local(0).op(OP_CMP_LT);
        let exit_jump = b.jump(OP_JMP_IF_FALSE);
        b.load_local(1).load_const(Value::I64(2)).op(OP_REM);
        b.load_const(Value::I64(0)).op(OP_CMP_EQ);
        let else_jump = b.jump(OP_JMP_IF_FALSE);
        b.load_local(2).load_local(1).load_const(Value::I64(2)).op(OP_MUL).op(OP_ADD).store_local(2);
        let end_if_jump = b.jump(OP_JMP);
        b.patch_jump_here(else_jump);
        b.load_local(2).load_local(1).op(OP_ADD).store_local(2);
        b.patch_jump_here(end_if_jump);
        b.load_local(1).op(OP_DUP).load_const(Value::I64(99)).op(OP_SWAP).op(OP_POP).op(OP_POP).op(OP_POP);
        b.load_local(1).load_const(Value::I64(1)).op(OP_ADD).store_local(1);
        b.jump_to(OP_JMP, loop_start);
        b.patch_jump_here(exit_jump);
        b.load_local(2).op(OP_RET);
        let chunk = lowered(b.finish());
        let got = run_register(&chunk, &[Value::I64(5), Value::Unit, Value::Unit]);
        // i in 0..5, doubled when even: 0*2 + 1 + 2*2 + 3 + 4*2 = 16.
        assert_eq!(got, Value::I64(1 + 2 * 2 + 3 + 4 * 2));
    }

    #[test]
    fn float_ops_and_host_call() {
        fn host_double(args: &[Value]) -> Value {
            Value::F64(args[0].as_f64() * 2.0)
        }
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_FADD).call_host(host_double, 1).op(OP_RET);
        let chunk = lowered(b.finish());
        let got = run_register(&chunk, &[Value::F64(1.5), Value::F64(2.5)]);
        assert_eq!(got, Value::F64(8.0));
    }

    #[test]
    fn implicit_halt_returns_unit() {
        let mut b = ChunkBuilder::new(0);
        b.op(OP_HALT);
        let chunk = lowered(b.finish());
        assert_eq!(run_register(&chunk, &[]), Value::Unit);
    }

    #[test]
    fn empty_chunk_returns_unit() {
        let b = ChunkBuilder::new(0);
        let chunk = lower(b.finish());
        assert_eq!(run_register(&chunk, &[]), Value::Unit);
    }

    #[test]
    fn lower_rejects_already_lowered_input() {
        let b = ChunkBuilder::new(0);
        let once = lower(b.finish());
        let result = std::panic::catch_unwind(|| lower(once));
        assert!(result.is_err(), "lowering a register-encoded chunk a second time should panic");
    }

    #[test]
    fn run_dispatches_on_encoding_automatically() {
        // `run()` (not `run_register` directly) must pick the right
        // interpreter purely from `chunk.encoding`.
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_ADD).op(OP_RET);
        let stack_chunk = b.finish();
        let register_chunk = lower(flatten(stack_chunk.clone()));
        assert_eq!(run(&stack_chunk, &[Value::I64(2), Value::I64(3)]), Value::I64(5));
        assert_eq!(run(&register_chunk, &[Value::I64(2), Value::I64(3)]), Value::I64(5));
    }

    // Random expression-tree property test, the same "a handful of
    // hand-picked cases isn't enough confidence" discipline Phase 13's
    // own `*_matches_native_*_on_random_*` tests used throughout --
    // graduated here to a genuinely random *program shape*, not just
    // random operand values against one fixed program.
    #[derive(Clone)]
    enum Expr {
        Lit(i64),
        Local(u8),
        Bin(u8, Box<Expr>, Box<Expr>),
    }

    fn random_expr(rng: &mut impl rand::Rng, depth: u32) -> Expr {
        if depth == 0 || rng.gen_bool(0.35) {
            if rng.gen_bool(0.5) {
                Expr::Lit(rng.gen_range(-1000..=1000))
            } else {
                Expr::Local(rng.gen_range(0..2))
            }
        } else {
            let ops = [OP_ADD, OP_SUB, OP_MUL, OP_AND, OP_OR, OP_XOR];
            let op = ops[rng.gen_range(0..ops.len())];
            Expr::Bin(
                op,
                Box::new(random_expr(rng, depth - 1)),
                Box::new(random_expr(rng, depth - 1)),
            )
        }
    }

    fn emit_expr(expr: &Expr, b: &mut ChunkBuilder) {
        match expr {
            Expr::Lit(v) => {
                b.load_const(Value::I64(*v));
            }
            Expr::Local(slot) => {
                b.load_local(*slot);
            }
            Expr::Bin(op, lhs, rhs) => {
                emit_expr(lhs, b);
                emit_expr(rhs, b);
                b.op(*op);
            }
        }
    }

    fn eval_expr(expr: &Expr, locals: &[i64]) -> i64 {
        match expr {
            Expr::Lit(v) => *v,
            Expr::Local(slot) => locals[*slot as usize],
            Expr::Bin(op, lhs, rhs) => {
                let a = eval_expr(lhs, locals);
                let bb = eval_expr(rhs, locals);
                match *op {
                    x if x == OP_ADD => a.wrapping_add(bb),
                    x if x == OP_SUB => a.wrapping_sub(bb),
                    x if x == OP_MUL => a.wrapping_mul(bb),
                    x if x == OP_AND => a & bb,
                    x if x == OP_OR => a | bb,
                    x if x == OP_XOR => a ^ bb,
                    other => panic!("unexpected op byte {other} in test expression"),
                }
            }
        }
    }

    #[test]
    fn random_expression_trees_match_native_evaluation() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x14c0_5eed);
        for trial in 0..300 {
            let expr = random_expr(&mut rng, 5);
            let mut b = ChunkBuilder::new(2);
            emit_expr(&expr, &mut b);
            b.op(OP_RET);
            let chunk = lowered(b.finish());

            let a: i64 = rng.gen_range(-10_000..=10_000);
            let bb: i64 = rng.gen_range(-10_000..=10_000);
            let want = Value::I64(eval_expr(&expr, &[a, bb]));
            let got = run_register(&chunk, &[Value::I64(a), Value::I64(bb)]);
            assert_eq!(want, got, "trial {trial}: mismatch for locals=({a}, {bb})");
        }
    }

    #[test]
    fn random_loop_sums_match_native_evaluation() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x14c1_5eed);
        let mut b = ChunkBuilder::new(3);
        b.load_const(Value::I64(0)).store_local(1);
        b.load_const(Value::I64(0)).store_local(2);
        let loop_start = b.label();
        b.load_local(1).load_local(0).op(OP_CMP_LT);
        let exit = b.jump(OP_JMP_IF_FALSE);
        b.load_local(2).load_local(1).op(OP_ADD).store_local(2);
        b.load_local(1).load_const(Value::I64(1)).op(OP_ADD).store_local(1);
        b.jump_to(OP_JMP, loop_start);
        b.patch_jump_here(exit);
        b.load_local(2).op(OP_RET);
        let chunk = lowered(b.finish());
        for _ in 0..50 {
            let n: i64 = rng.gen_range(0..200);
            let want = Value::I64((0..n).sum());
            let got = run_register(&chunk, &[Value::I64(n), Value::Unit, Value::Unit]);
            assert_eq!(want, got, "mismatch for n={n}");
        }
    }
}
