//! Basic-block flattening / layout randomization.
//!
//! `#[virtualize]` compiles an `if`/`while` tree into bytecode using
//! structured, immediately-patched jumps — which means the physical byte
//! layout still mirrors the *shape* of the original Rust control flow
//! (the "then" branch sits right after the condition, the "else" branch
//! right after that, exactly like the source). That's a real weakness:
//! an analyst reading the raw bytes can still reconstruct the original
//! `if`/`while` nesting just from block adjacency, even without decoding
//! what each instruction does.
//!
//! `flatten()` fixes that as a pure post-processing pass over an already
//! -built `Chunk`, independent of how it was produced:
//!
//! 1. Decode the flat instruction stream into basic blocks (a block ends
//!    at any unconditional jump/return, and a new block starts at offset
//!    0, at every jump target, and right after every branch instruction).
//! 2. Keep block 0 (the entry point — `run()` always starts at `ip = 0`)
//!    first, and **shuffle every other block into a random new physical
//!    order**.
//! 3. Any block that used to simply fall through into whatever was
//!    physically next (the common case — most blocks aren't themselves
//!    the last one before a branch) gets an explicit trailing `JMP`
//!    inserted, since after shuffling its old neighbour is no longer
//!    adjacent.
//! 4. All jump instructions get their relative offsets recomputed to
//!    point at the new layout.
//! 5. A handful of unreferenced decoy blocks (junk instructions) get
//!    spliced into the new order. Nothing ever jumps to them and no real
//!    block falls through into them (every real block now ends in an
//!    explicit terminator), so they are provably dead code to an
//!    analyst who builds the real control-flow graph — but they still
//!    add noise to a flat linear disassembly listing.
//!
//! Semantic equivalence is the whole point, so it's covered by tests
//! that run the *same* inputs through both the un-flattened and
//! flattened version of several chunks and assert identical results —
//! not just asserted in a doc comment.

use crate::{anti_tamper, Chunk, Value, OP_HALT, OP_JMP, OP_JMP_IF_FALSE, OP_JMP_IF_TRUE, OP_RET};
use rand::seq::SliceRandom;
use rand::Rng;

pub(crate) fn operand_len(op: u8) -> usize {
    use crate::*;
    match op {
        x if x == OP_JUNK_PUSH_POP => 2,
        x if x == OP_JUNK_ARITH => 4,
        x if x == OP_JUNK_LOCAL => 6, // src_slot(1) + filler(4) + dst_slot(1)
        x if x == OP_LOAD_CONST => 2,
        x if x == OP_LOAD_LOCAL => 1,
        x if x == OP_STORE_LOCAL => 1,
        x if x == OP_JMP || x == OP_JMP_IF_FALSE || x == OP_JMP_IF_TRUE => 4,
        x if x == OP_CALL_HOST => 3,
        _ => 0,
    }
}

pub(crate) fn is_branch(op: u8) -> bool {
    op == OP_JMP || op == OP_JMP_IF_FALSE || op == OP_JMP_IF_TRUE
}

pub(crate) fn is_unconditional_leave(op: u8) -> bool {
    op == OP_JMP || op == OP_RET || op == OP_HALT
}

// `pub(crate)`, not private: `register.rs`'s lowering pass needs the
// exact same decode/block-boundary logic `flatten()` uses on its
// stack-encoded input (lowering always runs on an already-flattened,
// but still stack-encoded, chunk -- see that module's doc comment for
// why the ordering is "flatten, then lower," never the other way).
// Reusing these rather than copying them a second time (the scratchpad
// prototype in Phase 14b copied them once, deliberately, to verify the
// algorithm in isolation before trusting it against the real crate --
// that one-off duplication was the point there; doing it again here,
// in real `vm-core` code, would just be a second place for the two
// copies to drift apart).
pub(crate) struct Instr {
    pub(crate) offset: usize,
    pub(crate) len: usize,
    pub(crate) op: u8,
}

pub(crate) fn decode(code: &[u8]) -> Vec<Instr> {
    let mut out = Vec::new();
    let mut ip = 0;
    while ip < code.len() {
        let op = code[ip];
        let len = 1 + operand_len(op);
        out.push(Instr { offset: ip, len, op });
        ip += len;
    }
    out
}

pub(crate) fn abs_jump_target(instr: &Instr, code: &[u8]) -> usize {
    let operand_start = instr.offset + 1;
    let rel = i32::from_le_bytes([
        code[operand_start],
        code[operand_start + 1],
        code[operand_start + 2],
        code[operand_start + 3],
    ]);
    let after = instr.offset + instr.len;
    (after as i64 + rel as i64) as usize
}

pub(crate) struct Block {
    pub(crate) start: usize, // original offset
    pub(crate) end: usize,   // exclusive
}

pub(crate) fn compute_blocks(instrs: &[Instr], code: &[u8]) -> Vec<Block> {
    let mut leaders: Vec<usize> = vec![0];
    for (i, instr) in instrs.iter().enumerate() {
        if is_branch(instr.op) {
            leaders.push(abs_jump_target(instr, code));
            if i + 1 < instrs.len() {
                leaders.push(instrs[i + 1].offset);
            }
        } else if is_unconditional_leave(instr.op) && i + 1 < instrs.len() {
            leaders.push(instrs[i + 1].offset);
        }
    }
    leaders.sort_unstable();
    leaders.dedup();

    let mut blocks = Vec::new();
    for w in leaders.windows(2) {
        blocks.push(Block { start: w[0], end: w[1] });
    }
    if let Some(&last) = leaders.last() {
        if last < code.len() {
            blocks.push(Block { start: last, end: code.len() });
        }
    }
    blocks
}

/// Flattens (reorders + de-structures) the bytecode in `chunk`. The
/// constant pool, host table, and local-slot count are untouched — only
/// `chunk.code`'s physical layout changes.
pub fn flatten(chunk: Chunk) -> Chunk {
    assert_eq!(
        chunk.encoding,
        crate::Encoding::Stack,
        "flatten: only defined over stack-encoded chunks -- lowering to \
         register encoding (register::lower) must happen *after* \
         flatten(), never before it, since register.rs's lowering pass \
         reuses this module's own decode()/compute_blocks() against the \
         stack encoding specifically"
    );
    let code = &chunk.code;
    if code.is_empty() {
        return chunk;
    }
    let instrs = decode(code);
    let blocks = compute_blocks(&instrs, code);

    // offset -> index into `blocks`, for mapping jump targets (every
    // jump target is, by construction of compute_blocks, exactly a
    // block start).
    let block_of = |offset: usize| -> usize {
        blocks
            .iter()
            .position(|b| b.start == offset)
            .unwrap_or_else(|| panic!("flatten: jump target {offset} is not a block boundary"))
    };

    // Does this block's last instruction fall through (needs a new
    // trailing JMP after relayout) rather than unconditionally leaving?
    let needs_fallthrough = |b: &Block| -> bool {
        let last = instrs.iter().rev().find(|i| i.offset < b.end && i.offset >= b.start);
        match last {
            Some(i) => !is_unconditional_leave(i.op),
            None => false,
        }
    };

    let mut rng = rand::thread_rng();

    // New order: block 0 stays first (it's the entry point — `run()`
    // starts at ip = 0), everything else is shuffled.
    let mut order: Vec<usize> = (1..blocks.len()).collect();
    order.shuffle(&mut rng);
    order.insert(0, 0);

    // Splice in 2-4 decoy blocks at random positions. Each decoy is its
    // own little junk sequence; nothing ever references it, so it can go
    // anywhere in the final order without affecting correctness.
    let decoy_count = rng.gen_range(2..=4);
    struct Decoy {
        bytes: Vec<u8>,
    }
    let mut decoys = Vec::new();
    for _ in 0..decoy_count {
        let mut bytes = Vec::new();
        let steps = rng.gen_range(1..=3);
        for _ in 0..steps {
            if rng.gen_bool(0.5) {
                bytes.push(crate::OP_JUNK_PUSH_POP);
                // constant index 0 always exists conceptually, but to
                // stay safe even for an empty constant pool we point at
                // a guaranteed-valid synthetic entry appended below.
                bytes.extend_from_slice(&0u16.to_le_bytes());
            } else {
                bytes.push(crate::OP_JUNK_ARITH);
                let a: i16 = rng.gen();
                let b: i16 = rng.gen();
                bytes.extend_from_slice(&a.to_le_bytes());
                bytes.extend_from_slice(&b.to_le_bytes());
            }
        }
        decoys.push(Decoy { bytes });
    }

    // We reference a constant-pool slot 0 from decoy JUNK_PUSH_POP
    // instructions above; make sure one exists (never executed by real
    // code paths if the chunk happened to have zero consts).
    let mut consts = chunk.consts;
    if consts.is_empty() {
        consts.push(Value::I64(0));
    }

    // Build the new physical layout: a sequence of emitted items, each
    // either a real block (by its index into `blocks`) or a decoy.
    enum Item {
        Real(usize),
        Decoy(usize),
    }
    let mut layout: Vec<Item> = order.into_iter().map(Item::Real).collect();
    for (i, _) in decoys.iter().enumerate() {
        // never before position 0 — that must stay the true entry block.
        let pos = rng.gen_range(1..=layout.len());
        layout.insert(pos, Item::Decoy(i));
    }

    // Pass 1: compute each item's new length and starting offset.
    let mut new_start = vec![0usize; blocks.len()];
    let mut cursor = 0usize;
    let mut item_lens = Vec::with_capacity(layout.len());
    for item in &layout {
        let len = match item {
            Item::Real(bi) => {
                let b = &blocks[*bi];
                let base = b.end - b.start;
                base + if needs_fallthrough(b) { 5 } else { 0 }
            }
            Item::Decoy(di) => decoys[*di].bytes.len(),
        };
        if let Item::Real(bi) = item {
            new_start[*bi] = cursor;
        }
        item_lens.push(len);
        cursor += len;
    }

    // Pass 2: emit bytes, rewriting jump operands against the new
    // layout and appending synthesized fallthrough jumps.
    let mut out = Vec::with_capacity(cursor);
    for (item, _len) in layout.iter().zip(item_lens.iter()) {
        match item {
            Item::Decoy(di) => out.extend_from_slice(&decoys[*di].bytes),
            Item::Real(bi) => {
                let b = &blocks[*bi];
                let block_instrs: Vec<&Instr> =
                    instrs.iter().filter(|i| i.offset >= b.start && i.offset < b.end).collect();
                for instr in &block_instrs {
                    if is_branch(instr.op) {
                        let old_target = abs_jump_target(instr, code);
                        let target_block = block_of(old_target);
                        let new_target = new_start[target_block];
                        out.push(instr.op);
                        let write_pos_after = out.len() + 4; // position once this operand is written
                        let rel = new_target as i64 - write_pos_after as i64;
                        out.extend_from_slice(&(rel as i32).to_le_bytes());
                    } else {
                        out.extend_from_slice(&code[instr.offset..instr.offset + instr.len]);
                    }
                }
                if needs_fallthrough(b) {
                    // Old physical successor = whichever block used to
                    // start right at `b.end`.
                    let succ_block = block_of(b.end);
                    let new_target = new_start[succ_block];
                    out.push(OP_JMP);
                    let write_pos_after = out.len() + 4;
                    let rel = new_target as i64 - write_pos_after as i64;
                    out.extend_from_slice(&(rel as i32).to_le_bytes());
                }
            }
        }
    }

    // `out`/`consts` are a genuinely new, final set of bytes -- not a
    // copy of whatever `chunk` carried in -- so this is the second (and
    // in real `#[virtualize]`-generated code, the *last*) place a
    // `Chunk`'s checksum must be sealed fresh rather than carried over
    // from `chunk.checksum`, which was computed over the pre-flatten
    // layout and would mismatch this output on every single call. See
    // `anti_tamper`'s module doc comment for the full reasoning.
    let checksum = anti_tamper::compute_checksum(&out, &consts);
    Chunk {
        code: out,
        consts,
        hosts: chunk.hosts,
        locals: chunk.locals,
        encoding: crate::Encoding::Stack,
        checksum,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run, ChunkBuilder, OP_ADD, OP_CMP_GT, OP_CMP_LT, OP_RET};

    #[test]
    fn flatten_preserves_branching_semantics() {
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_CMP_GT);
        let jf = b.jump(OP_JMP_IF_FALSE);
        b.load_local(0).op(OP_RET);
        b.patch_jump_here(jf);
        b.load_local(1).op(OP_RET);
        let original = b.finish();
        let flattened = flatten(original.clone());

        assert_ne!(
            original.code, flattened.code,
            "flattening a non-trivial chunk should actually change the byte layout"
        );

        for (a, bb) in [(10, 3), (1, 9), (5, 5)] {
            let want = run(&original, &[Value::I64(a), Value::I64(bb)]);
            let got = run(&flattened, &[Value::I64(a), Value::I64(bb)]);
            assert_eq!(want, got, "mismatch for inputs ({a}, {bb})");
        }
    }

    #[test]
    fn flatten_preserves_loop_semantics() {
        let mut b = ChunkBuilder::new(3);
        b.load_const(Value::I64(0)).store_local(1);
        b.load_const(Value::I64(0)).store_local(2);
        let loop_start = b.label();
        b.load_local(2).load_local(0).op(OP_CMP_LT);
        let exit = b.jump(OP_JMP_IF_FALSE);
        b.load_local(1).load_local(2).op(OP_ADD).store_local(1);
        b.load_local(2).load_const(Value::I64(1)).op(OP_ADD).store_local(2);
        b.jump_to(crate::OP_JMP, loop_start);
        b.patch_jump_here(exit);
        b.load_local(1).op(OP_RET);
        let original = b.finish();
        let flattened = flatten(original.clone());

        for n in [0, 1, 5, 20] {
            let want = run(&original, &[Value::I64(n)]);
            let got = run(&flattened, &[Value::I64(n)]);
            assert_eq!(want, got, "mismatch for n={n}");
        }
    }

    #[test]
    fn flattened_chunk_is_sealed_with_its_own_valid_checksum() {
        // The real regression this guards against: sealing the
        // checksum only inside `ChunkBuilder::finish()` and letting
        // `flatten()` carry it over unchanged would make every single
        // real `#[virtualize]`'d function -- which always goes through
        // `flatten(__b.finish())` -- report as tampered on its very
        // first call, `run()`'s existing semantic-preservation tests
        // below would already catch that indirectly (a corrupted
        // result would fail the `want == got` assertions), but this
        // checks the actual mechanism directly rather than relying on
        // that side effect.
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_CMP_GT);
        let jf = b.jump(OP_JMP_IF_FALSE);
        b.load_local(0).op(OP_RET);
        b.patch_jump_here(jf);
        b.load_local(1).op(OP_RET);
        let flattened = flatten(b.finish());
        assert!(
            !crate::anti_tamper::chunk_was_tampered(&flattened),
            "flatten()'s output chunk must carry a checksum matching its own \
             (post-flatten) code/consts, not a stale pre-flatten one"
        );
    }

    #[test]
    fn flatten_is_randomized_across_calls() {
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_CMP_GT);
        let jf = b.jump(OP_JMP_IF_FALSE);
        b.load_local(0).op(OP_RET);
        b.patch_jump_here(jf);
        b.load_local(1).op(OP_RET);
        let original = b.finish();

        let f1 = flatten(original.clone());
        let f2 = flatten(original.clone());
        // Not a hard guarantee for every possible chunk (a tiny chunk
        // with only one shufflable block could coincide), but for this
        // branching chunk across the decoy-count randomization alone the
        // odds of two independent flattenings matching are negligible —
        // this is a real smoke test, not wishful thinking.
        assert_ne!(f1.code, f2.code, "two independent flatten() calls produced identical layouts");
    }
}
