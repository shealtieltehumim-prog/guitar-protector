//! Runtime integrity checking: Phase 5d of the hardening plan in
//! ROADMAP.md.
//!
//! The threat this closes: the realistic way a specialist who has
//! *already found* `vm_core::run` actually proceeds is not reading a
//! disassembly line by line — it's attaching a debugger or writing a
//! small tool to directly patch a `Chunk`'s bytecode or constant pool
//! in memory, so the same dispatch loop now computes something
//! different. A checksum over each `Chunk`'s `code` and `consts`,
//! computed once when the chunk is sealed and re-verified on every
//! `run()` call, catches exactly that — a static patch to the
//! `Chunk`'s own bytes — cheaply.
//!
//! It does **not** catch a `ptrace`-based single-step hook that only
//! *reads* instructions as they execute and never writes to the
//! `Chunk`'s memory at all; that's `anti_debug`'s job, not this
//! module's. Nor is this a cryptographic integrity check: the
//! checksum is a plain, fast hash with no secret key, so an attacker
//! who finds and understands this exact mechanism could in principle
//! patch the bytecode *and* recompute a matching checksum by hand.
//! That is explicitly not the threat model here — see ROADMAP.md's
//! Phase 5d entry: this closes the *cheap* version of tampering (a
//! hex-edit or a debugger memory write that doesn't know or care that
//! a checksum exists), the same "raise the floor, not an unbreakable
//! ceiling" scope every other item in this phase has.
//!
//! Detected tampering is handled exactly like a detected debugger
//! (see `lib.rs::run`'s own doc comment for why): the real bytecode
//! still executes start to finish, and only the *final* value gets
//! quietly corrupted afterwards via `corrupt_under_observation`.
//! Bailing out early, or on a visibly different path than the
//! debugger case, would itself be a distinguishing tell — "this
//! program behaves differently when tampered with" is exactly the
//! kind of oracle an analyst patching it to find out would be
//! looking for.
//!
//! One important wrinkle, found by reading `flatten.rs` before writing
//! any of this rather than assuming `ChunkBuilder::finish()` is the
//! only place a `Chunk` gets built: `flatten()` is a *second*,
//! real-production-path construction site (`vm-macro` always calls
//! `flatten(__b.finish())`, never `__b.finish()` alone), and it builds
//! a brand-new `Chunk` whose `code` is a completely different,
//! randomized byte layout from the one `finish()` produced — plus,
//! occasionally, one extra synthetic constant. A checksum computed
//! only inside `finish()` would therefore be comparing a *flattened*
//! chunk's bytes against a *pre-flatten* checksum on every single real
//! virtualized function, and fail every time, honest callers included.
//! So the checksum isn't threaded through from the builder: it's
//! recomputed fresh at *both* of the two places a `Chunk` is actually
//! assembled (`ChunkBuilder::finish()` in `lib.rs`, and `flatten()` in
//! `flatten.rs`) — "every `Chunk`, by construction, is sealed with a
//! checksum of its own final content" is the invariant, not "the
//! checksum survives unchanged from wherever it was first computed."

use crate::{Chunk, Value};
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;

/// Feeds `code` and `consts` into a fresh hasher, in a fixed order,
/// and returns the resulting 64-bit digest. Called fresh by both real
/// `Chunk`-construction sites (`ChunkBuilder::finish()` and
/// `flatten()`) and by `chunk_was_tampered` below — never cached,
/// since the whole point is to notice bytes that changed *after* the
/// last time this ran.
///
/// `Value` doesn't derive `std::hash::Hash` (its `F64` variant holds a
/// bare `f64`, which can't implement `Hash`/`Eq` soundly — NaN, -0.0
/// vs 0.0, and so on), so each variant's bytes are fed in by hand here
/// instead of relying on a derived impl. That's a feature for this
/// specific use, not a workaround: tamper detection wants bit-exact
/// fidelity (a NaN whose payload bits were flipped must register as
/// changed), which `f64::to_bits()` gives directly and a semantic
/// `Hash` impl would not even attempt.
///
/// Not cryptographic, deliberately — see this module's doc comment.
/// `DefaultHasher`'s own documented instability "across releases" is a
/// non-issue here specifically: the digest is only ever computed and
/// compared within one running process, by one build of this same
/// crate, never persisted across a recompile or a different Rust
/// version.
pub(crate) fn compute_checksum(code: &[u8], consts: &[Value]) -> u64 {
    let mut h = DefaultHasher::new();
    h.write(code);
    h.write_usize(consts.len());
    for v in consts {
        // Each arm writes a distinct tag byte before its payload, so
        // e.g. Bool(true) and I64(1) can never collide just because
        // their *payload* bytes happen to coincide.
        match v {
            Value::I64(i) => {
                h.write_u8(0);
                h.write_i64(*i);
            }
            Value::Bool(b) => {
                h.write_u8(1);
                h.write_u8(*b as u8);
            }
            Value::Str(s) => {
                h.write_u8(2);
                h.write_usize(s.len());
                h.write(s.as_bytes());
            }
            Value::F64(f) => {
                h.write_u8(3);
                h.write_u64(f.to_bits());
            }
            Value::Unit => h.write_u8(4),
        }
    }
    h.finish()
}

/// True if `chunk`'s *current* `code`/`consts` no longer match the
/// checksum it was sealed with — i.e. something wrote to this
/// chunk's bytes after it was built. `run()` only ever borrows a
/// `Chunk` immutably (`&Chunk`) and mutates its own *local*
/// `stack`/`locals`/`ip`, never `chunk.code` or `chunk.consts`
/// themselves, so under any ordinary, non-adversarial use this can
/// only ever be `false` — a `true` result has no legitimate cause.
pub(crate) fn chunk_was_tampered(chunk: &Chunk) -> bool {
    compute_checksum(&chunk.code, &chunk.consts) != chunk.checksum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChunkBuilder, OP_RET};

    #[test]
    fn same_inputs_produce_the_same_checksum() {
        let code = vec![1, 2, 3];
        let consts = vec![Value::I64(42), Value::Str("hi".into())];
        assert_eq!(
            compute_checksum(&code, &consts),
            compute_checksum(&code, &consts)
        );
    }

    #[test]
    fn a_changed_code_byte_changes_the_checksum() {
        let consts = vec![Value::I64(42)];
        let a = compute_checksum(&[1, 2, 3], &consts);
        let b = compute_checksum(&[1, 2, 4], &consts);
        assert_ne!(a, b, "flipping one bytecode byte did not change the checksum");
    }

    #[test]
    fn a_changed_const_changes_the_checksum() {
        let code = vec![1, 2, 3];
        let a = compute_checksum(&code, &[Value::I64(42)]);
        let b = compute_checksum(&code, &[Value::I64(43)]);
        assert_ne!(a, b, "changing a constant did not change the checksum");
    }

    #[test]
    fn distinguishes_variant_type_not_just_payload_bytes() {
        // Bool(true) and I64(1) must not collide just because a
        // careless encoding might render their payloads identically --
        // the per-variant tag byte written before each payload is
        // what rules that out.
        let code = vec![9];
        let a = compute_checksum(&code, &[Value::Bool(true)]);
        let b = compute_checksum(&code, &[Value::I64(1)]);
        assert_ne!(a, b, "Bool(true) and I64(1) collided");
    }

    #[test]
    fn nan_bit_pattern_changes_are_detected() {
        // The whole reason this hand-rolled per-variant encoding uses
        // `f64::to_bits()` rather than, say, a derived `Hash` -- see
        // this module's doc comment. `NAN == NAN` is false either way
        // under IEEE 754, so `Value`'s derived `PartialEq` would never
        // tell two differently-bit-patterned NaNs apart through
        // equality alone; the checksum must, at the bit level.
        let code = vec![1];
        let a = compute_checksum(&code, &[Value::F64(f64::NAN)]);
        let other_nan = f64::from_bits(f64::NAN.to_bits() ^ 1);
        let b = compute_checksum(&code, &[Value::F64(other_nan)]);
        assert_ne!(a, b, "two different NaN bit patterns hashed the same");
    }

    #[test]
    fn freshly_built_chunk_is_not_tampered() {
        let mut b = ChunkBuilder::new(0);
        b.op(OP_RET);
        let chunk = b.finish();
        assert!(
            !chunk_was_tampered(&chunk),
            "a freshly-built chunk must not report as tampered"
        );
    }

    #[test]
    fn direct_code_mutation_after_construction_is_detected() {
        let mut b = ChunkBuilder::new(0);
        b.op(OP_RET);
        let mut chunk = b.finish();
        chunk.code[0] = chunk.code[0].wrapping_add(1);
        assert!(
            chunk_was_tampered(&chunk),
            "flipping a byte directly in chunk.code was not detected"
        );
    }

    #[test]
    fn direct_consts_mutation_after_construction_is_detected() {
        let mut b = ChunkBuilder::new(0);
        b.load_const(Value::I64(1)).op(OP_RET);
        let mut chunk = b.finish();
        chunk.consts.push(Value::I64(999));
        assert!(
            chunk_was_tampered(&chunk),
            "appending to chunk.consts directly was not detected"
        );
    }
}
