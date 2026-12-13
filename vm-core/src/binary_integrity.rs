//! Phase 6e: a build-time-known checksum over this build's own
//! per-build-random *control tables*, verified against the actual
//! in-memory `static` arrays at runtime.
//!
//! **What this closes, precisely.** Two hardening mechanisms already
//! exist in this crate, and each one has a real, named gap that this
//! module is the answer to:
//! - `anti_tamper::chunk_was_tampered` checksums one `Chunk`'s own
//!   `code`/`consts` -- real, but narrow: it says nothing about
//!   anything else in the process's memory, including the tables
//!   below.
//! - `anti_debug`'s self-captured-baseline code watch (see its own
//!   module doc comment, "Phase 6a: code-integrity watch") compares a
//!   handful of named *functions'* first 128 bytes against a baseline
//!   captured the first time any check runs -- which cannot catch a
//!   patch already in place *before* that first capture, because it
//!   has no externally-known-good reference to compare against, only
//!   whatever it first saw. That module's own doc comment names this
//!   gap explicitly and points here.
//!
//! This module closes that second gap for a specific, real category of
//! data: build.rs's own generated, per-build-random *control tables* —
//! the opcode-byte permutation and the Phase 6c native-junk site
//! tables — by embedding a checksum of their *known-correct* values at
//! build time (when build.rs still has them in hand, before anything
//! could have tampered with anything) and recomputing the same hash
//! from the real, compiled-in `static` arrays at runtime. Unlike the
//! code watch, this has a true external reference to compare against,
//! so a patch already in place at the very first check is still
//! caught — the thing the code watch's own doc comment says it cannot
//! do.
//!
//! **What this does not, and cannot, do.** The obvious, more ambitious
//! version of this idea would checksum this crate's own *compiled
//! machine code* — `vm_core::run` and friends — the same way, rather
//! than just build.rs's generated data. That is fundamentally
//! infeasible from `build.rs` alone: this script runs, and completely
//! finishes, *before* vm-core's own source is compiled and linked, so
//! it cannot know the final machine-code bytes of a function defined
//! in that same crate -- a genuine chicken-and-egg problem, not a
//! missing feature. Closing that would need either a two-pass build
//! (building once, hashing the result, then rebuilding with the hash
//! embedded -- a different, heavier workflow than the plain `cargo
//! build` this project has used throughout) or post-link binary
//! patching across three different executable formats (ELF, Mach-O,
//! PE), each verified only by actually running on that platform's real
//! CI -- and CI is currently blocked for this whole repository by an
//! account billing issue (see ROADMAP.md's Phase 6b entry), the same
//! reason Phase 6c stayed inside portable, stable Rust instead of
//! reaching for inline assembly. Attempting either approach blind,
//! with no CI to catch a platform-specific mistake, would repeat
//! exactly the error this project has deliberately avoided at every
//! prior phase. So: real machine-code self-hashing is named here as
//! explicit future work, once CI is confirmed working again on all
//! three platforms, not attempted blind. What *is* feasible without
//! any of that -- and what this module actually does -- is hashing
//! data build.rs itself generates and therefore already knows in full,
//! in the very same pass that writes it out. Zero chicken-and-egg
//! problem, because there is no "final compiled bytes" involved at
//! all, only plain data.
//!
//! **Why the meta-chain's tables are not included.** `META_PROGRAM_OPS`
//! / `META_PROGRAM_ARGS` / `META_OP_ADD` / `META_OP_MUL` / `META_OP_SUB`
//! (see `meta.rs`) are exactly as random, per build, as the tables this
//! module *does* check -- they are deliberately left out anyway, for a
//! real, checked reason rather than an oversight: `meta::resolve` is a
//! `const fn`, called both at runtime (from `run()`'s `meta` dispatch
//! loop) *and* at compile time, to const-evaluate `META_HANDLERS`
//! (see `meta.rs`'s own doc comment for why that dual role matters).
//! Compile-time const-evaluation cannot read a `static` item -- only
//! other `const`s -- so those five items must stay `const` for a real,
//! pre-existing reason from Phase 5h, unrelated to this phase, and a
//! `const`'s lack of a single guaranteed memory address (see
//! `OPCODE_BYTES`'s doc comment in build.rs) makes them unsuitable for
//! the exact hash-and-compare technique this module relies on. They
//! are not left completely unchecked, though: `vm_core::run`'s own
//! compiled code is one of the four functions `anti_debug`'s
//! self-captured-baseline watch already covers, and for a `meta`-shaped
//! build that function's body *is* `meta::resolve`'s logic, inlined --
//! so a patch to that logic is still caught by that other mechanism,
//! just not by this one. Restructuring `resolve` so it could read a
//! `static` at runtime while still being const-evaluable at compile
//! time would mean giving it two different code paths depending on
//! whether it's being const-evaluated or actually run -- which stable
//! Rust has no way to express inside one function body -- and would
//! break the "the *same* function builds the table and reads it" -
//! property `meta.rs`'s own doc comment specifically calls out as the
//! reason that module is trustworthy by construction. That trade was
//! judged not worth making for this phase.
//!
//! **The inherent build.rs/runtime duplication.** `build.rs` and this
//! compiled crate are two genuinely separate programs -- build.rs runs
//! to completion before vm-core is even compiled -- so the exact same
//! byte-feeding sequence used to compute `CONTROL_TABLES_CHECKSUM`
//! necessarily has two independent copies: one in build.rs, one in
//! `hash_control_tables` below. No inspection of either copy in
//! isolation can prove they still agree; only running both against the
//! same real data can. `freshly_generated_tables_are_not_tampered`
//! below is exactly that: it runs on every real `cargo test`, against
//! whatever random tables that particular build actually generated,
//! and would fail immediately and loudly the moment the two copies
//! disagree about even one byte's position or encoding -- not a
//! hand-picked example case.
//!
//! **Not cryptographic**, deliberately, same as `anti_tamper.rs`:
//! `DefaultHasher` has no secret key, so an attacker who both patches a
//! table *and* understands this exact mechanism could in principle
//! recompute a matching checksum by hand and patch that too (there is
//! nowhere to additionally patch *in this design* -- `CONTROL_TABLES_
//! CHECKSUM` is itself just another constant in the same binary -- so
//! this raises the floor against a cheap, mechanism-unaware patch, the
//! same honest scope every other check in this project claims, not an
//! unbreakable ceiling).
//!
//! **Phase 6f** folded two more tables into this same checksum:
//! `NATIVE_JUNK_IDENTITY_ORDER`/`NATIVE_JUNK_SHAPE_ORDER` (which
//! `variant % 5` / `variant % 3` residue in `native_junk.rs` selects
//! which underlying identity/arithmetic shape — see that module's own
//! doc comment). Exactly as random, and exactly as free of the
//! `const fn` const-eval constraint, as the two tables this module
//! shipped with, so there was no reason to leave them out. Phase 6f
//! also added a build-time-random *count* of standalone filler
//! functions (`FILLER_FNS`) — deliberately **not** covered here:
//! `FILLER_FNS` holds function *pointers*, whose actual addresses are
//! resolved by the linker and loader, never known to build.rs — there
//! is nothing build-time-knowable to hash for them, the same
//! compiled-machine-code boundary this module's own "what this does
//! not do" section above already draws.
//!
//! **Detected tampering** is folded into `run()`'s existing combined
//! condition alongside a detected debugger and a tampered `Chunk` --
//! the real bytecode still executes to completion, and only the
//! returned value is corrupted afterward via `corrupt_under_observation`
//! -- for the same reason given at each of those two call sites: a
//! visibly different early-exit path on tampering would itself be the
//! tell an analyst patching this exact mechanism to find out would be
//! looking for.
use crate::opcodes::{
    CONTROL_TABLES_CHECKSUM, NATIVE_JUNK_FILLERS, NATIVE_JUNK_IDENTITY_ORDER,
    NATIVE_JUNK_SHAPE_ORDER, NATIVE_JUNK_VARIANTS, OPCODE_BYTES,
};
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};

/// The actual byte-feeding sequence, parameterized over atomic slices
/// (Phase 7a — see this file's big Phase 6g/7a doc comment below on
/// `hash_control_tables` for why plain-integer slices stopped being
/// enough) so this file's own tests can exercise it against synthetic
/// inputs without needing to mutate the real `static` tables' memory
/// (unlike `anti_tamper::compute_checksum`, which can be tested against
/// a real mutation because `Chunk.code`/`.consts` are genuinely owned,
/// heap-backed fields on a value the test itself constructs — these
/// tables are compiled-in `static` data, not something a test can
/// safely own and mutate the normal way). Every element is `.load()`ed
/// with `Ordering::Relaxed` before hashing — the same ordering, and the
/// same reasoning, `native_junk.rs` already applies to its own reads of
/// these tables: this is a tamper check against a single, already-
/// settled memory location, not cross-thread synchronization of
/// evolving state.
///
/// Must stay in exact lockstep with build.rs's own, independently
/// written copy of this same sequence — identical call order, identical
/// explicit little-endian conversions, identical length-prefixing. See
/// build.rs's matching comment on `CONTROL_TABLES_CHECKSUM` for why the
/// two cannot simply share one function, and see
/// `freshly_generated_tables_are_not_tampered` below for what actually
/// proves they still agree.
///
/// `identity_order`/`shape_order` (Phase 6f) were folded into this same
/// sequence rather than given a second, separate checksum — they're
/// exactly as random, and exactly as free of the `const fn`
/// const-eval constraint that keeps the meta-chain tables out, as
/// `junk_variants`/`junk_fillers` already were.
///
/// **Phase 6g finding, left as plain code rather than "fixed" with
/// something that does not actually work.** A real red-team pass (see
/// ROADMAP.md's Phase 6g entry) found that in a real `--release` build on
/// this toolchain, this function can be constant-folded end to end:
/// every parameter here is a direct reference to a `static` with no
/// `Mutex`/`Cell`/`UnsafeCell` anywhere in its type, which Rust's
/// aliasing rules guarantee can never be legally mutated — so rustc
/// emits each one to LLVM as a `constant`-qualified global (confirmed
/// directly in the emitted IR: `@OPCODE_BYTES = constant [47 x i8]
/// c"..."`), and the optimizer is entitled to replace *any* read of it,
/// anywhere, with that literal initializer, independent of whatever is
/// actually sitting in memory at the time the read executes. Measured
/// directly: a real `mprotect`+write patch to such a table's actual
/// memory was not reflected in a freshly recomputed hash, 5/5
/// reproductions. Two standard fixes for "a value might change
/// underneath you in a way the compiler can't see" were tried and each
/// measured, empirically, not just reasoned about:
/// - `std::hint::black_box` around each argument — did not help. It
///   hides a *value* (here, a pointer) from the optimizer, but the
///   "never mutated" guarantee is attached by Rust's rules to the
///   *global's declaration*, not to how obscured the pointer used to
///   reach it is, so a load through an opaque pointer can still resolve
///   to the global's compile-time-known initializer.
/// - `std::ptr::read_volatile`, element by element — did not help
///   either, for a more fundamental reason: volatile only forces an
///   individual *load instruction* to survive and stay ordered; it does
///   not override a `constant` attribute on the global it loads from,
///   which is a stronger, address-level promise that the loaded value
///   itself is always exactly the initializer. The two guarantees operate
///   at different levels, and only the second one is in play here.
///
/// A real fix needs a different foundation: either genuine interior
/// mutability on these tables' storage (e.g. backing them with
/// `AtomicU8`/`AtomicI64`, which rustc never emits as `constant`) or a
/// read mediated through inline assembly, opaque to LLVM in a way neither
/// trick above is. Both were explicitly not attempted in the original
/// (Phase 6g) pass that found this, for the same reason this module's own
/// "What this does not, and cannot, do" section above already gives for
/// not hashing `vm_core::run`'s own machine code: this project confirms a
/// cross-platform change via real CI on all three platforms rather than
/// reasoning about it blind, and CI was blocked at the time by the same
/// account billing issue named there. Phase 7a (see ROADMAP.md) came back
/// to do this for real once that groundwork — and, below, a correction —
/// were in place.
///
/// **Correction, checked rather than assumed, after this doc comment
/// first stated it wrong.** The Phase 6g version of this paragraph
/// additionally claimed changing these tables' storage was "more invasive
/// [than the deferred machine-code-hashing idea]... since `OPCODE_BYTES`
/// sits on `vm_core::run`'s hot dispatch path — exercised on every single
/// opcode, not just read once at startup." That specific claim was never
/// checked against the real dispatch code before being written, and it
/// conflated two different things this file and `native_junk` each do
/// with these tables.
///
/// This function's own reads — of *all five* tables, `OPCODE_BYTES`
/// included — happen exactly once per `run()` call, from
/// `control_tables_were_tampered()` below, and nowhere else in the crate
/// reads `OPCODE_BYTES` at all: `vm_core::run`'s real dispatch logic
/// matches opcodes against individually pre-baked named constants
/// (`OP_NOP`, `OP_ADD`, ...) via direct comparison, never by indexing
/// into `OPCODE_BYTES`. So converting `OPCODE_BYTES` to atomic-backed
/// storage is cheap by construction — it never had hot-path exposure to
/// begin with.
///
/// The other four tables are genuinely different: independently of this
/// function, `NATIVE_JUNK_VARIANTS`/`NATIVE_JUNK_FILLERS`/`NATIVE_JUNK_
/// IDENTITY_ORDER`/`NATIVE_JUNK_SHAPE_ORDER` are also read by
/// `native_junk::next_site()`/`junk_value()`/`opaque_true()`, called from
/// `native_junk::junk()` and `native_junk::opaque()` — and those two
/// functions are called from roughly fifty call sites across
/// `vm_core::run`'s dispatch handlers, close to one per opcode handler.
/// *That* read path, not this one, is the real hot-path exposure, and
/// it's where converting to atomics carries a per-opcode cost that this
/// project measures rather than assumes — this project's own precedent
/// (Phase 6c, 6f) is that "obviously cheap" has been wrong before. See
/// ROADMAP.md's Phase 7a entry for the measured result.
///
/// **What this means for `control_tables_were_tampered` below, stated
/// plainly.** Its one real call site re-reads these tables fresh on every
/// `run()`, compared against a build-time literal from a wholly separate
/// program (`build.rs`) — so it still does catch a binary whose *shipped
/// file* was tampered with before this process ever started (the
/// compiled-in literal and the tables loaded from that file's own
/// `.rodata` genuinely disagree in that case; there is no "earlier,
/// already-folded answer" for the optimizer to have baked in, because the
/// file it was compiled from really did have different bytes). What it
/// can no longer be trusted to do, after this finding, is notice a patch
/// applied to this *specific, already-compiled* binary's own memory
/// *while it runs* — exactly the live, in-place patch `anti_debug`'s
/// separate, differently-built code-watch mechanism is the one actually
/// relied on to catch (see this module's own doc comment above, and
/// `anti_debug::code_watch_tests::detects_a_real_in_memory_patch_via_
/// mprotect`, confirmed by this same red-team pass to be unaffected: it
/// reads bytes through a function pointer's *runtime-computed* address
/// rather than naming a `static` item directly, which gives rustc no
/// named, initializer-bearing global to fold in the first place).
fn hash_control_tables(
    opcode_bytes: &[AtomicU8],
    junk_variants: &[AtomicU8],
    junk_fillers: &[AtomicI64],
    identity_order: &[AtomicU8],
    shape_order: &[AtomicU8],
) -> u64 {
    let mut h = DefaultHasher::new();
    let opcode_bytes: Vec<u8> = opcode_bytes.iter().map(|a| a.load(Ordering::Relaxed)).collect();
    h.write(&(opcode_bytes.len() as u64).to_le_bytes());
    h.write(&opcode_bytes);
    let junk_variants: Vec<u8> = junk_variants.iter().map(|a| a.load(Ordering::Relaxed)).collect();
    h.write(&(junk_variants.len() as u64).to_le_bytes());
    h.write(&junk_variants);
    let junk_fillers: Vec<i64> = junk_fillers.iter().map(|a| a.load(Ordering::Relaxed)).collect();
    h.write(&(junk_fillers.len() as u64).to_le_bytes());
    for f in &junk_fillers {
        h.write(&f.to_le_bytes());
    }
    let identity_order: Vec<u8> = identity_order.iter().map(|a| a.load(Ordering::Relaxed)).collect();
    h.write(&(identity_order.len() as u64).to_le_bytes());
    h.write(&identity_order);
    let shape_order: Vec<u8> = shape_order.iter().map(|a| a.load(Ordering::Relaxed)).collect();
    h.write(&(shape_order.len() as u64).to_le_bytes());
    h.write(&shape_order);
    h.finish()
}

/// `true` if this build's actual, currently-in-memory control tables no
/// longer hash to the value build.rs computed and embedded for them at
/// build time — i.e. something patched `OPCODE_BYTES`,
/// `NATIVE_JUNK_VARIANTS`, `NATIVE_JUNK_FILLERS`,
/// `NATIVE_JUNK_IDENTITY_ORDER`, or `NATIVE_JUNK_SHAPE_ORDER` in this
/// process's own memory after the binary was built. See this module's
/// doc comment for exactly what is, and is not, covered by that
/// statement.
pub(crate) fn control_tables_were_tampered() -> bool {
    hash_control_tables(
        &OPCODE_BYTES,
        &NATIVE_JUNK_VARIANTS,
        &NATIVE_JUNK_FILLERS,
        &NATIVE_JUNK_IDENTITY_ORDER,
        &NATIVE_JUNK_SHAPE_ORDER,
    ) != CONTROL_TABLES_CHECKSUM
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phase 7a: `hash_control_tables` now takes atomic slices, not
    /// plain integer ones, so every synthetic-input test below needs an
    /// owned `Vec<AtomicU8>`/`Vec<AtomicI64>` to borrow from rather than
    /// a bare array literal. These two helpers are that conversion in
    /// one place instead of repeated at each call site.
    fn u8s(vals: &[u8]) -> Vec<AtomicU8> {
        vals.iter().map(|&v| AtomicU8::new(v)).collect()
    }
    fn i64s(vals: &[i64]) -> Vec<AtomicI64> {
        vals.iter().map(|&v| AtomicI64::new(v)).collect()
    }

    #[test]
    fn same_inputs_produce_the_same_hash() {
        let a = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        let b = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        assert_eq!(a, b);
    }

    #[test]
    fn a_changed_opcode_byte_changes_the_hash() {
        let a = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        let b = hash_control_tables(&u8s(&[1, 2, 9]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        assert_ne!(a, b, "flipping one opcode-permutation byte did not change the hash");
    }

    #[test]
    fn a_changed_junk_variant_byte_changes_the_hash() {
        let a = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        let b = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 9]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        assert_ne!(a, b, "flipping one native-junk variant byte did not change the hash");
    }

    #[test]
    fn a_changed_junk_filler_changes_the_hash() {
        let a = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1]), &u8s(&[0]));
        let b = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 99]), &u8s(&[0, 1]), &u8s(&[0]));
        assert_ne!(a, b, "changing one native-junk filler value did not change the hash");
    }

    /// Phase 6f: the two new identity/shape permutation tables are fed
    /// into the exact same hash, not given a separate one -- this pins
    /// that each is actually load-bearing in the combined result, the
    /// same property the three tests just above already pin for the
    /// tables Phase 6e shipped with.
    #[test]
    fn a_changed_identity_order_changes_the_hash() {
        let a = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1, 2, 3, 4]), &u8s(&[0, 1, 2]));
        let b = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[4, 1, 2, 3, 0]), &u8s(&[0, 1, 2]));
        assert_ne!(a, b, "changing the identity-order permutation did not change the hash");
    }

    #[test]
    fn a_changed_shape_order_changes_the_hash() {
        let a = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1, 2, 3, 4]), &u8s(&[0, 1, 2]));
        let b = hash_control_tables(&u8s(&[1, 2, 3]), &u8s(&[4, 5]), &i64s(&[6, 7]), &u8s(&[0, 1, 2, 3, 4]), &u8s(&[2, 1, 0]));
        assert_ne!(a, b, "changing the shape-order permutation did not change the hash");
    }

    /// A changed *length* must not collide with some other input that
    /// happens to concatenate to the same bytes -- the reason every
    /// slice is length-prefixed in `hash_control_tables` rather than
    /// just concatenated raw. `[1, 2]`+`[3]` and `[1]`+`[2, 3]` would
    /// otherwise hash identically for the first two arguments.
    #[test]
    fn differing_slice_boundaries_do_not_collide() {
        let a = hash_control_tables(&u8s(&[1, 2]), &u8s(&[3]), &i64s(&[]), &u8s(&[]), &u8s(&[]));
        let b = hash_control_tables(&u8s(&[1]), &u8s(&[2, 3]), &i64s(&[]), &u8s(&[]), &u8s(&[]));
        assert_ne!(a, b, "two inputs with different slice boundaries but the same concatenated bytes collided");
    }

    /// The real cross-check: build.rs computed `CONTROL_TABLES_CHECKSUM`
    /// from its own copy of this exact byte-feeding sequence, over this
    /// exact build's randomly-generated tables, *before* this crate was
    /// even compiled. This test recomputes the same hash from this
    /// module's own, separately-written copy of that sequence, over the
    /// real, compiled-in `static` tables, and asserts they agree — on
    /// every real `cargo test` run, for whatever random tables that
    /// particular build happened to generate, not one hand-picked case.
    /// This is what actually proves the two independently-maintained
    /// implementations (this file's and build.rs's) have not drifted
    /// apart, which no amount of reading either one in isolation could
    /// confirm.
    #[test]
    fn freshly_generated_tables_are_not_tampered() {
        assert!(
            !control_tables_were_tampered(),
            "a freshly built, untampered binary must not report its own control tables as tampered -- \
             either build.rs's hash computation and this module's have drifted out of sync, or \
             OPCODE_BYTES/NATIVE_JUNK_VARIANTS/NATIVE_JUNK_FILLERS changed after this binary was built"
        );
    }

    /// Goes one step further than the synthetic-input tests above: a
    /// *real* `mprotect`+write patch to a real `static` array's actual
    /// memory, not just two different function-call arguments. Uses a
    /// dedicated, test-only static rather than patching the crate's
    /// real `OPCODE_BYTES`/`NATIVE_JUNK_VARIANTS`/`NATIVE_JUNK_FILLERS`
    /// directly, for the same reason
    /// `anti_debug::code_watch_tests::detects_a_real_in_memory_patch_via_mprotect`
    /// patches a dedicated `patchable_canary` rather than
    /// `vm_core::run` itself: those tables are genuinely read by
    /// production code (`native_junk::next_site()`) that other tests
    /// may be exercising concurrently in this same process (Rust test
    /// binaries run tests on multiple threads by default), so patching
    /// them directly would be a real, if narrow, data race against
    /// other tests rather than a clean, isolated demonstration.
    ///
    /// **Phase 6g found a real gap here; Phase 7a is the measured fix.**
    /// This test used to assert `assert_ne!(before, after)`
    /// unconditionally, and a real red-team pass (see ROADMAP.md's
    /// Phase 6g entry, and `hash_control_tables`'s own doc comment above
    /// for the full mechanism and the two fix attempts -- `black_box`,
    /// `read_volatile` -- that did not work) found that claim was only
    /// true in a debug build: with a plain, non-atomic `CANARY_TABLE:
    /// [u8; 4]`, `before`/`after` came back bit-for-bit identical in a
    /// real `--release` build on this toolchain, 5/5 reproductions, even
    /// though the same `mprotect`+write sequence was independently
    /// confirmed to really change the byte at that address. `CANARY_
    /// TABLE` is now `[AtomicU8; 4]` -- the same real fix (genuine
    /// interior mutability, which rustc never emits as an LLVM
    /// `constant` global) applied to the crate's actual production
    /// tables, not just this test -- and this assertion is unconditional
    /// again: confirmed passing in both `cargo test` and `cargo test
    /// --release` on this toolchain, 5/5 reproductions in `--release`,
    /// before writing this sentence, not assumed from the atomics
    /// documentation alone (see ROADMAP.md's Phase 7a entry for the
    /// LLVM-IR confirmation that the backing global is now plain
    /// `global`, not `constant`). If a future toolchain or target ever
    /// makes this fail again, that failure is the signal to come back
    /// and re-open this investigation, not to quietly restore the old
    /// conditional.
    // `libc::mprotect`/`libc::sysconf(_SC_PAGESIZE)` are POSIX-only --
    // not part of the `libc` crate's Windows surface at all -- so this
    // test is gated the same way, and for the same reason, as
    // `anti_debug::code_watch_tests::detects_a_real_in_memory_patch_via_mprotect`
    // (see its own `#[cfg(any(target_os = "linux", target_os =
    // "macos"))]`). Leaving this ungated would be a real
    // Windows-CI compile failure waiting to happen the moment CI is
    // unblocked -- exactly the kind of cross-platform mistake this
    // project only ever confirms via CI, never assumes, which is also
    // why this was caught by checking that precedent directly instead
    // of assuming `libc::mprotect` is portable.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn detects_a_real_in_memory_patch_to_a_static_table() {
        static CANARY_TABLE: [AtomicU8; 4] = [
            AtomicU8::new(10),
            AtomicU8::new(20),
            AtomicU8::new(30),
            AtomicU8::new(40),
        ];

        let before = hash_control_tables(&CANARY_TABLE, &[], &[], &[], &[]);

        let addr = std::ptr::addr_of!(CANARY_TABLE) as usize;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let page_start = addr & !(page_size - 1);

        unsafe {
            let rc = libc::mprotect(
                page_start as *mut libc::c_void,
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            if rc != 0 {
                // Defensive, same pattern as the code-watch mprotect
                // test this mirrors: no platform this project ships
                // for is actually expected to refuse read+write (as
                // opposed to read+write+*execute*, which is the
                // specific combination macOS's W^X policy refuses) on
                // an ordinary data page, but failing loudly here would
                // turn an environment-specific restriction into a
                // build failure rather than a skipped check, which is
                // exactly the distinction that other test already
                // draws.
                eprintln!(
                    "mprotect(RW) on a data page failed (errno {}) -- skipping real-memory-patch check on this platform",
                    std::io::Error::last_os_error()
                );
                return;
            }
            std::ptr::write(
                addr as *mut u8,
                CANARY_TABLE[0].load(Ordering::Relaxed).wrapping_add(1),
            );
        }

        let after = hash_control_tables(&CANARY_TABLE, &[], &[], &[], &[]);
        assert_ne!(
            before, after,
            "a real mprotect+write patch to an AtomicU8-backed static table's actual memory was \
             not reflected in a freshly recomputed hash -- the Phase 7a atomic-storage fix for \
             the Phase 6g constant-folding finding (confirmed working, both profiles, when this \
             assertion was written) has stopped working on whatever toolchain/target just ran \
             this; re-open the investigation in hash_control_tables's doc comment rather than \
             trust that comment's current claim"
        );
    }

    /// **Phase 6g found this; Phase 7a fixed and re-measured it.** The
    /// same finding as the test above, but in the *exact* shape
    /// `control_tables_were_tampered` actually has, to rule out the
    /// possibility that the test above only demonstrates an artifact of
    /// calling `hash_control_tables` twice in a row (which a real
    /// attacker patching a real, already-running binary obviously never
    /// does): one dedicated canary `static`, one hard-coded `u64`
    /// literal computed by a truly separate, already-finished process (a
    /// standalone `rustc -O` one-off with no `use` of this crate at all
    /// -- see ROADMAP.md's Phase 6g entry for the exact command -- the
    /// same arm's-length relationship `build.rs` really has to this
    /// crate), and exactly *one* live call to `hash_control_tables` in
    /// this whole function. Before Phase 7a, this was identical in both
    /// profiles to the test above (folded in `--release`), confirming
    /// the gap was not a two-calls artifact. After Phase 7a's atomic
    /// conversion, confirmed the same way: still identical to the test
    /// above, this time both profiles correctly detecting the patch, so
    /// the fix is not a two-calls artifact either. A second, dedicated
    /// canary (not the one above) keeps this safe to run concurrently
    /// with every other test in this file: nothing here ever touches the
    /// real, production `OPCODE_BYTES`/`NATIVE_JUNK_*` tables other tests
    /// and `vm_core::run` itself may be reading at the same moment.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn detects_a_real_in_memory_patch_using_the_products_own_single_call_shape() {
        static CANARY_TABLE_2: [AtomicU8; 4] = [
            AtomicU8::new(111),
            AtomicU8::new(222),
            AtomicU8::new(7),
            AtomicU8::new(99),
        ];
        // Computed once by `rustc -O` on a standalone, 25-line file with
        // no `use` of this crate at all -- see the Phase 6g entry in
        // ROADMAP.md for the exact command. Deliberately a bare literal,
        // not a call to `hash_control_tables` in this file, so nothing
        // here gives the optimizer two syntactically-related expressions
        // to fold together the way the test above's two live calls did.
        const EXPECTED_UNTAMPERED_HASH: u64 = 7224651559546340420;

        // Sanity check, logically separate from the real point below:
        // confirms the external one-off and this file's own copy of
        // `hash_control_tables` still agree on an *unpatched* canary,
        // the same cross-check role `freshly_generated_tables_are_not_
        // tampered` plays for the real build.rs/vm-core pair. True in
        // both profiles -- an *unpatched* read is correct either way,
        // folded to the literal or not, since the literal and real
        // memory agree until the patch below.
        assert_eq!(
            hash_control_tables(&CANARY_TABLE_2, &[], &[], &[], &[]),
            EXPECTED_UNTAMPERED_HASH,
            "this file's hash_control_tables and the external one-off that computed \
             EXPECTED_UNTAMPERED_HASH have drifted apart -- update the hard-coded \
             constant from a fresh run of that standalone program"
        );

        let addr = std::ptr::addr_of!(CANARY_TABLE_2) as usize;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let page_start = addr & !(page_size - 1);
        unsafe {
            let rc = libc::mprotect(
                page_start as *mut libc::c_void,
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            if rc != 0 {
                eprintln!(
                    "mprotect(RW) on a data page failed (errno {}) -- skipping real-memory-patch check on this platform",
                    std::io::Error::last_os_error()
                );
                return;
            }
            std::ptr::write(
                addr as *mut u8,
                CANARY_TABLE_2[0].load(Ordering::Relaxed).wrapping_add(1),
            );
        }

        // The one and only call to `hash_control_tables` over this
        // canary in this test -- exactly `control_tables_were_tampered`'s
        // own real shape, and the real question this whole test exists
        // to answer empirically.
        let live_hash_after_patch = hash_control_tables(&CANARY_TABLE_2, &[], &[], &[], &[]);
        assert_ne!(
            live_hash_after_patch, EXPECTED_UNTAMPERED_HASH,
            "a single live call to hash_control_tables, in control_tables_were_tampered's own \
             real shape, did not notice a real mprotect+write patch to an AtomicU8-backed canary \
             -- the Phase 7a atomic-storage fix (confirmed working, both profiles, when this \
             assertion was written) has stopped working on whatever toolchain/target just ran \
             this; re-open the investigation in hash_control_tables's doc comment rather than \
             trust that comment's current claim"
        );
    }
}
