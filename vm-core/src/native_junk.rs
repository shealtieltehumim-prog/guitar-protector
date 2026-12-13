//! Phase 6c: native-code junk-instruction insertion and opaque
//! branches, applied to the hand-written handler library and the four
//! dispatch loop bodies in `lib.rs`'s `run()` — see ROADMAP.md's Phase
//! 6c entry for the full design story.
//!
//! Phase 2's bytecode-level junk/opaque-predicate machinery
//! (`ChunkBuilder::junk`/`junk_arith`/`junk_local`/`opaque_true_guard`,
//! all above in `lib.rs`) only ever touches the *virtualized* bytecode
//! a `Chunk` carries — it has zero effect on the compiled *native*
//! code of the interpreter itself (`run()`, the handler library, ...),
//! which compiles as plain, optimizer-clean Rust → LLVM → machine
//! code: exactly the kind of thing a decompiler renders cleanly. This
//! module is the native-code analogue, and it exists because of two
//! real constraints found *before* writing any of it, not discovered
//! partway through:
//!
//! 1. **LLVM will delete genuinely dead code.** Unlike the bytecode
//!    interpreter — which has no optimizer of its own; it executes
//!    whatever instruction stream it's handed, junk included, because
//!    it never gets to look "ahead" and prove any of it pointless —
//!    real native Rust source *is* compiled by an aggressive
//!    optimizer. A pure, side-effect-free computation whose result is
//!    never observed will be eliminated at `--release` (the profile
//!    that actually ships), making naive "add some unused arithmetic"
//!    junk pointless for the one build that matters. Worse, for an
//!    "always true" predicate built from real algebraic identities,
//!    LLVM's own instruction-combining/reassociation passes can, in
//!    principle, discover the identity symbolically and fold the
//!    whole branch away *regardless of the input's runtime value* —
//!    a materially different risk from the bytecode interpreter, which
//!    has no algebra engine to do that with at all.
//!    `std::hint::black_box` is the fix for both: a stable, portable
//!    compiler intrinsic specifically designed to stop the optimizer
//!    from seeing through a value's computation or treating it as
//!    provably constant, without inline assembly — used here not just
//!    on the one input and one output of each identity, but between
//!    intermediate sub-expressions too, so the optimizer never gets an
//!    unbroken dataflow chain long enough to run that symbolic proof
//!    across. This is verified below against the real compiled
//!    `--release` artifact (disassembly, not just reasoning) — see
//!    `scripts/verify_native_junk.sh`.
//! 2. **Architecture-specific tricks are the wrong call to make while
//!    this project's CI is down.** Hand-written inline assembly would
//!    need separate, independently-tested x86_64 and aarch64
//!    implementations (this project ships both — macOS CI runners are
//!    confirmed Apple Silicon, see Phase 6a's ROADMAP entry), and
//!    every Windows/macOS-specific claim this project has ever made
//!    was verified through CI, never locally (see `anti_debug.rs`'s
//!    own top doc comment). With CI currently blocked by an account
//!    billing issue rather than available to catch a mistake quickly
//!    (see Phase 6b's ROADMAP entry), this phase deliberately stays
//!    entirely within portable, stable, architecture-independent Rust
//!    — `black_box` and ordinary wrapping integer arithmetic, nothing
//!    that could silently behave differently, or not at all, on one of
//!    the three target OSes. Inline-asm-based native obfuscation is
//!    named as explicit future work once CI is confirmed working
//!    again, not attempted blind.
//!
//! The five identities below are the exact same ones `OpaquePredicate`
//! (defined earlier in `lib.rs`) already uses at the bytecode level —
//! same algebra, already proven safe under wrapping `i64` arithmetic
//! (including the brute-force property test across ~200k random
//! values noted on that enum's own doc comment), now reimplemented as
//! plain native functions instead of emitted bytecode. Every operation
//! uses the explicit `.wrapping_*()` forms, matching
//! `h_add`/`h_sub`/`h_mul`/`h_div`/`h_rem`'s own established
//! convention in `threaded_dispatch` below — not because overflow is
//! expected, but because a `cargo test` *debug* build panics on
//! integer overflow by default, and an identity that's "always true"
//! only stays that way on the one build profile where correctness is
//! actually checked if the arithmetic proving it never traps there.
//!
//! Site selection (which identity, which filler constant) comes from a
//! per-build-random table generated fresh by `build.rs` — the same
//! idiom as the opcode permutation and the Phase 5h meta-program —
//! indexed by a runtime atomic counter rather than a hand-assigned
//! index per call site: every call to `junk()`/`opaque()` anywhere in
//! this crate just works, with no per-call-site bookkeeping, and the
//! counter's own ever-advancing value doubles as each call's "real
//! runtime value, not a foldable constant" seed.

use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

// Phase 7a: every read of `NATIVE_JUNK_VARIANTS`/`NATIVE_JUNK_FILLERS`/
// `NATIVE_JUNK_IDENTITY_ORDER`/`NATIVE_JUNK_SHAPE_ORDER` below goes
// through `.load(Ordering::Relaxed)` now that `opcodes.rs` backs them
// with `AtomicU8`/`AtomicI64` instead of plain integers -- see
// `binary_integrity.rs`'s `hash_control_tables` doc comment for why
// (the Phase 6g constant-folding finding) and ROADMAP.md's Phase 7a
// entry for the measured cost. `Relaxed` is enough here for the exact
// reason `next_site`'s own doc comment already gives for
// `SITE_COUNTER`: this is scheduling-obfuscation noise, not real
// cross-thread state, so the only property that matters is that a
// read observes *some* valid, previously-written table value, not a
// particular interleaving -- which `Relaxed` already guarantees for a
// single atomic location.

use crate::opcodes::{
    FILLER_FNS, NATIVE_JUNK_FILLERS, NATIVE_JUNK_IDENTITY_ORDER, NATIVE_JUNK_SHAPE_ORDER,
    NATIVE_JUNK_SITE_COUNT, NATIVE_JUNK_VARIANTS,
};

static SITE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Advances the shared counter and returns this call's `(variant,
/// filler, seed)` triple. `Relaxed` ordering is enough — this is
/// scheduling obfuscation noise, not synchronizing access to any real
/// state, so the only property that matters is that concurrent callers
/// get *some* table entry each, not a particular interleaving.
fn next_site() -> (u8, i64, i64) {
    let i = SITE_COUNTER.fetch_add(1, Ordering::Relaxed) % NATIVE_JUNK_SITE_COUNT;
    (
        NATIVE_JUNK_VARIANTS[i].load(Ordering::Relaxed),
        NATIVE_JUNK_FILLERS[i].load(Ordering::Relaxed),
        i as i64,
    )
}

/// `v*(v+1)` is always even — `OpaquePredicate::EvenProduct`'s
/// identity, reimplemented as plain native arithmetic. `true` for
/// every `i64`, including `i64::MIN`/`i64::MAX`.
fn even_product(v: i64) -> bool {
    let v = black_box(v);
    let product = black_box(v.wrapping_mul(v.wrapping_add(1)));
    product.wrapping_rem(2) == 0
}

/// `(v+1)^2 - (v*v + 2*v + 1) == 0` — `OpaquePredicate::SuccessorSquare`.
fn successor_square(v: i64) -> bool {
    let v = black_box(v);
    let lhs = black_box(v.wrapping_add(1).wrapping_mul(v.wrapping_add(1)));
    let rhs = black_box(
        v.wrapping_mul(v)
            .wrapping_add(v.wrapping_mul(2))
            .wrapping_add(1),
    );
    lhs.wrapping_sub(rhs) == 0
}

/// `(v-1)*(v+1) - (v*v - 1) == 0` — `OpaquePredicate::DiffOfSquares`.
fn diff_of_squares(v: i64) -> bool {
    let v = black_box(v);
    let lhs = black_box(v.wrapping_sub(1).wrapping_mul(v.wrapping_add(1)));
    let rhs = black_box(v.wrapping_mul(v).wrapping_sub(1));
    lhs.wrapping_sub(rhs) == 0
}

/// `(a+b)^2 - (a*a + 2*(a*b) + b*b) == 0` — `OpaquePredicate::BinomialSquare`.
fn binomial_square(a: i64, b: i64) -> bool {
    let (a, b) = (black_box(a), black_box(b));
    let lhs = black_box(a.wrapping_add(b).wrapping_mul(a.wrapping_add(b)));
    let rhs = black_box(
        a.wrapping_mul(a)
            .wrapping_add(a.wrapping_mul(b).wrapping_mul(2))
            .wrapping_add(b.wrapping_mul(b)),
    );
    lhs.wrapping_sub(rhs) == 0
}

/// `(a-b)*(a+b) - (a*a - b*b) == 0` — `OpaquePredicate::DiffOfSquaresTwoLocal`.
fn diff_of_squares_two(a: i64, b: i64) -> bool {
    let (a, b) = (black_box(a), black_box(b));
    let lhs = black_box(a.wrapping_sub(b).wrapping_mul(a.wrapping_add(b)));
    let rhs = black_box(a.wrapping_mul(a).wrapping_sub(b.wrapping_mul(b)));
    lhs.wrapping_sub(rhs) == 0
}

/// Dispatches to one of the five identities above by `variant % 5` --
/// routed through `NATIVE_JUNK_IDENTITY_ORDER` first (Phase 6f), a
/// build-time-random permutation of `0..5`, rather than matching on
/// the raw residue directly. The five identities themselves are
/// unchanged; only *which residue reaches which one* is now
/// per-build-random, so "residue 0 is always `even_product`" (true on
/// every build before this phase) no longer holds. Always returns
/// `true`, for every `seed`, by construction — `variant` only ever
/// selects *which proof* runs, never the true/false outcome. Exposed
/// as `pub(crate)` (not through the counter-based wrapper below) so
/// the test module can sweep every variant across many seeds directly.
pub(crate) fn opaque_true(seed: i64, variant: u8) -> bool {
    let seed = black_box(seed);
    match NATIVE_JUNK_IDENTITY_ORDER[(variant % 5) as usize].load(Ordering::Relaxed) {
        0 => even_product(seed),
        1 => successor_square(seed),
        2 => diff_of_squares(seed),
        3 => binomial_square(seed, seed.wrapping_add(1)),
        _ => diff_of_squares_two(seed, seed.wrapping_sub(1)),
    }
}

/// Pure junk: computes something real from `seed`/`filler` (so the
/// result isn't eliminated as side-effect-free dead code once the
/// caller discards it) and returns it. The computation differs by
/// `variant` for the same reason `ChunkBuilder::junk`/`junk_arith` are
/// two structurally different shapes rather than two copies of one — a
/// single peephole rule shouldn't recognize every junk call site in
/// the binary at once.
fn junk_value(seed: i64, variant: u8, filler: i64) -> i64 {
    let seed = black_box(seed);
    let filler = black_box(filler);
    // Phase 6f: routed through `NATIVE_JUNK_SHAPE_ORDER` first, same
    // reasoning as `opaque_true`'s `NATIVE_JUNK_IDENTITY_ORDER` lookup
    // just above -- the three shapes themselves are unchanged, only
    // which residue reaches which one is now per-build-random.
    match NATIVE_JUNK_SHAPE_ORDER[(variant % 3) as usize].load(Ordering::Relaxed) {
        0 => black_box(seed.wrapping_mul(filler).wrapping_add(filler)),
        1 => black_box((seed ^ filler).wrapping_sub(seed.wrapping_shl((filler & 7) as u32))),
        _ => black_box(
            seed.wrapping_add(filler)
                .wrapping_mul(seed.wrapping_sub(filler) | 1),
        ),
    }
}

/// Call this from anywhere in the crate to perform one unit of native
/// junk work. No arguments needed — the shared counter supplies both
/// which table entry to use and a real, changing-at-runtime seed, so
/// every call site is the exact same literal text regardless of what
/// local variables that call site happens to have in scope. The
/// caller is expected to discard the result (`let _ = ...`), exactly
/// like `ChunkBuilder::junk`'s own bytecode-level net effect: real
/// work genuinely performed, with zero effect on anything this crate
/// actually computes.
pub(crate) fn junk() -> i64 {
    let (variant, filler, seed) = next_site();
    junk_value(seed, variant, filler)
}

/// Call this from anywhere in the crate for one opaque branch. Always
/// returns `true` — never changes behavior at the call site — but is
/// not foldable by the optimizer into a bare `true`, so `if
/// !native_junk::opaque() { ... }` compiles to a genuine conditional
/// with a genuine (if truly unreachable) `else`-shaped arm, exactly
/// the native-code analogue of `ChunkBuilder::opaque_true_guard`'s
/// bytecode-level decoy branch.
pub(crate) fn opaque() -> bool {
    let (variant, _, seed) = next_site();
    opaque_true(seed, variant)
}

/// Phase 6f: exercises one of build.rs's standalone, build-time-random
/// "filler" functions (`crate::opcodes::FILLER_FNS` -- see that
/// array's own doc comment in build.rs). Deliberately **not** wired
/// into any per-dispatch-step hot path the way `junk()`/`opaque()`
/// are: the real call site for this is `anti_dump::harden_once()`,
/// which runs at most once per process, so this adds nothing to
/// Phase 6c's already-measured, already-accepted per-step cost.
///
/// The `black_box` around the call's result is what actually matters
/// for correctness here, more than which index gets picked: every
/// `filler_N` function's *address* already escaped into the live
/// `FILLER_FNS` array the moment build.rs emitted it, which alone
/// keeps all of them in the final binary regardless of whether this
/// function runs at all (an address that has escaped into reachable
/// data can't be proven dead and eliminated) -- this call exercises
/// one anyway, so the mechanism does not rest on that argument alone.
pub(crate) fn junk_via_filler() -> i64 {
    let (_, filler, seed) = next_site();
    let fns = FILLER_FNS;
    let idx = (seed.wrapping_add(filler)).unsigned_abs() as usize % fns.len();
    black_box(fns[idx](black_box(seed.wrapping_add(filler))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every identity must hold for every `variant` across a wide
    /// sweep of seeds, not just the ones this build's own random table
    /// happens to contain — the same "verify the actual property
    /// across many inputs, don't just trust the algebra" discipline
    /// `build.rs` applies to the Phase 5h meta-program's own bijection
    /// claim. Deliberately includes `i64::MIN`/`i64::MAX` and their
    /// neighbors: these identities all rely on wrapping arithmetic
    /// specifically *because* naive arithmetic would overflow right at
    /// these boundaries, so skipping them would leave the one case
    /// that actually tests the `.wrapping_*()` calls unexercised.
    #[test]
    fn opaque_true_holds_for_every_variant_across_a_wide_seed_sweep() {
        let mut seeds: Vec<i64> = (-2000..2000).collect();
        seeds.extend_from_slice(&[
            i64::MIN,
            i64::MIN + 1,
            i64::MAX,
            i64::MAX - 1,
            0,
            -1,
            1,
        ]);
        for variant in 0..=255u8 {
            for &seed in &seeds {
                assert!(
                    opaque_true(seed, variant),
                    "opaque_true({seed}, {variant}) was false -- an identity is broken"
                );
            }
        }
    }

    /// `junk()`/`opaque()` must never panic, for any table contents —
    /// exercised many times in a row (each call advances the shared
    /// counter, so this also sweeps many distinct table entries, not
    /// just index 0 repeatedly) rather than assumed safe from reading
    /// the code once.
    #[test]
    fn junk_and_opaque_never_panic_across_many_calls() {
        for _ in 0..10_000 {
            let _ = junk();
            assert!(opaque());
        }
    }

    /// Phase 6f: `junk_via_filler` must never panic (a bad modulo, an
    /// out-of-range index into `FILLER_FNS`) across many calls, the
    /// same discipline `junk_and_opaque_never_panic_across_many_calls`
    /// above already applies to `junk()`/`opaque()` -- exercised many
    /// times in a row so this also sweeps many distinct `FILLER_FNS`
    /// indices, not just whichever one the first call happens to pick.
    #[test]
    fn junk_via_filler_never_panics_across_many_calls() {
        for _ in 0..10_000 {
            let _ = junk_via_filler();
        }
    }

    /// `junk_value` is deterministic in its inputs (same seed+variant+
    /// filler always produces the same result) -- a sanity property
    /// worth pinning explicitly, since `black_box` affects what the
    /// *optimizer* may assume, never what the function actually
    /// computes.
    #[test]
    fn junk_value_is_a_pure_deterministic_function_of_its_inputs() {
        for variant in 0..3u8 {
            let a = junk_value(12345, variant, 777);
            let b = junk_value(12345, variant, 777);
            assert_eq!(a, b);
        }
    }
}
