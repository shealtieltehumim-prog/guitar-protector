//! Phase 5h: "meta-virtualization of the dispatcher" — the fourth
//! `vmg_dispatch` shape (`meta`), compiled in only when build.rs picks it
//! for this build (see its module doc comment there for the full
//! generation story and why each step is build-time verified safe).
//!
//! Phase 5g gave `vm_core::run` three different *native* ways to turn an
//! opcode byte into the handler that runs it — a jump table, a
//! binary-search cascade, a function-pointer array — but all three share
//! one property an analyst can still lean on: the byte *is* (or directly
//! indexes) the lookup key, in one native instruction or a short native
//! sequence, and that lookup/table's size is visibly proportional to how
//! many real opcodes exist. This module removes that property instead of
//! just varying its shape again: the byte is first run through a short
//! chain of simple modular transforms — generated fresh by build.rs every
//! build, walked here one step at a time — before the *result* is used to
//! find a handler. Recovering "which handler actually runs for opcode byte
//! X" now requires tracing and composing that chain, not reading one
//! lookup table or match statement off the page.
//!
//! Honestly scoped: the chain-walking loop below (`resolve`) is itself an
//! ordinary, plainly-visible match over the step kinds (`META_OP_ADD` /
//! `META_OP_MUL` / `META_OP_SUB`). It is deliberately *not* further
//! disguised — even three cases is still far too small and generic-
//! looking to carry the "this is clearly an N-opcode interpreter"
//! signature Phase 5g's three shapes all have in some form (a handful of
//! match arms could be almost any ordinary piece of code), so there is no
//! real gap left here to spend more effort closing. What this module
//! actually buys is narrower and real: the *size* of the real opcode set
//! is no longer visible from the dispatch code's own shape, only from the
//! separate, already-existing `threaded_dispatch` handler-function count
//! — this does not, and does not claim to, make dispatch recovery itself
//! asymptotically harder, nor does it remove every structural tell a
//! sufficiently patient analyst could ever find.
//!
//! **Phase 6d** widened this module rather than wrapping a second,
//! separate interpreter around it or around `run()`'s own outer loop.
//! The original Phase 6 sketch for "a second, nested VM layer" described
//! almost exactly what this module already is — a small bytecode chain,
//! distinct from the main dispatcher, that a dedicated loop walks one
//! step at a time — so building a *literal second* one on top would have
//! mostly restated 5h's own idea rather than added new, non-redundant
//! value, at a real extra runtime cost on top of Phase 6c's already-
//! measured one (every outer-loop iteration would pay for two interpreter
//! steps instead of one). What genuinely was missing, and is what Phase
//! 6d actually built: a third step kind (`Sub`, a reflection:
//! `value = (c - value) % n`, bijective for any `c`/`n` with no
//! coprimality condition, same as `Add` but a structurally different
//! shape an analyst has to separately learn to recognize) and a longer
//! minimum chain (`3..=7` steps, up from `1..=4`, so no build ever ships
//! a trivially short chain). See ROADMAP.md's Phase 6d entry for the full
//! reasoning, including why a literal second dispatch-loop-level
//! interpreter is named as explicit future work rather than silently
//! dropped.
use crate::register::register_dispatch;
use crate::threaded_dispatch;
use crate::threaded_dispatch::HandlerFn;
use crate::{
    META_OP_ADD, META_OP_MUL, META_OP_SUB, META_PROGRAM_ARGS, META_PROGRAM_OPS, OPCODE_COUNT,
};

/// Walks `META_PROGRAM_OPS`/`META_PROGRAM_ARGS` (build.rs's generated,
/// per-build chain) in lockstep, threading `value` through each step.
/// `const fn` on purpose: called both here at runtime (once per
/// instruction, from `run()`'s `meta` loop) and from `META_HANDLERS`'s
/// own construction below, at compile time — the *same* function in
/// both places, so the table that gets built and the table that gets
/// read are consistent by construction, not by coincidence between two
/// separately-written copies of the same arithmetic.
///
/// Both step kinds are modular-arithmetic bijections over `0..modulus`
/// by construction (`Add` for any `k`; `Mul` only for an `m` build.rs
/// already checked is coprime to `OPCODE_COUNT`), so composing any
/// number of them is also a bijection — standard function-composition
/// fact, not something re-derived per call — and build.rs additionally
/// *simulates* the exact chain emitted here across every real opcode
/// value before ever emitting it, catching an implementation bug in
/// this function itself, not just a flaw in that reasoning.
pub(crate) const fn resolve(op: u8) -> u8 {
    let modulus = OPCODE_COUNT as u64;
    let mut value = op as u64;
    let mut i = 0;
    while i < META_PROGRAM_OPS.len() {
        let step_op = META_PROGRAM_OPS[i];
        let arg = META_PROGRAM_ARGS[i] as u64;
        if step_op == META_OP_ADD {
            value = (value + arg) % modulus;
        } else if step_op == META_OP_MUL {
            value = (value * arg) % modulus;
        } else if step_op == META_OP_SUB {
            // Phase 6d: see build.rs's `MetaOp::Sub` doc comment for
            // why `(arg + modulus) - value` (rather than the
            // mathematically-equivalent `arg - value`) is what keeps
            // this unsigned subtraction from underflowing.
            value = ((arg + modulus) - value) % modulus;
        }
        // No other value of `step_op` is ever generated by build.rs
        // (only META_OP_ADD/META_OP_MUL/META_OP_SUB ever appear in
        // META_PROGRAM_OPS), so there is no fourth arm, real or
        // `unreachable!()` — a `const fn` can't call `unreachable!()`
        // in this Rust edition's const-eval anyway, and a fallthrough
        // no-op here would still leave `resolve` a genuine bijection
        // (an identity step is itself a valid, if unused, program
        // step), so this is not a silent correctness gap.
        i += 1;
    }
    value as u8
}

/// `META_HANDLERS[resolve(op)]` is `HANDLERS[op]`'s handler, for every
/// real opcode byte — derived mechanically from `threaded_dispatch`'s
/// existing `HANDLERS` (itself already correct and tested by Phase 5g),
/// not a second hand-written copy of the 47-entry opcode-to-handler
/// mapping. Needs `threaded_dispatch` compiled in too, which is why
/// that module's own `#[cfg]` includes `meta` alongside `binary_search`
/// and `threaded`.
///
/// The placeholder fill value is `HANDLERS[0]` -- any real, valid
/// `HandlerFn` would do, since `h_illegal` itself is private to
/// `threaded_dispatch` and reaching for it here would mean widening its
/// visibility just to name an unused filler. It is unused precisely
/// because the loop below overwrites every one of the `OPCODE_COUNT`
/// slots exactly once: that is what `resolve` being a genuine bijection
/// over `0..OPCODE_COUNT` *means*. This construction can't itself assert
/// that on a bad bijection (a `const` initializer has no good way to
/// panic-with-message here) -- that is what build.rs's own build-time
/// simulation and this file's `resolve_is_a_bijection_over_every_real_opcode`
/// test are for; a broken `resolve` would silently leave some slot stuck
/// at this filler while another gets overwritten twice, and those are
/// exactly the two checks that would catch it instead.
pub(crate) const META_HANDLERS: [HandlerFn; OPCODE_COUNT] = {
    let mut t: [HandlerFn; OPCODE_COUNT] = [threaded_dispatch::HANDLERS[0]; OPCODE_COUNT];
    let mut i = 0;
    while i < OPCODE_COUNT {
        t[resolve(i as u8) as usize] = threaded_dispatch::HANDLERS[i];
        i += 1;
    }
    t
};

/// Phase 14d: the register-mode counterpart to `META_HANDLERS` above --
/// same `resolve` chain (completely agnostic to which encoding's
/// handlers sit behind it), same mechanical "derive, don't hand-write"
/// construction, now built from `register_dispatch::HANDLERS` instead
/// of `threaded_dispatch::HANDLERS`. `run_register`'s `meta`-shape block
/// indexes this table instead of `META_HANDLERS`; nothing else about
/// the chain-walking or bijection reasoning above needed to change for
/// a second encoding to reuse it.
pub(crate) const REGISTER_META_HANDLERS: [register_dispatch::HandlerFn; OPCODE_COUNT] = {
    let mut t: [register_dispatch::HandlerFn; OPCODE_COUNT] =
        [register_dispatch::HANDLERS[0]; OPCODE_COUNT];
    let mut i = 0;
    while i < OPCODE_COUNT {
        t[resolve(i as u8) as usize] = register_dispatch::HANDLERS[i];
        i += 1;
    }
    t
};

#[cfg(test)]
mod tests {
    use super::*;

    /// The actual correctness property this whole module exists to
    /// provide: looking a handler up *through* the meta chain must
    /// reach the exact same handler direct indexing would have, for
    /// every real opcode byte. `HandlerFn` is a plain `fn` pointer, so
    /// `==` compares code addresses directly -- a real identity check,
    /// not a semantic approximation.
    #[test]
    fn meta_handlers_agree_with_direct_handlers_for_every_opcode() {
        for op in 0..OPCODE_COUNT as u16 {
            let op = op as u8;
            let direct = threaded_dispatch::HANDLERS[op as usize];
            let via_meta = META_HANDLERS[resolve(op) as usize];
            assert!(
                std::ptr::fn_addr_eq(direct, via_meta),
                "opcode {op}: META_HANDLERS[resolve({op})] does not match HANDLERS[{op}]"
            );
        }
    }

    /// Phase 14d: the same identity check as
    /// `meta_handlers_agree_with_direct_handlers_for_every_opcode`
    /// above, one encoding over -- `REGISTER_META_HANDLERS` built from
    /// `register_dispatch::HANDLERS` through the identical `resolve`
    /// chain. A single shared `resolve` is what makes this test (and
    /// not a second, hand-maintained bijection) enough to cover both
    /// encodings.
    #[test]
    fn register_meta_handlers_agree_with_direct_handlers_for_every_opcode() {
        for op in 0..OPCODE_COUNT as u16 {
            let op = op as u8;
            let direct = register_dispatch::HANDLERS[op as usize];
            let via_meta = REGISTER_META_HANDLERS[resolve(op) as usize];
            assert!(
                std::ptr::fn_addr_eq(direct, via_meta),
                "opcode {op}: REGISTER_META_HANDLERS[resolve({op})] does not match register_dispatch::HANDLERS[{op}]"
            );
        }
    }

    /// Re-checks, from the compiled artifact's own perspective, exactly
    /// what build.rs already verified while generating this build's
    /// chain: `resolve` is a genuine bijection over `0..OPCODE_COUNT`.
    /// Deliberately redundant with build.rs's own check -- that check
    /// could only ever fail the build it ran in, so this is what
    /// catches a regression in `resolve` itself across any future
    /// change to this file, not just at generation time.
    #[test]
    fn resolve_is_a_bijection_over_every_real_opcode() {
        let mut seen = [false; OPCODE_COUNT];
        for op in 0..OPCODE_COUNT as u16 {
            let idx = resolve(op as u8) as usize;
            assert!(!seen[idx], "resolve({op}) collides at output index {idx}");
            seen[idx] = true;
        }
        assert!(seen.iter().all(|&s| s), "resolve is not onto 0..OPCODE_COUNT");
    }
}
