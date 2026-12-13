// build.rs — generates a fresh, randomly-permuted opcode table on every
// single build. The VM interpreter and the bytecode *producers* (the
// builder API today, the `#[virtualize]` macro later) both include this
// generated file, so the Rust source never hard-codes numeric opcode
// values — only symbolic names. The actual byte that means "ADD" in the
// compiled binary is different every time you run `cargo build`.
//
// This is the "per-build randomization" layer: two binaries built from
// *identical* source will not share an opcode mapping, so a disassembler
// script written against one build's bytecode constants does not
// transfer to the next build.

use rand::seq::SliceRandom;
use rand::rngs::StdRng;
use rand::Rng;
use rand::SeedableRng;
use std::collections::hash_map::DefaultHasher;
use std::env;
use std::fs;
use std::hash::Hasher;
use std::path::Path;

// Phase 5g: which *mechanism* `vm_core::run` uses to go from an opcode
// byte to the handler that executes it -- not just which byte value
// means which instruction (that's the permutation above), but the
// actual compiled shape of the dispatch step itself. Phase 3c's
// real-binary red-team pass (see ROADMAP.md) found that today's single
// `match`-with-guards compiles down to one genuine jump table every
// single time, on every build -- so once an analyst has learned "find
// the one big function with a 50-ish-case jump table," that recipe
// keeps working on every future build, even with freshly-shuffled
// opcode byte values. Three names here, one chosen per build: the
// existing jump table (kept, unchanged), a binary-search comparison
// cascade over a sorted (byte, handler) table, and an indirect-call
// "threaded code" style dispatch through a handler function-pointer
// table. See vm-core/src/lib.rs's `threaded_dispatch` module and the
// three `#[cfg(vmg_dispatch = "...")]` blocks inside `run()` for the
// actual implementations.
//
// Phase 16a: a real, honestly-scoped first step toward something this
// project's own notes have named but not yet started -- every shape
// above (including `meta`'s resolve-then-lookup indirection) routes
// through one fixed, statically-compiled mechanism and varies only the
// *data* a build feeds into it (which byte means which opcode, which
// modular steps `meta::resolve` chains). None of them vary the
// mechanism's own compiled *shape* from build to build; a disassembler
// that has learned "this is a sorted-table binary search" or "this is
// an indirect call through a flat table" keeps recognizing that same
// recipe on every future build, exactly the gap Phase 5g's own doc
// comment above already named for the single-`match` predecessor this
// phase replaced. `generated_tree` is the fifth shape: `build.rs`
// itself writes out a fresh, randomly-shaped nested `if`/`else`
// decision tree as literal Rust source -- which value each node
// compares against, which side is written first, how deep each path
// runs -- differently on every single build, so there is no one fixed
// compiled routine to learn at all. See `generate_dispatch_tree` below
// for the generator and ROADMAP.md's Phase 16a entry for the honest
// scope of what this one step does and does not close (stack-mode
// only; `register.rs`'s own four-shapes-crossed-with-register-mode
// machinery from Phase 14d is a named, deliberately deferred gap, not
// a silent one).
const DISPATCH_KINDS: &[&str] = &[
    "jump_table",
    "binary_search",
    "threaded",
    "meta",
    "generated_tree",
];

// Phase 13: the first step of instruction-level metamorphism -- varying
// the actual native machine code an opcode's handler compiles to, not
// just which dispatch mechanism or opcode-byte mapping routes execution
// to it. Everything above (`DISPATCH_KINDS`, the opcode-byte permutation,
// Phase 5h/6d's meta-chain) changes how a byte finds its handler; none of
// it changes what the handler's own compiled body looks like, which is
// exactly why Phase 3c's/5i's/6g's real-binary red-team passes could
// still recognize `h_add`/`bin_i64`'s compiled shape once they'd found
// it once. This is the first of (eventually) one handler per real
// instruction -- scoped honestly to just `ADD` for this phase, see
// ROADMAP.md's Phase 13 entry for why going wide now, before this one is
// fully verified, would repeat the exact mistake Phase 1's own retro
// already named once.
//
// Three forms, picked once per build, shared by *every* `vmg_dispatch`
// shape (the jump_table match arm and `threaded_dispatch::h_add` both
// call the same cfg-gated `add_impl`, not two separately-maintained
// copies of the same arithmetic -- the exact trap `meta.rs`'s own doc
// comment already named once for `META_HANDLERS`):
// - "direct": `a.wrapping_add(b)` -- today's existing form, a single
//   native ADD instruction once LLVM gets through with it.
// - "bitwise": a 64-iteration ripple-carry adder over the two operands'
//   individual bits (XOR for the sum bit, AND/OR for carry propagation)
//   -- semantically identical wrapping two's-complement addition, with
//   no ADD instruction anywhere in its own compiled body. Correctness
//   rests on ordinary binary-addition-with-carry, not on anything
//   specific to this project; verified below against the trusted
//   `wrapping_add` reference for the real edge cases (0, 1, -1, MIN,
//   MAX, MIN-1-wraps-to-MAX-style overflow) plus a seeded run of random
//   pairs, not just reasoned about.
// - "generated" (Phase 17): unlike the two fixed bodies above, this one
//   has no single compiled shape to describe -- `generate_chunked_adder`
//   below writes a *fresh*, randomly-chunked ripple-carry adder's literal
//   source every time this value is picked, generalizing "bitwise"'s
//   fixed 64-chunks-of-width-1 shape to a random partition of anywhere
//   from 2 to 8 chunks of varying width. Same real-code-not-data-selection
//   step `generate_dispatch_tree` already took for dispatch (Phase 16a),
//   now taken for a handler body instead of a dispatch mechanism -- see
//   `generate_chunked_adder`'s own doc comment for the construction and
//   its build-time self-check, and ROADMAP.md's Phase 17 entry for why
//   this starts with `ADD` alone rather than all 31 handler-variant
//   opcodes at once (the same "narrow and actually verified, not wide
//   and hoped-for" reasoning Phase 13's own comment above states, and
//   Phase 16a's comment restates for dispatch).
const HANDLER_ADD_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];

// Phase 13b: `SUB`'s own independent pair, same reasoning as
// `HANDLER_ADD_VARIANTS` just above -- picked separately from `ADD`'s
// variant, not coupled to it, since the two opcodes have no
// correctness dependency on each other's chosen form. See
// `vm-core/src/lib.rs`'s `sub_impl` doc comment for why its "bitwise"
// body is a real ripple-*borrow* subtractor, not `ADD`'s carry chain
// run on a negated operand in disguise.
//
// Phase 18 adds "generated" here too: `generate_chunked_subtractor`
// (shared with `NEG`'s own third value below) generalizes "bitwise"'s
// fixed 64-chunk ripple-borrow shape to a random chunk partition, the
// same relationship `generate_chunked_adder` already has to `ADD`'s own
// "bitwise".
const HANDLER_SUB_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];

// Phase 13c: `MUL`'s own independent pair, same reasoning as the two
// above. See `vm-core/src/lib.rs`'s `mul_impl` doc comment for why its
// "bitwise" body is a real shift-and-add multiplier, a genuinely
// different algorithm from `add_impl`/`sub_impl`'s carry/borrow chains.
//
// Phase 18: deliberately still just the two values, not silently
// skipped -- `mul_impl`'s shift-and-add accumulation threads one
// `result` through all 64 of *`b`'s* bits sequentially, one at a time;
// the thing varying bit-by-bit in that loop is which bit of `b` is
// being inspected, not a bit-position range of the output, so
// `random_bit_partition`'s chunk-the-output-width idea (what makes
// `ADD`/`SUB`'s carry/borrow-chain generalization sound) doesn't apply
// to this loop's own dependency structure at all. A real windowed- or
// block-multiplication construction could exist, but would be a
// genuinely new design, not a relabeling of this one, and isn't
// attempted this phase.
const HANDLER_MUL_VARIANTS: &[&str] = &["direct", "bitwise"];

// Phase 13d: `DIV`'s own independent pair, same reasoning as the three
// above. See `vm-core/src/lib.rs`'s `div_impl` doc comment for why its
// "bitwise" body is a real restoring binary long-division algorithm,
// and for the division-by-zero and `i64::MIN / -1` edge cases that are
// new to this handler (neither ADD/SUB/MUL had a "must panic" case or
// an operand that can be zero in a way that's semantically special).
//
// Phase 18: deliberately still just the two values -- `div_impl`'s
// restoring-division loop depends on a *running remainder* that only
// exists one quotient/remainder bit at a time; unlike a carry or
// borrow, there is no contiguous chunk of the dividend whose
// quotient/remainder bits can be resolved independently of every bit
// above it, so there's no sound chunk-partition generalization of this
// loop's own dependency the way `ADD`/`SUB` have one.
const HANDLER_DIV_VARIANTS: &[&str] = &["direct", "bitwise"];

// Phase 13e: `REM`'s own independent pair, same reasoning as the four
// above. See `vm-core/src/lib.rs`'s `rem_impl` doc comment for why its
// "bitwise" body is a self-contained second copy of `div_impl`'s own
// restoring-division loop (computing the remainder it leaves behind,
// not a call into `div_impl` to retrieve it) and for the confirmed-not-
// assumed panic message that differs from `DIV`'s own.
//
// Phase 18: deliberately still just the two values, same running-
// remainder reasoning as `HANDLER_DIV_VARIANTS` just above -- `REM`'s
// loop has the identical dependency structure (it's the same
// restoring-division loop, reading out the remainder instead of the
// quotient), so the same "no sound chunk decomposition" conclusion
// applies without needing its own separate derivation.
const HANDLER_REM_VARIANTS: &[&str] = &["direct", "bitwise"];

// Phase 13f: `NEG`'s own independent pair -- the first single-operand
// opcode this phase has touched. See `vm-core/src/lib.rs`'s `neg_impl`
// doc comment for the real pre-existing debug/release inconsistency
// found and fixed in passing (the original body was a bare `-v`, not
// `wrapping_neg`, unlike every sibling integer opcode), and for why
// its "bitwise" body is `sub_impl`'s own ripple-borrow subtractor
// specialized to a fixed zero "a" operand, not a function call into
// `sub_impl`.
//
// Phase 18: "generated" here calls the very same `generate_chunked_subtractor`
// `HANDLER_SUB_VARIANTS` above now uses, with `zero_a = true` -- one
// shared generator, two independent cfg-gated call sites, never a call
// from one emitted function into the other.
const HANDLER_NEG_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];

// Phase 13g: `AND`/`OR`/`XOR`'s own independent triple, grouped into
// one phase on purpose (see `vm-core/src/lib.rs`'s `and_impl` doc
// comment for why three opcodes share one write-up here, unlike every
// phase before this one). Each "bitwise" body recodes its own operator
// via De Morgan's laws / the equivalent XOR identity, using a
// *different* native bitwise operator plus `!` as its own internal
// primitive -- not a function call into either of the other two, so
// all three cfgs stay independently selectable.
//
// Phase 18 adds "generated" to all three: `generate_chunked_bitop`
// applies each operator's *own* native form (not De Morgan's recoding
// -- there's nothing left to recode a third time) independently across
// a random partition of the 64 bits, OR-combining the per-chunk
// results, rather than one whole-word instruction. There's no carry or
// borrow to generalize here the way `SUB`/`NEG` has -- `AND`/`OR`/`XOR`
// are bit-position-independent, as this comment's own reasoning above
// already established -- so what varies per build is the *shape* of
// the split (how many chunks, how wide each is), an operand-splitting
// technique real obfuscation uses, not a cross-chunk algorithm this
// phase is pretending exists.
const HANDLER_AND_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_OR_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_XOR_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];

// Phase 13h: `SHL`/`SHR`'s own independent pair, a genuinely different
// design question from 13g's (see `vm-core/src/lib.rs`'s `shl_impl`
// doc comment for why -- a shift moves bits *between* positions rather
// than acting on each bit independently, and for the confirmed-not-
// assumed shift-amount-masking and sign-extension behavior both
// "bitwise" bodies have to reproduce exactly).
//
// Phase 18: deliberately still just the two values -- both loops'
// whole point is a *runtime* shift amount (`shift = (b as u32) & 63`)
// moving bits between positions by an amount not known until the
// handler actually runs with real operands; `random_bit_partition`'s
// chunk boundaries are fixed once at *build* time, which structurally
// cannot express a boundary that depends on `b`'s runtime value, so
// there's no sound way to apply this phase's chunk-partition idea to
// either of these two handlers.
const HANDLER_SHL_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_SHR_VARIANTS: &[&str] = &["direct", "bitwise"];

// Phase 13i: `EQ`/`NE`'s own independent pair -- the first opcodes in
// this phase whose result is a `bool`, not an `i64` (see
// `vm-core/src/lib.rs`'s `eq_impl` doc comment for the actual design:
// a 64-iteration XOR-then-fold loop, not a single native `== 0`/`!=
// 0` test on the XOR of the two values).
//
// Phase 18 adds "generated" to both: `generate_chunked_fold` folds a
// random partition's worth of chunks of the XORed difference instead
// of 64 individual bits -- OR-ing unshifted chunk-sized slices together
// is zero iff the original difference was zero at any granularity, so
// this is honestly the same fold at a coarser, randomized grain, not a
// deeper algorithm than "bitwise" already has.
const HANDLER_EQ_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_NE_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];

// Phase 13j: `LT`/`LE`/`GT`/`GE`'s own independent quadruple -- a
// genuinely different design question from 13i's `EQ`/`NE` (see
// `vm-core/src/lib.rs`'s `lt_impl` doc comment: ordering isn't
// sign-independent the way equality is, so the real second form is a
// sign-bias-corrected MSB-first bit-serial magnitude comparator,
// confirmed empirically against native `<` before being relied on).
//
// Phase 18 adds "generated" to all four: `generate_chunked_comparator`
// generalizes the same MSB-first scan to a random partition of chunks
// instead of 64 individual bits -- comparing fixed-width chunks from
// most to least significant, returning at the first chunk where the
// two (already sign-bias-corrected) operands differ, is the same
// radix-comparison fact "bitwise"'s own 64-chunks-of-width-1 form
// already rests on, just confirmed again at this build's actual
// chosen partition rather than only at the fixed one.
const HANDLER_LT_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_LE_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_GT_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_GE_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];

// Phase 13k: `FNEG`/`FSUB`'s own independent pair -- the first opcodes
// in this phase to touch `f64` rather than `i64`/`bool` (see
// `vm-core/src/lib.rs`'s `fneg_impl` doc comment: IEEE 754 negation is
// defined as a sign-bit flip, confirmed bit-for-bit against native
// `-x` before being relied on; `FADD`/`FMUL`/`FDIV`/`FREM` do not get
// an equivalent safe second form this phase, for reasons documented
// there, not silently skipped).
//
// Phase 18: every float handler in this file (`FNEG`/`FSUB` here, and
// `FEQ`/`FNE`/`FLT`/`FLE`/`FGT`/`FGE`/`FREM`/`FDIV`/`FMUL`/`FADD`
// below) stays at just the two values, deliberately -- IEEE 754's
// sign/exponent/mantissa layout is not a flat two's-complement bit
// pattern, so none of this phase's chunk constructions (a carry/borrow
// chain, an operand-split bitwise op, a fold, a magnitude comparator)
// carry over to it the way they do between `i64` handlers. This is the
// same representation gap `vm-core/src/lib.rs`'s own Phase 13k comment
// already names for why `FADD`/`FMUL`/`FDIV`/`FREM` get no "bitwise"
// form at all -- hand-rolled soft-float is "a real, substantial,
// genuinely error-prone undertaking," not attempted there, and not
// attempted here either.
const HANDLER_FNEG_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FSUB_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FEQ_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FNE_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FLT_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FLE_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FGT_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FGE_VARIANTS: &[&str] = &["direct", "bitwise"];

// Phase 18: `BITNOT` gets a "generated" value too, via the same
// `generate_chunked_bitop` generator `AND`/`OR`/`XOR` use above, with
// `ChunkedBitOp::Not` selecting its one-operand form (`(!a_chunk) &
// mask` per chunk, OR-combined) in place of a binary one. `NOT`
// (right below, unchanged) does not get one: it operates on a single
// `bool`, a genuinely one-bit domain with no 2-to-8-chunk partition of
// 64 bits to pick in the first place, the way `BITNOT`'s full 64-bit
// `i64` has -- named here as *inapplicable*, a different thing from
// every opcode named "deliberately still deferred" elsewhere on this
// page, the same distinction `vm-core/src/lib.rs`'s own `bitnot_impl`
// doc comment already draws between these two handlers despite their
// similar names.
const HANDLER_BITNOT_VARIANTS: &[&str] = &["direct", "bitwise", "generated"];
const HANDLER_NOT_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FREM_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FDIV_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FMUL_VARIANTS: &[&str] = &["direct", "bitwise"];
const HANDLER_FADD_VARIANTS: &[&str] = &["direct", "bitwise"];

// Phase 5h: `meta` (one of the four `DISPATCH_KINDS` above) sends each
// opcode byte through a short chain of simple modular transforms --
// generated fresh here, every build -- before it's ever used to find a
// handler, instead of using the byte directly as a lookup key or array
// index the way all three Phase 5g shapes do. `vm-core/src/meta.rs`
// walks this chain at runtime (and again at compile time, to build
// `META_HANDLERS` consistently with it); see that file and ROADMAP.md's
// Phase 5h entry for the full design.
//
// Phase 6d widened this from two step kinds to three, and lengthened
// the chain -- see ROADMAP.md's Phase 6d entry for why that, not a
// wholly separate second interpreter driving `run()`'s own outer loop,
// turned out to be this phase's honest scope: that bigger idea is
// substantially what this mechanism already *is* (a real, if small,
// chain-walking interpreter distinct from `run()`'s own dispatch loop),
// so widening and lengthening it is genuinely new value, not a
// re-wrapped duplicate of 5h, while a second full interpreter wrapped
// around `run()` itself would have mostly restated that same idea at a
// real additional runtime cost on top of Phase 6c's already-measured
// one. Three step kinds:
// - Add(k): value = (value + k) % OPCODE_COUNT -- a cyclic shift, a
//   bijection over Z/nZ for *any* k and *any* modulus n, no condition
//   on k needed.
// - Mul(m): value = (value * m) % OPCODE_COUNT -- a bijection over
//   Z/nZ *iff* gcd(m, n) == 1. Checked fresh below, every build, for
//   whatever OPCODE_COUNT actually is -- not assumed from 47 (today's
//   count) happening to be prime, since that would silently stop
//   holding the moment someone adds or removes an instruction above.
//   The same "verify the property you actually need, don't lean on an
//   incidental fact about today's numbers" discipline Phase 5e applied
//   once already when it checked wrapping-arithmetic safety instead of
//   assuming it.
// - Sub(c) (Phase 6d): value = (c - value) % OPCODE_COUNT -- a
//   reflection, a bijection over Z/nZ for *any* c and *any* modulus n,
//   same as Add needing no coprimality condition: injective because
//   `(c - x1) ≡ (c - x2) (mod n)` implies `x1 ≡ x2 (mod n)` directly
//   (negation is always invertible mod n, unlike multiplication by an
//   arbitrary m), and a finite set's own injective self-map is
//   automatically bijective. Deliberately a *different* algebraic
//   shape from Add/Mul, not a third way of writing the same one (an
//   analyst who has learned to recognize "value = value + k" and
//   "value = value * m" chains still has to separately recognize
//   "value = c - value" before a Sub step in the middle of a chain
//   stops looking like noise).
#[derive(Clone, Copy)]
enum MetaOp {
    Add(u8),
    Mul(u8),
    Sub(u8),
}

impl MetaOp {
    fn apply(&self, value: u8, modulus: u64) -> u8 {
        match *self {
            MetaOp::Add(k) => (((value as u64) + (k as u64)) % modulus) as u8,
            MetaOp::Mul(m) => (((value as u64) * (m as u64)) % modulus) as u8,
            // `+ modulus` before the final `%` guards against the
            // subtraction going negative in integer arithmetic (`c` and
            // `value` are both already `< modulus`, so `c - value` is
            // always `> -modulus`, making one extra `+ modulus` always
            // enough to land back in range before the final reduction).
            MetaOp::Sub(c) => ((((c as u64) + modulus) - (value as u64)) % modulus) as u8,
        }
    }
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

fn build_meta_program(opcode_count: usize, rng: &mut StdRng) -> Vec<MetaOp> {
    let n = opcode_count as u64;
    // Phase 6d: widened from `1..=4` to `3..=7` -- every build now
    // composes a genuinely multi-step chain (never just one or two
    // steps, which was possible, if unlikely, before), roughly
    // doubling the average number of steps an analyst has to trace and
    // compose to recover the real opcode-to-handler mapping.
    let len = rng.gen_range(3..=7usize);
    let mut steps = Vec::with_capacity(len);
    for _ in 0..len {
        // Equal three-way choice -- Sub is exactly as likely to appear
        // as Add or Mul, not a rare extra case tacked on at low
        // probability.
        match rng.gen_range(0..3u8) {
            0 => steps.push(MetaOp::Add(rng.gen_range(0..n) as u8)),
            1 => {
                let m = loop {
                    let candidate = rng.gen_range(1..n);
                    if gcd(candidate, n) == 1 {
                        break candidate;
                    }
                };
                steps.push(MetaOp::Mul(m as u8));
            }
            _ => steps.push(MetaOp::Sub(rng.gen_range(0..n) as u8)),
        }
    }
    steps
}

fn compose_meta_program(steps: &[MetaOp], input: u8, modulus: u64) -> u8 {
    let mut v = input;
    for step in steps {
        v = step.apply(v, modulus);
    }
    v
}

// The canonical, stable *names* of every instruction the VM understands.
// Add new instructions here — never renumber by hand anywhere else.
const OPCODES: &[&str] = &[
    "NOP",
    "HALT",
    "LOAD_CONST",
    "LOAD_LOCAL",
    "STORE_LOCAL",
    "POP",
    "DUP",
    "SWAP",
    "ADD",
    "SUB",
    "MUL",
    "DIV",
    "REM",
    "NEG",
    "AND",
    "OR",
    "XOR",
    "NOT",
    "SHL",
    "SHR",
    "CMP_EQ",
    "CMP_NE",
    "CMP_LT",
    "CMP_LE",
    "CMP_GT",
    "CMP_GE",
    "JMP",
    "JMP_IF_FALSE",
    "JMP_IF_TRUE",
    "CALL_HOST",
    "RET",
    // f64 arithmetic/comparison, added in Phase 2's leftover item. A
    // separate opcode family rather than overloading OP_ADD/OP_CMP_EQ
    // etc. to dispatch on runtime value kind: that would mean the
    // *interpreter* decides int-vs-float per call, while the macro
    // already knows the kind at compile time (see vm-macro's
    // `ValueKind`) — keeping them separate means a disassembler sees a
    // distinct opcode for float code, the same "opcode identity carries
    // real information, don't blur it" reasoning already applied to
    // JUNK_PUSH_POP vs JUNK_ARITH being structurally different instead
    // of two instances of one shape.
    "FADD",
    "FSUB",
    "FMUL",
    "FDIV",
    "FREM",
    "FNEG",
    "FCMP_EQ",
    "FCMP_NE",
    "FCMP_LT",
    "FCMP_LE",
    "FCMP_GT",
    "FCMP_GE",
    // Integer bitwise NOT, split out from the existing boolean-only
    // OP_NOT rather than overloading it: found while adding the kind
    // tracking f64 support needed (vm-macro's `ValueKind`), which
    // surfaced that unary `!` on an i64 local previously went through
    // OP_NOT's boolean coercion instead of real Rust's bitwise-NOT
    // semantics for integers (`!5i64 == -6`, not a boolean flip) --
    // fixed alongside f64 rather than left as a newly-visible, already-
    // noticed gap. See ROADMAP.md.
    "BITNOT",
    // Opaque / junk instructions used by the mutation pass (Phase 2).
    // They are real, executed instructions whose net effect on the
    // VM-visible state is always a no-op *by construction* (e.g. push a
    // value then immediately discard it), so they cost an analyst real
    // time to prove "this branch doesn't matter" without changing
    // program behaviour at all.
    "JUNK_PUSH_POP",
    "JUNK_ARITH",
    // Phase 5f. Both shapes above are provably dead by *syntax alone*:
    // JUNK_PUSH_POP only ever touches the constant pool, JUNK_ARITH
    // only ever touches two inline immediates -- neither depends on a
    // real local's runtime value, so a tool can discard either on
    // sight with a one-line rule ("this instruction's operands are
    // never anything but constants/immediates"). JUNK_LOCAL reads a
    // *real* local's current value and writes the result into a
    // dedicated scratch local slot that real code never reads --
    // syntactically indistinguishable from genuine `x = y * k + y`
    // -style code (same LOAD_LOCAL/arithmetic/STORE_LOCAL shape), so
    // proving it's dead requires actually tracing whether that
    // destination slot is ever read again across the *whole* rest of
    // the function (real liveness/dataflow analysis), not a peephole
    // rule. See vm-macro's `emit_junk` and ROADMAP.md's Phase 5f entry.
    "JUNK_LOCAL",
    // Phase 14c: the register-encoding counterparts of every opcode
    // whose *execution* actually depends on stack position (reads or
    // writes an operand at an implicit top-of-stack offset). Each of
    // these carries its operand(s) as explicit register indices
    // instead. `NOP`/`HALT`/`JMP`/`JUNK_PUSH_POP`/`JUNK_ARITH`/
    // `JUNK_LOCAL` above need no register counterpart at all -- their
    // execution never depends on stack position in the first place
    // (see `register.rs`'s module doc comment for the full per-opcode
    // reasoning) -- and `POP` needs no counterpart either, since
    // "popping" a register is purely a lowering-time bookkeeping
    // event with no runtime action. See `register.rs` for the exact
    // operand layout of each.
    "R_LOAD_CONST",
    "R_LOAD_LOCAL",
    "R_STORE_LOCAL",
    "R_MOV",
    "R_SWAP",
    "R_ADD",
    "R_SUB",
    "R_MUL",
    "R_DIV",
    "R_REM",
    "R_AND",
    "R_OR",
    "R_XOR",
    "R_SHL",
    "R_SHR",
    "R_NEG",
    "R_NOT",
    "R_BITNOT",
    "R_CMP_EQ",
    "R_CMP_NE",
    "R_CMP_LT",
    "R_CMP_LE",
    "R_CMP_GT",
    "R_CMP_GE",
    "R_FADD",
    "R_FSUB",
    "R_FMUL",
    "R_FDIV",
    "R_FREM",
    "R_FNEG",
    "R_FCMP_EQ",
    "R_FCMP_NE",
    "R_FCMP_LT",
    "R_FCMP_LE",
    "R_FCMP_GT",
    "R_FCMP_GE",
    "R_JMP_IF_FALSE",
    "R_JMP_IF_TRUE",
    "R_CALL_HOST",
    "R_RET",
];

// Phase 7a: formats a byte slice as a Rust array-literal of
// `AtomicU8::new(..)` calls rather than bare integer literals, so every
// `static` table built from one of these (OPCODE_BYTES,
// NATIVE_JUNK_VARIANTS, NATIVE_JUNK_IDENTITY_ORDER, NATIVE_JUNK_SHAPE_
// ORDER) gets genuine interior mutability. This is a *different*
// property from the Phase 6e `static`-not-`const` choice just below:
// `static` alone guarantees a single shared address for all readers,
// but says nothing about whether rustc may still treat reads of that
// address as compile-time-known, and Phase 6g's real red-team pass
// found, in the emitted LLVM IR, that it does -- a `static [u8; N]`
// with no interior mutability is legally `Freeze`, so rustc marks the
// backing global `constant`-qualified and the optimizer is entitled to
// fold any read of it to this build's literal values, independent of
// what is actually in memory at read time. `AtomicU8`/`AtomicI64` have
// the same size and bit-layout as the plain integer type they wrap
// (so an external, atomics-oblivious patch -- a debugger write, a
// ptrace poke -- still lands exactly where it used to) but carry real
// interior mutability, which is what actually removes rustc's
// permission to fold. See `binary_integrity.rs`'s `hash_control_
// tables` doc comment for the full finding and ROADMAP.md's Phase 7a
// entry for the measured fix.
fn atomic_u8_array_literal(values: &[u8]) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|v| format!("::std::sync::atomic::AtomicU8::new({v})"))
        .collect();
    format!("[{}]", items.join(", "))
}

/// Same idea as `atomic_u8_array_literal`, for the one `i64`-valued
/// table (`NATIVE_JUNK_FILLERS`).
fn atomic_i64_array_literal(values: &[i64]) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|v| format!("::std::sync::atomic::AtomicI64::new({v})"))
        .collect();
    format!("[{}]", items.join(", "))
}

/// Phase 16a/16b/20: builds `generated_tree_lookup`'s entire body as
/// literal Rust source text -- a freshly, randomly shaped decision
/// tree over `op: u8`, deciding membership in `0..n` (`n` is always
/// `OPCODE_COUNT` at this function's one real call site; kept generic
/// here since nothing below actually depends on that).
///
/// Every real stack-mode opcode byte and every register-mode (`R_*`)
/// byte already lives somewhere in `0..OPCODE_COUNT` (Phase 14d put
/// both opcode families in one shared, build-random permutation of
/// that range -- see `HANDLERS`'s own doc comment in `vm-core/src/
/// lib.rs` for why `OPCODE_COUNT` is the combined count, not just the
/// 47 real stack opcodes), and `HANDLERS[op as usize]` is already
/// correct for every one of those indices on its own: a real stack
/// opcode's slot holds its real handler, a register-only slot holds
/// `h_illegal`, which panics with its own clean message. So this
/// function's only real job is the one check every other shape also
/// needs, somewhere, before trusting `op` as an index at all: is `op`
/// actually `< OPCODE_COUNT`, or did it come from a byte `build.rs`
/// never assigned to anything (truncated/corrupted bytecode, not a
/// case this project's own compiler ever produces, but not one the
/// dispatch loop gets to assume away either -- `jump_table`'s own
/// catch-all `other => panic!(...)` arm exists for exactly this).
/// `jump_table` answers it with one `match` catch-all; `binary_search`
/// answers it with `slice::binary_search_by_key`'s own `Err` case.
/// This answers the identical question with a tree whose own shape is
/// regenerated, differently, every build -- not a disguised constant
/// bound check (an optimizer folding `op < n` back down to one
/// comparison would be *correct*, just a reminder that this phase's
/// real contribution is source-level shape diversity across builds,
/// not a guarantee about what any one build's optimizer does with it).
///
/// Recursion, not a loop: each call narrows a half-open byte range
/// `[lo, hi)`. 16a's single axis of variety was *where* a range split
/// (the split point, chosen uniformly at random, not at the midpoint)
/// and which side of it was written first. 16b adds two more
/// independent axes on top, so the tree's own *vocabulary* of node
/// shapes grows, not just the choices made within one fixed shape:
///
/// - **Node kind** (every internal node, chosen independently):
///   `if op < split { .. } else { .. }`, the polarity-flipped
///   `if op >= split { .. } else { .. }`, or a `match op {
///   lo..=split-1 => { .. } _ => { .. } }` -- the same binary split,
///   routed through a different Rust construct entirely (a range
///   pattern, not a chained comparison), which a disassembler sees as
///   a genuinely different compiled idiom, not just a relabeled `if`.
/// - **Leaf granularity**: 16a always recursed every range down to
///   single-value leaves. 16b lets a small range (width 2 or 3) stop
///   early, about half the time, and become one flat *cluster* leaf
///   instead -- a linear sequence of independent equality checks
///   covering every value in that range, with no further nested
///   branching -- so the tree's own terminal shape varies build to
///   build too, not only its internal branch points.
/// - **Node arity** (Phase 20): a range wide enough for it (`>= 3`) may,
///   30% of the time, become a flat three-way *ladder* instead of a
///   binary split -- two cut points instead of one, chained as `if op <
///   b1 { .. } else if op < b2 { .. } else { .. }`, each of the three
///   pieces recursed into independently. Binary splits always have
///   exactly two children; a ladder node has three, a genuinely
///   different per-node shape, not just a different way to phrase the
///   same two-way choice the way 16b's own three node *kinds* are.
///
/// A byte `op` that never matches any leaf or cluster check --
/// impossible for a real `op < n` by construction of the tree, but
/// exactly what happens for a real `op >= n` -- simply falls through
/// every node it reaches (each one's condition is false, so each
/// contributes nothing and execution continues past it) all the way
/// to the function's own trailing `None`. No separate out-of-range
/// branch needed anywhere in the generated tree itself.
fn generate_dispatch_tree(n: u8, rng: &mut StdRng) -> String {
    // Shared by both leaf kinds below: claims one byte for `leaf_seen`,
    // asserting immediately (not deferred to the whole-tree coverage
    // check further down) if it was already claimed -- see that
    // check's own comment for why both halves of this are needed.
    fn claim_leaf(byte: u8, leaf_seen: &mut [bool]) {
        assert!(
            !leaf_seen[byte as usize],
            "Phase 16a/16b generate_dispatch_tree: byte {byte} reached by two different leaves -- this is a build.rs bug in the range-splitting recursion, not a runtime one"
        );
        leaf_seen[byte as usize] = true;
    }

    // A single-value leaf (16a): one concrete equality check against
    // that real, already-permuted byte value and an early `return`,
    // not a derived range test, so the generated source genuinely
    // contains a distinct literal byte constant per leaf, not one
    // folded bound.
    fn leaf_single(v: u8, leaf_seen: &mut [bool]) -> String {
        claim_leaf(v, leaf_seen);
        format!("if op == {v}u8 {{ return ::core::option::Option::Some({v}u8); }}")
    }

    // A cluster leaf (16b): every value in `[lo, hi)` as its own flat,
    // independent equality check, one after another -- not nested
    // inside each other the way continued binary recursion would
    // shape it. Still a total function of `op` on its own (each check
    // either returns or falls through to the next), so it slots into
    // the recursive structure exactly like `leaf_single` or a split
    // node above it, just with more than one byte claimed per call.
    fn leaf_cluster(lo: u8, hi: u8, rng: &mut StdRng, leaf_seen: &mut [bool]) -> String {
        let mut values: Vec<u8> = (lo..hi).collect();
        // The order these checks appear in the generated source is
        // its own small axis of variety on top of the cluster choice
        // itself -- no reason the lowest byte in range should always
        // be tested first.
        values.shuffle(rng);
        values
            .into_iter()
            .map(|v| leaf_single(v, leaf_seen))
            .collect::<Vec<_>>()
            .join(" ")
    }

    // Phase 20: a third internal-node kind -- a flat, three-way
    // "ladder" of magnitude comparisons, not a binary split at all.
    // 16b's own closing note named this gap directly: its two new node
    // kinds (16b) and leaf kinds both varied *how a binary choice is
    // expressed*, never *how many* children one node has; its own leaf
    // kind (`leaf_cluster`) already demonstrated a flat, non-recursive
    // linear scan, but only ever as a terminal leaf, never as an
    // internal node whose own branches can keep recursing -- exactly
    // the "unrolled linear scan at internal, not just leaf, granularity"
    // 16b asked for. Two interior cut points (picked the same "distinct
    // random offsets, sorted" way `random_bit_partition` picks its own
    // cuts, just over this node's own byte range instead of a 64-bit
    // width) split `[lo, hi)` into three non-empty, contiguous pieces,
    // each recursed into independently (a piece can itself be a leaf, a
    // cluster, a binary split, or another ladder -- fully general, the
    // same way a binary split's own two children already are), then
    // chained as `if op < b1 { .. } else if op < b2 { .. } else { .. }`.
    // This is a genuinely different per-node *shape* from a binary
    // split, not a relabeling of one: a disassembler sees one 3-way
    // comparison ladder with three targets, not two 2-way splits nested
    // inside each other (which is what this same partition would look
    // like if built from ordinary recursive binary nodes instead).
    fn build_ladder(lo: u8, hi: u8, rng: &mut StdRng, leaf_seen: &mut [bool]) -> String {
        let width = (hi - lo) as u32;
        let mut cuts: Vec<u32> = Vec::new();
        while cuts.len() < 2 {
            let c = rng.gen_range(1..width);
            if !cuts.contains(&c) {
                cuts.push(c);
            }
        }
        cuts.sort_unstable();
        let b1 = lo + cuts[0] as u8;
        let b2 = lo + cuts[1] as u8;
        let r0 = build(lo, b1, rng, leaf_seen);
        let r1 = build(b1, b2, rng, leaf_seen);
        let r2 = build(b2, hi, rng, leaf_seen);
        format!("if op < {b1}u8 {{ {r0} }} else if op < {b2}u8 {{ {r1} }} else {{ {r2} }}")
    }

    fn build(lo: u8, hi: u8, rng: &mut StdRng, leaf_seen: &mut [bool]) -> String {
        let width = hi - lo;
        if width == 1 {
            return leaf_single(lo, leaf_seen);
        }
        // Phase 16b: a small range may stop recursing here and become
        // one flat cluster leaf instead of continuing to split --
        // offered only for narrow ranges (so the generated source
        // doesn't degenerate into one giant flat scan over all of
        // `0..n`) and even then only taken about half the time, so
        // cluster-vs-split is itself a real per-node random choice,
        // not a deterministic small-range rule.
        const CLUSTER_MAX_WIDTH: u8 = 3;
        if width <= CLUSTER_MAX_WIDTH && rng.gen_bool(0.5) {
            return leaf_cluster(lo, hi, rng, leaf_seen);
        }
        // Phase 20: a ladder needs two distinct interior cut points
        // strictly inside `(lo, hi)`, which needs at least 3 candidate
        // offsets (`1..width` must have >= 2 elements, i.e. `width >=
        // 3`) -- offered at 30% when eligible, deliberately less often
        // than the cluster-leaf check above, so a ladder is a real
        // minority shape among internal nodes, not the new default.
        const LADDER_MIN_WIDTH: u8 = 3;
        if width >= LADDER_MIN_WIDTH && rng.gen_bool(0.3) {
            return build_ladder(lo, hi, rng, leaf_seen);
        }
        // `width >= 2` here, so `width - 1 >= 1` and this range is
        // never empty: `split` always lands strictly inside `(lo, hi)`,
        // which keeps both the left `[lo, split)` and right
        // `[split, hi)` halves non-empty for the two recursive calls
        // below.
        let split = lo + 1 + rng.gen_range(0..(width - 1));
        let left = build(lo, split, rng, leaf_seen);
        let right = build(split, hi, rng, leaf_seen);
        // Phase 16b: node kind, independent of the split point itself
        // -- two `if`/`else` polarities (16a) plus a `match` over a
        // range pattern covering the exact same `[lo, split)` left
        // half, routed through a different Rust construct entirely.
        match rng.gen_range(0..3u8) {
            0 => format!("if op < {split}u8 {{ {left} }} else {{ {right} }}"),
            1 => format!("if op >= {split}u8 {{ {right} }} else {{ {left} }}"),
            _ => {
                let max_left = split - 1;
                format!(
                    "match op {{ {lo}u8..={max_left}u8 => {{ {left} }} _ => {{ {right} }} }}"
                )
            }
        }
    }

    // `n == 0` is dead in practice -- `OPCODE_COUNT` is never 0 for a
    // real build of this crate (always at least the 47 real stack
    // opcodes) -- handled anyway so this function stays total over its
    // declared domain rather than silently assuming its one real
    // caller's invariant.
    let mut leaf_seen = vec![false; n as usize];
    let body = if n == 0 {
        String::new()
    } else {
        build(0, n, rng, &mut leaf_seen)
    };
    // The per-leaf half of this check lives inside `claim_leaf` above
    // (it needs to fire the moment a *collision* happens, with the
    // colliding byte in hand, whichever leaf kind triggered it); this
    // is the other half -- confirming no byte in `0..n` was left out
    // entirely, which a collision check alone can't catch (two leaves
    // double-claiming one byte and one other byte going unclaimed are
    // two different bugs).
    assert!(
        leaf_seen.iter().all(|&seen| seen),
        "Phase 16a/16b generate_dispatch_tree: the range-splitting recursion did not reach every byte in 0..{n} -- this is a build.rs bug, not a runtime one"
    );

    // `#[allow(clippy::collapsible_else_if)]`: the recursive structure
    // above deliberately nests a bare `if` inside an `else` block
    // (`else { if op < split2 { .. } else { .. } }`) rather than
    // writing `else if op < split2 { .. }` -- the block boundary
    // itself is part of the per-build shape variety this phase exists
    // to add, so flattening it the way the lint suggests would quietly
    // undo exactly that. `#[allow(clippy::possible_missing_else)]`:
    // Phase 16b's `leaf_cluster` deliberately emits a flat run of
    // sibling `if op == v { return ...; }` statements with no `else`
    // between them -- that is the whole point of a cluster leaf (a
    // linear scan, not nested branching), not an accidentally-dropped
    // `else` the lint is right to flag in ordinary hand-written code.
    // `#[inline(never)]`: so this tree's own compiled shape stays a
    // real, standalone function body for a disassembler to look at,
    // not something the optimizer is free to fold away into its one
    // call site.
    format!(
        "#[allow(clippy::collapsible_else_if, clippy::possible_missing_else)]\n#[inline(never)]\npub fn generated_tree_lookup(op: u8) -> ::core::option::Option<u8> {{\n    {body}\n    ::core::option::Option::None\n}}\n"
    )
}

/// Phase 17: generates `add_impl`'s "generated" body -- a ripple-carry
/// adder over a *random partition* of the 64 bits into contiguous
/// chunks, rather than "bitwise"'s fixed partition into 64 chunks of
/// width 1. Chosen once, this build: between `MIN_CHUNKS` and
/// `MAX_CHUNKS` chunks, with widths summing to 64, picked by the same
/// "random cut points, sorted, then diffed into widths" technique
/// `generate_dispatch_tree`'s own `build()` already uses for its range
/// splits -- applied here along the bit-width axis of one value instead
/// of the opcode-byte axis of one dispatch table.
///
/// The construction itself (per chunk, lowest-first: extract both
/// operands' bits at that chunk's offset and width, add them plus the
/// incoming carry, keep the low bits as that chunk's result, the
/// overflow as the outgoing carry) is ordinary generalized ripple-carry
/// addition -- "bitwise"'s own 64-chunk, width-1 special case, just with
/// wider and irregularly-sized chunks, and no less correct for it: fixed-
/// width binary addition on the two's-complement bit pattern *is*
/// wrapping signed addition at any chunk granularity, the same fact
/// "bitwise"'s own doc comment in `lib.rs` already rests on for its
/// width-1 case.
///
/// **Build-time self-check.** Unlike `generate_dispatch_tree`'s
/// `claim_leaf`/`leaf_seen` (which check structural coverage -- every
/// byte claimed exactly once -- because there's no simpler ground truth
/// for "is this tree shaped right"), this generator has a ready-made
/// ground truth for numeric correctness: `i64::wrapping_add`. So rather
/// than trusting the construction in the abstract, `chunked_add` below
/// runs the *exact* chunk partition this build picked -- in build.rs
/// itself, on plain `u64`s, not as generated text -- against
/// `wrapping_add` over the real edge cases (0, 1, -1, MIN, MAX, the
/// MIN-1-wraps-to-MAX case) plus 256 random pairs, and panics immediately
/// on any mismatch, before a single line of the generated source below
/// is ever written out. Same discipline as `generate_dispatch_tree`'s
/// own self-check, aimed at this generator's actual failure mode
/// (a bad partition producing wrong sums) instead of that one's (a bad
/// recursion missing or double-claiming a byte).
///
/// Unlike `generated_tree_lookup`, which build.rs always writes
/// unconditionally (every build, regardless of which `vmg_dispatch`
/// value is actually selected, since it's uniquely named and costs
/// nothing to leave uncalled), this function is only ever invoked when
/// `handler_add_variant == "generated"` was actually picked -- the
/// generated function here is named `add_impl`, the same name two other
/// cfg-gated bodies in `lib.rs` already use, so emitting it unused would
/// mean nothing extra, just wasted self-check cycles on a build that
/// will never compile it in. The `#[cfg(handler_add_variant =
/// "generated")]` baked into the emitted source (not left to the call
/// site) is what actually prevents any naming collision with those two
/// `lib.rs` bodies when a *different* value is selected.
///
/// The partition itself (`random_bit_partition` below) was factored out
/// once Phase 18 needed the exact same "pick a random partition of 64
/// bits into contiguous chunks" step for several more opcodes'
/// `"generated"` values (`SUB`/`NEG`'s shared chunked subtractor,
/// `AND`/`OR`/`XOR`/`BITNOT`'s chunked bitwise ops, `EQ`/`NE`'s chunked
/// fold, `LT`/`LE`/`GT`/`GE`'s chunked magnitude comparator) -- one
/// shared generator-infrastructure function, not the same twelve lines
/// re-derived once per opcode, which is a different thing from this
/// project's own "never share a *handler body*" independence rule: the
/// rule is about not coupling two opcodes' own selected runtime
/// behavior together, and picking a random partition shape has no
/// opcode-specific behavior in it at all to couple.
///
/// **Phase 19: mixed granularity, not just one random width per build.**
/// Phase 17's own "What's next" named this directly -- "mixing in
/// `bitwise`-style single-bit chunks alongside wider ones in the same
/// partition, rather than every chunk coming from one random-width
/// distribution." After the base partition above is built, `splits`
/// (0 to `MAX_SPLITS`, chosen fresh this build) of its own chunks --
/// each chosen at random, excluding any chunk already down to width 1
/// -- get carved in two: a width-1 chunk peeled off the low end, and
/// the rest kept as one narrower chunk. A partition that split twice
/// might end up, say, `[1, 1, 11, 7, 20, 24]` instead of only ever
/// `[12, 7, 20, 24]`-shaped output from the base step alone -- genuine
/// per-build variation in *granularity mix*, not only in where the
/// (still uniform-width) cuts happen to fall. This widens every one of
/// this phase's and Phase 18's five generators at once (they all just
/// consume `widths: &[u32]` summing to 64, with no assumption that
/// every element came from one distribution), the same "shared
/// infrastructure, no opcode-specific behavior to couple" reasoning
/// already given above for the un-split version.
fn random_bit_partition(rng: &mut StdRng) -> Vec<u32> {
    const MIN_CHUNKS: u32 = 2;
    const MAX_CHUNKS: u32 = 8;
    const MAX_SPLITS: u32 = 2;

    let chunk_count = rng.gen_range(MIN_CHUNKS..=MAX_CHUNKS);
    let mut cuts: Vec<u32> = Vec::new();
    while cuts.len() < (chunk_count - 1) as usize {
        let c = rng.gen_range(1..64);
        if !cuts.contains(&c) {
            cuts.push(c);
        }
    }
    cuts.sort_unstable();
    let mut bounds: Vec<u32> = vec![0];
    bounds.extend(cuts.iter().copied());
    bounds.push(64);
    let mut widths: Vec<u32> = bounds.windows(2).map(|w| w[1] - w[0]).collect();

    // Each split replaces one chunk of width `w > 1` with two: a
    // width-1 chunk (this partition's own new "bitwise"-granularity
    // piece) followed, at the same offset range, by a width-`(w - 1)`
    // remainder -- the vector stays in ascending-offset order, summing
    // to 64 throughout, so every downstream generator's existing
    // "chunk 0 is whichever element sits at index 0" logic keeps
    // working unchanged.
    let splits = rng.gen_range(0..=MAX_SPLITS);
    for _ in 0..splits {
        let candidates: Vec<usize> = widths
            .iter()
            .enumerate()
            .filter(|&(_, &w)| w > 1)
            .map(|(i, _)| i)
            .collect();
        let Some(&idx) = candidates.get(rng.gen_range(0..candidates.len().max(1))) else {
            break;
        };
        let w = widths[idx];
        widths[idx] = w - 1;
        widths.insert(idx, 1);
    }

    widths
}

fn generate_chunked_adder(rng: &mut StdRng) -> String {
    let widths = random_bit_partition(rng);

    // The exact arithmetic the generated source performs, run here on
    // plain `u64`s against this build's actual chosen `widths` -- see
    // the doc comment above for why this is the real correctness gate,
    // not the generated text itself.
    fn chunked_add(widths: &[u32], a: i64, b: i64) -> i64 {
        let (au, bu) = (a as u64, b as u64);
        let mut carry: u64 = 0;
        let mut result: u64 = 0;
        let mut off: u32 = 0;
        for &w in widths {
            let mask: u64 = (1u64 << w) - 1;
            let a_chunk = (au >> off) & mask;
            let b_chunk = (bu >> off) & mask;
            let sum = a_chunk + b_chunk + carry;
            result |= (sum & mask) << off;
            carry = sum >> w;
            off += w;
        }
        result as i64
    }
    let edge_cases: &[(i64, i64)] = &[
        (0, 0),
        (1, 1),
        (-1, 1),
        (1, -1),
        (-1, -1),
        (i64::MAX, 1),
        (i64::MIN, -1),
        (i64::MIN, 1),
        (i64::MAX, i64::MAX),
        (i64::MIN, i64::MIN),
        (i64::MAX, i64::MIN),
    ];
    for &(a, b) in edge_cases {
        assert_eq!(
            chunked_add(&widths, a, b),
            a.wrapping_add(b),
            "Phase 17 generate_chunked_adder: chunk widths {widths:?} disagree with wrapping_add on edge case ({a}, {b}) -- this is a build.rs bug in the chunk-partition arithmetic, not a runtime one"
        );
    }
    for _ in 0..256 {
        let a: i64 = rng.gen();
        let b: i64 = rng.gen();
        assert_eq!(
            chunked_add(&widths, a, b),
            a.wrapping_add(b),
            "Phase 17 generate_chunked_adder: chunk widths {widths:?} disagree with wrapping_add on random pair ({a}, {b}) -- this is a build.rs bug in the chunk-partition arithmetic, not a runtime one"
        );
    }

    // Emit the real source: one unrolled extract-add-combine step per
    // chunk, not a loop over `widths` -- the whole point is that a
    // 2-chunk build's `add_impl` is two steps and an 8-chunk build's is
    // eight, genuinely different compiled bodies, not the same loop
    // counting to a different bound.
    let mut body = String::new();
    body.push_str("let (au, bu) = (a as u64, b as u64);\n    let mut carry: u64 = 0;\n    let mut result: u64 = 0;\n");
    let mut off: u32 = 0;
    for (i, &w) in widths.iter().enumerate() {
        let mask: u64 = (1u64 << w) - 1;
        // The lowest chunk (`off == 0`) is special-cased to skip the
        // `>> 0u32`/`<< 0u32` the general form below would otherwise
        // emit: a literal shift-by-zero, unlike the *variable* `off`
        // build.rs's own `chunked_add` loop above shifts by (which
        // clippy's `identity_op` lint doesn't -- and can't generally --
        // see through), is a compile-time-visible no-op in the emitted
        // source every single build, not an occasional artifact of a
        // particular random partition -- caught for real by
        // `cargo clippy --all-targets -- -D warnings` on the first
        // "generated" build this phase actually ran, same "real finding,
        // fixed, not suppressed-without-looking" discipline Phase 16b's
        // own `possible_missing_else` finding got. Unlike that finding,
        // this one has a clean, structure-preserving fix (just omit the
        // redundant shift), not a lint whose underlying shape is the
        // deliberate point, so `#[allow(...)]` would have been the
        // wrong fix here.
        if off == 0 {
            body.push_str(&format!(
                "    let a_{i} = au & {mask}u64;\n    let b_{i} = bu & {mask}u64;\n    let sum_{i} = a_{i} + b_{i} + carry;\n    result |= sum_{i} & {mask}u64;\n    carry = sum_{i} >> {w}u32;\n"
            ));
        } else {
            body.push_str(&format!(
                "    let a_{i} = (au >> {off}u32) & {mask}u64;\n    let b_{i} = (bu >> {off}u32) & {mask}u64;\n    let sum_{i} = a_{i} + b_{i} + carry;\n    result |= (sum_{i} & {mask}u64) << {off}u32;\n    carry = sum_{i} >> {w}u32;\n"
            ));
        }
        off += w;
    }
    // `let _ = carry;`: the final chunk's write to `carry` (its outgoing
    // overflow bit) is never read again by construction -- wrapping
    // addition discards the final carry, same as `wrapping_add` itself
    // -- so without this, that one write would be flagged as a dead
    // store (`unused_assignments`) on every build's last chunk, not a
    // real bug, just this construction's honest final step. Same
    // "explicit extra read silences the lint on a value that's genuinely
    // done" idiom this file's own `junk()`/`opaque()` call sites already
    // use elsewhere (e.g. `let _ = native_junk::junk();` in `lib.rs`).
    body.push_str("    let _ = carry;\n    result as i64\n");

    format!(
        "#[cfg(handler_add_variant = \"generated\")]\n#[inline]\npub fn add_impl(a: i64, b: i64) -> i64 {{\n    {body}}}\n"
    )
}

/// Phase 18: a chunked ripple-*borrow* subtractor over the same random
/// bit partition `generate_chunked_adder` uses -- `"bitwise"` `sub_impl`'s
/// own 64-chunk-of-width-1 shape, generalized to irregular chunk widths,
/// exactly the same relationship `generate_chunked_adder` already has to
/// `"bitwise"` `add_impl`.
///
/// **Shared between `SUB` (`a - b`) and `NEG` (`0 - v`), as one
/// generator emitting two independent functions, never one calling the
/// other.** `zero_a` selects which: `true` emits `neg_impl(v: i64) ->
/// i64` with the "first operand" baked in as the literal `0` a real
/// subtraction's first operand would be (no `a` parameter exists for
/// `NEG` at all), `false` emits `sub_impl(a: i64, b: i64) -> i64` with
/// both operands real. This mirrors Phase 13f's own `neg_impl` doc
/// comment, which already explains why `NEG`'s `"bitwise"` body is its
/// own self-contained ripple-borrow loop rather than a call to
/// `sub_impl(0, v)` -- that call would couple `NEG`'s variant selection
/// to `SUB`'s own choice, the one thing every "bitwise" body in this
/// phase has consistently avoided. Calling this *generator* function
/// twice, once for each opcode, with `zero_a` differing between the two
/// calls, creates no such coupling: the two calls happen at build time,
/// independently (each only runs when its own `handler_{sub,neg}_variant`
/// actually picked `"generated"`), and produce two separately-cfg-gated
/// functions with no runtime edge between them -- the same "one shared
/// build.rs generator, two independent emitted functions" relationship
/// `generate_dispatch_tree` already has to the one `generated_tree`
/// value it serves, just serving two cfg flags here instead of one.
///
/// **The chunk formula.** For chunk `i`, with `mask = 2^w - 1` and
/// `bias = 2^w`: `raw = a_chunk + bias - b_chunk - borrow_in`. Adding
/// `bias` up front keeps every intermediate value non-negative in plain
/// `u64` arithmetic (no underflow panic in a debug build): `a_chunk +
/// bias` is at most `(2^w - 1) + 2^w`, and subtracting `b_chunk +
/// borrow_in` (at most `2^w - 1 + 1 = 2^w`) from that never goes below
/// `0`. The low `w` bits of `raw` (`raw & mask`) are this chunk's result
/// bit-for-bit identical to ordinary borrow subtraction either way a
/// borrow did or didn't happen -- the standard biased-subtraction trick
/// a hardware ripple-borrow subtractor's "borrow" line implements
/// directly, not something specific to this project -- and `raw`'s
/// single bit at position `w` (`(raw >> w) ^ 1`) is the outgoing borrow:
/// `1` (no borrow needed, since `raw` landed at or above `bias`) becomes
/// `0`, and `0` (a borrow was needed) becomes `1`.
///
/// **Build-time self-check**, same discipline as every chunked generator
/// in this file: `chunked_sub` below runs this build's exact partition
/// against the real reference (`wrapping_sub` for `SUB`, `wrapping_neg`
/// for `NEG`) over edge cases and a seeded random sweep, before a single
/// line of the generated source is written out.
fn generate_chunked_subtractor(rng: &mut StdRng, fn_name: &str, cfg_name: &str, zero_a: bool) -> String {
    let widths = random_bit_partition(rng);

    fn chunked_sub(widths: &[u32], a: u64, b: u64) -> u64 {
        let mut borrow: u64 = 0;
        let mut result: u64 = 0;
        let mut off: u32 = 0;
        for &w in widths {
            let mask: u64 = (1u64 << w) - 1;
            let bias: u64 = 1u64 << w;
            let a_chunk = (a >> off) & mask;
            let b_chunk = (b >> off) & mask;
            let raw = a_chunk + bias - b_chunk - borrow;
            result |= (raw & mask) << off;
            borrow = (raw >> w) ^ 1;
            off += w;
        }
        result
    }

    let edge_cases: &[(i64, i64)] = &[
        (0, 0),
        (1, 1),
        (-1, 1),
        (1, -1),
        (-1, -1),
        (i64::MAX, 1),
        (i64::MIN, -1),
        (i64::MIN, 1),
        (i64::MAX, i64::MAX),
        (i64::MIN, i64::MIN),
        (i64::MAX, i64::MIN),
        (0, i64::MIN),
        (0, i64::MIN + 1),
        (0, -1),
    ];
    let check = |a: i64, b: i64| {
        let (av, bv): (i64, i64) = if zero_a { (0, b) } else { (a, b) };
        let expect: i64 = if zero_a { bv.wrapping_neg() } else { av.wrapping_sub(bv) };
        let got = chunked_sub(&widths, av as u64, bv as u64) as i64;
        assert_eq!(
            got, expect,
            "Phase 18 generate_chunked_subtractor({cfg_name:?}): chunk widths {widths:?} disagree with the reference on ({av}, {bv})"
        );
    };
    for &(a, b) in edge_cases {
        check(a, b);
    }
    for _ in 0..256 {
        check(rng.gen(), rng.gen());
    }

    // Emit the real source -- same unrolled-not-looped shape as
    // `generate_chunked_adder`, and the same chunk-0 identity-shift
    // special case (see that function's own comment on why).
    let mut body = String::new();
    if zero_a {
        body.push_str("let bu = v as u64;\n    let mut borrow: u64 = 0;\n    let mut result: u64 = 0;\n");
    } else {
        body.push_str("let (au, bu) = (a as u64, b as u64);\n    let mut borrow: u64 = 0;\n    let mut result: u64 = 0;\n");
    }
    let mut off: u32 = 0;
    for (i, &w) in widths.iter().enumerate() {
        let mask: u64 = (1u64 << w) - 1;
        let bias: u64 = 1u64 << w;
        let b_extract = if off == 0 {
            format!("bu & {mask}u64")
        } else {
            format!("(bu >> {off}u32) & {mask}u64")
        };
        let raw_expr = if zero_a {
            format!("{bias}u64 - b_{i} - borrow")
        } else if off == 0 {
            format!("(au & {mask}u64) + {bias}u64 - b_{i} - borrow")
        } else {
            format!("((au >> {off}u32) & {mask}u64) + {bias}u64 - b_{i} - borrow")
        };
        if off == 0 {
            body.push_str(&format!(
                "    let b_{i} = {b_extract};\n    let raw_{i} = {raw_expr};\n    result |= raw_{i} & {mask}u64;\n    borrow = (raw_{i} >> {w}u32) ^ 1u64;\n"
            ));
        } else {
            body.push_str(&format!(
                "    let b_{i} = {b_extract};\n    let raw_{i} = {raw_expr};\n    result |= (raw_{i} & {mask}u64) << {off}u32;\n    borrow = (raw_{i} >> {w}u32) ^ 1u64;\n"
            ));
        }
        off += w;
    }
    body.push_str("    let _ = borrow;\n    result as i64\n");

    let sig = if zero_a {
        format!("pub fn {fn_name}(v: i64) -> i64")
    } else {
        format!("pub fn {fn_name}(a: i64, b: i64) -> i64")
    };
    format!(
        "#[cfg(handler_{cfg_name}_variant = \"generated\")]\n#[inline]\n{sig} {{\n    {body}}}\n"
    )
}

/// Phase 18: `AND`/`OR`/`XOR`'s shared "generated" body, plus `BITNOT`'s
/// own (unary) case of the same idea -- one shared chunked-bitop
/// generator parameterized by which native operator it wraps, mirroring
/// the "one generator, several independently cfg-gated call sites"
/// relationship `generate_chunked_subtractor` already has to `SUB`/`NEG`.
///
/// **Why this is a genuinely different third shape, even though
/// there's no carry/borrow to generalize here.** `AND`/`OR`/`XOR`/
/// `BITNOT` are bit-position-independent -- `vm-core/src/lib.rs`'s own
/// `and_impl` doc comment (Phase 13g) already explains why a bit-serial
/// loop would add nothing real over a single native instruction for
/// these, and why De Morgan recoding (a *different native operator*,
/// not a loop) was the real second form instead. "Generated" here isn't
/// a cross-chunk-dependent algorithm the way `SUB`/`NEG`'s ripple-borrow
/// chain is -- there's no such dependency to generalize for these four
/// opcodes, and pretending otherwise with a fake carry would be exactly
/// the "busywork, not a genuinely different computation" 13g's own
/// comment warns against. What *is* real: **operand splitting** --
/// applying the *same* native operator independently to a random
/// number of randomly-sized contiguous bit slices and OR-combining the
/// results, rather than one whole-word instruction. This is a real,
/// named technique in actual obfuscation practice (splitting one wide
/// operation into several narrower ones along randomized boundaries),
/// genuinely different from both "direct"'s single whole-word op and
/// "bitwise"'s algebraic recoding -- and, honestly, computationally
/// weaker than `SUB`/`NEG`'s own "generated" body, since no state
/// threads between chunks here. Named as such, not oversold.
///
/// **Build-time self-check**: `chunked_bitop` below runs this build's
/// exact partition against the real native operator (`&`, `|`, `^`, or
/// unary `!`, all on `u64`) over edge cases and a random sweep, exactly
/// like every other chunked generator in this file.
#[derive(Clone, Copy)]
enum ChunkedBitOp {
    And,
    Or,
    Xor,
    Not,
}

fn generate_chunked_bitop(
    rng: &mut StdRng,
    fn_name: &str,
    cfg_name: &str,
    op: ChunkedBitOp,
) -> String {
    let widths = random_bit_partition(rng);

    fn chunked_bitop(widths: &[u32], op: ChunkedBitOp, a: u64, b: u64) -> u64 {
        let mut result: u64 = 0;
        let mut off: u32 = 0;
        for &w in widths {
            let mask: u64 = (1u64 << w) - 1;
            let a_chunk = (a >> off) & mask;
            let b_chunk = (b >> off) & mask;
            let chunk_result = match op {
                ChunkedBitOp::And => a_chunk & b_chunk,
                ChunkedBitOp::Or => a_chunk | b_chunk,
                ChunkedBitOp::Xor => a_chunk ^ b_chunk,
                ChunkedBitOp::Not => (!a_chunk) & mask,
            };
            result |= chunk_result << off;
            off += w;
        }
        result
    }

    let edge_cases: &[(i64, i64)] = &[
        (0, 0),
        (0, -1),
        (-1, 0),
        (-1, -1),
        (1, 1),
        (1, -1),
        (i64::MIN, i64::MAX),
        (i64::MAX, i64::MIN),
        (i64::MIN, i64::MIN),
        (i64::MAX, i64::MAX),
    ];
    let check = |a: i64, b: i64| {
        let got = chunked_bitop(&widths, op, a as u64, b as u64) as i64;
        let expect = match op {
            ChunkedBitOp::And => a & b,
            ChunkedBitOp::Or => a | b,
            ChunkedBitOp::Xor => a ^ b,
            ChunkedBitOp::Not => !a,
        };
        assert_eq!(
            got, expect,
            "Phase 18 generate_chunked_bitop({cfg_name:?}): chunk widths {widths:?} disagree with the native operator on ({a}, {b})"
        );
    };
    for &(a, b) in edge_cases {
        check(a, b);
    }
    for _ in 0..256 {
        check(rng.gen(), rng.gen());
    }

    fn extract(var: &str, off: u32, mask: u64) -> String {
        if off == 0 {
            format!("{var} & {mask}u64")
        } else {
            format!("({var} >> {off}u32) & {mask}u64")
        }
    }

    // Emit the real source: one unrolled extract-combine step per
    // chunk, same "a 2-chunk build is two steps, an 8-chunk build is
    // eight" discipline `generate_chunked_adder`/`generate_chunked_subtractor`
    // already follow, and the same chunk-0 identity-shift special case.
    let is_unary = matches!(op, ChunkedBitOp::Not);
    let mut body = String::new();
    if is_unary {
        body.push_str("let au = x as u64;\n    let mut result: u64 = 0;\n");
    } else {
        body.push_str("let (au, bu) = (a as u64, b as u64);\n    let mut result: u64 = 0;\n");
    }
    let mut off: u32 = 0;
    for (i, &w) in widths.iter().enumerate() {
        let mask: u64 = (1u64 << w) - 1;
        let a_extract = extract("au", off, mask);
        if is_unary {
            body.push_str(&format!(
                "    let a_{i} = {a_extract};\n    let c_{i} = (!a_{i}) & {mask}u64;\n"
            ));
        } else {
            let b_extract = extract("bu", off, mask);
            let sym = match op {
                ChunkedBitOp::And => "&",
                ChunkedBitOp::Or => "|",
                ChunkedBitOp::Xor => "^",
                ChunkedBitOp::Not => unreachable!("Phase 18 generate_chunked_bitop: Not is unary, handled above"),
            };
            body.push_str(&format!(
                "    let a_{i} = {a_extract};\n    let b_{i} = {b_extract};\n    let c_{i} = a_{i} {sym} b_{i};\n"
            ));
        }
        if off == 0 {
            body.push_str(&format!("    result |= c_{i};\n"));
        } else {
            body.push_str(&format!("    result |= c_{i} << {off}u32;\n"));
        }
        off += w;
    }
    body.push_str("    result as i64\n");

    let sig = if is_unary {
        format!("pub fn {fn_name}(x: i64) -> i64")
    } else {
        format!("pub fn {fn_name}(a: i64, b: i64) -> i64")
    };
    format!(
        "#[cfg(handler_{cfg_name}_variant = \"generated\")]\n#[inline]\n{sig} {{\n    {body}}}\n"
    )
}

/// Phase 18: `EQ`/`NE`'s shared "generated" body -- the same
/// XOR-then-fold idea `vm-core/src/lib.rs`'s own `eq_impl`/`ne_impl`
/// "bitwise" forms already use (Phase 13i), generalized from folding 64
/// individual bits to folding a random number of randomly-sized
/// contiguous chunks of the XORed difference. Same "no cross-chunk
/// dependency to generalize, the real variation is in how many pieces
/// the fold is split into and where the boundaries fall" honesty as
/// `generate_chunked_bitop` above -- OR-folding unshifted chunk-sized
/// slices together is exactly as correct at 2 chunks as it is at 64 (a
/// value is zero iff every one of its chunks, however they're cut, is
/// independently zero), so nothing here claims a deeper algorithm than
/// there actually is.
///
/// **Shared between `EQ` and `NE`**, same "one generator, two
/// independent emitted functions, never one calling the other" shape
/// `generate_chunked_subtractor` already uses for `SUB`/`NEG` --
/// `want_eq` selects the final comparison (`acc == 0` vs `acc != 0`),
/// the only difference between the two compiled bodies.
fn generate_chunked_fold(rng: &mut StdRng, fn_name: &str, cfg_name: &str, want_eq: bool) -> String {
    let widths = random_bit_partition(rng);

    fn chunked_fold(widths: &[u32], diff: u64) -> u64 {
        let mut acc: u64 = 0;
        let mut off: u32 = 0;
        for &w in widths {
            let mask: u64 = (1u64 << w) - 1;
            acc |= (diff >> off) & mask;
            off += w;
        }
        acc
    }

    let edge_cases: &[(i64, i64)] = &[
        (0, 0),
        (1, 1),
        (-1, -1),
        (1, -1),
        (-1, 1),
        (i64::MIN, i64::MIN),
        (i64::MAX, i64::MAX),
        (i64::MIN, i64::MAX),
        (i64::MAX, i64::MIN),
        (0, -1),
        (-1, 0),
    ];
    let check = |a: i64, b: i64| {
        let diff = (a as u64) ^ (b as u64);
        let acc = chunked_fold(&widths, diff);
        let got = if want_eq { acc == 0 } else { acc != 0 };
        let expect = if want_eq { a == b } else { a != b };
        assert_eq!(
            got, expect,
            "Phase 18 generate_chunked_fold({cfg_name:?}): chunk widths {widths:?} disagree with the native comparison on ({a}, {b})"
        );
    };
    for &(a, b) in edge_cases {
        check(a, b);
    }
    for _ in 0..256 {
        check(rng.gen(), rng.gen());
    }

    // Emit the real source: one unrolled extract-and-fold step per
    // chunk, same chunk-0 identity-shift special case as every other
    // generator in this file, and no final `<<` back into position at
    // all -- the fold only ever asks "is anything nonzero", so an
    // unshifted chunk value folds exactly as correctly as a repositioned
    // one would.
    let mut body = String::new();
    body.push_str("let diff = (a as u64) ^ (b as u64);\n    let mut acc: u64 = 0;\n");
    let mut off: u32 = 0;
    for (i, &w) in widths.iter().enumerate() {
        let mask: u64 = (1u64 << w) - 1;
        let d_extract = if off == 0 {
            format!("diff & {mask}u64")
        } else {
            format!("(diff >> {off}u32) & {mask}u64")
        };
        body.push_str(&format!(
            "    let d_{i} = {d_extract};\n    acc |= d_{i};\n"
        ));
        off += w;
    }
    let cmp = if want_eq { "acc == 0" } else { "acc != 0" };
    body.push_str(&format!("    {cmp}\n"));

    format!(
        "#[cfg(handler_{cfg_name}_variant = \"generated\")]\n#[inline]\npub fn {fn_name}(a: i64, b: i64) -> bool {{\n    {body}}}\n"
    )
}

/// Phase 18: `LT`/`LE`/`GT`/`GE`'s shared "generated" body -- the same
/// sign-bias-corrected MSB-first magnitude comparator `vm-core/src/lib.rs`'s
/// own "bitwise" forms already use (Phase 13j), generalized from a
/// 64-step bit-serial scan to a scan over a random number of randomly-
/// sized contiguous chunks, most-significant chunk first. Comparing
/// fixed-width chunks of a bit pattern from the most significant chunk
/// down, returning at the first chunk where the two operands' extracted
/// values differ, is the same radix/lexicographic-comparison fact the
/// 64-chunks-of-width-1 "bitwise" form already rests on (that's just
/// this construction's degenerate case) -- confirmed here, at this
/// build's actual chosen partition, not re-derived from the abstract
/// claim alone.
///
/// **Shared between all four comparisons**, same "one generator,
/// several independent emitted functions" shape as
/// `generate_chunked_subtractor` (`SUB`/`NEG`) and `generate_chunked_fold`
/// (`EQ`/`NE`) above -- `kind` selects both the per-chunk "differs"
/// predicate (`a_chunk < b_chunk` for `LT`/`LE`, `a_chunk > b_chunk` for
/// `GT`/`GE` -- exactly the `bbit != 0` / `abit != 0` branch each
/// "bitwise" body above already takes, one bit at a time) and the final
/// "operands were exactly equal" fallback (`false` for `LT`/`GT`,
/// `true` for `LE`/`GE`). No call from one of the four emitted
/// functions into another.
#[derive(Clone, Copy)]
enum ChunkedCmpKind {
    Lt,
    Le,
    Gt,
    Ge,
}

fn generate_chunked_comparator(
    rng: &mut StdRng,
    fn_name: &str,
    cfg_name: &str,
    kind: ChunkedCmpKind,
) -> String {
    let widths = random_bit_partition(rng);

    fn chunk_offsets(widths: &[u32]) -> Vec<u32> {
        let mut offs = Vec::with_capacity(widths.len());
        let mut off = 0u32;
        for &w in widths {
            offs.push(off);
            off += w;
        }
        offs
    }
    let offs = chunk_offsets(&widths);

    // `Some(true)` -- the first (most-significant) differing chunk had
    // `a`'s extracted value less than `b`'s; `Some(false)` -- greater;
    // `None` -- every chunk matched, the operands are exactly equal.
    // The sign-bias correction (`^ 0x8000_0000_0000_0000`) happens
    // before this is called, same as every "bitwise" comparator in
    // `lib.rs` already does on the whole value up front.
    fn chunked_find(widths: &[u32], offs: &[u32], a: u64, b: u64) -> Option<bool> {
        for idx in (0..widths.len()).rev() {
            let w = widths[idx];
            let off = offs[idx];
            let mask: u64 = (1u64 << w) - 1;
            let a_chunk = (a >> off) & mask;
            let b_chunk = (b >> off) & mask;
            if a_chunk != b_chunk {
                return Some(a_chunk < b_chunk);
            }
        }
        None
    }

    const SIGN: u64 = 0x8000_0000_0000_0000;
    let check = |a: i64, b: i64| {
        let found = chunked_find(&widths, &offs, (a as u64) ^ SIGN, (b as u64) ^ SIGN);
        let lt = matches!(found, Some(true));
        let gt = matches!(found, Some(false));
        let eq = found.is_none();
        assert_eq!(
            lt, a < b,
            "Phase 18 generate_chunked_comparator({cfg_name:?}): chunk widths {widths:?} disagree with native < on ({a}, {b})"
        );
        assert_eq!(
            gt, a > b,
            "Phase 18 generate_chunked_comparator({cfg_name:?}): chunk widths {widths:?} disagree with native > on ({a}, {b})"
        );
        assert_eq!(
            eq, a == b,
            "Phase 18 generate_chunked_comparator({cfg_name:?}): chunk widths {widths:?} disagree with native == on ({a}, {b})"
        );
    };
    let edge_cases: &[(i64, i64)] = &[
        (0, 0),
        (1, 1),
        (-1, -1),
        (1, -1),
        (-1, 1),
        (0, 1),
        (1, 0),
        (0, -1),
        (-1, 0),
        (i64::MIN, i64::MIN),
        (i64::MAX, i64::MAX),
        (i64::MIN, i64::MAX),
        (i64::MAX, i64::MIN),
        (i64::MIN, 0),
        (0, i64::MIN),
        (i64::MAX, 0),
        (0, i64::MAX),
        (i64::MIN, -1),
        (-1, i64::MIN),
        (i64::MAX, -1),
        (-1, i64::MAX),
    ];
    for &(a, b) in edge_cases {
        check(a, b);
    }
    for _ in 0..256 {
        check(rng.gen(), rng.gen());
    }

    // Emit the real source -- a straight-line sequence of per-chunk
    // extract-and-compare steps, most-significant chunk first (the
    // reverse of `widths`/`offs`' own lowest-first order), each an
    // early `return` the moment that chunk's two values differ, falling
    // through to a single literal boolean only if every chunk matched.
    let differ_op = match kind {
        ChunkedCmpKind::Lt | ChunkedCmpKind::Le => "<",
        ChunkedCmpKind::Gt | ChunkedCmpKind::Ge => ">",
    };
    let equal_case = match kind {
        ChunkedCmpKind::Lt | ChunkedCmpKind::Gt => "false",
        ChunkedCmpKind::Le | ChunkedCmpKind::Ge => "true",
    };

    let mut body = String::new();
    body.push_str(
        "let au = (a as u64) ^ 0x8000_0000_0000_0000u64;\n    let bu = (b as u64) ^ 0x8000_0000_0000_0000u64;\n",
    );
    for idx in (0..widths.len()).rev() {
        let w = widths[idx];
        let off = offs[idx];
        let mask: u64 = (1u64 << w) - 1;
        let a_extract = if off == 0 {
            format!("au & {mask}u64")
        } else {
            format!("(au >> {off}u32) & {mask}u64")
        };
        let b_extract = if off == 0 {
            format!("bu & {mask}u64")
        } else {
            format!("(bu >> {off}u32) & {mask}u64")
        };
        body.push_str(&format!(
            "    let a_{idx} = {a_extract};\n    let b_{idx} = {b_extract};\n    if a_{idx} != b_{idx} {{\n        return a_{idx} {differ_op} b_{idx};\n    }}\n"
        ));
    }
    body.push_str(&format!("    {equal_case}\n"));

    format!(
        "#[cfg(handler_{cfg_name}_variant = \"generated\")]\n#[inline]\npub fn {fn_name}(a: i64, b: i64) -> bool {{\n    {body}}}\n"
    )
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // `VMG_FORCE_DISPATCH` is a testing-only escape hatch, not a way to
    // ship a predictable build: unset (the normal case, every real
    // release), the dispatch shape below is random like everything
    // else in this file. Set to one of DISPATCH_KINDS' names, it pins
    // that one shape so CI (and a local run) can deliberately exercise
    // and verify each shape on its own instead of hoping three random
    // picks happen to cover all three across a handful of manual runs.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_DISPATCH");

    // A fresh random seed every build (not reproducible on purpose —
    // reproducible would defeat the point).
    let mut rng = StdRng::from_entropy();
    let mut indices: Vec<u8> = (0..OPCODES.len() as u8).collect();
    indices.shuffle(&mut rng);

    let dispatch_kind: &str = match env::var("VMG_FORCE_DISPATCH") {
        Ok(forced) if DISPATCH_KINDS.contains(&forced.as_str()) => {
            DISPATCH_KINDS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_DISPATCH={forced:?} is not one of {DISPATCH_KINDS:?}"
        ),
        Err(_) => DISPATCH_KINDS[rng.gen_range(0..DISPATCH_KINDS.len())],
    };
    // `cargo::rustc-check-cfg` declares this custom cfg's valid values
    // up front so `cargo clippy --all-targets -- -D warnings` (every
    // phase in this project runs that, not just a plain build) doesn't
    // flag the three `#[cfg(vmg_dispatch = "...")]` gates below as an
    // `unexpected_cfgs` warning-turned-error -- a real, checked
    // requirement, not a guess: confirmed locally against the actual
    // installed toolchain before relying on it.
    println!(
        "cargo::rustc-check-cfg=cfg(vmg_dispatch, values({}))",
        DISPATCH_KINDS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=vmg_dispatch=\"{dispatch_kind}\"");

    // Phase 13: same forcing/check-cfg/rustc-cfg pattern as
    // `VMG_FORCE_DISPATCH`/`vmg_dispatch` just above, one level down --
    // this picks which *handler body* compiles in for `ADD`, independent
    // of which dispatch shape routes to it.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_ADD");
    let handler_add_variant: &str = match env::var("VMG_FORCE_HANDLER_ADD") {
        Ok(forced) if HANDLER_ADD_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_ADD_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_ADD={forced:?} is not one of {HANDLER_ADD_VARIANTS:?}"
        ),
        Err(_) => HANDLER_ADD_VARIANTS[rng.gen_range(0..HANDLER_ADD_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_add_variant, values({}))",
        HANDLER_ADD_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_add_variant=\"{handler_add_variant}\"");

    // Phase 17: only actually generate (and self-check) a chunked adder
    // when this build picked "generated" -- see `generate_chunked_adder`'s
    // own doc comment for why that's the right call here, unlike
    // `generated_tree_lookup`'s unconditional generation above. `out`
    // doesn't exist yet at this point in `main`, so the source is held
    // here and pushed into it later, alongside `dispatch_tree_src`.
    let handler_add_generated_src: String = if handler_add_variant == "generated" {
        generate_chunked_adder(&mut rng)
    } else {
        String::new()
    };

    // Phase 13b: same pattern again, independently, for `SUB`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_SUB");
    let handler_sub_variant: &str = match env::var("VMG_FORCE_HANDLER_SUB") {
        Ok(forced) if HANDLER_SUB_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_SUB_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_SUB={forced:?} is not one of {HANDLER_SUB_VARIANTS:?}"
        ),
        Err(_) => HANDLER_SUB_VARIANTS[rng.gen_range(0..HANDLER_SUB_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_sub_variant, values({}))",
        HANDLER_SUB_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_sub_variant=\"{handler_sub_variant}\"");

    // Phase 18: same "only generate when actually picked" discipline as
    // `handler_add_generated_src` above.
    let handler_sub_generated_src: String = if handler_sub_variant == "generated" {
        generate_chunked_subtractor(&mut rng, "sub_impl", "sub", false)
    } else {
        String::new()
    };

    // Phase 13c: same pattern again, independently, for `MUL`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_MUL");
    let handler_mul_variant: &str = match env::var("VMG_FORCE_HANDLER_MUL") {
        Ok(forced) if HANDLER_MUL_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_MUL_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_MUL={forced:?} is not one of {HANDLER_MUL_VARIANTS:?}"
        ),
        Err(_) => HANDLER_MUL_VARIANTS[rng.gen_range(0..HANDLER_MUL_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_mul_variant, values({}))",
        HANDLER_MUL_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_mul_variant=\"{handler_mul_variant}\"");

    // Phase 13d: same pattern again, independently, for `DIV`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_DIV");
    let handler_div_variant: &str = match env::var("VMG_FORCE_HANDLER_DIV") {
        Ok(forced) if HANDLER_DIV_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_DIV_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_DIV={forced:?} is not one of {HANDLER_DIV_VARIANTS:?}"
        ),
        Err(_) => HANDLER_DIV_VARIANTS[rng.gen_range(0..HANDLER_DIV_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_div_variant, values({}))",
        HANDLER_DIV_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_div_variant=\"{handler_div_variant}\"");

    // Phase 13e: same pattern again, independently, for `REM`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_REM");
    let handler_rem_variant: &str = match env::var("VMG_FORCE_HANDLER_REM") {
        Ok(forced) if HANDLER_REM_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_REM_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_REM={forced:?} is not one of {HANDLER_REM_VARIANTS:?}"
        ),
        Err(_) => HANDLER_REM_VARIANTS[rng.gen_range(0..HANDLER_REM_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_rem_variant, values({}))",
        HANDLER_REM_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_rem_variant=\"{handler_rem_variant}\"");

    // Phase 13f: same pattern again, independently, for `NEG`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_NEG");
    let handler_neg_variant: &str = match env::var("VMG_FORCE_HANDLER_NEG") {
        Ok(forced) if HANDLER_NEG_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_NEG_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_NEG={forced:?} is not one of {HANDLER_NEG_VARIANTS:?}"
        ),
        Err(_) => HANDLER_NEG_VARIANTS[rng.gen_range(0..HANDLER_NEG_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_neg_variant, values({}))",
        HANDLER_NEG_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_neg_variant=\"{handler_neg_variant}\"");

    // Phase 18: same shared generator as `handler_sub_generated_src`
    // above, with `zero_a = true` this time.
    let handler_neg_generated_src: String = if handler_neg_variant == "generated" {
        generate_chunked_subtractor(&mut rng, "neg_impl", "neg", true)
    } else {
        String::new()
    };

    // Phase 13g: same pattern again, independently, three times, for
    // `AND`, `OR`, and `XOR`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_AND");
    let handler_and_variant: &str = match env::var("VMG_FORCE_HANDLER_AND") {
        Ok(forced) if HANDLER_AND_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_AND_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_AND={forced:?} is not one of {HANDLER_AND_VARIANTS:?}"
        ),
        Err(_) => HANDLER_AND_VARIANTS[rng.gen_range(0..HANDLER_AND_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_and_variant, values({}))",
        HANDLER_AND_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_and_variant=\"{handler_and_variant}\"");

    // Phase 18: only generate when actually picked, same discipline as
    // every other chunked-generator call site in this file.
    let handler_and_generated_src: String = if handler_and_variant == "generated" {
        generate_chunked_bitop(&mut rng, "and_impl", "and", ChunkedBitOp::And)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_OR");
    let handler_or_variant: &str = match env::var("VMG_FORCE_HANDLER_OR") {
        Ok(forced) if HANDLER_OR_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_OR_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_OR={forced:?} is not one of {HANDLER_OR_VARIANTS:?}"
        ),
        Err(_) => HANDLER_OR_VARIANTS[rng.gen_range(0..HANDLER_OR_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_or_variant, values({}))",
        HANDLER_OR_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_or_variant=\"{handler_or_variant}\"");

    let handler_or_generated_src: String = if handler_or_variant == "generated" {
        generate_chunked_bitop(&mut rng, "or_impl", "or", ChunkedBitOp::Or)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_XOR");
    let handler_xor_variant: &str = match env::var("VMG_FORCE_HANDLER_XOR") {
        Ok(forced) if HANDLER_XOR_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_XOR_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_XOR={forced:?} is not one of {HANDLER_XOR_VARIANTS:?}"
        ),
        Err(_) => HANDLER_XOR_VARIANTS[rng.gen_range(0..HANDLER_XOR_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_xor_variant, values({}))",
        HANDLER_XOR_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_xor_variant=\"{handler_xor_variant}\"");

    let handler_xor_generated_src: String = if handler_xor_variant == "generated" {
        generate_chunked_bitop(&mut rng, "xor_impl", "xor", ChunkedBitOp::Xor)
    } else {
        String::new()
    };

    // Phase 13h: same pattern again, independently, twice, for `SHL`
    // and `SHR`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_SHL");
    let handler_shl_variant: &str = match env::var("VMG_FORCE_HANDLER_SHL") {
        Ok(forced) if HANDLER_SHL_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_SHL_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_SHL={forced:?} is not one of {HANDLER_SHL_VARIANTS:?}"
        ),
        Err(_) => HANDLER_SHL_VARIANTS[rng.gen_range(0..HANDLER_SHL_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_shl_variant, values({}))",
        HANDLER_SHL_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_shl_variant=\"{handler_shl_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_SHR");
    let handler_shr_variant: &str = match env::var("VMG_FORCE_HANDLER_SHR") {
        Ok(forced) if HANDLER_SHR_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_SHR_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_SHR={forced:?} is not one of {HANDLER_SHR_VARIANTS:?}"
        ),
        Err(_) => HANDLER_SHR_VARIANTS[rng.gen_range(0..HANDLER_SHR_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_shr_variant, values({}))",
        HANDLER_SHR_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_shr_variant=\"{handler_shr_variant}\"");

    // Phase 13i: same pattern again, independently, twice, for `EQ`
    // and `NE`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_EQ");
    let handler_eq_variant: &str = match env::var("VMG_FORCE_HANDLER_EQ") {
        Ok(forced) if HANDLER_EQ_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_EQ_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_EQ={forced:?} is not one of {HANDLER_EQ_VARIANTS:?}"
        ),
        Err(_) => HANDLER_EQ_VARIANTS[rng.gen_range(0..HANDLER_EQ_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_eq_variant, values({}))",
        HANDLER_EQ_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_eq_variant=\"{handler_eq_variant}\"");

    let handler_eq_generated_src: String = if handler_eq_variant == "generated" {
        generate_chunked_fold(&mut rng, "eq_impl", "eq", true)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_NE");
    let handler_ne_variant: &str = match env::var("VMG_FORCE_HANDLER_NE") {
        Ok(forced) if HANDLER_NE_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_NE_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_NE={forced:?} is not one of {HANDLER_NE_VARIANTS:?}"
        ),
        Err(_) => HANDLER_NE_VARIANTS[rng.gen_range(0..HANDLER_NE_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_ne_variant, values({}))",
        HANDLER_NE_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_ne_variant=\"{handler_ne_variant}\"");

    let handler_ne_generated_src: String = if handler_ne_variant == "generated" {
        generate_chunked_fold(&mut rng, "ne_impl", "ne", false)
    } else {
        String::new()
    };

    // Phase 13j: same pattern again, independently, four times, for
    // `LT`, `LE`, `GT`, and `GE`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_LT");
    let handler_lt_variant: &str = match env::var("VMG_FORCE_HANDLER_LT") {
        Ok(forced) if HANDLER_LT_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_LT_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_LT={forced:?} is not one of {HANDLER_LT_VARIANTS:?}"
        ),
        Err(_) => HANDLER_LT_VARIANTS[rng.gen_range(0..HANDLER_LT_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_lt_variant, values({}))",
        HANDLER_LT_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_lt_variant=\"{handler_lt_variant}\"");

    let handler_lt_generated_src: String = if handler_lt_variant == "generated" {
        generate_chunked_comparator(&mut rng, "lt_impl", "lt", ChunkedCmpKind::Lt)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_LE");
    let handler_le_variant: &str = match env::var("VMG_FORCE_HANDLER_LE") {
        Ok(forced) if HANDLER_LE_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_LE_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_LE={forced:?} is not one of {HANDLER_LE_VARIANTS:?}"
        ),
        Err(_) => HANDLER_LE_VARIANTS[rng.gen_range(0..HANDLER_LE_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_le_variant, values({}))",
        HANDLER_LE_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_le_variant=\"{handler_le_variant}\"");

    let handler_le_generated_src: String = if handler_le_variant == "generated" {
        generate_chunked_comparator(&mut rng, "le_impl", "le", ChunkedCmpKind::Le)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_GT");
    let handler_gt_variant: &str = match env::var("VMG_FORCE_HANDLER_GT") {
        Ok(forced) if HANDLER_GT_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_GT_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_GT={forced:?} is not one of {HANDLER_GT_VARIANTS:?}"
        ),
        Err(_) => HANDLER_GT_VARIANTS[rng.gen_range(0..HANDLER_GT_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_gt_variant, values({}))",
        HANDLER_GT_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_gt_variant=\"{handler_gt_variant}\"");

    let handler_gt_generated_src: String = if handler_gt_variant == "generated" {
        generate_chunked_comparator(&mut rng, "gt_impl", "gt", ChunkedCmpKind::Gt)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_GE");
    let handler_ge_variant: &str = match env::var("VMG_FORCE_HANDLER_GE") {
        Ok(forced) if HANDLER_GE_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_GE_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_GE={forced:?} is not one of {HANDLER_GE_VARIANTS:?}"
        ),
        Err(_) => HANDLER_GE_VARIANTS[rng.gen_range(0..HANDLER_GE_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_ge_variant, values({}))",
        HANDLER_GE_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_ge_variant=\"{handler_ge_variant}\"");

    let handler_ge_generated_src: String = if handler_ge_variant == "generated" {
        generate_chunked_comparator(&mut rng, "ge_impl", "ge", ChunkedCmpKind::Ge)
    } else {
        String::new()
    };

    // Phase 13k: same pattern again, independently, twice, for `FNEG`
    // and `FSUB`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FNEG");
    let handler_fneg_variant: &str = match env::var("VMG_FORCE_HANDLER_FNEG") {
        Ok(forced) if HANDLER_FNEG_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FNEG_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FNEG={forced:?} is not one of {HANDLER_FNEG_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FNEG_VARIANTS[rng.gen_range(0..HANDLER_FNEG_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fneg_variant, values({}))",
        HANDLER_FNEG_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fneg_variant=\"{handler_fneg_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FSUB");
    let handler_fsub_variant: &str = match env::var("VMG_FORCE_HANDLER_FSUB") {
        Ok(forced) if HANDLER_FSUB_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FSUB_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FSUB={forced:?} is not one of {HANDLER_FSUB_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FSUB_VARIANTS[rng.gen_range(0..HANDLER_FSUB_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fsub_variant, values({}))",
        HANDLER_FSUB_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fsub_variant=\"{handler_fsub_variant}\"");

    // Phase 13l: the same pattern again, independently, six times, for
    // the float comparison family -- `FEQ`/`FNE`/`FLT`/`FLE`/`FGT`/`FGE`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FEQ");
    let handler_feq_variant: &str = match env::var("VMG_FORCE_HANDLER_FEQ") {
        Ok(forced) if HANDLER_FEQ_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FEQ_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FEQ={forced:?} is not one of {HANDLER_FEQ_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FEQ_VARIANTS[rng.gen_range(0..HANDLER_FEQ_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_feq_variant, values({}))",
        HANDLER_FEQ_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_feq_variant=\"{handler_feq_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FNE");
    let handler_fne_variant: &str = match env::var("VMG_FORCE_HANDLER_FNE") {
        Ok(forced) if HANDLER_FNE_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FNE_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FNE={forced:?} is not one of {HANDLER_FNE_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FNE_VARIANTS[rng.gen_range(0..HANDLER_FNE_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fne_variant, values({}))",
        HANDLER_FNE_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fne_variant=\"{handler_fne_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FLT");
    let handler_flt_variant: &str = match env::var("VMG_FORCE_HANDLER_FLT") {
        Ok(forced) if HANDLER_FLT_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FLT_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FLT={forced:?} is not one of {HANDLER_FLT_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FLT_VARIANTS[rng.gen_range(0..HANDLER_FLT_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_flt_variant, values({}))",
        HANDLER_FLT_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_flt_variant=\"{handler_flt_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FLE");
    let handler_fle_variant: &str = match env::var("VMG_FORCE_HANDLER_FLE") {
        Ok(forced) if HANDLER_FLE_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FLE_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FLE={forced:?} is not one of {HANDLER_FLE_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FLE_VARIANTS[rng.gen_range(0..HANDLER_FLE_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fle_variant, values({}))",
        HANDLER_FLE_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fle_variant=\"{handler_fle_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FGT");
    let handler_fgt_variant: &str = match env::var("VMG_FORCE_HANDLER_FGT") {
        Ok(forced) if HANDLER_FGT_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FGT_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FGT={forced:?} is not one of {HANDLER_FGT_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FGT_VARIANTS[rng.gen_range(0..HANDLER_FGT_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fgt_variant, values({}))",
        HANDLER_FGT_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fgt_variant=\"{handler_fgt_variant}\"");

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FGE");
    let handler_fge_variant: &str = match env::var("VMG_FORCE_HANDLER_FGE") {
        Ok(forced) if HANDLER_FGE_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FGE_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FGE={forced:?} is not one of {HANDLER_FGE_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FGE_VARIANTS[rng.gen_range(0..HANDLER_FGE_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fge_variant, values({}))",
        HANDLER_FGE_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fge_variant=\"{handler_fge_variant}\"");

    // Phase 13m: the same pattern again, independently, twice, for
    // `BITNOT` and `NOT`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_BITNOT");
    let handler_bitnot_variant: &str = match env::var("VMG_FORCE_HANDLER_BITNOT") {
        Ok(forced) if HANDLER_BITNOT_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_BITNOT_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_BITNOT={forced:?} is not one of {HANDLER_BITNOT_VARIANTS:?}"
        ),
        Err(_) => HANDLER_BITNOT_VARIANTS[rng.gen_range(0..HANDLER_BITNOT_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_bitnot_variant, values({}))",
        HANDLER_BITNOT_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_bitnot_variant=\"{handler_bitnot_variant}\"");

    let handler_bitnot_generated_src: String = if handler_bitnot_variant == "generated" {
        generate_chunked_bitop(&mut rng, "bitnot_impl", "bitnot", ChunkedBitOp::Not)
    } else {
        String::new()
    };

    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_NOT");
    let handler_not_variant: &str = match env::var("VMG_FORCE_HANDLER_NOT") {
        Ok(forced) if HANDLER_NOT_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_NOT_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_NOT={forced:?} is not one of {HANDLER_NOT_VARIANTS:?}"
        ),
        Err(_) => HANDLER_NOT_VARIANTS[rng.gen_range(0..HANDLER_NOT_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_not_variant, values({}))",
        HANDLER_NOT_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_not_variant=\"{handler_not_variant}\"");

    // Phase 13n: the same pattern again, for `FREM`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FREM");
    let handler_frem_variant: &str = match env::var("VMG_FORCE_HANDLER_FREM") {
        Ok(forced) if HANDLER_FREM_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FREM_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FREM={forced:?} is not one of {HANDLER_FREM_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FREM_VARIANTS[rng.gen_range(0..HANDLER_FREM_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_frem_variant, values({}))",
        HANDLER_FREM_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_frem_variant=\"{handler_frem_variant}\"");

    // Phase 13o: the same pattern again, for `FDIV`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FDIV");
    let handler_fdiv_variant: &str = match env::var("VMG_FORCE_HANDLER_FDIV") {
        Ok(forced) if HANDLER_FDIV_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FDIV_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FDIV={forced:?} is not one of {HANDLER_FDIV_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FDIV_VARIANTS[rng.gen_range(0..HANDLER_FDIV_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fdiv_variant, values({}))",
        HANDLER_FDIV_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fdiv_variant=\"{handler_fdiv_variant}\"");

    // Phase 13p: the same pattern again, for `FMUL`.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FMUL");
    let handler_fmul_variant: &str = match env::var("VMG_FORCE_HANDLER_FMUL") {
        Ok(forced) if HANDLER_FMUL_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FMUL_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FMUL={forced:?} is not one of {HANDLER_FMUL_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FMUL_VARIANTS[rng.gen_range(0..HANDLER_FMUL_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fmul_variant, values({}))",
        HANDLER_FMUL_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fmul_variant=\"{handler_fmul_variant}\"");

    // Phase 13q: the same pattern again, for `FADD` -- the last of the
    // four float-arithmetic opcodes.
    println!("cargo:rerun-if-env-changed=VMG_FORCE_HANDLER_FADD");
    let handler_fadd_variant: &str = match env::var("VMG_FORCE_HANDLER_FADD") {
        Ok(forced) if HANDLER_FADD_VARIANTS.contains(&forced.as_str()) => {
            HANDLER_FADD_VARIANTS.iter().find(|&&k| k == forced).unwrap()
        }
        Ok(forced) => panic!(
            "VMG_FORCE_HANDLER_FADD={forced:?} is not one of {HANDLER_FADD_VARIANTS:?}"
        ),
        Err(_) => HANDLER_FADD_VARIANTS[rng.gen_range(0..HANDLER_FADD_VARIANTS.len())],
    };
    println!(
        "cargo::rustc-check-cfg=cfg(handler_fadd_variant, values({}))",
        HANDLER_FADD_VARIANTS
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("cargo::rustc-cfg=handler_fadd_variant=\"{handler_fadd_variant}\"");

    let mut out = String::new();
    out.push_str("// @generated by build.rs — DO NOT EDIT, DO NOT COMMIT.\n");
    out.push_str("// A new random permutation is produced on every build.\n\n");
    for (name, byte) in OPCODES.iter().zip(indices.iter()) {
        out.push_str(&format!("pub const OP_{name}: u8 = {byte};\n"));
    }
    out.push_str(&format!(
        "\npub const OPCODE_COUNT: usize = {};\n",
        OPCODES.len()
    ));

    // Phase 6e: the same permutation as the `OP_{name}` consts just
    // above, collected into one contiguous array instead of 47
    // separately-named items -- purely so `binary_integrity.rs` has a
    // single region of memory it can hash at runtime. Deliberately
    // `static`, not `const`: a `const` item carries no language
    // guarantee of a single shared memory address -- the compiler is
    // free to inline or duplicate its backing data independently at
    // each place that reads it, which is exactly what could happen the
    // moment a *second* reader (the hash check below) exists alongside
    // whatever else might ever read it. That would make "hash it and
    // compare to a build-time value" meaningless, since the two
    // readers might not even be looking at the same bytes. `static` is
    // the item Rust guarantees exactly one instance of, for any number
    // of readers, which is the actual property this phase's integrity
    // check depends on. See `binary_integrity.rs`'s own doc comment for
    // the full reasoning.
    //
    // Phase 7a: `[AtomicU8; N]`, not `[u8; N]` -- see
    // `atomic_u8_array_literal`'s own doc comment above for why a plain
    // integer `static` was not enough even with the single-address
    // guarantee just described.
    out.push_str(&format!(
        "\npub static OPCODE_BYTES: [::std::sync::atomic::AtomicU8; OPCODE_COUNT] = {};\n",
        atomic_u8_array_literal(&indices)
    ));

    // Reverse lookup table used only by the interpreter's dispatch loop.
    out.push_str("\npub const OPCODE_NAMES: [&str; OPCODE_COUNT] = {\n");
    out.push_str("    let mut t: [&str; OPCODE_COUNT] = [\"\"; OPCODE_COUNT];\n");
    for name in OPCODES.iter() {
        out.push_str(&format!("    t[OP_{name} as usize] = \"{name}\";\n"));
    }
    out.push_str("    t\n};\n");

    // Exposed purely so tests (and anyone curious) can confirm which
    // dispatch mechanism a given compiled build actually has active,
    // the same way `OPCODE_NAMES` exposes the byte permutation -- not
    // read by `run()` itself, which is wired to the right shape at
    // compile time via the `vmg_dispatch` cfg above, not by branching
    // on this string at runtime.
    out.push_str(&format!(
        "\npub const VMG_DISPATCH_NAME: &str = \"{dispatch_kind}\";\n"
    ));

    // Phase 13: same reasoning as `VMG_DISPATCH_NAME` above, one level
    // down -- exposed for tests, not read by `add_impl` itself (which is
    // wired to the right body at compile time via `handler_add_variant`).
    out.push_str(&format!(
        "\npub const HANDLER_ADD_VARIANT_NAME: &str = \"{handler_add_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_SUB_VARIANT_NAME: &str = \"{handler_sub_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_DIV_VARIANT_NAME: &str = \"{handler_div_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_MUL_VARIANT_NAME: &str = \"{handler_mul_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_REM_VARIANT_NAME: &str = \"{handler_rem_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_NEG_VARIANT_NAME: &str = \"{handler_neg_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_AND_VARIANT_NAME: &str = \"{handler_and_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_OR_VARIANT_NAME: &str = \"{handler_or_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_XOR_VARIANT_NAME: &str = \"{handler_xor_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_SHL_VARIANT_NAME: &str = \"{handler_shl_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_SHR_VARIANT_NAME: &str = \"{handler_shr_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_EQ_VARIANT_NAME: &str = \"{handler_eq_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_NE_VARIANT_NAME: &str = \"{handler_ne_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_LT_VARIANT_NAME: &str = \"{handler_lt_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_LE_VARIANT_NAME: &str = \"{handler_le_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_GT_VARIANT_NAME: &str = \"{handler_gt_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_GE_VARIANT_NAME: &str = \"{handler_ge_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FNEG_VARIANT_NAME: &str = \"{handler_fneg_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FSUB_VARIANT_NAME: &str = \"{handler_fsub_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FEQ_VARIANT_NAME: &str = \"{handler_feq_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FNE_VARIANT_NAME: &str = \"{handler_fne_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FLT_VARIANT_NAME: &str = \"{handler_flt_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FLE_VARIANT_NAME: &str = \"{handler_fle_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FGT_VARIANT_NAME: &str = \"{handler_fgt_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FGE_VARIANT_NAME: &str = \"{handler_fge_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_BITNOT_VARIANT_NAME: &str = \"{handler_bitnot_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_NOT_VARIANT_NAME: &str = \"{handler_not_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FREM_VARIANT_NAME: &str = \"{handler_frem_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FDIV_VARIANT_NAME: &str = \"{handler_fdiv_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FMUL_VARIANT_NAME: &str = \"{handler_fmul_variant}\";\n"
    ));
    out.push_str(&format!(
        "pub const HANDLER_FADD_VARIANT_NAME: &str = \"{handler_fadd_variant}\";\n"
    ));

    // Phase 5h: generate the `meta` shape's step chain and its two
    // randomized step-opcode byte values unconditionally, every build,
    // not just when `meta` happens to be this build's chosen shape --
    // the same reasoning Phase 5g already applies to `OPCODE_NAMES`
    // and friends: this file has no reason to know which consts a
    // given `#[cfg]` configuration will actually reference, so it
    // always emits a complete, internally-consistent set and lets
    // `#[cfg(vmg_dispatch = "meta")]` in vm-core/src decide what uses
    // it.
    let opcode_count = OPCODES.len();

    // Phase 16a: same unconditional-emission policy as every other
    // per-build-random item in this file (`VMG_DISPATCH_NAME`, the meta
    // chain just below, ...) -- emitted every build regardless of
    // whether this build's `dispatch_kind` happens to be
    // `"generated_tree"`, and left for `#[cfg(vmg_dispatch =
    // "generated_tree")]` in `vm-core/src/lib.rs`'s `run()` to decide
    // whether anything actually calls it. `opcode_count` is always
    // small enough to fit `u8` in practice (currently 87, the 47 real
    // stack opcodes plus Phase 14c/14d's 40 register-mode ones) -- an
    // explicit `try_into` rather than an `as` cast, so a future opcode
    // list that ever grew past 256 would fail this build loudly instead
    // of silently wrapping into a wrong, too-small tree.
    let dispatch_tree_src = generate_dispatch_tree(
        opcode_count
            .try_into()
            .expect("Phase 16a: OPCODE_COUNT no longer fits in u8 -- generate_dispatch_tree's domain needs revisiting"),
        &mut rng,
    );
    out.push('\n');
    out.push_str(&dispatch_tree_src);

    // Phase 17: pushed the same way `dispatch_tree_src` just was --
    // computed earlier (right after `handler_add_variant` itself was
    // picked, before `out` existed yet), empty unless this build picked
    // "generated" for `ADD`, in which case `#[cfg(handler_add_variant =
    // "generated")]` baked into its own text (not a cfg on this push
    // site) is what decides whether it actually compiles in.
    out.push('\n');
    out.push_str(&handler_add_generated_src);

    // Phase 18: the same unconditional-push, cfg-decides-at-compile-time
    // pattern, once per opcode this phase added a "generated" value to --
    // each of these twelve strings is empty unless that specific
    // opcode's own variant was "generated" this build.
    out.push('\n');
    out.push_str(&handler_sub_generated_src);
    out.push('\n');
    out.push_str(&handler_neg_generated_src);
    out.push('\n');
    out.push_str(&handler_and_generated_src);
    out.push('\n');
    out.push_str(&handler_or_generated_src);
    out.push('\n');
    out.push_str(&handler_xor_generated_src);
    out.push('\n');
    out.push_str(&handler_bitnot_generated_src);
    out.push('\n');
    out.push_str(&handler_eq_generated_src);
    out.push('\n');
    out.push_str(&handler_ne_generated_src);
    out.push('\n');
    out.push_str(&handler_lt_generated_src);
    out.push('\n');
    out.push_str(&handler_le_generated_src);
    out.push('\n');
    out.push_str(&handler_gt_generated_src);
    out.push('\n');
    out.push_str(&handler_ge_generated_src);

    let meta_steps = build_meta_program(opcode_count, &mut rng);

    // A build-time safety net, not just trusted math: actually
    // simulate the composed chain across *every* real opcode value and
    // confirm it is a genuine bijection over 0..opcode_count before
    // ever emitting it, rather than relying solely on the argument
    // that composing individually-bijective steps must itself be
    // bijective. That argument is sound, but checking the actual
    // generated numbers also catches a bug in `MetaOp::apply` or
    // `compose_meta_program` itself, which the abstract argument
    // can't. A failure here fails *this build*, loudly, instead of
    // silently shipping a chain that misroutes some opcode to the
    // wrong handler.
    let mut seen = vec![false; opcode_count];
    for op in 0..opcode_count as u64 {
        let result = compose_meta_program(&meta_steps, op as u8, opcode_count as u64) as usize;
        assert!(
            !seen[result],
            "Phase 5h meta-program is not a bijection: opcode {op} collides with an earlier input at output index {result} -- this is a build.rs bug, not a runtime one"
        );
        seen[result] = true;
    }
    assert!(
        seen.iter().all(|&s| s),
        "Phase 5h meta-program does not cover every output index -- this is a build.rs bug, not a runtime one"
    );

    // The three step *kinds*' own byte encoding is randomized too, same
    // spirit as the main opcode permutation above -- there's no reason
    // "Add" should always be the literal value that happens to appear
    // first in this file's source.
    let mut meta_op_bytes: Vec<u8> = vec![0, 1, 2];
    meta_op_bytes.shuffle(&mut rng);
    let (meta_op_add_byte, meta_op_mul_byte, meta_op_sub_byte) =
        (meta_op_bytes[0], meta_op_bytes[1], meta_op_bytes[2]);

    let meta_program_ops: Vec<u8> = meta_steps
        .iter()
        .map(|s| match s {
            MetaOp::Add(_) => meta_op_add_byte,
            MetaOp::Mul(_) => meta_op_mul_byte,
            MetaOp::Sub(_) => meta_op_sub_byte,
        })
        .collect();
    let meta_program_args: Vec<u8> = meta_steps
        .iter()
        .map(|s| match s {
            MetaOp::Add(k) => *k,
            MetaOp::Mul(m) => *m,
            MetaOp::Sub(c) => *c,
        })
        .collect();

    out.push_str(&format!("\npub const META_OP_ADD: u8 = {meta_op_add_byte};\n"));
    out.push_str(&format!("pub const META_OP_MUL: u8 = {meta_op_mul_byte};\n"));
    out.push_str(&format!("pub const META_OP_SUB: u8 = {meta_op_sub_byte};\n"));
    out.push_str(&format!(
        "pub const META_PROGRAM_OPS: &[u8] = &{meta_program_ops:?};\n"
    ));
    out.push_str(&format!(
        "pub const META_PROGRAM_ARGS: &[u8] = &{meta_program_args:?};\n"
    ));

    // Phase 6c: a per-build-random table of native-code junk/opaque
    // "sites" -- every call to `native_junk::junk()`/`opaque()`
    // anywhere in this crate indexes into this table via a shared
    // runtime counter (see native_junk.rs), not a hand-assigned index
    // per call site, so a new call site never needs any bookkeeping
    // here. Comfortably more than this build's actual call-site count
    // needs to look varied across a single `run()` call; the exact
    // count is not load-bearing, just generous.
    //
    // Phase 6f: the count itself is now also build-time-random
    // (48..=96, not a fixed 64) -- a direct, cheap top-up on existing,
    // already-verified machinery (every downstream consumer was
    // already generic over this value via the emitted constant, so
    // this needed no other change), rather than new attack surface.
    let native_junk_site_count: usize = rng.gen_range(48..=96);
    let native_junk_variants: Vec<u8> = (0..native_junk_site_count)
        .map(|_| rng.gen::<u8>())
        .collect();
    let native_junk_fillers: Vec<i64> = (0..native_junk_site_count)
        .map(|_| rng.gen::<i64>())
        .collect();
    out.push_str(&format!(
        "\npub const NATIVE_JUNK_SITE_COUNT: usize = {native_junk_site_count};\n"
    ));
    // Phase 6e: `static`, not `const` -- see the `OPCODE_BYTES` comment
    // above for why. Before this phase, `native_junk::next_site()` was
    // the only reader of either table, so the single-address guarantee
    // a `static` carries (and a `const` does not) happened not to
    // matter yet; the hash check below is a second, independent
    // reader, which is exactly the situation that guarantee exists
    // for.
    // Phase 7a: `[AtomicU8; N]`/`[AtomicI64; N]`, not plain integer
    // arrays -- these two tables are the genuinely hot-path ones (read
    // from `native_junk::next_site()`, called by `junk()`/`opaque()`
    // from roughly fifty dispatch-handler call sites), so this is the
    // pair whose atomic-conversion cost actually needed measuring, not
    // assuming -- see ROADMAP.md's Phase 7a entry for the measured
    // result.
    out.push_str(&format!(
        "pub static NATIVE_JUNK_VARIANTS: [::std::sync::atomic::AtomicU8; {native_junk_site_count}] = {};\n",
        atomic_u8_array_literal(&native_junk_variants)
    ));
    out.push_str(&format!(
        "pub static NATIVE_JUNK_FILLERS: [::std::sync::atomic::AtomicI64; {native_junk_site_count}] = {};\n",
        atomic_i64_array_literal(&native_junk_fillers)
    ));

    // Phase 6f: which of the five `OpaquePredicate`-style identities
    // (in native_junk.rs's `opaque_true`) and which of the three junk
    // arithmetic shapes (`junk_value`) a given `variant % 5` /
    // `variant % 3` residue actually selects is *also* now per-build-
    // random, through one more layer of indirection -- an extra lookup
    // table, not a change to the five/three underlying identities
    // themselves (still the exact same already-proven-safe functions;
    // only *which residue reaches which one* moves). Before this,
    // residue 0 always meant `even_product` on every build -- a stable
    // fact an analyst who studied one build's disassembly could carry
    // straight over to the next one's. `gen_range(0..5)`/`shuffle`
    // give a fresh permutation each time instead.
    let mut identity_order: Vec<u8> = (0..5u8).collect();
    identity_order.shuffle(&mut rng);
    let mut shape_order: Vec<u8> = (0..3u8).collect();
    shape_order.shuffle(&mut rng);
    // Phase 7a: same atomic-backed treatment as the two tables above --
    // these two are read by `opaque_true()`/`junk_value()`, which
    // `next_site()`'s own callers (`junk()`/`opaque()`) make hot-path
    // too, just with a much smaller 5- or 3-element table than a per-
    // call-site one, so the absolute cost is expected to be smaller,
    // not assumed negligible.
    out.push_str(&format!(
        "pub static NATIVE_JUNK_IDENTITY_ORDER: [::std::sync::atomic::AtomicU8; 5] = {};\n",
        atomic_u8_array_literal(&identity_order)
    ));
    out.push_str(&format!(
        "pub static NATIVE_JUNK_SHAPE_ORDER: [::std::sync::atomic::AtomicU8; 3] = {};\n",
        atomic_u8_array_literal(&shape_order)
    ));

    // Phase 6f: a build-time-random *count* of standalone, free-
    // standing "filler" functions -- not called from any per-
    // dispatch-step hot path (that would add to Phase 6c's already-
    // measured, already-accepted per-step cost; this is deliberately
    // outside it) -- so that the compiled binary's function count,
    // sizes, and internal address layout vary by more than just the
    // opcode permutation and the two call-site tables above. Each
    // reuses one of `junk_value`'s own three already-proven-safe
    // wrapping-arithmetic shapes verbatim (never new, untested
    // arithmetic), with fresh random constants -- including the
    // correct handling of a constant that happens to land on
    // `i64::MIN` (`format!("{c}i64")` on a negative value produces
    // e.g. `-9223372036854775808i64`, confirmed to compile correctly
    // as a single negated-literal expression by actually compiling
    // and running exactly that line with `rustc` directly before
    // relying on it here, not assumed).
    //
    // Every function's address is taken into `FILLER_FNS` below, which
    // alone is what keeps all of them in the final binary: a function
    // whose address has escaped into a live, reachable array of
    // function pointers cannot be proven unreachable and dead-code-
    // eliminated, regardless of whether the array is ever iterated or
    // called at runtime. `native_junk::junk_via_filler` (called
    // exactly once per process, from `anti_dump::harden_once`, not
    // from any hot path) exercises one of them anyway, so this does
    // not rely on the array-reachability argument alone.
    let filler_fn_count: usize = rng.gen_range(8..=24);
    let mut filler_names: Vec<String> = Vec::with_capacity(filler_fn_count);
    out.push_str(
        "\n// Phase 6f: build-time-random count and content. Called at most\n\
         // once per process, from native_junk::junk_via_filler via\n\
         // anti_dump::harden_once -- never from a hot path.\n",
    );
    for i in 0..filler_fn_count {
        let name = format!("filler_{i}");
        let a: i64 = rng.gen();
        let b: i64 = rng.gen();
        let body = match rng.gen_range(0..3u8) {
            0 => format!("seed.wrapping_mul({a}i64).wrapping_add({b}i64)"),
            1 => format!(
                "(seed ^ {a}i64).wrapping_sub(seed.wrapping_shl(({b}i64 & 7) as u32))"
            ),
            _ => format!(
                "seed.wrapping_add({a}i64).wrapping_mul(seed.wrapping_sub({b}i64) | 1)"
            ),
        };
        out.push_str(&format!(
            "#[inline(never)]\npub fn {name}(seed: i64) -> i64 {{\n    \
             let seed = ::std::hint::black_box(seed);\n    \
             ::std::hint::black_box({body})\n}}\n"
        ));
        filler_names.push(name);
    }
    out.push_str(&format!(
        "\npub const FILLER_FNS: [fn(i64) -> i64; {filler_fn_count}] = [{}];\n",
        filler_names.join(", ")
    ));

    // Phase 6e: a build-time-known checksum over every per-build-random
    // *control table* generated above that (a) is not itself required
    // to stay a `const` for some other, pre-existing reason, and (b)
    // was therefore just given a genuine single memory address via
    // `static`, so that reading it back at runtime means reading the
    // actual bytes that actually drive this build's behavior -- not a
    // compiler-duplicated copy that happens to carry the same values
    // today but isn't guaranteed to tomorrow. See
    // `binary_integrity.rs`'s own module doc comment for the full
    // story, including:
    // - why this checks build.rs's own *generated data*, not this
    //   crate's compiled *machine code* (a real, fundamental
    //   chicken-and-egg problem: this script runs, and finishes, before
    //   vm-core is even compiled, so it cannot know the final bytes of
    //   its own output);
    // - why `META_PROGRAM_OPS`/`META_PROGRAM_ARGS`/`META_OP_ADD`/
    //   `META_OP_MUL`/`META_OP_SUB` above are deliberately *not*
    //   included here even though they're exactly as random as
    //   everything that is: `meta::resolve` is a `const fn`,
    //   const-evaluated at compile time to build `META_HANDLERS` as
    //   well as called at runtime, and compile-time const-evaluation
    //   cannot read a `static` -- those specific tables must stay
    //   `const` for a real, pre-existing reason from Phase 5h, unrelated
    //   to this phase, so turning them into checkable `static`s would
    //   break that existing construction. They remain covered
    //   indirectly by `anti_debug`'s existing self-captured-baseline
    //   watch over `vm_core::run`'s own compiled code instead (which
    //   inlines `meta::resolve`'s logic for the `meta` dispatch shape),
    //   not by this mechanism.
    //
    // Every value is fed in as explicit little-endian bytes --
    // deliberately never `Hasher::write_u8`/`write_usize`/`write_i64`'s
    // own *default* trait-method bodies, which convert using the
    // *host's native* endianness -- so this hash would still agree with
    // `binary_integrity.rs`'s own runtime recomputation even if a
    // future build ever cross-compiled (this script always runs on the
    // host, while the compiled crate's own hashing code runs on the
    // target). This project's actual CI matrix never cross-compiles
    // today, but removing the assumption entirely costs nothing and
    // leaves nothing undocumented to rediscover later.
    //
    // This duplicates, by necessity, the exact same byte-feeding
    // sequence `binary_integrity.rs`'s own `hash_control_tables`
    // function uses: this script is a separate program that runs *and
    // finishes* before vm-core is compiled, so the two genuinely cannot
    // share one function the way `meta::resolve` shares itself between
    // compile time and runtime. Nothing here can prevent the two
    // independently-written copies from drifting apart by inspection
    // alone -- `binary_integrity::tests::freshly_generated_tables_are_not_tampered`
    // is what actually proves they still agree, on every real build,
    // using that build's own real random tables, not one hand-picked
    // case.
    // Phase 6f: `identity_order`/`shape_order` just above are exactly
    // as random, and exactly as free of any const-eval dependency, as
    // `native_junk_variants`/`native_junk_fillers` -- so they're folded
    // into this same checksum rather than left out. `filler_names`'s
    // underlying constants are not: `FILLER_FNS` holds function
    // *pointers*, whose actual addresses are resolved by the linker
    // and loader, never known to this script -- there is nothing
    // build-time-knowable to hash for them, the same "not the compiled
    // machine code" boundary this whole checksum already respects.
    let mut control_hasher = DefaultHasher::new();
    control_hasher.write(&(indices.len() as u64).to_le_bytes());
    control_hasher.write(&indices);
    control_hasher.write(&(native_junk_variants.len() as u64).to_le_bytes());
    control_hasher.write(&native_junk_variants);
    control_hasher.write(&(native_junk_fillers.len() as u64).to_le_bytes());
    for f in &native_junk_fillers {
        control_hasher.write(&f.to_le_bytes());
    }
    control_hasher.write(&(identity_order.len() as u64).to_le_bytes());
    control_hasher.write(&identity_order);
    control_hasher.write(&(shape_order.len() as u64).to_le_bytes());
    control_hasher.write(&shape_order);
    let control_tables_checksum = control_hasher.finish();
    out.push_str(&format!(
        "\npub const CONTROL_TABLES_CHECKSUM: u64 = {control_tables_checksum};\n"
    ));

    let out_dir = env::var("OUT_DIR").unwrap();
    let dest = Path::new(&out_dir).join("opcodes.rs");
    fs::write(&dest, out).expect("failed to write generated opcode table");
}
