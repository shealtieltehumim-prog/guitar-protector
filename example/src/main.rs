use vm_macro::{obfuscate_str, virtualize};
// `obfuscate_bytes!` (Phase 8c) is only exercised by this file's own
// test below, unlike `obfuscate_str!`/`virtualize` above, which real,
// non-test code in `main()` also uses -- gated behind `cfg(test)`
// rather than pulled in unconditionally, so an ordinary release build
// (`cargo build --release -p example`, exactly what
// `scripts/pack_and_verify.sh` runs) doesn't carry an unused import.
#[cfg(test)]
use vm_macro::obfuscate_bytes;

// A stand-in for "sensitive business logic" — a license/pricing style
// check. Written as completely ordinary Rust; the attribute is the only
// thing that changes what ends up in the compiled binary.
#[virtualize]
fn is_valid_license(code: i64, checksum: i64) -> bool {
    let computed = (code * 31 + 7) % 97;
    if computed == checksum {
        true
    } else {
        false
    }
}

#[virtualize]
fn tier_discount_percent(spend: i64) -> i64 {
    let mut discount = 0;
    if spend >= 1000 {
        discount = 20;
    } else {
        if spend >= 500 {
            discount = 10;
        } else {
            discount = 0;
        }
    }
    discount
}

#[virtualize]
fn collatz_steps(n: i64) -> i64 {
    let mut steps = 0;
    let mut cur = n;
    while cur != 1 {
        if cur % 2 == 0 {
            cur = cur / 2;
        } else {
            cur = cur * 3 + 1;
        }
        steps = steps + 1;
    }
    steps
}

// f64 support (vm-macro's `ValueKind` tracking) — exercises an f64
// param/local/arithmetic/return in one function and an f64
// param/comparison/bool-return in the other, so between the two every
// new kind-transition in `expand_virtualize`'s `load_args`/
// `convert_result` is actually exercised by a real virtualized call,
// not just by the lower-level vm-core unit tests.
#[virtualize]
fn apply_discount(price: f64, discount_rate: f64) -> f64 {
    let savings = price * discount_rate;
    price - savings
}

#[virtualize]
fn exceeds_threshold(value: f64, threshold: f64) -> bool {
    value > threshold
}

// Unary `!`'s kind-dispatch split (OP_NOT for bool, the new OP_BITNOT
// for i64 — see vm-macro's module doc comment for the bug this caught):
// one function per kind, so both paths are exercised through the real
// macro, not just vm-core's own isolated opcode test.
#[virtualize]
fn bitwise_not_i64(x: i64) -> i64 {
    !x
}

#[virtualize]
fn logical_not(flag: bool) -> bool {
    !flag
}

// `&&`/`||` short-circuit regression (see vm-macro's module doc
// comment, item 2, and ROADMAP.md): before the fix, both operands were
// always compiled and executed unconditionally — the same way `&`/`|`
// still are — so this exact guard pattern (real Rust's idiomatic way
// to protect a division) would panic on `d == 0` instead of
// short-circuiting to `false` the way real Rust's `&&` does.
#[virtualize]
fn safe_ratio_check(n: i64, d: i64) -> bool {
    d != 0 && n / d > 1
}

// Mirror image for `||`: a true left operand must short-circuit away
// from the right operand's division entirely, not just "happen to not
// crash" by luck.
#[virtualize]
fn is_zero_or_big_ratio(n: i64, d: i64) -> bool {
    d == 0 || n / d > 100
}

fn main() {
    let secret = obfuscate_str!("sk_live_vm_guard_demo_key_do_not_ship");
    println!("decoded at runtime: {secret}");

    // (10 * 31 + 7) % 97 == 26, so this is the one matching checksum.
    println!("is_valid_license(10, 26) = {}", is_valid_license(10, 26));
    println!("is_valid_license(10, 44) = {}", is_valid_license(10, 44));

    for spend in [100, 500, 1000, 2500] {
        println!(
            "tier_discount_percent({spend}) = {}%",
            tier_discount_percent(spend)
        );
    }

    println!("collatz_steps(27) = {}", collatz_steps(27));

    println!(
        "apply_discount(100.0, 0.2) = {}",
        apply_discount(100.0, 0.2)
    );
    println!(
        "exceeds_threshold(10.5, 10.0) = {}",
        exceeds_threshold(10.5, 10.0)
    );

    println!(
        "safe_ratio_check(10, 0) = {}  (must not panic — short-circuits away from 10/0)",
        safe_ratio_check(10, 0)
    );
    println!("safe_ratio_check(10, 2) = {}", safe_ratio_check(10, 2));
    println!(
        "is_zero_or_big_ratio(10, 0) = {}  (must not panic — short-circuits away from 10/0)",
        is_zero_or_big_ratio(10, 0)
    );
}

/// Regression guard for the Phase-2 mutation pass: `is_valid_license`'s
/// hand-written bytecode (no junk) was 23 instructions / ~30 bytes before
/// `emit_junk` was wired in; with it active across ~6 junk insertion
/// points in that function it should land meaningfully higher. This
/// doesn't pin an exact byte count (junk density is randomized per
/// build on purpose) — it just catches "junk injection silently stopped
/// firing" without re-deriving the number by hand each time.
#[test]
fn virtualized_functions_carry_real_junk_density() {
    let license_chunk = __vmg_chunk_is_valid_license();
    eprintln!(
        "is_valid_license: {} bytecode bytes, {} consts",
        license_chunk.code.len(),
        license_chunk.consts.len()
    );
    assert!(
        license_chunk.code.len() > 35,
        "bytecode suspiciously small — is emit_junk still wired in?"
    );

    let collatz_chunk = __vmg_chunk_collatz_steps();
    eprintln!(
        "collatz_steps: {} bytecode bytes, {} consts",
        collatz_chunk.code.len(),
        collatz_chunk.consts.len()
    );
    assert!(collatz_chunk.code.len() > 70);
}

/// Actual correctness, not just bytecode size — added after a real bug
/// shipped past every other test in the workspace (Phase 3a's opaque
/// predicates had a jump-polarity bug that made every virtualized
/// function short-circuit-return garbage whenever the macro happened to
/// insert a guard). Every value here is computed by hand against the
/// plain, non-virtualized source in this same file, and every function
/// is exercised across *multiple* inputs on purpose: `emit_opaque` and
/// `emit_junk` both fire probabilistically and independently at many
/// points per function, so a bug that only corrupts one branch (as the
/// real one did — see ROADMAP.md's Phase 3a entry) can still leave
/// *some* inputs looking fine. A single passing call proves nothing;
/// several, covering different branches/loop lengths, are what actually
/// catch this class of bug — which is exactly how it was first noticed:
/// by running the compiled binary repeatedly and comparing every line of
/// output, not just one.
#[test]
fn virtualized_functions_compute_correct_results() {
    // (10*31+7) % 97 == 26, so only the first checksum matches.
    assert!(is_valid_license(10, 26));
    assert!(!is_valid_license(10, 44));
    assert!(is_valid_license(0, 7)); // (0*31+7)%97 == 7
    assert!(!is_valid_license(1000, 1));

    assert_eq!(tier_discount_percent(0), 0);
    assert_eq!(tier_discount_percent(100), 0);
    assert_eq!(tier_discount_percent(499), 0);
    assert_eq!(tier_discount_percent(500), 10);
    assert_eq!(tier_discount_percent(999), 10);
    assert_eq!(tier_discount_percent(1000), 20);
    assert_eq!(tier_discount_percent(2500), 20);

    assert_eq!(collatz_steps(1), 0);
    assert_eq!(collatz_steps(2), 1);
    assert_eq!(collatz_steps(6), 8);
    assert_eq!(collatz_steps(27), 111);
}

/// f64 correctness through the macro, not just vm-core's own unit
/// tests: `apply_discount`/`exceeds_threshold` exercise an f64
/// param/local/arithmetic/return path and an f64 param/comparison/bool-
/// return path respectively. Epsilon comparison throughout, not
/// `assert_eq!` on raw floats — `100.0 * 0.2` is not guaranteed to be
/// bit-exact `20.0` in IEEE-754 (it happens to be, here, but asserting
/// exact equality on a float computed by arithmetic rather than typed
/// literally is the wrong habit to establish even when it would pass).
#[test]
fn f64_virtualized_functions_compute_correct_results() {
    fn approx_eq(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    let d1 = apply_discount(100.0, 0.2);
    assert!(
        approx_eq(d1, 80.0),
        "apply_discount(100.0, 0.2) = {d1}, expected ~80.0"
    );

    let d2 = apply_discount(50.0, 0.1);
    assert!(
        approx_eq(d2, 45.0),
        "apply_discount(50.0, 0.1) = {d2}, expected ~45.0"
    );

    let d3 = apply_discount(0.0, 0.5);
    assert!(
        approx_eq(d3, 0.0),
        "apply_discount(0.0, 0.5) = {d3}, expected 0.0"
    );

    assert!(exceeds_threshold(10.5, 10.0));
    assert!(!exceeds_threshold(5.0, 10.0));
    assert!(!exceeds_threshold(10.0, 10.0)); // strictly-greater, not >=
}

/// Confirms the real macro, not just vm-core's isolated opcode test,
/// picks OP_BITNOT for `!` on an i64-kind operand and keeps OP_NOT for
/// bool — i.e. that `compile_expr`'s `UnOp::Not` kind-dispatch in
/// vm-macro is actually wired correctly end to end.
#[test]
fn unary_not_kind_dispatch_is_correct_through_the_macro() {
    assert_eq!(bitwise_not_i64(5), !5i64);
    assert_eq!(bitwise_not_i64(0), -1);
    assert_eq!(bitwise_not_i64(-1), 0);

    assert!(!logical_not(true));
    assert!(logical_not(false));
}

/// Regression test for the `&&`/`||` short-circuit fix (see vm-macro's
/// module doc comment, item 2, and ROADMAP.md for the full story). The
/// bug this guards against is exact and mechanical, not approximate:
/// before the fix, `#[virtualize]` compiled `&&`/`||` the same way it
/// still compiles bitwise `&`/`|` — both operands always evaluated
/// unconditionally — so `d != 0 && n / d > 1` executed `n / d` even
/// when `d == 0` and panicked on the integer division, where real
/// Rust's short-circuiting `&&` never evaluates `n / d` in that case at
/// all. The assertions below are necessary but, on their own, not
/// sufficient: a still-buggy always-evaluate implementation could
/// still happen to return the right *boolean* on some inputs while
/// still being wrong about *when* the right side runs — the `d == 0`
/// cases are the ones that actually catch the regression, because a
/// reintroduced bug would make this test *panic*, not merely fail an
/// assertion.
#[test]
fn short_circuit_guards_do_not_evaluate_their_right_operand() {
    // `d == 0`: must short-circuit to `false` on the left operand
    // alone and never execute `n / d` — if it did, these calls would
    // panic before their `assert!` even runs.
    assert!(!safe_ratio_check(10, 0));
    assert!(!safe_ratio_check(-5, 0));

    // `d != 0`: left operand is `true`, so the right operand *is*
    // evaluated and decides the result, exactly as real Rust would.
    assert!(safe_ratio_check(10, 2)); // 2 != 0 && 10/2=5 > 1
    assert!(!safe_ratio_check(3, 2)); // 2 != 0 && 3/2=1 > 1 is false
    assert!(!safe_ratio_check(10, -3)); // 10/-3 = -3 (truncating), not > 1

    // `||` mirror image: `d == 0` is `true` on the left, so this must
    // short-circuit to `true` and never execute `n / d` — again, a
    // panic here (not a wrong boolean) is the regression this guards.
    assert!(is_zero_or_big_ratio(999, 0));
    assert!(is_zero_or_big_ratio(-999, 0));

    // `d != 0`: left is `false`, so the right operand is evaluated and
    // decides the result.
    assert!(is_zero_or_big_ratio(1000, 5)); // false || 1000/5=200 > 100
    assert!(!is_zero_or_big_ratio(100, 5)); // false || 100/5=20 > 100 is false
}

/// `obfuscate_str!` round-trip, added for Phase 3d (the string-decode
/// rewrite that routes every byte through `vm_core::run` instead of a
/// plain Rust XOR loop — see ROADMAP.md). Deliberately exercises more
/// than plain ASCII: each byte is decoded by its *own* independent
/// tiny bytecode chunk, so nothing here guarantees multi-byte UTF-8
/// sequences reassemble correctly unless that's actually checked —
/// Hebrew text (relevant to who this is being built for, and a
/// genuine multi-byte-per-character case, not a token one) and an
/// emoji both cover that. Also covers the empty-string edge case
/// (zero byte-decoders emitted at all) and a string long enough that
/// `emit_junk`'s ~45%-per-site injection almost certainly fires
/// several times across it, not just maybe once.
/// Phase 7a: not a pass/fail test -- a manual timing report comparing
/// this build's real dispatch throughput against whatever build ran
/// before it, so the atomic-conversion cost (OPCODE_BYTES and friends
/// -- see binary_integrity.rs's `hash_control_tables` doc comment and
/// ROADMAP.md's Phase 7a entry) is measured, not assumed "obviously
/// cheap". This project's own precedent (Phase 6c, 6f) is that
/// "obviously cheap" has been wrong before. `collatz_steps(27)` is 111
/// real dispatch steps through `vm_core::run`, each one hitting
/// `native_junk::junk()`/`opaque()` (the genuinely hot-path tables, per
/// the Phase 7a correction in `binary_integrity.rs`) multiple times --
/// a real, representative workload, not an isolated microbenchmark of
/// `native_junk::junk()` alone, which could misrepresent real-world
/// cost due to inlining/pipelining differences between standing alone
/// and running inside `run()`'s actual dispatch loop.
///
/// Run manually, release mode, same machine, same load, immediately
/// before and after the change under test:
///   cargo test -p example --release -- --ignored --nocapture bench_dispatch_throughput
/// `#[ignore]`d because a wall-clock number is not a stable pass/fail
/// criterion on shared/virtualized hardware, and this project doesn't
/// otherwise gate merges on performance -- this is a human-read number
/// for a specific, deliberate before/after comparison, not a
/// regression test that runs in CI.
#[test]
#[ignore]
fn bench_dispatch_throughput_report_only() {
    const ITERS: u64 = 200_000;
    const STEPS_PER_CALL: f64 = 111.0; // collatz_steps(27) -- see tests above.

    // Warm up (page faults, branch predictor, frequency scaling) before
    // timing anything.
    for _ in 0..2_000 {
        std::hint::black_box(collatz_steps(std::hint::black_box(27)));
    }

    let start = std::time::Instant::now();
    let mut checksum: i64 = 0;
    for _ in 0..ITERS {
        checksum =
            checksum.wrapping_add(std::hint::black_box(collatz_steps(std::hint::black_box(27))));
    }
    let elapsed = start.elapsed();

    eprintln!(
        "bench_dispatch_throughput_report_only: {ITERS} calls to collatz_steps(27) (111 real \
         vm_core::run dispatch steps each) in {elapsed:?} -- {:.1} ns/call, {:.2} ns/dispatch-step \
         (checksum {checksum}, meaningless on its own, present only so the optimizer can't prove \
         the loop's result is unused and delete it)",
        elapsed.as_nanos() as f64 / ITERS as f64,
        elapsed.as_nanos() as f64 / (ITERS as f64 * STEPS_PER_CALL)
    );
}

#[test]
fn obfuscate_str_round_trips_exactly() {
    assert_eq!(obfuscate_str!(""), "");
    assert_eq!(obfuscate_str!("a"), "a");
    assert_eq!(
        obfuscate_str!("sk_live_do_not_ship_in_cleartext_1234567890"),
        "sk_live_do_not_ship_in_cleartext_1234567890"
    );
    assert_eq!(obfuscate_str!("שלום עולם"), "שלום עולם");
    assert_eq!(obfuscate_str!("emoji check: 🔒🛡️"), "emoji check: 🔒🛡️");
}

/// `obfuscate_bytes!` round-trip, added for Phase 8c (the
/// `launcher`/`KEY_MATERIAL` real fix — see ROADMAP.md). The sibling
/// test above already covers the per-byte VM-scatter decode mechanism
/// itself (shared by both macros); this one is specifically about the
/// part that differs: a raw `[u8; N]` result, not a `String`, so there
/// is no UTF-8 validity constraint on the input at all. Deliberately
/// covers the full `0..=255` byte range (including `0x00` and `0xff`,
/// both of which would be invalid as a standalone UTF-8 continuation
/// byte -- exactly the kind of input `obfuscate_str!`'s own test above
/// structurally cannot exercise) and the empty/singleton edge cases
/// (zero and one byte decoders emitted, respectively). The 32-byte
/// case mirrors the actual shape `launcher`'s real use needs (hiding a
/// decoded key half).
#[test]
fn obfuscate_bytes_round_trips_exactly() {
    assert_eq!(obfuscate_bytes!([]), [] as [u8; 0]);
    assert_eq!(obfuscate_bytes!([42]), [42u8]);
    assert_eq!(obfuscate_bytes!([0, 255, 1, 254, 128, 127]), [0u8, 255, 1, 254, 128, 127]);
    assert_eq!(
        obfuscate_bytes!([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 240, 241, 242, 243, 244, 245,
            246, 247, 248, 249, 250, 251, 252, 253, 254, 255
        ]),
        [
            0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 240, 241, 242, 243, 244, 245,
            246, 247, 248, 249, 250, 251, 252, 253, 254, 255
        ]
    );
}
