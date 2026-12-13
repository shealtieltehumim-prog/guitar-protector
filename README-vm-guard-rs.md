# vm-guard-rs

A from-scratch, bytecode-VM-based code protection engine for Rust —
built in the open, with the actual design tradeoffs written down instead
of hidden behind marketing copy.

**What this is**: a real, working, tested virtual machine plus a
`#[virtualize]` attribute macro that compiles the body of a Rust function
into VM bytecode at compile time, so the function's actual logic never
exists as native machine code in your shipped binary — only as data,
interpreted through one generic dispatch loop.

**What this is not, and will not pretend to be**: a replacement for
VMProtect, Themida, or any other protector with 10–15+ years of
dedicated commercial engineering behind it. See
[`ROADMAP.md`](./ROADMAP.md) for an honest comparison and what it would
actually take to close that gap (short version: a lot more than one
project).

## Status: Phase 4 (Windows/macOS support) and Phase 5 (hardening against a skilled, motivated analyst, 5a–5i) both ✅ DONE; **Phase 6 (hardening the native code *around* the VM — anti-debug, whole-binary encryption, native control-flow obfuscation, widening Phase 5h's meta-dispatch chain, build-time-checksummed control tables, more per-build randomization, and a third red-team pass, 6a–6g) is now ✅ DONE — engineering-complete for all of 6a–6g. 6a is fully CI-confirmed; 6b–6g are each engineering-complete and locally verified to the same standard (including, for 6c, real disassembly-based proof and a real measured performance cost; for 6e/6f, real mprotect-based in-memory-patch tests; for 6f, a second real test-concurrency race found and fixed; for 6g, a real 100%-reliable launcher temp-file race found and genuinely fixed via `memfd_create`, a complete static-analysis-only key-extraction break measured as an inherent limitation rather than a missed fix, and an unplanned, real constant-folding blind spot found in 6e/6f's own tamper-detection mechanism, root-caused and honestly documented rather than claimed fixed) — CI confirmation for 6b–6g is currently blocked by a GitHub billing issue on the repo, not by this code.** See ROADMAP.md's Phase 6 entries, especially 6g, for the full account. Phase 6 does not promise a fixed crack-resistance window — no amount of engineering hours buys that guarantee, for this project or for commercial protectors — it's a real, measured further increase on top of Phase 5i's own measured numbers, with a real, measured (not assumed) answer for the launcher layer 6b/6g added specifically. **Phase 7, prompted by a real external threat the owner was told about rather than this project's own red-teaming, is now in progress: 7a (making the 6g constant-folding finding actually fixed, not just documented — done, verified in `--release` via real LLVM-IR inspection and the same tests that pinned the original gap, with a real measured ~11% dispatch-throughput cost reported rather than assumed negligible) is ✅ DONE; 7b is now fully resolved: 7b.1 (corroboration-only hypervisor-detection wiring, deliberately never standing alone so it can't corrupt the owner's own real Railway/CI deployments) and 7b.2 (timing-based single-step/breakpoint detection, with a real measured ~140,000x–748,000x slowdown factor from an actual `PTRACE_SINGLESTEP` harness backing its threshold) are both ✅ DONE; 7b.3 (hardware-breakpoint/DR-register self-detection) was a feasibility investigation, explicitly scoped as one that might conclude "not worth building" — it does, for Linux, backed by real experiments (a direct-DR-read probe confirming it's architecturally impossible, and a real `perf_event_open` probe measuring why the one structurally-uncovered path is both too weak a signal and unreliable to depend on defensively), while naming a real, known Windows technique as deferred future work rather than either building it blind or ruling it out — see below. 7c is now ✅ DONE too: a phone-home license-server split — the embedded key's two halves (one fresh per build, embedded same as always; one fixed, long-term, served only over the network at the moment `launcher` actually runs) combined via HKDF into the real key, with real refusal-to-run proven against four actual running-process scenarios rather than only reasoned about (a reachable server with the matching secret producing byte-for-byte identical output to the unwrapped program; an unreachable one refusing in a measured ~3ms; a genuinely hung one bounded to the real measured ~10.25s timeout rather than hanging forever; a reachable-but-malformed one refusing instantly), a new real end-to-end integration test (`launcher/tests/phone_home.rs`), and a `license-server` crate plus Dockerfile/deployment guide for the one piece — actually standing up a public server — this AI session has no deployment credentials to do itself, stated plainly rather than silently assumed away. See ROADMAP.md's Phase 7c entry for the full design and every real measured number — but see Phase 8 immediately below for a correction to its own "what this closes" account: it does **not**, as it first claimed, close Phase 6g's fully-offline static-key-recovery gap, and it does not, and structurally cannot, survive a single successful network capture of the one shared server secret either — the second is the direct, named consequence of not building real per-customer licensing infrastructure, not an oversight; the first was simply wrong, corrected below.** **Phase 8, prompted by the owner's own open-ended "keep looking for more weaknesses" instruction after Phase 7 was reported complete, found — and, after an initial wrong intermediate conclusion that is left visible and corrected in place rather than hidden, confirmed for real — that a Phase 7c build's entire phone-home payload, including `KEY_MATERIAL`, was recoverable by pure static analysis alone (no debugger, no execution), because the compiler placed `KEY_MATERIAL` as one plain addressable array unlike the original stack-synthesized key (8a). Fixing that placement turned out to need two measured-negative attempts (by-value instead of by-reference; an explicit per-byte loop — both compiled fine and both changed nothing, confirmed by re-disassembling) before a real fix landed: splitting it into two XOR shares recombined only at runtime behind `std::hint::black_box` (8b), which genuinely defeats 8a's own exhaustive single-array scan (measured: 457,379 offsets, zero matches) but, stated with the same honesty as the rest of this document, nothing more — two further attempts at a blind pairwise version of that scan also failed (measured, and written up, not hidden), and actual disassembly still reads both shares off directly in well under a second with zero brute force. **8c, picked up as that next task rather than left scoped indefinitely: a new `obfuscate_bytes!` macro (a sibling to `obfuscate_str!` in vm-macro) hides `local_half` the same per-byte VM-scattered way every string secret in this project already gets hidden, and `LICENSE_SERVER_URL` is hidden via `obfuscate_str!` directly — Phase 8b's XOR split is superseded entirely by this, not kept layered underneath it, since both a plain `const` and an XOR-split pair of them share the same root cause (a contiguous, statically-readable byte sequence somewhere in the binary). Re-verified against a freshly rebuilt real phone-home fixture with this project's own existing attacker tooling, unmodified: `extract_key_shares_via_disasm.py`, which previously read both XOR shares' addresses straight off two adjacent vector loads in well under a second, now finds zero non-text 32-byte-shaped candidates; 8a/8b's own exhaustive single-array brute force (`locate_payload_sections.py --try-key-material`) was re-run to completion and also finds no match.** See ROADMAP.md's Phase 8 entry for the full, corrected account, including 8c's own verification steps in full.** **Phase 9, continuing the same open-ended instruction, turns to `license-server` itself rather than the embedded-secret cat-and-mouse above: a per-source-IP and a whole-process rate limit on its one sensitive route (`/v1/key-half`; deliberately not `/healthz`, which a platform's own liveness probe can hit every few seconds), plus forensic logging — the real peer address, the outcome, and an explicitly-labelled-unverified `X-Forwarded-For` value, to stderr always and optionally a local file. Stated with the same honesty as everything above: this cannot stop the one request a determined attacker who already has the URL needs, and doesn't claim to — that trade-off was named, and stays unchanged, since Phase 7c. What it does buy: bounded protection against automated mass harvesting and against this tiny server's own availability being flooded, and, most importantly, a trail so the owner can actually notice abuse and decide to rotate the secret instead of finding out only after the fact. A real self-inflicted log-injection hole (an unescaped, attacker-controlled header value going straight into a JSON log line) was caught and closed before it ever shipped, with a dedicated test. 7 new tests (12 total in the crate), including a real-socket end-to-end check that a tight per-IP limit actually produces a `429` with `Retry-After`, and rate-limiter window tests driven by synthetic `Instant` values rather than real sleeping; `cargo clippy --workspace --all-targets -- -D warnings` stays clean. See ROADMAP.md's Phase 9 entry for the full account.** **Phase 10 adds two more things: a clean `cargo audit` (82 dependencies, 0 vulnerabilities, 0 warnings, confirmed via JSON output), and a real, direct one-byte binary patch — not `LD_PRELOAD` interception, not static-only extraction, the classic "crack the file" technique — that makes `vm_core::run` return its correct, uncorrupted result on every call even while a genuine debugger is attached from before the program starts. The patch flips a single conditional-jump opcode in the one combined branch that gates `is_being_traced()`/`chunk_was_tampered()`/`control_tables_were_tampered()` into `corrupt_under_observation`, found by disassembly and verified both ways with a real `gdb`-attached run of `example` (wrong output unpatched, correct output patched, unaffected without a debugger at all). Checked for real, not assumed: Phase 6a's own `code_watch_tripped` self-integrity watch — which explicitly names `vm_core::run` as one of the four functions it watches — structurally cannot see this patch, for two independent, now-measured reasons (the patched byte sits 1,265 bytes into the function against a 128-byte watch window; and a snapshot-at-first-use design has no "before" to compare against a file patched before the process ever started). **10d, resolving both halves named above: `code_watch`'s window was widened from a shared 128 bytes to one measured, margined tier per watched function (`vm_core::run` 3072, `is_being_traced` 3584, `probe_via_self_ptrace` 768, `chunk_was_tampered` 128 — tiered rather than one shared 4096 after measuring that a uniform window cost +79%/call against +46% for the tiered version, for identical coverage), verified by a new permanent test that a live, post-baseline patch deep inside a function is now caught. Stated as plainly as the rest of this document: re-running 10b's own patch script and a real `gdb` attach against this exact widened build confirms 10b's own specific pre-execution file patch is still not caught — width and timing are independent causes, and this only fixes one — so this does not claim to close 10b's own demonstrated attack, only a narrower, real, live-patch scenario. The other half — a build-time golden checksum over `run`'s own code — was researched properly (Wurster/van Oorschot 2005's generic split-view attack against all self-checksumming; Phase 6e's own prior finding that this needs a two-pass build or cross-platform post-link patching this project's blocked CI can't verify; a real patent, US7287166B1, confirming the technique itself is legitimate and standard) and concludes "not closeable from here" for two distinct, now-sourced reasons rather than one vague one — see ROADMAP.md's Phase 10d entry for the full account, including a correction, in place, to this project's own first attempt at this same argument.** A smaller, separate finding noticed along the way (10c): `Cargo.lock` had been `.gitignore`d since this repo's first commit — right for a library, wrong for the two real binaries this workspace ships — so it's now committed (verified first via `cargo check --workspace --locked`, which passed cleanly). See ROADMAP.md's Phase 10 entry and `redteam/phase10-binary-patch/README.md` for the full account and reusable tooling.** **Phase 11, continuing the same open-ended instruction, turns to 8c's own fix and finds it does not do what its "now actually closed" framing suggested: `obfuscate_str!`/`obfuscate_bytes!` hides *how* a secret's two decode bytes get XORed together (inside the VM), never the two literal bytes themselves, which are Rust source-level constants the compiler must still materialize somewhere plainly readable for the VM to consume — proven with a real, working disassembly-only extractor (`redteam/phase11-vm-lift/`), built through two genuine compiler-optimization wrinkles (CSE-driven value reuse across call sites; vectorized 16-byte slot copies invisible to a scalar-only trace) rather than assumed to work, and pointed at a freshly built real phone-home fixture: it recovers both `local_half()` (the real `KEY_MATERIAL`, 32 raw bytes) and `license_server_url()` from `launcher`'s own compiled code with zero execution of the binary, then — combined with one ordinary, legitimate `GET /v1/key-half` — actually HKDF-derives the real key and ChaCha20Poly1305-decrypts the real embedded payload, confirmed byte-for-byte and SHA-256-identical to the original. What stays genuinely sound: Phase 7c's actual key-*split* (the server half is never embedded, never recoverable from the binary alone) and Phase 9's rate-limiting/logging on the one network request this still requires. What doesn't hold up is narrower and specific to 8c's own additional layer: hiding the local half's placement defeats the two prior specific attacks (8a/8b) but not static analysis in general, because a value fully fixed at compile time by information already in the shipped binary is, by the same unconditional limit Phase 10d names via Wurster/van Oorschot, always recoverable from that binary by a patient enough reader — not an engineering gap further obfuscation can close. See ROADMAP.md's Phase 11 entry for the full account, every measured number, and the one architecture-level option this surfaces for the owner to decide on (the embedded local half now buys no offline-availability benefit a server-only key wouldn't equally provide, since a phone-home build already refuses to run without the network either way).** **Phase 12 resolves that exact open item: the owner, told what Phase 11 found and what it left as a decision rather than a default, said "whatever seems right to you, update me" — taken as the delegation it plainly was, acting only on Phase 11's own already-written recommendation and nothing beyond it. The embedded local half is eliminated entirely, not shrunk or re-hidden: `VMG_SERVER_KEY_HALF_HEX`/`/v1/key-half`/`half_hex` are renamed, as a clean break rather than a versioned addition (`DEPLOYMENT.md`'s own disclaimer already states nothing under the old names was ever actually deployed), to `VMG_FULL_KEY_HEX`/`/v1/payload-key`/`key_hex`, and `launcher` now fetches the real key whole instead of deriving it from a local fragment via HKDF. The split between a phone-home build and a self-contained one is now enforced by the compiler itself, via a genuine `#[cfg(phone_home)]` flag `build.rs` emits conditionally, not by a runtime branch both builds used to compile in regardless — verified directly against freshly built real binaries: a phone-home build contains the raw key nowhere searchable, a non-phone-home build contains no `/v1/payload-key` route string at all. One honest cost this creates: six unit tests on the now phone-home-only helper functions no longer compile under a plain `cargo test --workspace`, covered instead, as they always have been, by `launcher/tests/phone_home.rs`'s real end-to-end nested build. Phase 7c's real architectural contribution (the split itself, and Phase 9's rate-limiting/logging on the one remaining network request) is completely unaffected; `cargo build`/`test`/`clippy` are all clean, and Phase 8/11's own red-team tooling, left untouched as history, now correctly finds nothing against this fixture — by elimination, not by a new disguise. See ROADMAP.md's Phase 12 entry for the full account.** **Phase 13 opens a new axis entirely, at the owner's own request: instruction-level metamorphism — varying what a handler's own compiled machine code looks like, not just which dispatch shape or opcode-byte mapping routes to it, which every phase through 12 left completely untouched (one fixed compiled form per handler, on every build, since Phase 1). A design trap was considered and rejected first — a lookup-table-based second form would have reintroduced, at the instruction level, exactly the "value indexes an n-sized table" signature Phase 5h/6d's meta-chain exists to remove at the dispatch level. What shipped instead, scoped honestly to one opcode rather than a wide, thin pass across all of them: `OP_ADD`'s handler now has two real forms picked per build (`a.wrapping_add(b)`, or a 64-step bitwise ripple-carry adder with no ADD instruction anywhere in its compiled body), shared by every `vmg_dispatch` shape through one `add_impl` function rather than duplicated per shape, verified against `wrapping_add` on real edge cases and 10,000 seeded-random pairs plus a real end-to-end `run()` test, and checked clean across all 8 real combinations of the two now-independent build axes — with CI's own matrix doubled (12 jobs to 24) to verify that for real on every push rather than hope random luck covers it. `OP_SUB` followed the same methodology independently (a ripple-*borrow* subtractor, deliberately not `add_impl` run on a negated operand — that would have been a disguised reuse, not a genuinely different computation, and would have coupled `SUB`'s variant to `ADD`'s for no benefit), verified the same way across all 16 real combinations of the now-three independent axes — and, a real correction named rather than hidden, shipped with a cheaper, separate CI job instead of repeating 13a's full-grid-cross (which would have meant 48 jobs for two handlers), since neither handler's correctness actually depends on OS or dispatch shape. `OP_MUL` followed next, a third genuinely independent form (a shift-and-add multiplier — repeated conditional addition with a changing shift amount, a different computational shape from both the ripple-carry adder and the ripple-borrow subtractor, and not built on top of either of them), with `(i64::MIN, -1)` and `(i64::MAX, 2)` named explicitly as the overflow edge cases worth asserting directly rather than only trusting the random-pair pass to find, verified across all 32 real combinations of the now-four independent build axes, and given its own dedicated `handler-mul-variants` CI job following 13b's pattern rather than 13a's. `OP_DIV` came next, the first handler with a genuinely new hard case rather than just a bigger version of the same one: division by zero must panic — with the real message confirmed empirically rather than assumed ("attempt to divide by zero") — not silently produce a wrapped value, so the bitwise form (a restoring binary long division on unsigned magnitudes, sign-recombined at the end) checks for a zero divisor explicitly up front rather than hoping the loop happens to panic on its own; `i64::MIN / -1`'s overflow case was traced through and confirmed to fall out correctly from the same two's-complement bit-reinterpretation `ADD`/`MUL`'s own overflow cases already rely on. A planned exhaustive local sweep across all 64 real combinations of the now-five independent build axes was started and didn't finish in reasonable time (each distinct combination forces a fresh recompile) — a named, honest scope correction to a 12-combination local check instead (DIV's own two variants crossed with all 4 dispatch shapes, plus a handful of multi-handler spot-checks including the fully-stressed all-bitwise case), all green, with CI's own `handler-div-variants` job continuing to accumulate broader dispatch × variant coverage over time across repeated runs. This also confirmed the shipped example's own `safe_ratio_check`/`is_zero_or_big_ratio` division-by-zero short-circuits still run correctly (and never actually trip the new panic check) under the bitwise variant. `OP_REM` came last so far, reusing the same restoring-division *shape* `OP_DIV` already uses (quotient and remainder are two outputs of one division process, not a coincidence) but as its own self-contained second copy of that loop, not a call into `div_impl` — calling `div_impl` to extract its remainder would have collapsed `REM`'s own independence the same way 13b already rejected building `SUB` from `ADD`. Its own confirmed-separately panic message ("attempt to calculate the remainder with a divisor of zero", genuinely different text from `DIV`'s own) and its own sign-rule edge case (`i64::MIN % -1 == 0`, the remainder's own version of the classic overflow input) were both verified directly, and local verification followed the corrected 12-combination pattern from the start rather than growing the full-cross escalation further, with its own `handler-rem-variants` CI job. `OP_NEG` came next — this phase's first single-operand opcode (`ADD` through `REM` all combined two values), which surfaced a real pre-existing debug/release inconsistency in passing: the original handler body was a bare `-v`, not `wrapping_neg` the way every sibling opcode already went through its own wrapping call, so a runtime (non-const) `i64::MIN` panicked in debug builds while silently wrapping in release — confirmed empirically before relying on it, and fixed as part of this phase rather than carried forward. Its bitwise form is `sub_impl`'s own ripple-borrow subtractor specialized to a fixed zero "a" operand (`-v` really is `0 - v` in two's-complement arithmetic, an even tighter identity than `DIV`/`REM`'s own kinship), not a call into `sub_impl`, with its own `handler-neg-variants` CI job. `OP_AND`/`OP_OR`/`OP_XOR` followed as one combined phase rather than three separate ones (a deliberate, named exception to the one-opcode-per-phase cadence every prior handler followed, since all three share one design insight rather than three distinct questions): each bit of these three opcodes' output depends only on the same-position input bits, with no carry, borrow, or any other cross-bit interaction to vary, so the real second form here is De Morgan's laws — `a & b == !(!a | !b)`, `a | b == !(!a & !b)`, and the equivalent `a ^ b == (a | b) & !(a & b)` — recoding each operator via a *different* native bitwise operator plus NOT, the first technique in this phase with a name in the actual "mixed boolean arithmetic" obfuscation literature rather than reconstructed from scratch. Each uses the other operators directly rather than calling this project's own `and_impl`/`or_impl`/`xor_impl`, so all three stay independently selectable with no coupling between them. Verified with a 15-combination local check adapted for three simultaneous new axes (whole-group isolation against all 4 dispatch shapes, individual cross-wiring checks, multi-handler spot-checks), and three separate dedicated CI jobs rather than one job crossing all three (which would have repeated 13a's own already-corrected full-grid mistake one dimension later). `OP_SHL`/`OP_SHR` followed next, bundled into one phase for a genuinely different reason than `AND`/`OR`/`XOR`'s: a shift moves bits *between* positions rather than acting on each bit independently, breaking the per-bit-independence 13g's three handlers relied on, so a bit-by-bit reconstruction loop is, for the first time since `DIV`/`REM`, a real structural difference rather than busywork. Rust's own shift-amount handling was confirmed empirically rather than assumed before writing either "bitwise" body into stone: `wrapping_shl`/`wrapping_shr` mask the shift amount to `(b as u32) & 63` instead of saturating or panicking, and `wrapping_shr` on `i64` is the arithmetic (sign-extending) right shift, not a logical one — both facts the bitwise bodies reproduce explicitly up front, with `shl_impl` zero-filling vacated low bits and `shr_impl` copying the original sign bit into vacated high bits (its own independent cfg, not `SHL`'s mirror, since sign extension is a branch `SHL` never needs). Using `<<`/`>>` as single-bit extraction primitives inside each loop is the same "basic native ops are fine as internal primitives" precedent `mul_impl`'s own bitwise form already set in 13c, not a disguised reuse of the native shift this phase is varying. Verified with a 14-combination local check adapted for two simultaneous new axes, and two separate dedicated CI jobs (`handler-shl-variants`, `handler-shr-variants`). `OP_CMP_EQ`/`OP_CMP_NE` followed next — the first opcodes in this phase whose result is a `bool`, not an `i64`, bundled together because `NE` really is just `!EQ` mathematically, an even tighter identity than `DIV`/`REM`'s shared process or `NEG`'s specialization of `SUB`. Equality is, at bottom, "no bit position differs," so the bitwise form folds all 64 XORed bits into a single accumulator through a loop rather than reaching for a single native `== 0` test on the XOR result, which would just be the native compare again one level removed; `NE`'s own cfg is `EQ`'s loop as a self-contained second copy, not a call into `eq_impl` with the result negated, for the same cross-handler-coupling reason 13b already rejected `SUB`-from-`ADD`. Its random-pair tests deliberately bias half their iterations toward feeding the same value twice, since a plain uniform random pair almost never lands on genuine equality by chance and would otherwise leave half of each function's own logic unchecked. Verified with the same 14-combination two-axis pattern 13h introduced, and two more dedicated CI jobs (`handler-eq-variants`, `handler-ne-variants`). `OP_CMP_LT`/`LE`/`GT`/`GE` followed next — a genuinely different design question from `EQ`/`NE`'s, since ordering, unlike equality, isn't sign-independent: two's complement's sign bit means a value's raw bit pattern doesn't sort the same way its signed meaning does (`-1i64`'s raw bits are the largest possible `u64`, even though `-1 < 0`). Confirmed empirically before relying on it: XORing both operands' sign bit before comparing them as plain `u64`s recovers the correct signed ordering, verified against every signed/unsigned-boundary edge case and 200,000 random pairs — the standard "sign-bias" trick some comparator hardware and radix sorts already use, not invented from scratch. Each of the four gets its own fully self-contained 64-iteration MSB-first bit-serial magnitude comparator; none calls another's function (not even with swapped arguments, which would couple `GT`'s variant to `LT`'s own choice, the same coupling 13b already rejected for `SUB`-from-`ADD`). Verified with a 16-combination local check adapted for four simultaneous new axes, and four more dedicated CI jobs rather than one job crossing all four (which would have been `2^4 = 16` cells for a single phase). `OP_FNEG`/`OP_FSUB` followed next — the first opcodes in this phase touching `f64` rather than `i64`/`bool`, where exact two's-complement bit-level algorithms don't apply the way they did for every integer handler, since IEEE 754 arithmetic requires real rounding. `FNEG`'s safe second form is the sign-bit-flip IEEE 754 already defines negation as; `FSUB`'s is that same flip followed by native `+`, confirmed bit-for-bit identical to native `a - b` for every non-NaN pair, with one real finding caught while verifying it: when `b` is NaN, both forms always stay NaN but can land on different NaN sign bits in unoptimized builds, which IEEE 754 explicitly assigns no meaning to anyway, so the test was corrected to check NaN-ness rather than exact bits. Two other candidates were tried and empirically rejected rather than shipped half-working: `FADD` as `-((-a)+(-b))` (941/2,000,000 mismatches, and not even a real second computation), and `FDIV` via `a*(1/b)` (20% mismatch from stacked rounding error). `FMUL`/`FDIV`/`FREM` are left honestly deferred — a real second form for them needs an actual correctly-rounded software float implementation, not a one-line recombination of existing operators. Verified with the same 14-combination two-axis pattern 13h introduced, and two more dedicated CI jobs (`handler-fneg-variants`, `handler-fsub-variants`). `OP_FCMP_EQ`/`NE`/`LT`/`LE`/`GT`/`GE` followed next, six opcodes in one phase since all six share one design question: once a correct float-ordering transform exists (the standard float-aware radix-sort bit trick — set the sign bit on a positive float's raw bits, flip every bit on a negative one — recovering IEEE 754's real total order over finite non-NaN values from their raw sign-magnitude bit pattern), every one of the six is the same 64-iteration MSB-first bit-serial comparator 13j's integer `LT`/`LE`/`GT`/`GE` already use, applied to the transformed keys, differing only in which branch value each returns — deliberately not the simpler, separately-confirmed-correct shortcut of a single native `u64 <` on those keys, to hold this phase's "bitwise" bodies to the same "no native multi-bit compare hiding inside it" bar 13j's own comparators were held to. A real bug was found and fixed before shipping, not assumed away: the naive transform disagrees with native `==` on `0.0` vs. `-0.0` (equal under IEEE 754, different raw bit patterns), fixed by normalizing signed zero to one canonical bit pattern before the sign-dependent transform runs. NaN is handled by checking `is_nan()` on both operands up front and returning the IEEE-754-mandated fixed "unordered" answer immediately, never feeding NaN's bit pattern through the transform at all. Re-verified clean (zero mismatches across 22 special values all-paired and 1,000,000 random raw bit-pattern pairs) under *both* optimized and unoptimized compilation — a check that mattered, since 13k's `FSUB` had just shown a real unoptimized-build-only divergence elsewhere in this phase, so nothing float-related could be assumed safe across optimization levels without checking again. Verified with a 17-combination local check adapted for six simultaneous new axes, and six more dedicated CI jobs (`handler-feq-variants` through `handler-fge-variants`) rather than one job crossing all six (`2^6 = 64` cells). `OP_BITNOT`/`OP_NOT` followed next, the last two non-float opcodes in this phase, done hardest-first per the owner's own standing instruction: `BITNOT`'s 64-bit domain (a bit-serial loop flipping and reassembling each bit, rejecting the too-close-to-the-original `x ^ -1i64` single-expression candidate the same way `FADD`'s disguised double-negation was rejected in 13k) before `NOT`'s two-value `bool` domain (recoded via XOR against `1` through a `u8` cast, the same "different native operator" move 13g used for `AND`/`OR`/`XOR`, just with only one other operator available). Neither opcode has a second native operator to recombine the way `AND`/`OR`/`XOR` did, so each needed its own narrower answer rather than a shared trick. Verified with a 14-combination local check, and two more dedicated CI jobs (`handler-bitnot-variants`, `handler-not-variants`). With every other real opcode now covered, the owner gave the go-ahead to actually do the real soft-float engineering work for the four deferred float-arithmetic ones, starting hardest-first: `OP_FREM` shipped first, since (unlike `FADD`/`FMUL`/`FDIV`, which all need genuine IEEE 754 rounding) the floating-point remainder of two exactly-representable finite values is itself always exactly representable, so no rounding is needed at all — only an exact, open-ended (up to ~2000-iteration) multi-step reduction, the same "compare, conditionally subtract, then shift" shape this project's own integer `div_impl`/`rem_impl` already use, now tracking a significand and a binary exponent instead of a plain integer. Verified against native `%` bit-for-bit across ~3,000,000 checks (special-value all-pairs, targeted near-threshold/exact-multiple/subnormal cases, random raw bit patterns, and a second random pass using realistic everyday magnitudes), confirmed under both optimized and unoptimized compilation — the same two-level check 13k's `FSUB` finding showed this phase can't skip for float work. Honestly scoped: this covers 28 of 31 real/computational opcodes. `FMUL`/`FDIV`/`FADD` remain as real work in progress, each needing actual IEEE-754 rounding rather than an exact reduction. `FDIV` shipped next (Phase 13o): a restoring-division-style soft-float divide, the first opcode in this phase needing genuine round-to-nearest-even via guard/sticky bits, correctly handling the subnormal-result rounding boundary too (a real subnormal-shift-direction design mistake was caught by hand before any code was written against it, not found by a mismatch count after the fact). Verified against native `/` bit-for-bit across ~9,000,000 checks (special-value all-pairs, targeted boundary cases, random raw bit patterns, realistic-magnitude random pairs, and a dedicated subnormal-forcing random pass), confirmed under both optimized and unoptimized compilation. This covers 29 of 31 real/computational opcodes; `FMUL`/`FADD` remain. `FMUL` shipped next (Phase 13p): a wide (106-bit) significand multiply built from ordinary 64-bit double-word arithmetic (no native `u128`, no native wide-multiply instruction), with the same round-to-nearest-even and subnormal-boundary handling `FDIV` already worked out, generalized to span two 64-bit words. Verified against native `*` bit-for-bit across ~10,900,000 checks (special-value all-pairs, targeted boundary cases, random raw bit patterns, realistic-magnitude pairs, and a dedicated pass forcing both operands toward the same underflow/overflow extreme together), confirmed under both optimized and unoptimized compilation. This covers 30 of 31 real/computational opcodes; `FADD` alone remained, closing out Phase 13. `FADD` shipped last (Phase 13q): exponent-alignment mantissa add/subtract plus one rounding step, the most standard shape of the three rounding-requiring float-arithmetic opcodes, but the first to face catastrophic cancellation (opposite-signed operands subtracting close magnitudes) — handled via a guard/round/sticky borrow-adjustment proven safe from underflow by the fact that significands are always normalized into `[2^52, 2^53)`, which guarantees an exact tie between two aligned operands can only occur when the exponent gap is zero (meaning nothing was ever shifted away to trigger the borrow in the first place). Verified against native `+` bit-for-bit across ~12,623,000 checks (special-value all-pairs, a hand-constructed near-cancellation sweep across exponent gaps 0–60, random raw bit patterns, realistic-magnitude pairs, a dedicated catastrophic-cancellation stress sweep, and extreme underflow/overflow forcing), confirmed under both optimized and unoptimized compilation. **This completes Phase 13 — instruction-level metamorphism — at 31 of 31 real/computational opcodes, each with an independently per-build-selected `"direct"`/`"bitwise"` form. See ROADMAP.md's Phase 13 entries for the full account.** **Phase 14 (toward multiple genuinely distinct VM architectures — not just per-handler variants, but the execution model itself) is ✅ DONE: a real register-based alternative to the stack machine — its own lowering pass, and its own independent interpreter across all four dispatch shapes, with a test suite including random-program property tests — is wired into every real build (`#[virtualize]`/`obfuscate_str!`/`obfuscate_bytes!` each pick stack or register encoding per chunk, via `vm-macro` itself rather than a `vm-core/build.rs` cfg, for a real cross-crate-boundary reason recorded in ROADMAP.md's 14d entry), verified end-to-end through `example`'s and `launcher`'s own real test suites under both encodings, and covered by its own CI job (14a–14d all done). See ROADMAP.md's Phase 14 entry, including the honest scoping of what this can and cannot close against a product like Themida.** See ROADMAP.md for the full phase-by-phase plan, the honest hour estimates, and what each phase does and does not change about how long the design holds up against a real specialist working through this project's layers one at a time, not assuming any single phase alone is the whole story. **Phase 15 (OS/native-level hardening: SEH, TLS callbacks, IAT obfuscation, anti-VM/sandbox detection) is 🔄 in progress: 15a's design pass and 15b (a fourth, independent anti-debug layer on Windows — closing a bogus handle and observing whether the kernel raises an SEH exception, the documented debugger-attached asymmetry) are both done, locally verified (including cross-target `cargo check`/`clippy` against the real Windows API surface); 15c (TLS-callback proof-of-concept), 15d (IAT obfuscation), and 15e (sandbox-artifact detection) remain. Standing gap, unrelated to any of this phase's own engineering: real CI has not actually run since Phase 6a — a GitHub billing block on the account, first flagged at Phase 6b and re-confirmed still active on 2026-10-30, now covering every phase from 6b through 15b continuously; see ROADMAP.md's top-of-file note for the full account. Nothing in this project can fix that from inside the sandbox — it needs the account owner's attention in GitHub's own "Billing & plans" settings.**

- ✅ Stack-based bytecode VM (`vm-core`) — 47 instructions, constant
  pool, local variable slots, host-function call-out, "junk"
  no-op instructions.
- ✅ **Per-build opcode randomization** — every `cargo build` regenerates
  a fresh random permutation of which byte value means which
  instruction (verified empirically: `OP_ADD` was `19` in one build and
  `14` in the very next, see `ROADMAP.md`).
- ✅ `#[virtualize]` proc-macro — compiles `i64`/`bool`/`f64` arithmetic,
  comparisons, `if`/`else` (including tail-position `if`/`else` as a
  return value), and `while` loops into bytecode automatically, with
  compile-time type tracking that rejects cross-kind nonsense (mixing
  `i64` and `f64`, arithmetic on `bool`) the same way real Rust would.
- ✅ `obfuscate_str!("...")` — compile-time string encryption with a
  fresh random key per call site. Verified: the plaintext does not
  appear in a `strings` dump of the release binary.
- ✅ 41 passing unit/integration tests across the workspace (35 in
  `vm-core` — arithmetic, branching, loops, host calls, junk-instruction
  correctness, opcode-table integrity, flattening equivalence, anti-debug
  detection, the opaque-predicate regression test, anti-dump hardening,
  `f64`/`OP_BITNOT` correctness, and the meta-dispatch bijection and
  handler-agreement checks — plus 6 in `example`, including
  real correctness assertions, an `obfuscate_str!` round-trip across
  ASCII, Hebrew, an emoji, and the empty string, end-to-end checks
  that `f64` and the `OP_BITNOT`/`OP_NOT` kind-split actually work
  through the real macro, and the `&&`/`||` short-circuit regression
  test below).
- ✅ Working example (`example/`) with a license-check style function, a
  tiered-discount calculator, a Collatz-steps loop, an `f64` discount
  calculation, and an `f64` threshold comparison, all virtualized.
- ✅ **Phase 2a — automatic junk-instruction injection**: `#[virtualize]`
  now interleaves two structurally-different junk shapes throughout the
  compiled bytecode on its own, no opt-in needed.
- ✅ **Phase 2b — basic-block flattening**: a post-processing pass
  (`vm_core::flatten`) decodes a chunk's bytecode into basic blocks,
  shuffles their physical order (randomly, every build), patches every
  jump to the new layout, and splices in a few unreferenced decoy
  blocks — so the compiled bytes no longer mirror the shape of the
  original `if`/`while` source at all. Verified correct, not just
  written: dedicated tests run identical inputs through the
  pre-flatten and post-flatten versions of a branching chunk and a
  looping chunk and assert matching output; a third test confirms two
  independent `flatten()` calls on the same chunk produce different
  layouts. The example's Collatz loop (branches *inside* a loop — the
  hardest case for this pass) was run 15 times as compiled binaries,
  each with an independently randomized layout, all 15 correct.
- ✅ **Phase 2c — debugger detection**: `vm_core::anti_debug` uses a
  real self-`ptrace`-attach probe (not a spoofable `/proc` read) to
  detect a live tracer, cached once per process. `run()` always
  executes the genuine bytecode start to finish either way (bailing
  out early would itself be a timing tell) and only corrupts the
  *returned value* afterwards when traced — a bool flips, an integer
  gets `x*7+13`. **Verified against a real tool, end to end, not just
  unit-tested in isolation**:

  ```
  $ ./target/debug/example                    $ strace -f ./target/debug/example
  is_valid_license(10, 26) = true              is_valid_license(10, 26) = false
  is_valid_license(10, 44) = false             is_valid_license(10, 44) = true
  tier_discount_percent(100) = 0%              tier_discount_percent(100) = 13%
  tier_discount_percent(500) = 10%             tier_discount_percent(500) = 83%
  tier_discount_percent(1000) = 20%            tier_discount_percent(1000) = 153%
  tier_discount_percent(2500) = 20%            tier_discount_percent(2500) = 153%
  collatz_steps(27) = 111                      collatz_steps(27) = 790
  ```

  (790 = 111×7+13, confirming the corruption function and not a crash
  or coincidence is what's happening.) A dedicated test also attaches
  `strace -p` to a disposable child process and asserts the probe
  flips to "traced" while it's attached.
- ✅ **Phase 2d — `f64` support**: `#[virtualize]` now compiles `f64`
  params/locals/arithmetic/comparisons/returns, as its own opcode
  family (`OP_FADD`, `OP_FCMP_*`, ...) rather than overloading the
  integer opcodes. Every local now carries a compile-time `ValueKind`
  (`I64`/`Bool`/`F64`), so a binary operator rejects cross-kind
  nonsense (`i64 + f64`, arithmetic on `bool`) as a real compile error,
  mirroring real Rust. Building this caught and fixed two real bugs
  along the way — unary `!` on an `i64` was silently using boolean
  logic instead of bitwise NOT, and the opaque-predicate guard
  (Phase 3a) would have panicked on a virtualized function whose first
  local was `f64` — and surfaced one gap, `&&`/`||` not short-circuiting
  the way real Rust's do, written up honestly at the time in
  `ROADMAP.md` and vm-macro's own module doc comment rather than left
  undocumented. See Phase 5 below: that gap is now fixed, not just
  documented.
- ✅ **Phase 3a — opaque predicates**: `ChunkBuilder::opaque_true_guard`
  emits a branch whose condition — `(v*v + v) % 2 == 0` for a real
  runtime local `v` — is mathematically guaranteed true for *any*
  integer (one of any two consecutive integers is always even), but
  depends on a value a static tool can't constant-fold away. Wired
  automatically into `#[virtualize]` (`emit_opaque`, ~25% chance at
  each statement/branch boundary where a local is in scope), each
  firing looks to a CFG-reconstruction tool like Ghidra or IDA like a
  genuine conditional with two reachable successors — unlike the
  flattening pass's decoy blocks (Phase 2b), which are referenced by
  nothing and so are trivially identifiable as dead.

  **This phase shipped a real bug, caught by the same stress-testing
  discipline as every other phase here, not hidden after the fact**:
  the first version used the wrong jump instruction, so the guard's
  "always true" case fell straight into the decoy instead of skipping
  it — every function that got a guard inserted anywhere unconditionally
  returned a random decoy value, for every input, every time. All 12
  existing unit tests still passed (none of them exercised
  `opaque_true_guard` at all), and it was only caught by running the
  actual compiled example binary 25 times and noticing the output was
  flatly wrong — the exact same tactic that has caught every real issue
  in this project so far. Fixed by swapping the jump polarity, verified
  with a new deterministic unit test that exercises the exact decoy-skip
  pattern across nine different local values, by temporarily forcing the
  macro's firing probability to 95% across 8 independent fresh rebuilds
  (so nearly every insertion point in every function gets a guard, not
  just whichever ones luck picks) and checking the real binary's output
  every time, and by adding real correctness assertions (not just
  bytecode-length checks) to the example crate's own test so `cargo test
  --workspace` alone would catch this bug class next time. See
  `ROADMAP.md` for the full writeup, including a second, independent bug
  (a flaky test, not a flaky feature) found and fixed along the way.
- ✅ **Phase 3b — anti-dump hardening**: `vm_core::anti_dump::
  harden_once()` sets this process non-dumpable (`prctl(PR_SET_DUMPABLE,
  0)`) and zeroes its core-dump size limit, once per process. On Linux
  this means a crash no longer leaves a readable core file, and — the
  real effect — the process can no longer be `ptrace`-attached (or have
  `/proc/<pid>/mem` read) by anything short of a tracer with
  `CAP_SYS_PTRACE`. Verified directly rather than only cited from the
  man page: a standalone script performing the exact same self-attach
  operation `anti_debug`'s probe uses was run as root (attach succeeds —
  root has that capability) and as two genuinely unprivileged accounts
  (attach fails with `EPERM` both times) — see `ROADMAP.md` for the
  real captured output. That same check caught a real bug before this
  ever shipped: hardening the process also blocks the *anti-debug*
  probe's own internal self-attach on an unprivileged process, and would
  have silently broken debugger detection (failing *closed* — reporting
  "traced" on an innocent run — not open) on any realistic deployment.
  Fixed by an enforced ordering (`anti_debug` resolves first, always,
  every time `harden_once()` is called, not just at its one call site)
  so the two features layer instead of fighting each other. Also
  revises the original plan for this item (see `ROADMAP.md`) from
  "detect a memory dump and corrupt it," which turned out not to fit
  how the OS actually works, to the prevention-based approach that does.
- ✅ **Phase 3c — red-team pass**: measured, not guessed — a release
  build, stripped of symbols, analyzed with `objdump`/`nm`/`radare2`
  (this sandbox has neither Ghidra nor IDA, noted honestly rather than
  glossed over; see `ROADMAP.md`). Found `main` with no symbols via the
  entry-point trampoline, found `vm_core::run` — the one shared
  interpreter every virtualized function funnels through — by its
  structure (a genuine 53-case jump table LLVM generated from the
  `match`, not the simpler `cmp`-chain this expected going in), and
  used that to put real numbers on the difficulty question instead of
  a feeling: roughly half a day for a skilled analyst to fully recover
  this example's logic the first time, and a fraction of that on any
  later build — the method, once learned, carries over even though the
  specific bytes don't. See `ROADMAP.md`'s "Where the honest ceiling
  is" for what that number does and doesn't mean for how long this
  stands up against a persistent analyst.
- ✅ **Phase 3d — string-decode routed through the VM**: this is what
  actually shipped in place of the roadmap's originally-planned
  "white-box AES" upgrade, and `ROADMAP.md` says plainly why — the
  published white-box AES construction that name refers to is itself
  broken by known cryptanalysis, so building it would mean either a
  research-grade cryptography effort with no guaranteed payoff, or
  shipping a weaker scheme under a name that oversells it. `obfuscate_str!`
  still encrypts with plain XOR (unchanged), but every byte is now
  *decoded* by its own tiny bytecode chunk through the same shared
  `vm_core::run` interpreter every `#[virtualize]`'d function uses —
  so finding the ciphertext no longer means finding the plaintext; an
  analyst has to pay the same cost Phase 3c measured for recovering any
  virtualized logic in this binary. Verified: a 4-case round-trip test
  (empty string, ASCII, Hebrew, emoji) across 10 independent fresh
  rebuilds; the plaintext re-confirmed absent from a release binary's
  `strings` output under the new mechanism; and a real `strace -f`
  attach confirmed the new path composes correctly with the existing
  anti-debug corruption — no crash, garbled output instead, with every
  other already-corrupted result unaffected. Honest gap, not hidden:
  that garbled output visibly looks corrupted (stray UTF-8 replacement
  characters), unlike the plausible-looking wrong values the rest of
  this codebase's corruption produces — see `ROADMAP.md` for why
  avoiding a crash mattered more here and why that further gap is left
  as real, named future work rather than quietly solved or ignored.
- ✅ **Phase 4 (done) — Windows/macOS support**: started with a
  GitHub Actions CI pipeline, because this dev sandbox has no network
  path to download a Windows (or macOS) Rust target and so cannot
  compile or run Windows/macOS-targeted code at all. That pipeline's
  very first real result immediately found a genuine bug in Phase 2c's
  already-shipped, already-"done" debugger detection: Linux's Yama
  security module (`ptrace_scope=1`, the Ubuntu/Debian default)
  blocked the self-ptrace probe's own attach attempt and made it
  misreport "traced" on every untraced, unprivileged Linux process —
  confirmed directly via a diagnostic CI step, not guessed, and
  invisible to local testing because this sandbox runs as root with no
  Yama module loaded at all. Fixed with `prctl(PR_SET_PTRACER, ...)`;
  genuine debugger detection re-verified unchanged via the same real
  `strace -f` check Phase 2c originally shipped with. A second,
  unrelated flake in that same test (a fixed-duration sleep racing a
  real `strace` subprocess's startup latency under genuine concurrent
  CI load) was found, fixed for real after an honestly-documented wrong
  first attempt, and verified via deliberately-fired concurrent CI
  batches; the original, separate intermittent-failure mystery the
  Windows CI work first surfaced stayed open after substantial
  re-investigation (several hundred further attempts, zero
  reproductions) and is being watched for, not declared solved. Windows
  anti_debug now layers **three** independent, Microsoft-documented
  detection mechanisms — `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`,
  and `NtQueryInformationProcess`/`ProcessDebugPort` (the last linked via
  Rust's `raw-dylib` link kind, no manual `LoadLibrary`/`GetProcAddress`
  needed) — all **CI-confirmed compiling and passing on an actual
  `windows-latest` runner**, not just parsed by `rustc` on Linux and
  hoped about. `anti_dump`'s Windows gap is now researched rather than
  silently carried over: no Win32 or native-API equivalent to Linux's
  `PR_SET_DUMPABLE` exists, confirmed against a real published crate's
  own documented (lack of) Windows behavior, so it ships there as an
  honestly-documented detection-only no-op rather than either a solved
  mechanism or a silent gap. A real-attach Windows test was then
  written to verify all three detection layers end to end — its first
  real CI result was not a wrong answer but an actual **hang**
  (`windows-latest` stuck for 30+ minutes, twice, confirmed and
  cancelled by hand), a more serious failure mode than any other change
  in this project has hit so far. Contained immediately (`#[ignore]`d,
  CI confirmed healthy again within a minute) and has now had a real
  redesign attempt, deliberately not rushed into the same sitting that
  found the hang: no separate pump thread (exactly one thread ever
  touches the debuggee's debug state, sequentially), and cleanup now
  detaches before killing instead of after — a direct response to both
  halves of the hang's unconfirmed root-cause hypothesis, not a second
  guess. `#[ignore]` removed, and **this time CI-confirmed on the first
  real attempt** — `windows-latest` completed in ~70 seconds, no hang,
  directly verified via `gh run view` rather than taken on a watch's
  exit code alone. A `timeout-minutes` was also added to the CI job and
  its test step specifically, so any future hang here (this test or an
  unrelated one) fails within minutes instead of running up to GitHub's
  6-hour default unnoticed — defense in depth that, this time, didn't
  even need to trigger. macOS got real
  research, not a guess, and is now **fully implemented and
  CI-confirmed on a real `macos-latest` runner, `anti_dump` and
  `anti_debug` both**: `anti_dump` turned out to have a direct,
  still-enforced equivalent (`ptrace(PT_DENY_ATTACH)`). `anti_debug`
  initially hit a real blocker (the `libc` crate doesn't expose the raw
  `kinfo_proc` struct the textbook approach needs for Apple targets)
  and was deliberately left unimplemented rather than guessed at under
  time pressure — then actually resolved, not by picking between the
  two options that blocker had framed, but by downloading and reading
  two real crates' own source directly, which turned up a better,
  already-available primitive (`proc_pidinfo`/`proc_bsdinfo`, Apple's
  own public `<libproc.h>` API) that needed zero new dependencies at
  all. Its real-attach test was deliberately designed around the
  Windows hang's lesson — delegating the actual attach to a real
  external debugger (`lldb`) rather than hand-rolling the protocol —
  and passed on its **first** real CI attempt, no fix-forward round
  needed, unlike Windows's own first real-attach attempt (a hang) or
  Linux's (two real bugs before it was reliable). macOS is, for now,
  the one platform in this project with every layer implemented *and*
  green on real CI, no outstanding `#[ignore]`. See `ROADMAP.md` for
  the full writeup of all of it, including the honest account of the
  Windows hang and of this research trail.
- ✅ **Phase 5a — `&&`/`||` real short-circuit evaluation**: the gap
  Phase 2d's own `f64` work surfaced and deliberately left open (see
  that bullet above) is now fixed, not just documented. `&&`/`||` are
  intercepted in `compile_expr`'s `Expr::Binary` arm *before* either
  operand is compiled — a new `compile_short_circuit` — so the right
  operand's bytecode is only ever reached at runtime when the left
  side hasn't already decided the result, via the same conditional-
  jump primitive `compile_if`/`compile_while` already use, not a new
  mechanism. `&`/`|`/`^` (the non-short-circuiting bitwise spellings)
  are untouched. Verified with the exact guard pattern the gap was
  originally named with (`example/src/main.rs`'s `safe_ratio_check`,
  `d != 0 && n / d > 1`) plus its `||` mirror image
  (`is_zero_or_big_ratio`): both the correct boolean result *and* that
  the division-by-zero case does not panic, since integer
  division-by-zero panics unconditionally in Rust regardless of build
  profile — a reintroduced bug here would make the test crash, not
  just fail an assertion. `cargo test --workspace` (23 tests, up from
  22), `cargo clippy --workspace --all-targets -- -D warnings`, and a
  real release-binary run were all re-checked clean.
- ✅ **Phase 5b — periodic debugger re-checking (Linux)**: the other
  gap this module's own doc comment had named since Phase 2
  ("Periodic re-checking is Phase 3 scope" — it wasn't, until now) is
  fixed, with an honest mid-course correction written into the code,
  not a quiet one. The obvious approach — just call the existing
  self-`ptrace`-attach probe again later — turns out not to work: once
  `anti_dump::harden_once()` has called `prctl(PR_SET_DUMPABLE, 0)`,
  the kernel refuses *any* unprivileged `PTRACE_ATTACH` against this
  process, including the probe's own internal self-attach, and that
  dumpable-check is a separate gate that runs before and independently
  of the Yama/`PR_SET_PTRACER` exception the existing probe already
  relies on — so re-running it post-hardening would misreport every
  correctly-hardened, untraced process as "traced," forever. Confirmed
  empirically for this project with a standalone C program run as an
  unprivileged user (`setpriv --reuid=65534 ...`), not assumed from
  documentation. The actual fix is a second, independent mechanism:
  `is_being_traced()` now also drives a periodic re-check, every 2000
  calls, that reads this process's own `/proc/self/status` `TracerPid`
  field — a plain file read, not a `ptrace` call, so it's immune to
  the dumpable-check conflict and needs no fork. Verified with a new
  test built on the exact synchronization pattern the existing
  `detects_strace_attach` test already had to debug its way to
  (disposable forked child, dual pipes, `PR_SET_PTRACER_ANY`, and
  polling the child's `/proc/<pid>/status` from *outside* rather than
  sleeping or self-polling) — but proving the one thing a one-shot
  check structurally cannot: a real `strace -p` attach landing only
  *after* several earlier calls already came back clean still gets
  caught by the very next periodic check. `cargo test --workspace` (25
  tests, up from 23, looped 10x locally with no flakes), `cargo clippy
  --workspace --all-targets -- -D warnings`, and a real release build
  were all re-checked clean. Windows/macOS periodic re-checking is a
  named, open follow-up, not silently skipped — their one-shot probes
  are unaffected and still run in full.
- ✅ **Phase 5c — real Windows anti-dump hardening**: Phase 4 shipped
  Windows `anti_dump::harden()` as a deliberate, documented no-op,
  researched at the time against a real published crate that found
  nothing on Windows ("there is no way to prevent the debugger from
  attaching"). That turned out to mean "no single flag," not "nothing
  real exists": the actual mechanism is a security-descriptor (DACL)
  change, adapted from a real, concrete precedent (a 229-byte PoC
  shellcode on Exploit-DB that opens a real — not pseudo — handle to
  itself and calls `SetKernelObjectSecurity` to lock its own process
  object down) rather than invented from first principles. What ships
  here is deliberately narrower than that PoC's empty, fully-locked
  DACL: it denies only `PROCESS_VM_OPERATION | PROCESS_VM_READ |
  PROCESS_VM_WRITE` (the rights a memory dump or a live debugger's
  breakpoints genuinely cannot do without), only to `WD` ("Everyone" in
  SDDL) — Task Manager, process listing, and ending the process all
  keep working; only reading or writing this process's memory from
  outside it is newly blocked — and it's spliced in as the *first* ACE
  ahead of whatever the process's own existing DACL already had, rather
  than replacing it outright, so nothing already granted (to SYSTEM,
  Administrators, the owning user) is dropped by guesswork. ACE order
  here is load-bearing, confirmed against Microsoft's own MS-DTYP
  protocol spec for how `AccessCheck` walks a DACL (a `DENY` ace has no
  effect on a right an earlier `ALLOW` ace already granted) — the
  splicing logic that guarantees that ordering is unit-tested on its
  own (pure string logic, verified against a standalone copy outside
  the crate too, since it's the one part of this change this sandbox
  could actually run), and separately verified end-to-end on real
  `windows-latest` CI by a genuinely separate re-exec'd process actually
  calling `OpenProcess(PROCESS_VM_READ, ...)` against this process's
  real PID and being denied — not a same-process reading-back-what-I-
  just-wrote stand-in for that proof. Honest gaps named, not hidden: an
  attacker with `SeDebugPrivilege` or already running as SYSTEM/
  Administrator is unaffected, the same unprivileged-attacker-only
  boundary already stated for Linux and macOS, not a new or weaker one;
  and unlike `RLIMIT_CORE` there, nothing here yet stops a *post-crash*
  dump written by Windows Error Reporting — a separate mechanism,
  genuinely not yet researched. This was also the riskiest change this
  project has shipped blind: every FFI call was new, Windows-specific
  surface this sandbox cannot compile-check, let alone run, at all (no
  Windows Rust target installed here), so real `windows-latest` CI was
  the only verification that existed for any of it — and it earned
  that caution. Real CI caught five genuine problems in a row across
  the first pushes, each fixed forward openly (full detail in the
  commit history): a Cargo feature guess that put `LocalFree` in the
  wrong windows-sys module (fixed twice — the second attempt stopped
  guessing and grepped the actual vendored crate source instead); a
  `HANDLE == 0` comparison that doesn't type-check against what is
  actually a raw pointer in this windows-sys version; the cross-process
  test's own probe process bypassing the new deny ACE entirely via
  `SeDebugPrivilege` (enabled by default on GitHub Actions' Windows
  runner — a real instance of the documented SYSTEM/Administrator gap
  above, not a bug in the ACE logic, fixed by having the probe shed
  that privilege before probing so the test actually exercises the
  unprivileged-attacker case this feature targets); Windows
  re-serializing the deny ACE's rights using SDDL's mnemonic form
  (`SWRPWP`) instead of the literal hex the splice wrote, which the
  test's own string check initially didn't recognize as the same ACE;
  and two minor `clippy::dead_code`/`unnecessary_cast` lints. All five
  were only reachable because this sandbox cannot compile or run any of
  this ahead of time — real catches, not typos. The cross-process test
  now passes for real, alongside `ubuntu-latest` and `macos-latest`,
  with build/test/clippy/example all green on every platform.
- ✅ **Phase 5d — runtime integrity checking (anti-tamper)**: closes a
  different gap than any earlier Phase 5 item — not a debugger
  attaching, but someone directly patching a `Chunk`'s bytecode or
  constant pool in memory (a hex-edit, or a debugger script that
  writes instead of just reads). Every `Chunk` now carries a 64-bit
  checksum over its `code` + `consts`, computed by a new `anti_tamper`
  module and checked again at the top of every `run()` call; a
  mismatch feeds the exact same `corrupt_under_observation` path a
  detected debugger already does, for the same reason — a tampered
  chunk and a traced process must look identical from the outside, and
  bailing out early on a mismatch would itself be the tell. `Value`
  can't soundly derive `Hash` (its `F64` variant's bare `f64` has the
  usual NaN/±0.0 problems), so the checksum hand-feeds each constant's
  raw bits through a tagged, per-variant encoding instead — which is
  actually *more* correct for tamper detection than a semantic `Hash`
  would be, since it catches a flipped NaN payload bit a semantic
  comparison would never notice. Honestly scoped like every other item
  in this phase: this is a fast, keyless hash, not a MAC, so it closes
  the *cheap* version of tampering (a patch that doesn't know or care
  that a checksum exists), not an attacker who finds this exact
  mechanism and recomputes a matching checksum by hand — and it can't
  see a `ptrace`-style hook that only *reads* instructions as they
  execute, since that never writes to the chunk's memory at all; that
  remains `anti_debug`'s job, not this one's. The real bug reading
  `flatten.rs` before writing any of this surfaced: `flatten()` (which
  `vm-macro`'s generated code *always* pipes every real chunk through
  after `ChunkBuilder::finish()`) builds an entirely new, randomized
  `code` layout and sometimes an extra constant — so sealing the
  checksum only inside `finish()` would have made every real
  virtualized function in the project falsely report as tampered on
  its very first call. The fix is an invariant kept at *both* of the
  two places a `Chunk` is actually assembled, not a value threaded
  through from the builder: each one seals a fresh checksum over its
  own final bytes. Pure portable Rust, no FFI — unlike 5c, this sandbox
  could fully build, test, and lint it standalone before ever pushing.
  `cargo test --workspace` (29 tests in vm-core, up from 19 — 8 new
  `anti_tamper` unit tests covering the checksum math directly,
  including the NaN-bit-pattern case, plus one in `flatten.rs` proving
  its output chunk is sealed with its *own* valid checksum rather than
  a stale pre-flatten one, plus one end-to-end `run()`-level test
  proving a chunk tampered with after construction comes back wrong
  rather than silently honest), `cargo clippy --workspace --all-targets
  -- -D warnings`, and a real example run were all checked clean
  locally, then pushed through the same real-CI gate as every other
  item in this phase rather than treating local-only as sufficient —
  confirmed green on `ubuntu-latest`, `windows-latest`, and
  `macos-latest` alike, no fix-forward cycle needed this time (CI run
  39105217548).
- ✅ **Phase 5e — opaque-predicate diversity**: Phase 3a shipped exactly
  one mathematical identity behind every opaque predicate in the binary
  (`(v*v+v) % 2 == 0`) — a single pattern-matching rule, once written,
  recognizes all of them at once, no matter how many call sites use it.
  `OpaquePredicate` is now a small library of five independent
  identities instead, picked at random per insertion site by
  `vm-macro`'s `emit_opaque`: the original modular one, two new
  one-local algebraic identities (`(v+1)^2` expanded; difference of
  squares), and — specifically called out as missing before, now
  closed — two genuinely two-local identities (the binomial-square and
  difference-of-squares identities across two independent locals `a`
  and `b`), so an analyst can no longer even assume every opaque guard
  reads just one local slot. Every new identity is a pure algebraic
  (ring) expansion with **no modulus or divisibility claim at all** —
  deliberately, after actually checking rather than assuming that the
  obvious next modular candidate (`v*v*v - v` is always divisible by 6)
  silently stops being true once computed under this VM's wrapping i64
  arithmetic, since 2^64 isn't a multiple of 6 the way it is of 2 — a
  property-based check across ~200k random `i64` values (edge cases
  included: `i64::MIN`/`MAX`, zero, ±1) confirmed the rejection and
  confirmed all five identities that did ship hold under real wrapping
  arithmetic before any of this was written as Rust at all. Which
  identity (and, for the two-local ones, which two of the available
  locals) gets used is chosen independently at every call site, not
  once per function — confirmed for real, not just by code reading, by
  a temporary debug probe during an actual macro expansion of the
  `example` crate: a single build picked 3 different one-local
  identities and both two-local ones across its handful of real
  insertion sites. The exact bug that already shipped once in this
  function (`JMP_IF_TRUE` vs. `JMP_IF_FALSE`, Phase 3a) gets a dedicated
  regression test per identity this time, not just the original one:
  `cargo test --workspace` (31 tests in vm-core, up from 29) exercises
  every one-local and two-local variant across the same wide value
  range (including `i64::MIN`/`MAX`) the original regression test used,
  confirming the decoy branch is never actually reached for any of
  them. `cargo clippy --workspace --all-targets -- -D warnings` and a
  real example run were clean locally before pushing — confirmed green
  on `ubuntu-latest`, `windows-latest`, and `macos-latest` alike, no
  fix-forward cycle needed this time either (CI run 39105972748).
- ✅ **Phase 5f — semantically-live junk**: both junk shapes so far are
  provably dead by *syntax alone* — `JUNK_PUSH_POP` only ever touches
  the constant pool, `JUNK_ARITH` only ever combines two inline
  immediates — so a tool can discard either on sight with a one-line
  rule, no dataflow analysis required. A third shape, `JUNK_LOCAL`,
  closes that: it reads a real parameter's actual runtime value,
  combines it with an inline filler (`v.wrapping_mul(filler).wrapping_add(v)`),
  and writes the result into a dedicated scratch slot real code never
  reads — the same LOAD_LOCAL/arithmetic/STORE_LOCAL shape genuine code
  uses, so proving *this* one is dead needs real liveness analysis
  across the whole function, not a peephole rule. `emit_junk` now picks
  among three shapes, falling back to the original two whenever a
  function has no I64 parameter to read from. A real pre-existing
  latent bug was found while giving `emit_junk` a reason to distinguish
  parameters from plain `let`-bindings, and fixed alongside it rather
  than left for later: `emit_opaque` (Phase 3a/5e) had never made that
  distinction either, and because `Scope` has no block-level nesting, a
  `let` declared inside an untaken `if`/`while` branch stays visible to
  code compiled afterward as an uninitialized `Value::Unit` slot —
  reading it would panic. Confirmed never actually triggered by any
  current example function; fixed with a new `Scope.param_count` field
  that restricts both `emit_junk` and `emit_opaque` to parameters only,
  which are unconditionally live for the whole function, with a fuller
  per-block-nesting-aware fix named as deferred follow-up rather than
  attempted here. `cargo test --workspace` (39 tests total, 33 in
  vm-core — including one confirming the new instruction never changes
  a function's real output and one confirming its destination slot's
  value genuinely tracks the source local's, the property that makes it
  syntactically alive), `cargo clippy --workspace --all-targets -- -D
  warnings`, and a real example run — exercising every call site,
  including the three inside `obfuscate_str!`'s per-byte decode chunks,
  which have no real parameters and so correctly always fall back to
  the original two shapes — were all checked clean locally, then pushed
  through the same real-CI gate as every other item in this phase —
  confirmed green on `ubuntu-latest`, `windows-latest`, and
  `macos-latest` alike, no fix-forward cycle needed this time either
  (CI run 39107316709).
- ✅ **Phase 5g — dispatch-mechanism diversity across builds**: Phase
  3c's real red-team pass (earlier in this file) found that the one existing
  dispatch shape — one `match` with guards over every opcode —
  compiles to a genuine jump table on every build; opcode-byte values
  randomize per build, but an analyst who already learned "find the
  one big function with a jump table" once reapplies that exact recipe
  to every future build in a fraction of the time. `vm_core::run` now
  has three complete, independently-verified implementations of the
  same semantics — the original jump table, untouched; a binary-search
  comparison cascade over a sorted `(byte, handler)` table; and
  indirect threaded code (a flat array of real function pointers,
  dispatched with one indirect **call**, not jump, so the optimizer
  can't inline through it) — with `build.rs` picking exactly one per
  build via a new `vmg_dispatch` custom `cfg`, alongside the existing
  byte permutation. The two new shapes share one library of 47 handler
  functions rather than duplicating every opcode's logic a third time,
  so they can't silently drift apart from each other; only *how a
  byte finds its handler* differs between them. Confirmed structurally
  different in a real `--release` binary, not just on paper: `nm` shows
  zero of the new handler symbols in a `jump_table` build and 46
  distinct ones in each of the other two, and `run()` itself compiles
  to roughly 7–8x fewer disassembly lines under the new shapes (507/437
  lines) than under `jump_table` (3617) — this sandbox's `radare2`
  wasn't available this time (noted honestly rather than quietly
  substituting something weaker and calling it equivalent), so
  `objdump`/`nm` stood in. All three shapes were verified independently
  via a `VMG_FORCE_DISPATCH` build-time override (unset, and therefore
  genuinely random, for every real build — only this project's CI sets
  it): `cargo build`/`cargo test --workspace` (39 tests, unchanged —
  this phase changes how existing behavior is reached, never what it
  is)/`cargo clippy --workspace --all-targets -- -D warnings`/`cargo
  run -p example` each ran three times, once per forced shape, all
  clean, with byte-identical correct output every time. Two real
  `-D warnings` failures (an unused-macro and a dead-code case, each
  only visible for a specific shape) and one genuine clippy/design
  tension (`ptr_arg` correctly flagging what a handler alone would
  need, beside the point when every handler must share one exact
  signature to populate one function-pointer array) were all found
  by actually building every shape, not reasoned about in advance.
  CI's matrix now crosses all three platforms with all three shapes
  (9 jobs instead of 3, so every push keeps verifying every shape
  rather than hoping enough pushes eventually cover all three by
  chance) — confirmed green across all 9 combinations on the first
  push, no fix-forward cycle needed (CI run 39108649260).
- ✅ **Phase 5h — meta-virtualization of the dispatcher**: Phase 5g gave
  `vm_core::run` three native dispatch shapes, but all three share one
  property an analyst can still lean on — the opcode byte *is* (or
  directly indexes) the lookup key, in one lookup whose size is visibly
  proportional to the real opcode count. This phase adds a fourth
  shape, `meta`, that routes the byte through a short, per-build-random
  chain of 1–4 modular `Add(k)`/`Mul(m)` steps *before* using the result
  to find a handler, so recovering "which handler actually runs for
  byte X" means tracing and composing that chain, not reading one table
  off the page. `Add` is a bijection over `0..47` for any `k` (a cyclic
  shift needs no case analysis); `Mul` only for an `m` coprime to 47,
  computed fresh via Euclidean `gcd` at build time rather than assumed
  from "47 happens to be prime today" — the same discipline Phase 5e's
  mod-6 finding established (verify the property you actually need,
  never lean on an incidental fact that could silently stop holding).
  Composing bijections is itself one, but `build.rs` doesn't just trust
  that reasoning: it simulates the exact chain it is about to emit
  across every real opcode value and fails the build loudly on any
  collision or gap, before ever shipping it. A new `META_HANDLERS`
  table is built as `META_HANDLERS[resolve(op)] = HANDLERS[op]` using
  the *same* `const fn resolve` at both compile time (building the
  table) and runtime (looking a byte up in it), so the table that gets
  built and the table that gets read can't drift apart from each
  other — and it's a second, independent 47-entry table, not a mutation
  of Phase 5g's existing `HANDLERS`, so this adds zero risk to the three
  already-shipped shapes. Two new tests confirm this for the actual
  compiled constants, not just build.rs's own internal check: `resolve`
  really is a bijection over every real opcode, and `META_HANDLERS`
  agrees with `HANDLERS` byte-for-byte (41 tests total now, up from 39).
  Honestly scoped in the code itself: `resolve`'s own chain-walking loop
  is a plain two-case match, deliberately *not* further disguised,
  because something that small and generic no longer carries an
  "N-opcode interpreter" signature worth spending more effort hiding.
  Verified structurally, not just reasoned about: in a real `--release`
  binary, `meta`'s `run()` disassembles to 387 lines versus `threaded`'s
  365 (versus `jump_table`'s 3544) — the resolve chain inlines into a
  handful of extra instructions, not a 47-entry anything — though
  honestly, two of those extra instructions are `imul`s with `47`
  itself (`0x2f`) as a literal operand (the compiler's standard
  multiply-by-reciprocal idiom for a constant modulo), so this hides
  the *dispatch mechanism's shape*, not the literal opcode-count
  constant, from an analyst specifically grepping immediates. All four
  shapes — `jump_table`/`binary_search`/`threaded` re-verified unchanged,
  plus the new `meta` — pass `cargo build`/`cargo test --workspace`/
  `cargo clippy --workspace --all-targets -- -D warnings`/`cargo run -p
  example` individually via `VMG_FORCE_DISPATCH`, catching one real
  clippy hit along the way (`useless_vec`: a fixed-size `vec![false;
  OPCODE_COUNT]` in the new bijection test should've been a plain array,
  exactly the kind of thing only surfaces by actually running clippy
  under every shape). CI's matrix grows to 12 jobs (3 platforms × 4
  shapes) — confirmed green across all 12 combinations on the first
  push, no fix-forward cycle needed (CI run 39110161857).
- ✅ **Phase 5i — a second real red-team pass, measuring what 5a–5h
  actually bought**: repeated Phase 3c's methodology — a genuinely
  randomly-built `--release` binary (no forced dispatch shape, the
  realistic shipped case), stripped, analyzed blind with
  `objdump`/`nm`/`addr2line`/`strings` (`radare2` still won't install
  in this sandbox) — against the now fully-hardened design, instead of
  asserting "should be harder now." The old recipe that made Phase 3c's
  pass a 30–90-minute walk — "find the one big function with a jump
  table" — now finds **nothing**: a search of the whole disassembly for
  that exact instruction pattern turns up zero hits, confirmed by
  `grep`, not inferred. Finding `vm_core::run` instead required a
  different signature (an indirect **call** through a small
  function-pointer array), found after two real false leads (`Drop`
  glue and a genuine PLT stub, both mistaken for the dispatcher by
  call-frequency) and one boundary mistake (manually overshooting past
  `run`'s real end, since a stripped binary gives `objdump` no internal
  function boundaries at all without something like `radare2`'s
  auto-analysis — caught only via `addr2line` against an unstripped
  reference copy, a shortcut a genuinely blind analyst wouldn't have).
  The specific build analyzed happened to pick `meta` — confirmed by
  the exact `imul`-based mod-47 signature this document's own 5h entry
  already named — which directly contradicted an earlier, unreliable
  `nm`-symbol-based guess made in this same pass (`meta::resolve`
  inlines away completely, leaving nothing to grep for): a small,
  genuine demonstration that the design's central claim holds up even
  against the person who built it. Revised honest estimate: the first
  pass against a single build grew from Phase 3c's "half a day,
  generously" to roughly **a full day, generously** (likely an
  understatement of a truly blind analyst's cost, since this pass had
  two advantages a real attacker wouldn't: knowing exactly which
  signatures to search for, and an unstripped binary to cross-check
  against). More importantly, the *recurring* per-build cost — Phase
  3c's own biggest caveat, since nothing there made a second pass
  expensive — moved from "re-walk one known shape, cheaply" to "work
  out which of four known shapes this build picked, then re-walk it":
  still bounded, not the near-zero cost Phase 3c measured, and not an
  unbounded one either. See ROADMAP.md's "Where the honest ceiling is"
  for the full, honest framing of what that does and doesn't close.

**Phase 5 (5a–5i) is complete.**

- ✅ **Phase 6a — native anti-debug/anti-analysis hardening**: a
  runtime code-integrity watch (`anti_debug.rs`) that captures each of
  four hot functions' (`run`, `is_being_traced`, `probe_via_self_
  ptrace`, `chunk_was_tampered`) own first 128 bytes once and compares
  on every later call — catches an `INT3` breakpoint byte, a hooked
  `jmp`, or any other in-place patch, with zero OS- or architecture-
  specific code (the one check in this file that needs none), folded
  into `is_being_traced()`'s existing result. Started as a plain "scan
  for `0xCC`" idea; redesigned into a self-baseline diff instead once
  it was clear a hardcoded byte check could false-positive against
  this project's own per-build-randomized stack frames. Verified
  against a real, live `gdb -p <pid>` attach (not just a unit test) —
  which caught a real bug: the original 64-byte window missed a debug
  build (gdb's prologue-skip heuristic landed 71 bytes in) while
  catching the release build fine (landed at byte 0). Fixed by raising
  the window to 128 and re-verifying both builds live. CI itself then
  caught two more real bugs the first push's local checks all missed —
  a test assertion rejecting a legitimate space in a real hypervisor's
  vendor string, and a real macOS W^X/hardened-runtime restriction on
  self-patching test memory — both fixed via the same temporary
  commit-comment diagnostic Phase 5c already used once; see
  ROADMAP.md's Phase 6a entry for the full story. Also ships
  CPUID-based hypervisor detection (`running_under_hypervisor`),
  implemented and tested but deliberately **not** wired into any
  corruption path — this project's own CI runners and the user's real
  deployment target are themselves virtualized, so treating "in a VM"
  as "being debugged" would false-positive on every legitimate run,
  the same shape of mistake Linux's Yama `ptrace_scope` already caused
  once (see ROADMAP.md's Phase 4 entry). Hardware-breakpoint (DR0–DR3)
  detection and native anti-disassembly tricks were scoped for this
  item and explicitly not built — see ROADMAP.md's Phase 6a entry for
  exactly why, rather than a silent scope cut. 7 new tests; 40 passing
  in vm-core (42 under `VMG_FORCE_DISPATCH=meta`).

- ✅ **Phase 6b — whole-binary encryption with runtime self-decryption**:
  a new `launcher` crate wraps an already-built release binary as a
  ChaCha20-Poly1305-encrypted payload (fresh random key+nonce every
  build, via `launcher/build.rs`), decrypted once at startup into a
  freshly created, randomly-named, owner-only temp file, run as an
  ordinary child process with inherited stdio, then deleted — so a
  static look at the shipped `launcher` file sees ciphertext and one
  small, generic stub, not the real program. The originally-sketched
  design (decrypt the code *in place in memory*, no disk involved) was
  checked for feasibility before being built and rejected for two real
  reasons, not one: Phase 6a's own CI run had already proven macOS
  refuses to re-protect existing code pages `RWX`, so that design
  would not even start on this project's real macOS target; and any
  self-modifying-code technique is a well-known, industry-wide
  antivirus/Defender false-positive trigger regardless. Both findings
  were put to the project owner as an actual decision (a narrower,
  AV-safer data-only alternative was offered alongside it) rather than
  picked silently — he chose the more aggressive decrypt-to-temp-file
  design, accepting that trade-off explicitly. The launcher calls
  Phase 6a's own `is_being_traced()` and Phase 5c's `harden_once()`
  before ever touching the embedded key, verified against a real
  `strace -f` attach (refuses to decrypt, exits 1) the same way
  `anti_debug`'s own tests already verify that mechanism. A real
  end-to-end check (`scripts/pack_and_verify.sh`, also in CI) packs the
  actual `example` binary and confirms the wrapped output/exit code
  are byte-for-byte identical to running it directly, *and* that
  `example`'s own recognizable compiled-code fingerprints — confirmed
  present in `example`'s own unwrapped binary first, as a ground truth
  — are genuinely absent from `launcher`'s raw bytes. Residual
  limitations stated plainly rather than discovered the hard way: a
  decrypted copy briefly touches disk while running (static-analysis-
  proof, not memory-dump-proof), the key has to live somewhere in
  `launcher` itself for it to self-decrypt with no external input (true
  of every local self-decrypting packer, commercial ones included),
  and the AV/Defender dropper-heuristic risk is accepted, not resolved
  — it's inherent to the technique. A real test-concurrency race (not a
  dispatch-shape bug, despite first looking like one) was found and
  fixed along the way; see ROADMAP.md's Phase 6b entry for the full
  story. 6 new tests in `launcher`. **CI confirmation for this phase is
  currently blocked**: the push that should have run it instead showed
  all 12 jobs failing in a few seconds with zero steps executed, each
  annotated by GitHub as a billing/spending-limit condition on the
  repository owner's account — confirmed by reading the run's own
  annotations directly, not guessed. Nothing here is waiting on a code
  fix; see ROADMAP.md's Phase 6b entry for the full account.
- ✅ **Phase 6c — native-code control-flow obfuscation around the
  VM**: Phase 2/3a's flattening and opaque predicates only ever touched
  the *virtualized bytecode* — `vm_core::run`, the 48-function handler
  library, and everything else compiled as plain, optimizer-clean
  Rust → LLVM → x86. A new `native_junk` module reimplements the same
  five already-proven `OpaquePredicate` identities as native functions,
  called from two zero-argument entry points (`junk()`, `opaque()`) so
  the exact same call compiles at every site regardless of what each
  handler's own parameters happen to be named. `std::hint::black_box`
  wraps every intermediate value specifically because real `--release`
  Rust (unlike the bytecode interpreter, which has no optimizer of its
  own) can both delete side-effect-free dead code *and*, worse,
  symbolically prove an "always true" identity and fold the branch away
  regardless of runtime input — a risk the bytecode layer never had.
  Wired into all four dispatch loops in `run()` plus all 48
  `threaded_dispatch` handler functions (shared by three of the four
  dispatch shapes); deliberately **not** wired into `jump_table`'s own
  inline match arms, since that shape never compiles the handler
  library at all — a real, stated asymmetry, not a hidden gap. 3 new
  tests in `native_junk` itself; 43 passing in vm-core (45 under
  `VMG_FORCE_DISPATCH=meta`), up from 40/42 after Phase 6a. Verified
  four ways: clean `build`/`test`/`clippy -D warnings` across all four
  dispatch shapes; a new `scripts/verify_native_junk.sh` that
  disassembles a real `--release` binary (Linux-only, GNU
  `objdump`/`nm` — unlike `pack_and_verify.sh`'s portable `grep -a`,
  disassembly tooling genuinely differs by OS) and confirms `opaque()`
  survives as a ~300-instruction real function with genuine per-variant
  comparisons, not a folded constant; a direct count of surviving
  `SITE_COUNTER` call sites across the compiled binary (2 for
  `jump_table`, 48 for `threaded` — matching the design's own predicted
  asymmetry); and a direct read of the dispatch loop's own disassembly
  confirming the inlined junk computation and the real conditional
  branch both survive immediately after the opcode fetch. **The real
  cost, measured via `git stash` against the identical pre-6c tree, not
  waved away**: a tight 260-million-dispatch-step benchmark went from
  ~1.10s to ~6.89s under `jump_table` (≈6.3× slower) and ~1.23s to
  ~11.01s under `threaded` (≈8.9× slower) — kept at this density
  anyway, deliberately, since this phase's whole priority has been
  thoroughness over runtime cost, and the logic this toolkit protects
  (license/pricing checks) is typically called occasionally rather than
  in a hot loop; a sampling knob to cut that cost later, if it's ever
  needed, already exists in the same per-call counter. **CI
  confirmation is blocked for the same account-billing reason as 6b**,
  not by anything in this code; see ROADMAP.md's Phase 6c entry for the
  full account.
- ✅ **Phase 6d — widening and lengthening Phase 5h's meta-dispatch
  chain** (originally scoped as "a second, nested VM layer," 20–35h;
  real scope turned out closer to 6–9h). Reading Phase 5h's own already-
  shipped `meta.rs` closely, before designing anything new, found a
  real overlap: 5h's `resolve` function *already is* a small, distinct,
  build-time-generated bytecode chain walked by its own loop to compute
  the opcode-to-handler routing — almost exactly what the original
  sketch asked for. Building a literal second interpreter around
  `run()`'s own outer loop on top of that would have mostly restated
  5h's already-shipped idea while adding real, compounding cost on top
  of Phase 6c's already-measured one — said here plainly, the same way
  6a named a cut and 6c named a deferral, rather than built anyway to
  match a number this document had already shown, or shrunk silently.
  What's genuinely new instead: a third step kind, `Sub` (a modular
  reflection, `value = (c - value) % n`, proven bijective for *any* `c`
  and *any* modulus — no coprimality condition, unlike `Mul` — and a
  structurally different shape from Add/Mul, not a third way of writing
  one of them), plus a longer minimum chain (`3..=7` steps, up from
  `1..=4`). Two candidate fourth kinds (`Xor`, bit-rotation) were
  considered and rejected for a checked reason: both are only
  guaranteed bijections over a power-of-two-sized domain, and
  `OPCODE_COUNT` (47 today) is explicitly never assumed to stay any
  particular value elsewhere in this file. Verified the same way every
  chain-generation claim here gets verified: `build.rs`'s existing
  build-time bijection simulation needed zero changes to cover `Sub`
  and passed across 40 consecutive fresh rebuilds (new random length
  and op-mix each time, confirmed by inspecting the generated constants
  directly); `meta.rs`'s own two existing runtime tests needed no
  changes either and stayed green across 6 more fresh chains on top of
  that; full `build`/`test`/`clippy -D warnings` stayed clean across all
  four dispatch shapes. Performance cost measured the same honest way
  as 6c, but reported as what it actually was: small and not clearly
  separable from this measurement's own ~±10% run-to-run noise, unlike
  6c's large, consistent 6–9× finding — no specific percentage is
  claimed here because none was actually distinguishable from noise. A
  literal second interpreter around `run()`'s outer loop remains named,
  explicit future work, not silently dropped. **CI confirmation is
  blocked for the same account-billing reason as 6b/6c**; see
  ROADMAP.md's Phase 6d entry for the full account.
- ✅ **Phase 6e — build-time-checksummed control tables, verified at
  runtime** (scoped 8–12h; landed within that range). Originally
  sketched as "whole-binary integrity checking" against "the actual
  loaded image" — found, before writing anything, to be fundamentally
  infeasible from `build.rs` alone: build.rs finishes running *before*
  vm-core is even compiled, so it cannot know its own crate's final
  machine-code bytes without a two-pass build or cross-platform
  post-link patching, neither attempted blind with CI still down (same
  reasoning 6c used to stay out of inline assembly). Narrowed instead
  to what build.rs genuinely does know in full at generation time: its
  own per-build-random control tables (the opcode-byte permutation,
  Phase 6c's native-junk variant/filler tables). A second real bug was
  caught before shipping, not after: those tables were plain `const`
  items, which carry no guarantee of a single shared memory address —
  adding a second reader (a hash check) alongside their existing one
  could silently end up hashing a different copy of the data than the
  one actually read at the real call site, making the whole check
  meaningless. Fixed by making them `static` instead, the item Rust
  *does* guarantee a single instance of. Phase 5h/6d's own meta-chain
  tables are deliberately excluded for a different, pre-existing
  reason: `meta::resolve` is a `const fn` const-evaluated at compile
  time to build `META_HANDLERS`, and compile-time evaluation cannot
  read a `static` — they stay `const`, and stay covered only by 6a's
  existing code watch over `vm_core::run` itself (which inlines
  `resolve`'s logic), not by this mechanism. Closes a real, named gap
  in that same 6a watch: it cannot catch a patch already in place
  *before* its first self-captured baseline, having no externally-known
  value to compare against — a build-time-embedded checksum does. New
  `binary_integrity.rs` module; a third condition folded into `run()`'s
  existing traced-or-tampered corruption path, same handling as the
  other two. Verified across all four dispatch shapes and the full
  workspace (7 new tests — 50/52 total, up from 43/45); re-ran 6c's own
  disassembly check afterward since this changed `NATIVE_JUNK_VARIANTS`/
  `FILLERS`'s storage class, confirmed still clean. The critical
  cross-check (`freshly_generated_tables_are_not_tampered`) proves
  build.rs's hash and the runtime module's independently-written copy
  of the same byte-feeding sequence actually agree — confirmed across
  20 fresh rebuilds, all four shapes, zero failures — since the two
  genuinely cannot share one function and no amount of reading either
  in isolation proves that on its own. A further test does a real
  `mprotect`+write patch to a dedicated test-only static (reusing 6a's
  own proven technique), not just a synthetic function argument.
  Performance measured the same honest way as 6d: ~2.5% slower per
  `run()` call, not clearly separable from this measurement's own ~9%
  run-to-run noise — expected, since this is one hash over ~600 bytes
  per call rather than per dispatch step. Real machine-code self-
  hashing remains named, explicit future work, same as 6d's second
  interpreter. **CI confirmation is blocked for the same account-
  billing reason as 6b/6c/6d**; see ROADMAP.md's Phase 6e entry for the
  full account.
- ✅ **Phase 6f — expanded per-build randomization, plus a real
  pre-existing bug found and fixed along the way** (scoped 5–10h;
  actual work closer to 10–14h, counted honestly). The sketch's
  headline item, "handler function order in memory," was checked
  empirically first: `nm`-sorted-by-address on a real release build
  showed today's layout is already decorrelated from source order (a
  side effect of the default codegen-units=16 profile), but fully
  *deterministic* across rebuilds — a real, stable landmark, but one
  that would need either a platform-specific linker scheme
  (unverifiable with CI down) or restructuring ~48 already-tested
  handler functions to fix, judged disproportionate and not attempted.
  Built instead: the native-junk site-table size is now itself
  build-random (48–96, was a fixed 64); which of the five opaque-
  identities / three junk shapes a given residue reaches now goes
  through a build-random permutation instead of a fixed mapping (the
  five/three underlying functions, and their existing tests, are
  unchanged); and a build-random count (8–24, confirmed varying for
  real via `nm` across three builds: 18/20/23) of standalone filler
  functions, called at most once per process so they add nothing to
  6c's already-measured per-step cost. Folded the two new permutation
  tables into 6e's existing checksum (exactly as random, exactly as
  free of its const-fn constraint); the filler functions' addresses
  aren't, since those are linker/loader-resolved, never known to
  build.rs. Along the way, this phase's own 20-fresh-rebuild
  verification loop caught a second real pre-existing test-concurrency
  race (same category 6b already found once): two Phase 6a tests
  shared one dummy target function, and Rust's default concurrent test
  execution meant one test's temporary byte-flip could land mid-read
  of the other's "unchanged" check. Fixed at the root — gave the
  mutating test its own exclusive target — and reverified clean across
  40 repeated runs of that module, 15 full-workspace runs, and a
  further 20 fresh rebuilds. Performance, measured the same honest way
  as every other phase here: the permutation lookup turned out *not*
  negligible as assumed going in — a real, consistent further ~1.3–1.4×
  on top of 6c/6e's already-measured cost, reported as measured rather
  than rounded down, and kept for the same reason 6c's much larger cost
  was kept. **CI confirmation is blocked for the same account-billing
  reason as 6b/6c/6d/6e**; see ROADMAP.md's Phase 6f entry for the full
  account, including the exact empirical checks behind each claim
  above.
- ✅ **Phase 6g — a third red-team pass, measuring the combined total**
  (scoped 5–10h; actual roughly 16–20h, counted honestly — half the
  overrun is an unplanned second finding, below). Repeated 3c's/5i's
  own blind-analysis methodology against the real, randomly-built
  `example`+`launcher` release binary. Found a real, 100%-reliable
  temp-file race in `launcher` (20/20 catches, under 10ms each) and
  **fixed it for real**: on Linux, the decrypted payload now execs
  straight from an anonymous `memfd_create` file descriptor via
  `/proc/self/fd/<n>`, with no filesystem path ever created — feasibility
  -checked in standalone C first, then implemented, then re-verified
  externally with the identical attack script (0/20 after the fix,
  twice, including after later unrelated changes recompiled it).
  Separately, broke the launcher's encryption key by pure static
  analysis — entropy-localized the ciphertext, found the key/nonce are
  *not* in `.rodata` at all (they're synthesized as instruction
  immediates for a value this small), found them anyway with a blind
  structural disassembly scan, and fully decrypted the real payload
  with zero execution — a real, measured (~30–60 min) demonstration of
  a limitation `launcher`'s own doc comment already named as inherent,
  not a new miss. While re-verifying the full suite in `--release`
  (not this project's routine debug-mode `cargo test`), also found,
  unplanned, that Phase 6e/6f's own tamper-detection mechanism can be
  silently constant-folded away by LLVM in release builds (root-caused
  via direct LLVM-IR inspection: the tables it hashes have no interior
  mutability, so rustc emits them as `constant` globals the optimizer
  may fold regardless of actual runtime memory). Two standard fixes
  (`black_box`, `read_volatile`) were tried and each empirically
  falsified rather than assumed to work; confirmed `anti_debug`'s own,
  structurally different live-patch detector is *not* affected; and,
  consistent with this phase's own precedent for not patching
  cross-platform behavior blind without CI, documented the real,
  per-profile behavior honestly (including in the tests themselves)
  rather than claim a fix that doesn't hold up. **All of Phase 6
  (6a–6g) is now engineering-complete; CI confirmation for 6b–6g is
  blocked by the same account-billing issue**; see ROADMAP.md's Phase
  6g entry for the full account, including what this does and does not
  change about how long the design holds up against a real analyst.
- ✅ **Phase 7a — the Phase 6g constant-folding finding, fixed for
  real** (actual: 5–7h). Prompted by a real external threat — people
  told the project owner directly they intend to try to crack this —
  not by this project's own red-teaming. All five control tables
  (`OPCODE_BYTES` and the four `NATIVE_JUNK_*` tables) are now
  `AtomicU8`/`AtomicI64`-backed instead of plain integers, which
  removes rustc's permission to emit them as foldable LLVM `constant`
  globals without changing what an external patch actually touches in
  memory. Verified at three levels, not assumed: the real compiled
  `--release` IR now shows `global`, not `constant`; the exact two
  tests that pinned the original debug-vs-release gap now pass
  unconditionally in *both* profiles (5/5 reproductions in
  `--release`); and the full workspace test+clippy suite is clean in
  both profiles. Found and corrected, along the way, a real
  documentation mistake of this project's own: an earlier claim that
  `OPCODE_BYTES` sits on the VM's hot dispatch path was never actually
  checked against the dispatch code and was wrong (it's read once per
  `run()` call, nowhere near hot-path; the four `NATIVE_JUNK_*` tables
  are the real hot-path ones). Measured, not assumed, a real ~11%
  dispatch-throughput cost via a dedicated before/after benchmark
  against two separate real builds — judged acceptable for this
  toolkit's actual use case (short security checks, not a
  high-throughput scripting VM) and reported plainly rather than
  rounded down. See ROADMAP.md's Phase 7a entry for the full account.
- ✅ **Phase 7b.1 — hypervisor detection, wired in safely** (actual:
  2–3h; 7b.2/7b.3 still open, not covered by this checkmark). Phase
  6a had already built and tested a CPUID-based `running_under_
  hypervisor()` check but deliberately left it unwired, because
  "inside a VM" is true for this project's *own* legitimate CI and
  for the owner's real production deployment (Railway), both
  confirmed virtualized — OR-ing it in the naive way would corrupt
  every honest run there, not just an attacker's. Asked the owner
  directly with that concrete cost spelled out; chosen design: use
  the signal only as **corroboration alongside a signal that already
  fired on its own, never standing alone** — exactly the future use
  Phase 6a's own doc comment had reserved for it. While designing it,
  caught and avoided (before writing any of it, not after) a second,
  real trap: applying `run()`'s existing boolean-corruption step a
  second time "for extra corruption when corroborated" would have
  silently *undone* it, since flipping a bool twice returns the
  original, correct value — exactly backwards for a license check.
  Shipped instead as a side-channel metadata flag for the future
  Phase 7c phone-home client to report, with `run()`'s real
  pass/fail condition **untouched**. Also found and fixed a real gap
  while at it: the hypervisor check had no fallback on non-x86
  architectures (e.g. Apple Silicon CI runners this project ships
  for) and would have failed to compile there the moment this phase
  called it; added a `false`-returning stub, consistent with this
  project's existing fail-open pattern — verified by inspection only,
  since this sandbox's network allowlist blocks `rustup target add`
  for aarch64, the same CI-billing-shaped constraint already affecting
  other platform claims in this document. Full workspace test+clippy
  suite clean in both profiles; a dedicated end-to-end test proves
  an honest run in this same (confirmed-virtualized) sandbox still
  comes back uncorrupted. See ROADMAP.md's Phase 7b entry for the
  full account, including why one specific test was deliberately
  *not* written.
- ✅ **Phase 7b.2 — timing-based single-step/breakpoint detection**
  (actual: 4–5h). A fourth signal feeding `is_being_traced()`,
  answering a question the other three structurally can't: is this
  process itself, right now, taking anomalously long to run a short
  unit of its own code — the direct, universal symptom of a debugger
  single-stepping it or sitting on a breakpoint, regardless of how it
  attached. Calibrates its own per-process baseline (minimum of 15
  samples, not a hardcoded number — a mean would let one unlucky
  scheduler-contention sample poison it forever; a minimum can't be
  pushed below the true floor by the same noise) and only flags after
  **three consecutive** anomalously-slow samples, not one — a false-
  positive defense found while designing this, not after a flaky test
  exposed it. Measured, not assumed: a from-scratch real `PTRACE_
  TRACEME`/`PTRACE_SINGLESTEP` harness single-stepped the actual
  production timing function and measured a **~140,000x–152,000x
  (release) to ~489,000x–748,000x (debug)** slowdown factor across
  five runs — the chosen 50x detection threshold sits with enormous
  real margin under even the lowest of those, while staying far above
  anything ordinary scheduler contention could produce. Needs no OS-
  specific API (unlike the hypervisor check), so the mechanism itself
  runs identically on every platform; only the real-attack proof is
  Linux-only so far, the same standing CI-blocked limitation as this
  project's other platform-specific claims. Full workspace suite run
  **five times in debug, three in release** specifically hunting for
  false positives under this project's own parallel test-thread
  contention — none found. See ROADMAP.md's Phase 7b entry for the
  full account.
- 🔍 **Phase 7b.3 — hardware-breakpoint self-detection, investigated**
  (actual: 3–4h). A feasibility pass, explicitly scoped as one that
  might conclude "not worth building" — it does, for Linux, on real
  evidence: a disposable probe confirmed reading a debug register
  directly from user mode is architecturally impossible (immediate
  `SIGSEGV`); breakpoints set *via `ptrace`* are already covered by
  the existing self-attach probe (same tracer-slot mechanism); the one
  structurally uncovered path (`perf_event_open`-based watchpoints,
  which don't consume the ptrace slot) has no API exposing "is anyone
  watching me" to the watched process at all, and the only indirect
  option — timing — was measured, not assumed, at a real ~30.4 µs
  cost per hit (a second real probe, after catching and fixing its own
  missing `black_box` on the first, suspiciously-fast attempt) — four
  to five orders of magnitude below the slowdown Phase 7b.2's
  threshold is correctly tuned for, so it would take dozens of hits
  landing inside one timed call before existing detection would
  notice at all. A dedicated, more sensitive mechanism would also be
  unreliable in the owner's actual deployment: re-run as an
  unprivileged user (`setpriv`), the same API failed outright with
  `EPERM` under this sandbox's own kernel policy — many real container
  deployments restrict it the same way. **Windows is a different,
  genuinely open case, named rather than lumped in**: a real, known
  technique exists (`GetThreadContext`/`CONTEXT_DEBUG_REGISTERS`), but
  carries a documented caveat (unreliable for the running thread
  itself on pre-Windows-11, needing a second thread to suspend the
  first first) that this sandbox cannot build or verify — deliberately
  left as named future work rather than shipped unverified. See
  ROADMAP.md's Phase 7b entry for the full investigation.
- ✅ **Phase 7c — phone-home license-server key split** (actual:
  ~7–8h across two sessions). Phase 6g proved any fully self-contained
  packer — this project's own `launcher` included, commercial ones no
  differently in kind — has to embed its *whole* decryption key
  somewhere, because it has nothing else to decrypt itself with; this
  phase stops embedding the whole key. The real key is now the
  HKDF-SHA256 combination of two 32-byte halves: a **local half**,
  generated fresh by `build.rs` every build and embedded same as
  always, and a **server half**, one fixed, owner-provisioned secret
  served only over the network, at the moment `launcher` actually
  runs, by a new, deliberately tiny `license-server` crate
  (`tiny_http`, no async runtime, two routes, 4 worker threads).
  **Corrected by Phase 8 below, stated here rather than left standing
  uncorrected: the claim that a purely static look can recover "at
  most the local half, useless alone" turned out to be wrong for this
  build** — see Phase 8's entry for the real, measured reason and
  what it actually takes to fix. Two env vars (`VMG_SERVER_KEY_HALF_HEX`, `VMG_LICENSE_SERVER_URL`) gate the
  whole thing, both-or-neither enforced with a loud build-time
  `panic!` on a half-configured build; unset, today's original Phase
  6b single-key build is byte-for-byte unchanged, zero network
  dependency added to ordinary dev/test/CI. Verified against four real
  running processes, not just reasoned about: a reachable server with
  the right secret (byte-identical output to the unwrapped program); an
  unreachable one (refuses in a measured **~3ms** — immediate
  connection refusal, not a hang); a genuinely hung one, built to
  actually test the timeout rather than assume it (refuses in a
  measured **~10.25s**, correctly bounded by the configured 10s
  `ureq` timeout); and a reachable-but-malformed one (refuses
  instantly). The first three are automated end-to-end in
  `launcher/tests/phone_home.rs` (which builds real `license-server`
  and `launcher` binaries on demand, having confirmed directly that
  Cargo's `CARGO_BIN_EXE_*` mechanism only ever covers a binary within
  the *same* package); the hung-server case is verified manually and
  recorded rather than added to the routine suite, specifically so it
  doesn't tax every ordinary `cargo test` run by 10 extra seconds for
  coverage the connection-refused case already exercises at the
  error-propagation level. Stated as plainly as everything else this
  project claims: this is **not** per-customer licensing — one secret
  covers every build, so a single successful capture of it returns a
  fully offline attacker to exactly Phase 6g's own original gap for
  every build that secret was ever used with, the direct, named
  consequence of the owner's own "no licensing-infrastructure budget"
  decision, not an oversight. This AI session also has no deployment
  credentials for any hosting platform and no working local Docker
  daemon, so the new `license-server/Dockerfile` and
  `license-server/DEPLOYMENT.md` are believed correct by inspection,
  not proven by actually deploying anything — stated plainly rather
  than silently assumed away. See ROADMAP.md's Phase 7c entry for the
  full design and every real measured number.
- ✅ **Phase 8 — red-team pass #2, open-ended per the owner's own
  "keep looking, no fixed limit" instruction** (actual: ~9h).
  8a: a full, external, measured break of a real shipped Phase 7c
  build — `LICENSE_SERVER_URL` via plain `strings` (not obfuscated,
  unlike every other embedded secret since Phase 1); `CIPHERTEXT` and
  `NONCE` by entropy analysis (three honest false starts documented,
  including a miscalibrated threshold and a CLI-argument bug caught
  mid-investigation); and — after an exhaustive 457,391-offset
  brute-force search *first wrongly concluded* `KEY_MATERIAL` was
  statically unrecoverable, a conclusion this document is correcting
  in place rather than leaving to stand — the real finding once a
  12-byte nonce/ciphertext boundary bug was found and fixed: the exact
  same static brute force recovers `KEY_MATERIAL` too, in 30,049
  attempts, with **no debugger and no program execution needed at
  all**. Root cause, measured not assumed: unlike the original Phase
  6b/6g key (stack-synthesized, invisible to a data-section dump),
  Phase 7c's `KEY_MATERIAL` is referenced by address from two call
  sites, so the compiler places it as one plain addressable `.rodata`
  array. A separate, independent dynamic route (an `LD_PRELOAD` shim
  defeating `anti_debug`'s one-shot self-ptrace check — real, and a
  precise finding that only one of its four nominal layers actually
  guards this call site) reaches the identical key by a different
  method, confirming the static result, but turned out not to be
  necessary for the break at all. Reusable scripts committed under
  `redteam/phase8-phone-home-break/`.
  **8b**, picked up immediately since 8a flagged it as the top
  priority: two plausible-sounding fixes (passing both halves by
  value instead of by reference; an explicit per-byte copy loop) were
  tried first and **measured to do nothing at all** — rustc/LLVM
  canonicalizes all three shapes back into the same vectorized load
  from one constant, confirmed by re-disassembling after each attempt
  rather than assumed fixed. What actually changes the embedded value:
  splitting it at the source into two independent random shares
  (`KEY_MATERIAL_ENC`, `KEY_PAD`), XORed together only at runtime
  behind `std::hint::black_box` (needed because a plain XOR of two
  `const`s is itself foldable back into the original value at compile
  time — also measured, not assumed). Re-running 8a's exact brute
  force against a freshly rebuilt real fixture now finds **nothing** —
  457,379 offsets, zero matches. But stated with the same honesty as
  everything above: two further attempts at a *blind pairwise* version
  of that same scan (narrowing candidates by "every byte non-ASCII,"
  then by per-window entropy) were **also tried and also failed** —
  not because the split is unbreakable, but because 32 bytes is too
  small a sample for either simple statistic to usefully separate real
  randomness from ordinary compiled data, measured directly on this
  project's own real binary both times. Far more importantly: anyone
  who actually disassembles `run_embedded_payload` reads both shares'
  addresses straight off two adjacent pairs of vector-load
  instructions, no search of any kind — automated end-to-end in the
  new `extract_key_shares_via_disasm.py`, which recovers the real key
  and decrypts the real payload in well under a second, zero brute
  force. **The honest bottom line: 8b closes exactly one class of
  attacker — a blind, statistics-only scanner, i.e. 8a's own original
  method — and no other.**
  **8c**, picked up as that real fix rather than left scoped a third
  time (Phase 10's own "what's next" had named it again without
  attempting it): a new `obfuscate_bytes!` proc-macro, a sibling to
  `obfuscate_str!` in `vm-macro`, hides `local_half` the same per-byte
  VM-scattered way every string secret in this project already gets
  hidden — same mechanism, parses a byte-array literal instead of a
  string and returns `[u8; N]` instead of `String`, no UTF-8 round-trip
  forced onto raw key material. `LICENSE_SERVER_URL` gets the same
  treatment via `obfuscate_str!` directly, needing no new macro at
  all — the item 8a's own entry scoped separately, folded into this
  one change once that became obvious. 8b's XOR split is superseded
  entirely, not kept underneath: a plain `const` and an XOR-split pair
  of them share the same root cause (any contiguous, statically-
  readable byte sequence in the binary is findable), so splitting it
  only ever multiplied the attacker's reads by two, never closed the
  real gap. Verified against a freshly rebuilt real phone-home
  fixture with this project's own existing attacker tools, completely
  unmodified: `extract_key_shares_via_disasm.py`, which previously read
  both XOR shares' addresses off two adjacent vector loads with zero
  search, now finds 3 32-byte-shaped load sites total, all 3 excluded
  as readable strings, **0 non-text candidates left**; 8a/8b's own
  exhaustive single-array brute force, re-run to completion (not cut
  short), tries 454,435 offsets across each of 2 window candidates ×
  2 nonce orientations — **zero matches across all four, 1,817,740
  total offset-trials**. A new permanent regression test
  (`obfuscate_bytes_round_trips_exactly` in `example/src/main.rs`)
  covers the full `0x00..=0xff` byte range `obfuscate_str!`'s own test
  structurally can't reach; `cargo test --workspace` and
  `cargo clippy --workspace --all-targets -- -D warnings` both stay
  clean. Stated as plainly as everything else here: this is still
  XOR-based decoding underneath the VM scatter, same as
  `obfuscate_str!` always was — moving *how* the XOR is computed into
  the VM raises the cost of *finding* it, not the cipher's own
  cryptographic strength. See ROADMAP.md's Phase 8 entry for the full,
  corrected account, including every verification step and the two
  negative results (8a, 8b) written up in full rather than quietly
  dropped.
- ✅ **Phase 9 — hardening `license-server`: rate limiting and
  forensic logging** (actual: ~1.5h). Stated up front, same as every
  other defense in this project: nothing here stops the one request a
  determined attacker who already has the server's URL needs — that
  has been true, and named, since Phase 7c, and Phase 9 doesn't change
  it. What it adds, on the one sensitive route only (`GET
  /v1/key-half` — deliberately **not** `/healthz`, which a platform's
  own liveness probe can hit every few seconds, where the same
  treatment risked either log noise or a probe tripping its own limit
  and the platform mistaking a healthy process for a dead one): a
  per-source-IP cap (default 10 requests / 300s, keyed on the real TCP
  peer address) and a whole-process cap (default 120 requests / 60s),
  both overridable via new `VMG_RATE_LIMIT_*` env vars — real value
  independent of stopping a skilled attacker, since it bounds
  automated/accidental mass harvesting and protects this tiny server's
  own availability from a flood, while being honest that a patient
  attacker spread across enough source addresses defeats the per-IP
  half the same way any identity-less rate limit can be. Alongside it,
  structured forensic logging of every `/v1/key-half` request
  (timestamp, the real peer address, the outcome, and whatever the
  client sent as `X-Forwarded-For` — recorded under a field named
  `x_forwarded_for_unverified` and never trusted for the rate-limit
  decision itself, since any client reaching the process directly can
  put anything at all in that header) to stderr always, and optionally
  to a local file (`VMG_ACCESS_LOG_PATH`) — the part that matters most
  given the first sentence above: since this process cannot prevent a
  determined single theft, the next best thing is making sure it
  leaves a trace the owner can actually notice. A real self-inflicted
  hole was caught and closed before it shipped, not after: the first
  draft formatted the attacker-controlled `X-Forwarded-For` value
  straight into a JSON log line with no escaping, which a crafted
  header could have used to forge adjacent log entries — exactly the
  kind of thing this logging exists to help detect. Fixed with a
  small, dedicated JSON-string escaper, unit-tested directly against a
  log-injection-shaped input. 7 new tests (12 total in the crate,
  up from 5): fixed-window rate-limiter behavior — allows up to the
  max then rejects, resets after its window elapses, tracks separate
  IPs independently, a global cap trips across different IPs even when
  each is individually under its own limit — all driven by a synthetic
  future `Instant` passed directly in rather than any real
  `std::thread::sleep`, so the whole suite runs in **0.00s**; plus a
  real-socket integration test (reusing the exact `handle_request`
  function `main()` itself calls) confirming an actual `200, 200, 429`
  sequence with a real `Retry-After` header once a tight per-IP limit
  is configured. `cargo clippy --workspace --all-targets -- -D
  warnings` stays clean across the whole workspace, not just this
  crate. See ROADMAP.md's Phase 9 entry for the full account,
  including a real (compiler-caught, not test-caught) mistake made and
  fixed along the way.
- ✅ **Phase 10 — red-team pass #3: a dependency audit, and a real
  direct binary patch** (actual: ~4.75h, including 10d). **10a**: `cargo audit` against
  this workspace (installed fresh this session), confirmed via
  `--json` output: 82 dependencies scanned against 1,338 advisories,
  **0 vulnerabilities, 0 warnings** — worth running now specifically
  since `ureq`/`rustls`/`hkdf`/`tiny_http` were all added across Phases
  7c–9 and had never been audited before. **10b**: picking up the one
  genuinely untried attacker technique named in Phase 9's own "What's
  next" — not `LD_PRELOAD` syscall interception (8a's Step 5), not
  static-only extraction (8a/8b), but directly patching the shipped
  **file**, the classic "crack a binary" move. `vm_core::run` combines
  three signals (`is_being_traced()`, `chunk_was_tampered()`,
  `control_tables_were_tampered()`) into one boolean gating
  `corrupt_under_observation` — disassembling a real release build
  found that gate compiled down to one conditional jump (`jne`, 2
  bytes), and changing its single opcode byte to an unconditional
  `jmp` makes every future run of that one patched file return correct
  output on every call, **even under a real, live `gdb` attach from
  before `main` begins, with zero shims or interception**. Measured
  both ways against `example`'s own twelve-function multi-signal
  oracle: wrong output on all twelve, unpatched, under real `gdb`;
  correct on all twelve, patched, under the identical real `gdb`
  attach; byte-identical to the untouched baseline when run without a
  debugger at all. Checked for real, not assumed, against all three of
  this project's own existing integrity mechanisms: Phase 6a's
  `code_watch_tripped` explicitly watches `vm_core::run` itself, yet
  structurally cannot see this patch, for two independent, measured
  reasons (it sits 1,265 bytes into the function against a 128-byte
  watch window; and a snapshot-*at-first-use* design has no "before" to
  compare against a file already patched prior to the process
  starting) — and `anti_tamper`/`binary_integrity`'s checks are
  irrelevant for a third, separate reason (both checksum specific data
  tables, never this function's own compiled code). A real structural
  response — most plausibly a build-time golden checksum over `run`'s
  own bytes, extending Phase 6e's existing data-table approach to code
  — is named as the honest next option, not yet chosen or built. See
  ROADMAP.md's Phase 10 entry and `redteam/phase10-binary-patch/` for
  the full account, the annotated disassembly, and the reusable,
  byte-pattern-based (not hardcoded-offset) patcher script. **10c**: a
  smaller, separate finding noticed while 10a's result was still
  fresh — `Cargo.lock` had been `.gitignore`d since this repository's
  very first commit (right for a published library, wrong for the two
  real binaries this workspace actually ships), meaning 10a's clean
  audit result described only whatever happened to be resolved on
  disk at the time, with no guarantee a different machine's build
  reproduces it. Fixed by committing the real lockfile, verified first
  via `cargo check --workspace --locked` (passed cleanly — committing
  it changes nothing about what builds today, only pins it against
  tomorrow). **10d**: 10b's own named structural response, resolved —
  built where buildable, honestly concluded where not. `code_watch`'s
  window moved from a shared 128 bytes to one measured tier per
  watched function (`run` 3072, `is_being_traced` 3584,
  `probe_via_self_ptrace` 768, `chunk_was_tampered` 128), after
  measuring that a first, simpler uniform-4096 version cost +79%/call
  — not a 6e-style noise-level effect — against the tiered version's
  +46%, for identical real coverage; a new permanent test proves what
  this actually buys (a **live**, post-baseline patch deep in a
  function, now caught), and re-running 10b's own patch script plus a
  real `gdb` attach against this exact widened build confirms,
  honestly, that 10b's own specific pre-execution file patch is
  **still** not caught — width and timing are independent causes, and
  this closes only one. The other half — a build-time golden checksum
  over `run`'s own code — was researched for real rather than reasoned
  about alone: Phase 6e already found this needs a two-pass build or
  cross-platform post-link patching this project's blocked CI can't
  verify (an infrastructure gap, not a rejected idea); Wurster, van
  Oorschot & Somayaji (2005) prove no purely in-process check survives
  an attacker with OS/kernel-level privilege, unconditionally, with or
  without that infrastructure; a real patent (US7287166B1) confirms
  the technique itself — baseline embedded pre-distribution, optionally
  asymmetrically signed — is the legitimate, standard one. Concludes
  "not closeable from here" for two distinct, sourced reasons, correcting
  this section's own first attempt at this argument in place. See
  ROADMAP.md's Phase 10d entry for the full account.
- ⚠️ **Phase 11 — red-team pass #4: lifting `obfuscate_str!`/
  `obfuscate_bytes!` secrets straight off the disassembly** (actual:
  ~5h). Turns Phase 10's standing "keep looking" instruction on 8c's
  own fix specifically — every later phase has been treating 8c as
  closing `local_half`/`LICENSE_SERVER_URL`'s exposure; this phase
  checks whether `obfuscate_str!`/`obfuscate_bytes!` itself actually
  resists a disassembly-only attacker, or just looks different to the
  two specific attacks already tried against it (8a/8b). **The
  mechanism**: VM execution hides *how* each byte's cipher/key pair
  gets XORed, never the construction of the two literal bytes
  themselves — they're Rust source-level constants at the macro's own
  expansion site, which the compiler must still materialize as plain
  operands somewhere for the generated code to use, before
  `vm_core::run` is ever called; none of `is_being_traced`/
  `chunk_was_tampered`/`control_tables_were_tampered`/`code_watch` are
  anywhere near this. **The tool**
  (`redteam/phase11-vm-lift/extract_obfuscate_str_secret.py`), built
  through two real iterations, not assumed to work on the first try: a
  simple adjacent-literal scan, proven first on an isolated
  `obfuscate_str!("HELLO")` test crate, recovered only 31 of 37 bytes
  of `example`'s own real embedded demo secret — traced to LLVM's own
  CSE reusing one literal's stack slot across two call sites, breaking
  positional adjacency; rewritten as a proper linear data-flow pass
  over stack slots and registers, re-run, and still 2 bytes *wrong* —
  traced to a second wrinkle, a 128-bit SSE move relocating a `{tag,
  value}` pair in one instruction a scalar-only tracer can't see.
  Fixed, re-run a third time: **37 of 37 bytes, zero errors.** **The
  real target**: a freshly built, real Phase 7c/8c phone-home fixture
  (a real `license-server`, a real `example` payload, a real
  `launcher` release build, all three `VMG_*` env vars genuinely set,
  sanity-checked to run correctly first). The same unmodified tool
  recovers `license_server_url()` (22/22 bytes exact) and
  `local_half()` (the real `KEY_MATERIAL`, 32 raw bytes) straight from
  `launcher`'s own compiled code, zero execution. A second script
  (`break_phone_home_via_vm_lift.py`) then fetches the one
  legitimately-public server half over an ordinary `GET
  /v1/key-half`, HKDF-derives the real key exactly as
  `combine_key_halves` does, and **decrypts the real embedded
  `example` payload on the first try** — 679,736 bytes, confirmed
  byte-for-byte and SHA-256-identical to the original; `ChaCha20Poly1305`
  is AEAD, so a wrong key fails outright, making this conclusive, not
  heuristic. **What this means for 8c's own claim**: 8c's own "what
  this does not claim" sentence — VM-scattering raises the cost of
  finding these values, it does not make the cipher cryptographically
  stronger — was right, and this phase is the direct, measured
  demonstration of exactly that sentence: real cost (Phase 6g's
  original break was a one-line regex; this one needed a ~250-line
  data-flow tracer and two rounds of real compiler-wrinkle debugging),
  but not a categorical barrier, because the limit is the same
  unconditional one Phase 10d names via Wurster/van Oorschot: a value
  fully fixed at compile time by information already in the shipped
  artifact is, in full, inside that artifact, and no obfuscation of
  *how* it's computed changes that. **What stays sound**: Phase 7c's
  actual key-split (the server half is never embedded, never
  recoverable from the binary alone — this phase's own exploit still
  needed one real, loggable network request) and Phase 9's
  rate-limiting/logging on exactly that request. **What's next**: an
  owner-level option this surfaces rather than a bug to patch — a
  phone-home build already refuses to run without the network either
  way, so the embedded local half buys no offline-availability benefit
  a server-only key wouldn't equally provide; shrinking or eliminating
  it is a real, available option, named for the owner's own decision
  the same way Phase 7c's original split was. See ROADMAP.md's Phase
  11 entry for the full account and every measured number.
- ✅ **Phase 12 — acting on 11c's own finding: removing the embedded
  local half, for real, at compile time** (actual: ~2h). Phase 11 left
  this as an owner-level decision, not a default either way; told what
  it found and asked, the owner said "whatever seems right to you,
  update me" — taken as the delegation it plainly was, acting only on
  11c's own already-written recommendation. **The change**:
  `local_half()` and the HKDF-SHA256 combination step are gone
  entirely — a phone-home build's real key now lives only on
  `license-server` and is fetched whole, never derived from a local
  fragment. **The rename**, a clean break rather than a versioned
  addition (`DEPLOYMENT.md`'s own disclaimer already states nothing
  under the old names was ever actually deployed):
  `VMG_SERVER_KEY_HALF_HEX`/`/v1/key-half`/`half_hex` become
  `VMG_FULL_KEY_HEX`/`/v1/payload-key`/`key_hex`, consistently across
  `launcher` and `license-server`. **The mechanism**: the phone-home/
  non-phone-home split is now a genuine `#[cfg(phone_home)]` the
  compiler enforces, via a `cargo::rustc-cfg=phone_home` directive
  `build.rs` emits only when both `VMG_FULL_KEY_HEX`/
  `VMG_LICENSE_SERVER_URL` are set — not the previous runtime branch,
  which compiled both the embedded-key path and the network-fetch path
  into every binary regardless of which one ran. Verified directly
  against freshly built real binaries, not inferred from the `#[cfg]`
  alone: a phone-home build's raw key is nowhere to be found by
  searching the binary; a non-phone-home build contains no
  `/v1/payload-key` route string at all. **The honest cost**: six unit
  tests on now phone-home-only helpers no longer compile under a plain
  `cargo test --workspace` — covered instead, as always, by
  `launcher/tests/phone_home.rs`'s real nested-build end-to-end test.
  **What's unaffected**: Phase 7c's actual key-split architecture and
  Phase 9's rate-limiting/logging on the one remaining network
  request; Phase 8/11's own red-team tooling, left untouched as
  history, now correctly finds nothing against this fixture, by
  elimination rather than a new disguise. `cargo build`/`test`/`clippy` all clean. A same-session follow-up:
  once `cargo audit` finished installing (too slow to hold up the
  main commit), running it found two real, very recent advisories
  (`RUSTSEC-2026-0381`/`0382`, dated days before this session) in
  `rustls-webpki`/`webpki-roots` — a certificate-validation weakness,
  pre-existing since Phase 7c and unrelated to this phase's own
  changes, but directly relevant to this project's one real network
  hop. Fixed in the same session via `cargo update -p rustls-webpki -p
  webpki-roots` (both within already-depended-on semver ranges, no
  `Cargo.toml` change); re-verified clean: **71 dependencies, 0
  vulnerabilities**. See ROADMAP.md's Phase 12 entry for the full
  account.

## Quick look

```rust
use vm_macro::{virtualize, obfuscate_str};

#[virtualize]
fn is_valid_license(code: i64, checksum: i64) -> bool {
    let computed = (code * 31 + 7) % 97;
    if computed == checksum { true } else { false }
}

fn main() {
    let key = obfuscate_str!("sk_live_do_not_ship_in_cleartext");
    println!("{}", is_valid_license(10, 26)); // -> true
}
```

The compiled binary contains none of `is_valid_license`'s real logic as
native instructions — only a `vm_core::Chunk` (bytes + a constant pool)
that gets interpreted through `vm_core::run` the same way every other
virtualized function in your program does.

## Try it yourself

```sh
cargo test --workspace     # unit tests
cargo run -p example       # see it work end to end
```

## Project layout

- `vm-core/` — the VM engine: instruction set, interpreter, bytecode
  builder API. No proc-macro, no `syn` — this crate is what actually
  ships inside your protected binary.
- `vm-macro/` — `#[virtualize]` and `obfuscate_str!`, the compile-time
  code generators. This crate only runs *during your build*; none of
  its code (or its `syn`/`quote` dependencies) ends up in the shipped
  binary.
- `example/` — a runnable demo crate showing both macros in use.

## License

MIT — see [`LICENSE`](./LICENSE).
