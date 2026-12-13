# Phase 10b: a real, direct binary patch against `vm_core::run`'s anti-debug/anti-tamper gate

Read ROADMAP.md's Phase 10 entry first — this README is just how to
re-run things, not the full why or the full annotated disassembly
walk-through.

**Headline finding:** a single byte, changed once in a shipped
release binary (no source change, no rebuild, no LD_PRELOAD, no
runtime interception of any kind), makes `vm_core::run` return its
*correct, uncorrupted* result on every call, **even while a real
debugger is genuinely attached from before the program's first
instruction runs**. This is a different attacker technique from every
other one this project has measured so far: Phase 8a's dynamic route
intercepted a *syscall* (`ptrace`, via `LD_PRELOAD`) without ever
touching the binary's own bytes; this patches the *file* once, and
every future run of that one patched copy is affected, debugger or
not.

## What's here

- `patch_out_corruption.py` — finds the exact instruction sequence
  that ORs `is_being_traced()` / `chunk_was_tampered()` /
  `control_tables_were_tampered()` together and branches on the
  result, by byte-pattern (not a hardcoded address — see its own
  module doc comment for why), and flips the one conditional-jump
  opcode byte that gates entry to `corrupt_under_observation` into an
  unconditional jump. Verified end to end against this project's own
  real `example` release binary: exactly one match found, at the
  exact address independently derived by hand first (see ROADMAP.md's
  Phase 10 entry for that derivation).

## Usage

```bash
cargo build --release -p example
python3 redteam/phase10-binary-patch/patch_out_corruption.py \
    target/release/example /tmp/example_patched
chmod +x /tmp/example_patched

# Baseline: unpatched, under a real gdb attach from the start -- every
# virtualized call's output is wrong (flipped bools, perturbed
# numbers), confirming detection genuinely fires with no shim involved:
gdb -q -batch -ex "set follow-fork-mode parent" -ex run -ex quit \
    target/release/example

# The actual break: same real gdb attach, patched binary -- every
# virtualized call now prints its correct value despite being traced:
gdb -q -batch -ex "set follow-fork-mode parent" -ex run -ex quit \
    /tmp/example_patched
```

`set follow-fork-mode parent` matters: `probe_via_self_ptrace`'s own
implementation forks a child that attempts `PTRACE_ATTACH` on the
parent as the actual detection mechanism (see ROADMAP.md's Phase 10
entry and `vm-core/src/anti_debug.rs` itself) — without this gdb
setting, gdb's default of following the *child* into that short-lived
forked process is harmless but noisy. Either way, the parent is what
prints the output being checked.

## Why this isn't a bug in `code_watch_tripped` (Phase 6a) — measured, not just reasoned about

The patched byte sits inside `vm_core::run` itself, one of the four
functions Phase 6a's self-integrity watch names explicitly. Two
independent, both real reasons this patch is still never seen by it,
confirmed by the real test above (the patched binary's output is
correct under gdb on *every* call, including calls after the first,
which is also when `code_watch_tripped()` itself gets checked):

1. **The patched byte is 1265 bytes into a function with only a
   128-byte watch window.** `code_watch` only ever compares each
   watched function's *first* `WATCH_WINDOW_LEN` (128) bytes against
   their own baseline — by design, documented in its own module doc
   comment as a known, named trade-off. This patch sits at `run`'s
   own `+0x4f1` (1265 decimal), nowhere near that window, for *any*
   build with materially this same codegen — not a coincidence this
   script relies on, just the honest reason a 128-byte window was
   never going to see a patch deliberately placed in a long function's
   tail.
2. **A pre-execution file patch has no "before" for a snapshot-based
   check to compare against.** `code_watch`'s baseline is captured
   from whatever bytes are *actually loaded* the first time any check
   in that module runs — if the file was already patched before the
   process ever started, the "clean" baseline it captures *is* the
   patched bytes. There is no transition left to notice. This isn't
   specific to this one patch site either — it's a structural
   property of any snapshot-at-first-use integrity check against a
   patch applied before the process exists, already named in that
   module's own doc comment ("a sufficiently informed attacker who
   controls when and how they patch can still win").

Neither `anti_tamper::chunk_was_tampered` nor
`binary_integrity::control_tables_were_tampered` are in play here
either, for a third, unrelated reason: both checksum *data* (the
bytecode `Chunk`'s own bytes; a handful of native-junk/opcode lookup
tables) built-time-sealed against a baseline, never `vm_core::run`'s
own compiled machine code. This patch touches none of that data.

## What this does not mean

This is one native anti-debug/anti-tamper mechanism, in one specific
place, against one specific (if realistic) attacker technique. It
says nothing about `launcher`'s separate phone-home key-splitting
machinery (Phase 7c/8/9 — a different system entirely, which does not
currently call `vm_core::run` at all), and it does not mean every
`#[virtualize]`-protected function is now unprotected in every sense —
the bytecode itself is still mutated/junk-laden/dispatch-obfuscated
(Phases 2/3/5/6c), and all of that is untouched by this one patch.
What it does mean, stated as plainly as everything else in this
project: `corrupt_under_observation`'s single combined gate is a
single point of failure for *detection actually mattering*, and a
real, skilled attacker who finds it once can neutralize all three of
this project's native detection signals at once with one byte, in a
way none of this project's own other integrity mechanisms are
positioned to see.
