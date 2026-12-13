# Phase 8: breaking a shipped phone-home `launcher` build

Reusable versions of the scripts behind ROADMAP.md's Phase 8 section
("red-team pass #2: demonstrating Phase 7c's own limitations for
real"). Read that section first — this README is just how to re-run
things, not the full why or the full account of what was tried and
failed along the way.

**8a's headline finding, corrected in place in ROADMAP.md after an
initial wrong conclusion:** a Phase 7c phone-home build's entire
payload — `LICENSE_SERVER_URL`, `CIPHERTEXT`, `NONCE`, and the local
key half (then embedded as one plain field called `KEY_MATERIAL`) —
was recoverable by pure static analysis alone, given the shipped
binary file and one ordinary HTTP request. No debugger, no execution
of the target binary, no `anti_debug` bypass was actually necessary.

**8b's headline finding, equally honest about its own limits:** the
local half is now embedded as two independent XOR shares
(`KEY_MATERIAL_ENC`, `KEY_PAD`), recombined only at runtime behind
`std::hint::black_box`. This closes 8a's own exhaustive *single-array*
scan — measured, not assumed: 457,379 offsets, zero matches against a
real rebuilt fixture — and nothing more. Two further attempts at a
*blind pairwise* version of that scan (no disassembly) were tried and
also failed, for a real structural reason (see below), not a tooling
bug. Actual disassembly still reads both shares off directly, no
search of any kind, in well under a second.

## What's here

- `locate_payload_sections.py` — dumps `.rodata`/`.data.rel.ro`/`.data`
  from a shipped binary, finds `CIPHERTEXT` by entropy (it's
  statistically indistinguishable from random; ordinary compiler data
  isn't), works out whether `NONCE` sits immediately before or after
  it, and (with `--try-key-material`) exhaustively brute-forces every
  byte offset in all three sections as a single-array key candidate,
  using a real HKDF-combine-then-AEAD-decrypt attempt as the oracle —
  a wrong guess simply fails to authenticate, so a successful
  decryption is conclusive proof, not a heuristic match. Against an
  8a-era build this finds the key; against an 8b-era build this
  correctly reports no match, because there is no longer a single
  plain array to find. A `--try-key-material-pairs` mode was built,
  tried, and deliberately **not** kept — see the long comment in this
  file where that code used to live for exactly why both candidate-
  narrowing heuristics tried turned out to be unusable at this sample
  size, measured rather than assumed.
- `extract_key_shares_via_disasm.py` — the real, practical way an
  8b-era build actually gets broken: finds `run_embedded_payload` in
  the disassembly, finds the two adjacent pairs of 16-byte vector
  loads inside it (filtering out the function's own vectorized
  error-message strings, which show up the same way), XORs the two
  real shares, and — given `--server-url` — fetches the server half
  and decrypts the real payload. No brute force anywhere in this
  script.
- `fake_ptrace.c` — a 9-line `LD_PRELOAD` shim that defeats
  `vm_core::anti_debug`'s one-shot self-ptrace check, for the dynamic
  route (see ROADMAP's 8a Step 5 — real, and independently confirms
  the same key, but not actually needed given either script above).
- `extract_key_via_gdb.py` — the gdb driver script that dumps the
  live, already-HKDF-derived key straight out of a running (and
  `fake_ptrace.so`-unblocked) process's stack.

## Usage

```bash
# Step 1: find the license server URL (not obfuscated, see ROADMAP)
strings -a /path/to/shipped_launcher | grep -iE "http://|https://|:[0-9]{4,5}"

# Step 2+4, single-array case (8a-era builds; correctly finds nothing
# against an 8b-era build -- that's the point, see extract_key_shares
# below for what still works against one):
python3 locate_payload_sections.py /path/to/shipped_launcher <plaintext_len> \
    --server-url http://<recovered-url> --try-key-material

# Against an 8b-era build, the disassembly route instead:
python3 extract_key_shares_via_disasm.py /path/to/shipped_launcher <plaintext_len> \
    --server-url http://<recovered-url>
```

`<plaintext_len>` is the size of the embedded `example` payload before
encryption — known to the owner building the fixture; an attacker
without it can still eyeball the entropy-plateau printout by running
`locate_payload_sections.py` with `--try-key-material` omitted first.

For the dynamic (not-actually-necessary-but-real) route:

```bash
gcc -shared -fPIC -o fake_ptrace.so fake_ptrace.c
LD_PRELOAD=$PWD/fake_ptrace.so BREAK_OFFSET=0xeb8 DUMP_RSP_OFFSET=0x90 \
    gdb -q -batch -x extract_key_via_gdb.py /path/to/shipped_launcher
```

`BREAK_OFFSET` and `DUMP_RSP_OFFSET` are specific to the exact
compiler/dependency versions a given build used — see
`extract_key_via_gdb.py`'s own docstring for how to re-derive them for
a different build rather than assume these exact values still hold.

## Why the "blind pairwise scan" idea doesn't work, measured not assumed

Once 8b split the local half into two shares, the obvious next
attacker step is narrowing `.rodata` down to a small set of "looks
like a real random share" 32-byte windows and trying every pair. Two
different narrowing heuristics were actually built and run against
this project's own real binary, not just reasoned about:

- **Require every byte in the window to be "non-boring"** (outside
  printable ASCII and common padding/whitespace values). Yields a
  tractable candidate set (51 windows, 1,275 pairs on the real
  fixture) — and misses the real shares entirely. A genuinely random
  32-byte array has, in expectation, about 12–13 "boring" bytes by
  pure chance (confirmed directly: 15 of 32 for each real share in
  this project's own fixture). Requiring zero doesn't find real
  randomness; it excludes it.
- **Per-window Shannon entropy above a fresh-random-control floor**
  (the same control-relative idea that correctly finds the ciphertext
  plateau, just at a much smaller block size). Measured directly: at
  only 32 samples from a 256-symbol alphabet, this statistic is too
  weak to be selective — over 80% of this project's own real `.rodata`
  passes the same floor both real shares pass. Not a usable candidate
  set; exhaustively pairing it is computationally infeasible, not just
  slow.

Neither is shipped as working code here, on the same principle this
whole project applies elsewhere: a "security test" that can't actually
distinguish anything is worse than no test, because it looks like
coverage that isn't there.

## Why this matters going forward

Per ROADMAP.md's Phase 8b "What's next": the real fix is routing the
local-half reconstruction through the same `vm_core::run()` VM-
interpreter obfuscation every other embedded secret in this project
already gets (via the `obfuscate_str!` macro pattern), so there is no
small, disassembly-findable instruction pattern to read off at all —
not yet done, scoped as its own task. Re-running both
`locate_payload_sections.py --try-key-material` *and*
`extract_key_shares_via_disasm.py` against a future build is the
regression test for that fix: both should report no match/no usable
pair once it actually lands, not just once the code "looks" different.

## Phase 8c: that fix landed — re-run, not just re-read

A new `obfuscate_bytes!` macro (sibling to `obfuscate_str!`, see
vm-macro/src/lib.rs's own doc comment) now hides `local_half` the same
per-byte VM-scattered way every string secret in this project already
gets hidden, and `LICENSE_SERVER_URL` is hidden via `obfuscate_str!`
directly. Phase 8b's XOR split (`KEY_MATERIAL_ENC`/`KEY_PAD`) is gone
entirely, not layered underneath this — see ROADMAP.md's Phase 8c
entry for the full account of why superseding it, rather than keeping
both, is the right call.

Both regression tests this README already named above were actually
re-run against a freshly rebuilt real phone-home fixture (same
process every phase here has used: a real `license-server`, a real
`example` payload, a real `launcher` release build), not just assumed
to pass because the code "looks" different:

- `extract_key_shares_via_disasm.py`: finds 3 32-byte-shaped load
  sites in `run_embedded_payload` total, all 3 excluded as readable
  compiled-in strings, **0 non-text candidates** — the exact two
  adjacent vector loads this script used to read the real shares off
  directly, in well under a second, are simply not there anymore.
- `locate_payload_sections.py --try-key-material`: the same exhaustive
  single-array brute force 8a/8b both used, re-run to full completion
  (not cut short) against the new build — **no match**, confirming
  the single-array case stays closed exactly as it already was after
  8b, not reopened by this change.

See ROADMAP.md's Phase 8c entry for the exact offset counts from this
specific re-run.

## Phase 11: these two scripts stay closed, but `obfuscate_bytes!` itself didn't

Both scripts above were re-run, unmodified, against a Phase 11 fixture
and still correctly report no match/no candidates — neither is what
Phase 11 supersedes. But `obfuscate_bytes!`/`obfuscate_str!` itself
(what 8c switched *to*, once these two attacks stopped working) turns
out to be reachable by a different, real, disassembly-only technique:
see `redteam/phase11-vm-lift/` and ROADMAP.md's Phase 11 entry. Short
version: VM execution hides how `local_half`'s cipher/key bytes get
XORed, not the two literal bytes themselves, which a proper data-flow
trace over the generating code reads off directly — recovering both
`local_half` and `license_server_url` from a real `launcher` binary
and using them to actually decrypt the real embedded payload. Phase
7c's actual key-*split* (the server half you still had to fetch from
`fetch_server_half` above) is untouched by this; it's specifically
8c's own additional layer that turns out to buy less than it looked
like.
