# Phase 11: lifting `obfuscate_str!`/`obfuscate_bytes!` secrets straight off the disassembly

Read ROADMAP.md's Phase 11 entry first — this README is just how to
re-run things, not the full why or the full account of the two
compiler wrinkles found and fixed along the way.

**Headline finding:** `obfuscate_str!`/`obfuscate_bytes!` (this
project's own Phase 8c fix for `KEY_MATERIAL`/`LICENSE_SERVER_URL`,
and the mechanism every other embedded secret in this project uses)
hides *how* a secret's cipher/key bytes get XORed together — inside a
real VM interpreter call — but not the two literal bytes themselves,
which are Rust source-level constants at the macro's own expansion
site and so must be materialized as plain operands in the generating
function's own compiled code, before the VM is ever invoked. Both
scripts here recover secrets by reading and symbolically replaying
those operands off an ordinary disassembly — zero execution of the
target binary, zero involvement of `vm_core::run` or any of this
project's anti-debug/anti-tamper checks, no brute force anywhere.

## What's here

- `extract_obfuscate_str_secret.py` — the core tool. Finds a named
  function's `obfuscate_str!`/`obfuscate_bytes!` decode loop and runs
  a small linear data-flow pass over it: tracks what literal currently
  lives in each `[rsp+N]` stack slot and each general-purpose/XMM
  register as it walks the instructions in address order, propagating
  through every `mov`/`movupd`/`movapd`-style copy, and resolves every
  `load_const` call site this way — whether the value was written
  fresh right before the call or prepared much earlier and reused
  (LLVM's own CSE does this whenever two macro-expansion sites need
  the same literal byte, which is likely well before 37 random bytes
  by the birthday bound, and was hit directly against this project's
  own real binary). Learns the build-specific tag register and
  `load_const` call-target address automatically (by bootstrapping
  off a handful of unambiguous adjacent-literal sites) rather than
  hardcoding either.
- `break_phone_home_via_vm_lift.py` — the full, real-stakes
  end-to-end attack: runs the extractor against a real `launcher`
  binary's `payload::license_server_url`/`payload::local_half`, then
  fetches the one legitimately-public server half over an ordinary
  `GET /v1/key-half`, derives the real payload key via the same
  HKDF-SHA256 `combine_key_halves` uses, and attempts a real
  `ChaCha20Poly1305` decrypt of the embedded payload with the result.
  `ChaCha20Poly1305` is AEAD — a wrong key fails authentication
  outright, so a successful decrypt is conclusive proof, not a
  heuristic match.

## Usage

```bash
# The tool alone, against any obfuscate_str!/obfuscate_bytes! call site:
python3 extract_obfuscate_str_secret.py BINARY FUNCTION_NAME_SUBSTR [--expect-len N]

# e.g. against example's own real embedded demo secret:
cargo build --release -p example
python3 extract_obfuscate_str_secret.py ../../target/release/example \
    "7example4main" --expect-len 37
```

For the real phone-home break, build a real fixture first (the same
process every Phase 8 script's own README already uses):

```bash
cd ../..  # repo root
SERVER_HALF=$(openssl rand -hex 32)
cargo build --release -p license-server -p example
VMG_SERVER_KEY_HALF_HEX="$SERVER_HALF" PORT=18080 ./target/release/license-server &

VMG_PAYLOAD_PATH="$(pwd)/target/release/example" \
VMG_SERVER_KEY_HALF_HEX="$SERVER_HALF" \
VMG_LICENSE_SERVER_URL="http://127.0.0.1:18080" \
cargo build --release -p launcher

# sanity check: must match `./target/release/example`'s own output exactly
./target/release/launcher

python3 redteam/phase11-vm-lift/extract_obfuscate_str_secret.py \
    target/release/launcher "payload18license_server_url"
python3 redteam/phase11-vm-lift/extract_obfuscate_str_secret.py \
    target/release/launcher "payload10local_half" --expect-len 32

python3 redteam/phase11-vm-lift/break_phone_home_via_vm_lift.py \
    target/release/launcher "$(wc -c < target/release/example)" \
    --server-url http://127.0.0.1:18080
```

A successful run prints `*** SUCCESS ***` and writes the decrypted
payload to `--out` (defaults to a temp-dir path); compare it against
`target/release/example` (`cmp`, or `sha256sum` both) to confirm the
byte-for-byte match this project's own verification used.

## Why two iterations of the extractor, not one

The first, simpler version (an adjacent-line scan: a literal write
immediately followed by a bare-register tag write) recovered 31 of 37
bytes of `example`'s real demo secret cleanly, with the rest left as
an honest `?` rather than a guess — already enough to prove the
mechanism, but not enough to call the secret actually read. Traced by
hand: LLVM's CSE sharing one literal's stack-slot preparation across
two call sites that happened to need the identical byte value, which
breaks simple positional adjacency without making the value
unrecoverable — it just moves where the literal's own write sits,
arbitrarily far from where it gets consumed.

The rewritten, linear data-flow version fixed that, but its first real
run against the same secret still got 2 bytes wrong (not missing —
*wrong*, a strictly worse failure mode this project's own red-team
work elsewhere treats as never acceptable to ship quietly). Traced to
a second, distinct wrinkle: a `{tag, value}` pair is sometimes
relocated with one 16-byte SSE move (`movupd`/`movapd` on a whole
`XMMWORD`) instead of two scalar 8-byte ones, invisible to a
scalar-only tracker, which silently re-read a stale slot value instead
of failing loudly. Fixed by tracking XMM registers as a 2-word tuple
through the same propagation rules. Re-run a third time: 37 of 37
bytes, zero errors — both wrinkles are named here, with their exact
instruction shapes, rather than left as "and then it worked" to spare
a future maintainer from re-discovering either one from scratch if a
future Rust/LLVM version shuffles which shape it prefers.

## What this does not mean

This does not reopen Phase 7c's actual key-*split*: the server half is
never embedded in `launcher` in any form, so no amount of disassembly
of the shipped binary can recover it, and this directory's own attack
script still needed one real, unauthenticated network request to get
it — exactly the one ingredient Phase 7c's design always assumed would
still be needed, and exactly the one request Phase 9's rate limiting
and forensic logging already watch for. It also does not mean
`obfuscate_str!`/`obfuscate_bytes!` are pointless: Phase 6g's original
break of the *un*-split, *un*-scattered key was a one-line regex; this
needed a real, from-scratch data-flow tracer and two rounds of genuine
compiler-wrinkle debugging neither of which was obvious going in —
real, measured, non-trivial attacker effort, just not the categorical
"closed" a reader might take Phase 8c's own headline to mean. See
ROADMAP.md's Phase 11 entry for the full argument for why no amount of
*further* obfuscating this specific macro can close that gap, and what
the one architectural lever that actually would is.
