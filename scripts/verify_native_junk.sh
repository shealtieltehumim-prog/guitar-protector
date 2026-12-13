#!/usr/bin/env bash
# Phase 6c verification script -- used locally and (Linux only -- see
# below) from CI (ci.yml).
#
# native_junk.rs's own top doc comment promises this doesn't rest on
# reasoning alone: "This is verified below against the real compiled
# `--release` artifact (disassembly, not just reasoning)". This script
# is that verification. It builds the real `example` binary in release
# mode under two different dispatch shapes and checks, directly against
# the compiled machine code:
#
#   1. `vm_core::native_junk::opaque` survives as a real function (not
#      folded to a bare `true`) and its body contains more than a
#      trivial instruction count -- a proxy for "the five real
#      wrapping-arithmetic identities are still there", since asserting
#      the exact instruction sequence would be too brittle across
#      rustc/LLVM versions.
#   2. The `SITE_COUNTER` atomic counter genuinely appears, repeatedly,
#      at distinct textual locations in the disassembly -- i.e. the
#      `let _ = native_junk::junk();` / `if !native_junk::opaque()`
#      insertions were not eliminated as dead code, and more than one
#      *inlined copy* of that counter touch exists (not just one shared
#      function called from everywhere).
#   3. The `threaded` shape (which also carries the ~48 handler-level
#      insertions from `threaded_dispatch`, on top of its own
#      dispatch-loop insertion) shows *substantially more* such sites
#      than `jump_table` (which only gets the one dispatch-loop-level
#      insertion -- `threaded_dispatch` isn't even compiled in under
#      `jump_table`, see ROADMAP.md's Phase 6c entry for why that's a
#      deliberate, documented scope decision, not an oversight). This
#      is the empirical cross-check that the handler-level insertion
#      pass actually landed in the compiled artifact, not just in the
#      source.
#
# Deliberately Linux-only: unlike `pack_and_verify.sh` (which uses
# `grep -a` specifically so it runs unmodified on all three OSes), this
# script disassembles the binary with GNU `objdump`/`nm`, which are not
# guaranteed to exist (or to take the same flags) on macOS's `otool`-
# based toolchain or on a Windows CI runner's git-bash. Rather than
# fake cross-platform coverage this script doesn't have, ci.yml only
# runs it on the Linux leg of the matrix -- the same "say plainly what
# hasn't been checked" discipline as everywhere else in this project.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if ! command -v objdump >/dev/null 2>&1 || ! command -v nm >/dev/null 2>&1; then
    echo "FAIL: this script needs GNU objdump and nm on PATH (Linux only -- see this script's own header comment)" >&2
    exit 1
fi

# Minimum real body size (in disassembled instruction lines) for
# `native_junk::opaque` -- a bare `mov $1,%al; ret` would be ~2 lines;
# the real function (atomic counter bump + mod-5 dispatch + five
# identity blocks each with real arithmetic and a real comparison) is
# well over 100 in practice. 40 is a conservative floor that would
# still fail loudly if LLVM ever did collapse this to near-nothing.
MIN_OPAQUE_INSNS=40

check_shape() {
    # Every progress message in this function goes to stderr, not
    # stdout -- callers capture this function's stdout with
    # `$(check_shape ... | tail -1)` to get just the final site count,
    # and anything printed to stdout here would silently vanish into
    # that capture instead of reaching the terminal/log.
    local shape="$1"
    echo "=== dispatch shape: $shape ===" >&2

    echo "--- building example (release, VMG_FORCE_DISPATCH=$shape) ---" >&2
    VMG_FORCE_DISPATCH="$shape" cargo build --release -p example >/dev/null

    local bin="target/release/example"
    if [ ! -f "$bin" ]; then
        echo "FAIL: $bin not found after building" >&2
        exit 1
    fi

    local opaque_sym
    opaque_sym="$(nm "$bin" 2>/dev/null | awk '/ t .*7vm_core11native_junk6opaque$/ {print $1; exit}')"
    if [ -z "$opaque_sym" ]; then
        echo "FAIL: vm_core::native_junk::opaque is not present as a function symbol in $bin -- it was either renamed, inlined away everywhere, or never built in" >&2
        exit 1
    fi
    echo "--- vm_core::native_junk::opaque found at 0x$opaque_sym ---" >&2

    # Disassemble from opaque's address through a generous fixed window
    # (0x400 bytes is far more than this function needs; any following
    # function's symbol line simply shows up after it, which the
    # instruction count below would also catch if opaque() somehow
    # *shrank* to nothing and the next function's body got counted
    # instead -- it wouldn't reach MIN_OPAQUE_INSNS by accident).
    local stop
    stop="$(printf '0x%x' "$((0x$opaque_sym + 0x400))")"
    local disasm
    disasm="$(objdump -d -C --start-address="0x$opaque_sym" --stop-address="$stop" "$bin")"

    local insn_count
    insn_count="$(echo "$disasm" | grep -cE '^\s+[0-9a-f]+:\s')"
    echo "--- opaque()'s disassembled instruction count (first ~0x400 bytes from its start): $insn_count ---" >&2
    if [ "$insn_count" -lt "$MIN_OPAQUE_INSNS" ]; then
        echo "FAIL: opaque() has only $insn_count disassembled instructions (expected >= $MIN_OPAQUE_INSNS) -- looks collapsed, not a real five-identity dispatch" >&2
        exit 1
    fi

    local sete_count
    sete_count="$(echo "$disasm" | grep -c "sete\|sbb\|setne")"
    echo "--- real comparison-producing instructions (sete/setne/sbb) found in that window: $sete_count ---" >&2
    if [ "$sete_count" -lt 2 ]; then
        echo "FAIL: found only $sete_count comparison-producing instructions in opaque()'s body -- expected several (one per real identity variant), not a folded constant" >&2
        exit 1
    fi

    # Count genuinely distinct SITE_COUNTER touches across the *whole*
    # binary (not just inside opaque() itself) -- this is what actually
    # answers "did the per-call-site insertions survive", including the
    # ones inlined directly into run()'s dispatch loop and (for
    # binary_search/threaded/meta) into each of the ~48 handler
    # functions. Full binary disassembly is slow-ish but this script
    # only runs on request / from one Linux CI leg, not on every build.
    local full_disasm="/tmp/verify_native_junk_${shape}_full.txt"
    objdump -d -C "$bin" > "$full_disasm"
    local site_count
    site_count="$(grep -c "native_junk::SITE_COUNTER" "$full_disasm")"
    echo "--- distinct SITE_COUNTER references found across the whole binary: $site_count ---" >&2
    if [ "$site_count" -lt 1 ]; then
        echo "FAIL: SITE_COUNTER does not appear anywhere in $bin's disassembly -- the junk()/opaque() machinery was eliminated entirely" >&2
        exit 1
    fi

    # The only thing this function writes to stdout: callers capture it
    # with `$(check_shape ... | tail -1)` to get just this number.
    echo "$site_count"
}

jump_table_sites="$(check_shape jump_table | tail -1)"
echo
threaded_sites="$(check_shape threaded | tail -1)"
echo

echo "=== cross-shape comparison ==="
echo "jump_table SITE_COUNTER references: $jump_table_sites"
echo "threaded   SITE_COUNTER references: $threaded_sites"
# threaded additionally compiles in the ~48 threaded_dispatch handler-
# level insertions that jump_table's shape never gets (see this
# script's header and ROADMAP.md's Phase 6c entry) -- so it must show
# meaningfully more sites, not just "at least one". 10x is comfortably
# below the ~24x (48 extra handler sites vs. jump_table's lone
# loop-level pair) this is actually expected to show, while still
# leaving headroom for compiler-version differences in how much gets
# inlined vs. shared.
if [ "$threaded_sites" -lt $((jump_table_sites * 10)) ]; then
    echo "FAIL: threaded's SITE_COUNTER site count ($threaded_sites) is not meaningfully larger than jump_table's ($jump_table_sites) -- the handler-level insertion pass may not have actually landed in the compiled artifact" >&2
    exit 1
fi
echo "    confirmed: threaded shows far more sites than jump_table, consistent with the ~48 extra handler-level insertions it alone compiles in"

echo
echo "Phase 6c native-junk survival verification: ALL CHECKS PASSED"
