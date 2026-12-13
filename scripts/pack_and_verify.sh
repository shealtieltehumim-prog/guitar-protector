#!/usr/bin/env bash
# Phase 6b verification script -- used locally and from CI (ci.yml).
#
# Builds `example` in release mode (the stand-in, in this repo, for
# "whatever real program someone builds using this toolkit"), wraps it
# with `launcher` (VMG_PAYLOAD_PATH set so launcher/build.rs encrypts
# the real binary instead of its ordinary-build placeholder -- see
# that file and ROADMAP.md's Phase 6b entry), then checks three things
# that actually matter, empirically, not just "did it compile":
#
#   1. Running the packed `launcher` produces *exactly* the same
#      stdout and exit code as running `example` directly -- the
#      wrapping must be transparent, not just present.
#   2. `example`'s own compiled code is genuinely recognizable in its
#      own (unwrapped) binary, via Rust's mangled symbol names -- the
#      ground truth this script is comparing against, confirmed fresh
#      every run rather than assumed to still be true.
#   3. None of those same recognizable fragments appear anywhere in
#      the raw bytes of the *wrapped* `launcher` binary -- the actual
#      claim Phase 6b makes, checked directly against the shipped
#      artifact rather than inferred from reading the source.
#
# Uses `grep -a` rather than `strings` for portability: GNU binutils'
# `strings` is not guaranteed present in every shell this runs in
# (notably git-bash on a Windows CI runner), while `grep` already is --
# every existing ci.yml step already assumes a working bash plus
# ordinary Unix text tools.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "--- building example (release) ---"
cargo build --release -p example

# cargo names the binary `example.exe` on Windows, `example` everywhere
# else; detect which actually exists instead of assuming the OS name
# tells us, since this same script runs unmodified on all three.
if [ -f target/release/example.exe ]; then
    EXAMPLE_BIN="target/release/example.exe"
elif [ -f target/release/example ]; then
    EXAMPLE_BIN="target/release/example"
else
    echo "FAIL: could not find target/release/example(.exe) after building it" >&2
    exit 1
fi

echo "--- capturing example's direct output (ground truth) ---"
# `set +e`/`set -e` bracketed deliberately: under plain `set -e`, a
# non-zero exit from inside `$(...)` here would abort the whole script
# immediately (simple-command assignment failure is not one of `-e`'s
# exemptions), before the exit-code comparison below ever got to run
# and explain *why* -- which matters because a genuinely non-zero exit
# is a real, legitimate case this script needs to compare, not treat
# as "the script itself is broken".
set +e
direct_output="$("$EXAMPLE_BIN")"
direct_exit=$?
set -e

echo "--- confirming example's own compiled code is genuinely visible in its own binary ---"
# Any one of these mangled-symbol fragments is enough to prove the
# *un*-wrapped baseline really does leak real function identity today
# -- this is what Phase 6b is being checked against, not a strawman.
ground_truth_found=0
for needle in "collatz_steps" "is_valid_license" "tier_discount_percent"; do
    if grep -aq "$needle" "$EXAMPLE_BIN"; then
        ground_truth_found=1
        break
    fi
done
if [ "$ground_truth_found" -ne 1 ]; then
    echo "FAIL: none of example's own function names were found in its own binary -- the ground-truth baseline this script compares against no longer holds, so the check below would be meaningless" >&2
    exit 1
fi
echo "    confirmed: example's own binary does contain its real function names in plain bytes"

echo "--- packing: building launcher with VMG_PAYLOAD_PATH=$EXAMPLE_BIN ---"
VMG_PAYLOAD_PATH="$(pwd)/$EXAMPLE_BIN" cargo build --release -p launcher

if [ -f target/release/launcher.exe ]; then
    LAUNCHER_BIN="target/release/launcher.exe"
elif [ -f target/release/launcher ]; then
    LAUNCHER_BIN="target/release/launcher"
else
    echo "FAIL: could not find target/release/launcher(.exe) after building it" >&2
    exit 1
fi

echo "--- running the packed launcher ---"
set +e
launcher_output="$("$LAUNCHER_BIN")"
launcher_exit=$?
set -e

echo "--- comparing launcher's output/exit code against example's direct output/exit code ---"
if [ "$launcher_output" != "$direct_output" ]; then
    echo "FAIL: launcher's stdout does not match example's direct stdout" >&2
    echo "--- example ---" >&2
    echo "$direct_output" >&2
    echo "--- launcher ---" >&2
    echo "$launcher_output" >&2
    exit 1
fi
if [ "$launcher_exit" -ne "$direct_exit" ]; then
    echo "FAIL: launcher's exit code ($launcher_exit) does not match example's direct exit code ($direct_exit)" >&2
    exit 1
fi
echo "    confirmed: byte-for-byte identical stdout, matching exit code ($launcher_exit)"

echo "--- confirming example's recognizable code fragments are absent from launcher's raw bytes ---"
leak_found=0
for needle in "collatz_steps" "is_valid_license" "tier_discount_percent"; do
    if grep -aq "$needle" "$LAUNCHER_BIN"; then
        echo "FAIL: found '$needle' in plain bytes inside $LAUNCHER_BIN -- the payload is not actually encrypted at rest" >&2
        leak_found=1
    fi
done
if [ "$leak_found" -ne 0 ]; then
    exit 1
fi
echo "    confirmed: none of example's recognizable function names appear anywhere in launcher's raw bytes"

echo "--- confirming no vmg-run-* temp file was left behind ---"
# TMPDIR/TEMP/TMP, whichever std::env::temp_dir() actually used on this
# OS -- fall back to /tmp, matching Rust's own documented default when
# none of those are set.
tmp_dir="${TMPDIR:-${TEMP:-${TMP:-/tmp}}}"
leftover="$(find "$tmp_dir" -maxdepth 1 -name 'vmg-run-*' 2>/dev/null || true)"
if [ -n "$leftover" ]; then
    echo "FAIL: leftover temp file(s) found after the launcher exited:" >&2
    echo "$leftover" >&2
    exit 1
fi
echo "    confirmed: no leftover vmg-run-* temp files"

echo
echo "Phase 6b verification: ALL CHECKS PASSED"
