# Phase 15c: does Rust's own `.CRT$XLB` TLS-callback trick actually work?

Read ROADMAP.md's Phase 15a and 15c entries first for the full why.
Short version: Phase 15a flagged a genuine, not-assumed uncertainty —
`rust-lang/rust#123907` shows Rust's own standard library leans on the
same `.CRT$XLB`-style section mechanism for its TLS-destructor support
today and describes it as "held together by hacks" — so before any
production anti-debug check in `vm-core` relies on the same trick a
second time, by hand, this phase tests it standalone first, the same
"proof before production use" discipline this project applies
everywhere else.

**This directory is deliberately not a cargo crate and not wired into
the workspace or CI.** `tls_callback_poc.rs` has zero external
dependencies (only `std`), so it's built directly with `rustc`, the
same "small standalone script, not a full crate" convention every
other `redteam/phaseN-*` directory already uses.

## Headline result

Two independent checks were run, because this sandbox cannot do the
one thing that would fully settle this on its own (link and run a
real `x86_64-pc-windows-msvc` binary — no MSVC `link.exe` is available
here, confirmed directly, not assumed — and real `windows-latest` CI
is separately blocked by the account billing issue recorded at the top
of ROADMAP.md). Together they close most, but honestly not all, of the
original uncertainty:

1. **For the real shipping target (`x86_64-pc-windows-msvc`), object-level only:** `rustc`'s own codegen correctly places an 8-byte,
   `READONLY|DATA`, correctly-named `.CRT$XLB` section in the compiled
   object — the exact section name, size, and flags a TLS-callback-
   aware CRT startup looks for. This is the *Rust-specific* half of
   the original uncertainty (does `rustc`, today, actually honor
   `#[used] #[unsafe(link_section = ".CRT$XLB")]` the way documentation
   for *C compilers* describes), and it's a clean yes, verified
   directly against the real target this project ships for — just not
   linked or run, since no MSVC linker exists in this sandbox.
2. **For a different, but real, full toolchain (`x86_64-pc-windows-gnu` + `mingw-w64` + Wine), build+link+run, repeatedly:** the
   callback actually fires, with `reason=1` (`DLL_PROCESS_ATTACH`),
   before `main` runs — proving the *entire* mechanism (compiler
   codegen → linker section-grouping → CRT startup's `.CRT$XL*` array
   scan → OS loader invoking it pre-`main`) genuinely works end to end
   for one real toolchain, not just in theory. Reproduced in both
   debug and release builds, 4 runs total, 100% consistent.

**What this does *not* settle:** whether MSVC's own linker and CRT
startup object (a different implementation of the same `.CRT$XL*`
scanning convention than mingw-w64's) picks this up identically.
mingw-w64 and MSVC are genuinely different C runtimes with their own
separate implementations of this mechanism — a positive result on one
is real evidence, not proof for the other. Closing that needs either a
real Windows machine or real `windows-latest` CI (MSVC is the default
toolchain there), neither available right now. **Do not treat this PoC
alone as license to ship a production MSVC-targeted anti-debug check
on this mechanism** — see ROADMAP.md's Phase 15c entry for what the
actual next step is once CI is unblocked.

**A second, smaller finding, from a negative control:** the
`FORCE_TLS_DIRECTORY` thread-local in this file was added on the
hypothesis that a binary needs *some* real thread-local anywhere in it
before a linker will emit a TLS directory at all for the `.CRT$XLB`
entry to hook into. Removing it entirely (tested as its own build) did
**not** stop the callback from firing on the `windows-gnu` toolchain —
Rust's own `std` apparently already uses thread-locals internally on
this target, regardless of whether user code does. The explicit
thread-local stays in this file anyway, as the honest, not-relying-on-
an-unspecified-`std`-implementation-detail version, but empirically it
mattered less than the original hypothesis assumed, at least here.

## Reproducing this

Toolchain used: `rustc 1.97.0` / `cargo 1.97.0`. Neither `mingw-w64`
nor `wine64` are installed by default in this sandbox; both installed
cleanly from the standard Ubuntu repos for this investigation:

```bash
apt-get update
apt-get install -y mingw-w64 wine64
rustup target add x86_64-pc-windows-gnu
```

**Full build + link + run, via `windows-gnu` + Wine** (the end-to-end
check):

```bash
mkdir -p /tmp/tls_poc_build/src
cp tls_callback_poc.rs /tmp/tls_poc_build/src/main.rs
cd /tmp/tls_poc_build
cat > Cargo.toml <<'EOF'
[package]
name = "tls_poc"
version = "0.1.0"
edition = "2021"
EOF
cargo build --target x86_64-pc-windows-gnu --release
WINEDEBUG=-all wine target/x86_64-pc-windows-gnu/release/tls_poc.exe
# expected: TLS_CALLBACK_FIRED:true reason=1 not_yet_run_sentinel=false thread_local_marker=0xAB
```

**Object-level check for the real shipping target, `windows-msvc`** (no
link, since no MSVC linker exists here — this only confirms what
`rustc` itself emits):

```bash
rustc --target x86_64-pc-windows-msvc --crate-type bin --emit=obj \
    -O -o tls_poc_msvc.o tls_callback_poc.rs
objdump -h tls_poc_msvc.o | grep -A1 'CRT\$XLB'
# expected: a section named .CRT$XLB, size 00000008, flags including
# CONTENTS, ALLOC, LOAD, RELOC, READONLY, DATA
```

## What this means for Phase 15's own next step

Real `windows-latest` CI (MSVC by default) is still the one piece that
would make this production-ready, and it's exactly the piece currently
blocked by the account billing issue, not by anything in this PoC or
in `vm-core`. Once that's unblocked, the cheapest real next step is a
small `#[cfg(test)]` mirroring this exact file inside
`vm-core`'s own test suite, run for real on `windows-latest`, before
any `anti_debug.rs` layer is built on top of it.
