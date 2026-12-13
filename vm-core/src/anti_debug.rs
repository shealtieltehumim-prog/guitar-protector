//! Debugger-presence detection.
//!
//! Linux only for now (Phase 2 scope — see ROADMAP.md for Windows/macOS).
//! Uses the classic **self-`ptrace`-attach** trick, not a `/proc/self/
//! status` `TracerPid` read: the kernel only ever allows *one* tracer per
//! process. So a short-lived child process tries to `PTRACE_ATTACH` to
//! its own parent:
//!
//! - If the attach **succeeds**, nothing else was tracing the parent —
//!   not being debugged. The child detaches and reports "clean."
//! - If the attach **fails** (`EPERM`), something is *already* attached
//!   as the parent's tracer — i.e. a debugger. Reports "traced."
//!
//! This is a real technique, not a toy — it's empirically verified
//! below against both `strace -p` (attaches via `PTRACE_SEIZE`) and
//! `gdb attach`, not just asserted to work.
//!
//! **Honest limitations, written down rather than hidden**:
//! - A sufficiently informed attacker can patch around this (hook
//!   `ptrace()` itself via `LD_PRELOAD`, or use a kernel-level stepping
//!   tool that doesn't go through the normal `ptrace` tracer slot at
//!   all). This raises the bar; it does not make bypass impossible —
//!   nothing in this project claims that.
//! - The result of *this specific* self-`ptrace`-attach check is cached
//!   once per process (`OnceLock`) rather than re-run on every call,
//!   both for performance (forking on every virtualized function call
//!   would be a severe, very detectable overhead) and because `run()`
//!   needs a cheap, synchronous answer. A debugger that attaches
//!   *after* the first virtualized call in a process's life, when
//!   that first check already cached "clean," is not caught by this
//!   one-shot pass alone.
//!
//!   **Update, Phase 5b**: that gap is now closed by a *second*,
//!   independent mechanism layered on top — not by re-running this
//!   probe periodically, which turns out not to work (see immediately
//!   below). `is_being_traced()` also drives a periodic re-check,
//!   every `DEFAULT_RECHECK_PERIOD` calls, that reads this process's
//!   own `/proc/self/status` `TracerPid` field — a plain file read,
//!   not a `ptrace` call, so it carries none of the one-shot probe's
//!   own "only one tracer slot" constraint and needs no fork at all.
//!   Why not just call the existing probe again periodically instead
//!   of adding a second mechanism: this project's own `anti_dump`
//!   module calls `prctl(PR_SET_DUMPABLE, 0, ...)` as part of
//!   `harden_once()`, and on an unprivileged process that makes
//!   *every* subsequent `PTRACE_ATTACH` attempt fail with `EPERM` —
//!   including this probe's own internal self-attach — regardless of
//!   any `PR_SET_PTRACER` grant, because the kernel's dumpable-check
//!   (`fs/proc/base.c`'s `task_dumpable()` gate inside
//!   `__ptrace_may_access()`) is a separate check that runs *before*
//!   and *independently of* the Yama/LSM hook `PR_SET_PTRACER` affects
//!   — confirmed empirically for this project with a standalone C
//!   program run as an unprivileged user via `setpriv`, not assumed
//!   from documentation alone. Re-running the existing probe after
//!   `harden_once()` has run would therefore just report "traced" on
//!   *every* correctly-hardened, untraced process — the exact same
//!   shape of false positive the Yama finding above already describes,
//!   just from a different gate. See `is_traced_per_proc_self_status`
//!   and `periodic_recheck` below for the implementation, and this
//!   file's test module for `periodic_recheck_catches_a_debugger_
//!   that_attaches_after_earlier_checks_passed`, which proves the
//!   specific case a one-shot check structurally cannot: a debugger
//!   that attaches only after several earlier calls already ran clean.
//!
//! **A real bug found by this project's own Windows-support CI work,
//! not hidden after the fact**: this probe's child-attaches-to-parent
//! pattern is exactly the direction Linux's Yama security module blocks
//! in its "restricted" mode (`ptrace_scope = 1`) — the default on
//! Ubuntu/Debian since 10.10, and confirmed directly, not assumed, on
//! GitHub Actions' `ubuntu-latest` runner via a diagnostic CI step that
//! reads `/proc/sys/kernel/yama/ptrace_scope`. Yama's default rule is "a
//! tracer may attach only to its own *descendants*"; a child attaching
//! to its own *parent* — what this probe does on both sides of the fork
//! — is the opposite direction, and was refused with `EPERM`
//! regardless of whether a real debugger was present. Since a refused
//! attach is (deliberately) read as "someone else is already attached"
//! (see above), this meant `is_being_traced()` reported `true` — and
//! `run()` silently corrupted every result — on *any* untraced,
//! unprivileged, Yama-restricted deployment, which is a real majority
//! of Linux machines this would ever ship to. It shipped all the way
//! through Phase 2c and Phase 3 without being caught, for two compounding
//! reasons: this project's dev sandbox runs as root, where
//! `CAP_SYS_PTRACE` bypasses Yama entirely; and that sandbox's kernel
//! doesn't have the Yama module loaded at all (confirmed:
//! `/proc/sys/kernel/yama/ptrace_scope` doesn't exist there), so neither
//! "run as root" nor "run as an unprivileged user" locally could ever
//! have reproduced it — it took a hosted CI runner with a real, default
//! Linux security policy to surface it.
//!
//! Caught by the same discipline as every other bug in this project,
//! but honestly, not by the unit tests below on the first pass:
//! `reports_clean_when_not_traced` and `detects_strace_attach` exercise
//! this exact operation and both passed on the same `ubuntu-latest` run
//! where `example`'s real-value assertions (added in Phase 3a for
//! precisely "catch silent corruption that isolated unit tests can't
//! see") failed. Applying this fix explained — and fixed — one of the
//! two: `detects_strace_attach` turned out to be passing *vacuously*,
//! for the wrong reason, the whole time. That test's own internal probe
//! call (its disposable child forking a grandchild that attaches back
//! to it) hit the exact same Yama-blocked ancestor-direction attach as
//! everywhere else, unconditionally — so it always reported "traced"
//! regardless of whether the `strace -p` the test actually launches
//! ever succeeded. It happened to match the test's expected outcome
//! (which also expects "traced") by coincidence, not because the real
//! attach was what got detected. Confirming that meant fixing a second,
//! independent gap: `strace -p <child>` in that test attaches to a
//! *sibling* of the test process, not a descendant, which Yama also
//! refuses by default — so the test now explicitly grants
//! `PR_SET_PTRACER_ANY` on that disposable child before strace attaches
//! (see that test's own comment). `reports_clean_when_not_traced`
//! (and `anti_dump::tests::harden_once_does_not_break_the_anti_debug_
//! probe_on_a_clean_process`, same shape, no external tracer involved)
//! is the one honestly **not** explained by any of this — by the same
//! reasoning, the unpatched probe should also have reported "traced"
//! there and failed an `assert!(clean, ...)`, and it didn't. That gap
//! is flagged, not papered over, in that test's own comment below.
//!
//! **Fix**: `prctl(PR_SET_PTRACER, <child_pid>, 0, 0, 0)`, called by the
//! parent to explicitly name that one child as an allowed tracer,
//! *before* the child attempts the attach (a pipe handshake enforces
//! that ordering — granting permission after the child already tried
//! would just reintroduce the race). This opts the probe's own child in
//! as a Yama exception without widening anything else: it doesn't grant
//! that child permission to trace anyone *else*, doesn't persist beyond
//! this one call, and doesn't change whether an already-attached real
//! debugger can still be detected — that still works exactly as before,
//! since a real tracer still holds the one tracer slot this attempt
//! will fail to acquire. On a kernel without Yama at all, or with a
//! more permissive `ptrace_scope`, the call is harmless and changes
//! nothing.
//!
//! **A later, unrelated bug in the same test, found the same way**:
//! after the fix above shipped, `detects_strace_attach` started failing
//! again, intermittently, under real CI contention (several concurrent
//! GitHub Actions runs at once) — a fixed-duration sleep racing an
//! external `strace` subprocess's real startup latency, nothing to do
//! with Yama at all. See that test's own comment for the full story and
//! ROADMAP.md's Phase 4 entry for how it was actually caught (a
//! dedicated flake-hunt CI job, concurrent-run batches, and a separately
//! broken diagnostic-comment mechanism that had to be fixed before it
//! would even show the real panic text).
//!
//! **Windows** (new this phase) has no equivalent single-tracer-slot
//! mechanism to lean on, so it layers three official, Microsoft-
//! documented APIs instead of one:
//! - `IsDebuggerPresent()` — the simplest, most direct check Windows
//!   offers: true when a user-mode debugger is attached to *this*
//!   process right now. Internally this just reads the `BeingDebugged`
//!   flag in the process's PEB; Microsoft documents the function, not
//!   that implementation detail, but it matters for the honest
//!   limitations below.
//! - `CheckRemoteDebuggerPresent()` against this process's own handle
//!   (`GetCurrentProcess()`) as a second, independent check. Despite
//!   the "Remote" in its name, Microsoft's own documentation uses
//!   exactly this self-check pattern; it's not a misuse of a "remote"
//!   API for a local job.
//! - `NtQueryInformationProcess()` with `ProcessDebugPort`, as a third
//!   check that — unlike the two above — isn't just a second call site
//!   reading the same PEB flag: it asks the kernel directly whether a
//!   debug port is attached to this process, through the lower-level
//!   native API that `IsDebuggerPresent` and `CheckRemoteDebuggerPresent`
//!   are themselves documented as sitting on top of. Linked via Rust's
//!   `raw-dylib` link kind (confirmed by reading `windows-link`'s own
//!   macro source, not assumed from Microsoft's "no import library"
//!   caveat — that caveat is about the traditional `.lib`-based linking
//!   `raw-dylib` specifically exists to avoid) — no manual
//!   `LoadLibrary`/`GetProcAddress` dance required. The queried value
//!   is a pointer-width `DWORD_PTR`; Microsoft's own documentation
//!   gives its semantics as a plain nonzero-means-debugged check, with
//!   no special sentinel value.
//!
//! Three official APIs agreeing is the same reasoning already used on
//! Linux above (pairing the self-ptrace probe with a real `strace -f`
//! check) — not a new standard invented just for this platform, and
//! not three call sites of one check either: the third reaches past
//! the first two's shared PEB-flag mechanism entirely.
//!
//! **Honest limitations, Windows-specific**:
//! - All three checks above are well-known, with well-known bypasses:
//!   a sufficiently informed attacker can patch the PEB's
//!   `BeingDebugged` byte directly (the same flag `IsDebuggerPresent`
//!   and, per Microsoft's documentation, `CheckRemoteDebuggerPresent`
//!   both read), hook any of the three APIs via DLL injection before
//!   this process's own code runs, or — specific to the third check —
//!   defeat it at a lower level than any of this can see. This raises
//!   the bar; it does not make bypass impossible — the same honest
//!   framing as the Linux limitations above.
//! - Unlike the Linux probe, none of the three has yet been verified
//!   against a real attached debugger the way `detects_strace_attach`
//!   verifies the Linux path end-to-end (this sandbox cannot run or
//!   attach anything Windows-targeted at all — see ROADMAP.md's Phase 4
//!   entry for why everything here only runs via CI). The test below
//!   checks the untraced case only; a real-attach Windows test is
//!   named, open follow-up work, not silently skipped.
//!
//! **macOS** (new this phase) deliberately does *not* use the
//! `sysctl([CTL_KERN, KERN_PROC, KERN_PROC_PID, pid], ...)` →
//! `kinfo_proc` → `p_flag & P_TRACED` mechanism most writeups of this
//! technique describe first (Apple's own QA1361; also what Catch2's
//! `catch_debugger.cpp` uses, confirmed by reading that file directly).
//! That path was researched and set aside for a concrete, verified
//! reason, not a hunch: Catch2's own source gates it to `#ifdef
//! __apple_build_version__` with a comment that the headers it needs
//! "will only compile with AppleClang" — i.e. even in the C/C++ world,
//! `kinfo_proc`'s layout is treated as tied to Apple's own SDK headers,
//! not a portable, independently-stable ABI contract. That matches,
//! independently, why the `libc` crate this project already depends on
//! exposes `kinfo_proc` for FreeBSD/DragonFly/NetBSD/OpenBSD but
//! pointedly *not* for Apple targets (confirmed by reading `libc`'s own
//! vendored source, not assumed from its absence) — the same caution
//! signal from two unrelated ecosystems.
//!
//! Instead, this uses `proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &mut
//! info, size_of::<proc_bsdinfo>())` — Apple's own public, documented
//! `<libproc.h>` API (the one `ps`-like tools are built on), reading
//! `info.pbi_flags & PROC_FLAG_TRACED`. This is the *same* underlying
//! kernel-tracked bit `kinfo_proc.p_flag & P_TRACED` would read, just
//! exposed through Apple's more official, SDK-independent API instead
//! of the raw kernel struct. Concretely verified, not guessed:
//! - `libc` (already a dependency on this platform — see
//!   `vm-core/Cargo.toml`) already defines `proc_bsdinfo` (with
//!   `pbi_flags` as its first field), the `PROC_PIDTBSDINFO` constant,
//!   and the `proc_pidinfo` extern function itself — confirmed by
//!   reading `libc`'s own vendored source directly. No new dependency
//!   needed for any of this.
//! - `PROC_FLAG_TRACED` itself is *not* in `libc`, so it's defined
//!   locally as a plain constant (`= 2`). Its value is confirmed
//!   against a real `bindgen`-against-real-Apple-headers artifact —
//!   the `libproc` crate (v0.14.11) ships a pre-generated bindings
//!   dump specifically so its docs build on non-Mac machines
//!   (`docs_rs/osx_libproc_bindings.rs`), which this project downloaded
//!   via Cargo into a disposable scratch project and read directly —
//!   not hand-typed from memory. A plain integer flag value like this
//!   does not carry the same forward-compatibility risk a *struct
//!   layout* does (changing it would break every `ps`-like tool that
//!   already ships against it), unlike `kinfo_proc`'s field layout.
//! - Before settling on "define it locally," two real published crates
//!   that look like they might already expose this were checked
//!   directly, not assumed to help or assumed not to: `libproc`
//!   (v0.14.11) and `darwin-libproc`/`darwin-libproc-sys` (v0.2.0).
//!   Both were downloaded and grepped in full for `P_TRACED`,
//!   `kinfo_proc`, and `PROC_FLAG_TRACED` — zero matches in either.
//!   `darwin-libproc-sys` pulls in `bindgen` (and therefore requires
//!   `libclang`/Xcode Command Line Tools at *every consumer's* build
//!   time) for a narrower purpose that doesn't cover this. Depending on
//!   either crate just to re-expose one already-available struct and
//!   constant would add real build-time weight (and more supply-chain
//!   surface, a real consideration for a code-protection tool
//!   specifically) for nothing this project doesn't already have.
//!
//! **Honest limitations, macOS-specific**: the same shape as Linux and
//! Windows above — a sufficiently informed attacker can still defeat
//! this (patch the returned flags, hook `proc_pidinfo` before this
//! code runs). This raises the bar; it does not make bypass impossible.
//! The real-attach test below (unlike Linux's `detects_strace_attach`,
//! and very deliberately *unlike* Windows's `detects_real_debugger_
//! attach` before its hang was found and contained — see that test's
//! own doc comment and ROADMAP.md's Phase 4 entry) delegates the actual
//! attach mechanics entirely to a real external tool (`lldb`, batch
//! mode) rather than hand-rolling `ptrace(PT_ATTACH/PT_ATTACHEXC, ...)`
//! and a continuation protocol in this project's own code: research for
//! this phase turned up a genuine, Darwin-specific wrinkle
//! (`PT_ATTACH`'s own man page says it "has been replaced with
//! `PT_ATTACHEXC`," whose stops are delivered to the tracer as *Mach
//! exceptions*, not as a plain `waitpid`-visible stop the way `PT_
//! ATTACH` and Linux's `ptrace` both document) that this sandbox has no
//! way to resolve with real confidence without a Mac to test against —
//! exactly the category of "reasoned from documentation, not verified
//! against real behavior under real concurrency" risk that the Windows
//! hang (see above) came from. Delegating to `lldb` sidesteps needing
//! to get that right at all, the same reasoning `detects_strace_attach`
//! already uses on Linux. Every wait in that test is bounded by an
//! explicit deadline for the same reason: so that if some part of this
//! reasoning is still wrong, the failure mode is a fast, visible
//! assertion failure, never another multi-minute hung CI job.

// Linux-only: every symbol this brings in is used exclusively inside
// the `#[cfg(target_os = "linux")]`-gated periodic-recheck mechanism
// below (`periodic_recheck`, `RECHECK_CALL_COUNT`, `RECHECK_DETECTED`).
// An earlier version of this import was unconditional, which built
// fine locally (Linux-only sandbox) but failed `cargo clippy -D
// warnings` on real `windows-latest`/`macos-latest` CI with an
// `unused_imports` error — caught by that CI run, not by local
// testing, which is exactly why this module's other platform arms
// never trust "builds here" as "builds everywhere" either.
// `AtomicBool`/`Ordering` are unconditional (not `#[cfg(target_os =
// "linux")]`): Phase 6a's code-integrity watch further down
// (`CODE_WATCH_TRIPPED`) is cross-platform and needs `AtomicBool` on
// every OS this module builds for. `AtomicU64` was Linux-only through
// Phase 6a (only `RECHECK_CALL_COUNT` needed it, for the Linux-only
// recheck above) but Phase 7b's timing-based detection further down
// (`TIMING_CHECK_CALL_COUNT`, `TIMING_CONSECUTIVE_ANOMALIES`) is
// cross-platform too — `std::time::Instant` carries no OS gate of its
// own — so this import is unconditional starting Phase 7b, checked
// directly against this file's own existing `#[cfg(target_os =
// "linux")]` call sites below rather than assumed still Linux-only by
// habit.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
fn probe_via_self_ptrace() -> bool {
    use std::ptr;

    unsafe {
        let parent = libc::getpid();

        // A pipe-based handshake, not a sleep/poll: the child must not
        // attempt PTRACE_ATTACH until the parent has actually granted it
        // permission below via PR_SET_PTRACER. Racing that grant (child
        // attaches first, parent grants after) would just reintroduce
        // the Yama-restricted false positive this exists to fix.
        let mut fds = [0i32; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return false; // can't set up the handshake — fail open
        }
        let (read_fd, write_fd) = (fds[0], fds[1]);

        let child = libc::fork();

        if child == 0 {
            // --- child process (the prospective tracer) ---
            libc::close(write_fd);
            let mut go: u8 = 0;
            libc::read(read_fd, &mut go as *mut u8 as *mut libc::c_void, 1);
            libc::close(read_fd);

            let attach_result = libc::ptrace(
                libc::PTRACE_ATTACH,
                parent,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            );
            if attach_result == -1 {
                // Could not become the parent's tracer. With the grant
                // below already in place before we got here, a denial
                // now means someone else genuinely already holds the
                // tracer slot — a real debugger — not a Yama policy
                // false positive.
                libc::_exit(1);
            }
            // We're now the parent's tracer. Wait for the stop event
            // PTRACE_ATTACH generates, then let go cleanly so the
            // parent keeps running exactly as if nothing happened.
            let mut status: libc::c_int = 0;
            libc::waitpid(parent, &mut status, 0);
            libc::ptrace(
                libc::PTRACE_DETACH,
                parent,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            );
            libc::_exit(0);
        } else if child > 0 {
            // --- parent process (the prospective target) ---
            libc::close(read_fd);

            // Explicitly name this one child as an allowed tracer —
            // see the module doc comment for why this is load-bearing
            // under Yama's "restricted" ptrace_scope, and why it's safe
            // (scoped to exactly this child, this one time). Best-
            // effort: ignored on a kernel without Yama, where it simply
            // isn't needed.
            libc::prctl(libc::PR_SET_PTRACER, child as libc::c_ulong, 0, 0, 0);

            let go: u8 = 1;
            libc::write(write_fd, &go as *const u8 as *const libc::c_void, 1);
            libc::close(write_fd);

            let mut status: libc::c_int = 0;
            libc::waitpid(child, &mut status, 0);
            if libc::WIFEXITED(status) {
                return libc::WEXITSTATUS(status) != 0;
            }
            // Couldn't read a clean exit status — fail open (assume
            // "not traced") rather than treat an unrelated error as a
            // detection and corrupt output for an innocent user.
            false
        } else {
            // fork() itself failed — fail open, same reasoning.
            libc::close(read_fd);
            libc::close(write_fd);
            false
        }
    }
}

#[cfg(target_os = "windows")]
fn probe_via_self_ptrace() -> bool {
    // Name kept the same as the Linux version so `is_being_traced()`
    // below needs no per-platform dispatch of its own — the "ptrace"
    // half of the name is inherited, not literal; see this module's
    // top doc comment for what this actually does on Windows.
    //
    // Phase 15d: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`,
    // `GetCurrentProcess`, and `NtQueryInformationProcess` are the four
    // most directly "this binary checks for a debugger" names a static
    // import-table scan could find in this project -- exactly the ones
    // IAT obfuscation is for, so they're resolved at runtime rather
    // than linked statically. `ProcessDebugPort` stays a plain,
    // statically-imported `const` (its value, `7i32`, is a parameter
    // this code passes, not a function this binary calls -- it never
    // appears in an import table at all, so there is nothing to hide).
    //
    // Deliberately `resolve_winapi_plain!`, not the obfuscating
    // `resolve_winapi!` this project's other Phase 15d conversions use
    // -- see `resolve_winapi_plain!`'s own doc comment in
    // `winapi_resolve.rs` for the real deadlock this avoids: this
    // function is `is_being_traced()`'s own probe, and the obfuscating
    // macro runs its string decoding through this crate's VM, which
    // unconditionally calls back into `is_being_traced()` as part of
    // the existing Phase 7b tamper-corroboration design, re-entering
    // the same cache this very call is in the middle of computing.
    // Found by actually running the obfuscating version under Wine and
    // watching it hang, not reasoned about and assumed safe -- see that
    // macro's doc comment for the full trace.
    use crate::winapi_resolve::resolve_winapi_plain;
    use windows_sys::Wdk::System::Threading::ProcessDebugPort;
    use windows_sys::Win32::Foundation::HANDLE;

    type IsDebuggerPresentFn = unsafe extern "system" fn() -> i32; // BOOL
    type CheckRemoteDebuggerPresentFn = unsafe extern "system" fn(HANDLE, *mut i32) -> i32; // (HANDLE, *mut BOOL) -> BOOL
    type GetCurrentProcessFn = unsafe extern "system" fn() -> HANDLE;
    type NtQueryInformationProcessFn =
        unsafe extern "system" fn(HANDLE, i32, *mut core::ffi::c_void, u32, *mut u32) -> i32; // (.., PROCESSINFOCLASS, ..) -> NTSTATUS

    unsafe {
        // Layer 1: the simplest, most direct official check. A failed
        // *resolution* (vs. a failed *call*) is read the same way every
        // unresolvable layer in this function is: as "this layer has
        // nothing to say," not as "not traced" in any stronger sense --
        // the remaining layers are untouched by it either way.
        if let Some(is_debugger_present) = resolve_winapi_plain!(
            "kernel32.dll",
            "IsDebuggerPresent",
            IsDebuggerPresentFn
        ) {
            if is_debugger_present() != 0 {
                return true;
            }
        }

        // Layer 2: an independent second opinion against this
        // process's own handle. `present` is declared `i32` rather
        // than importing `BOOL` by name -- `BOOL` is a plain type
        // alias for `i32` in this crate, so a bare `i32` satisfies the
        // `*mut BOOL` parameter exactly, with one fewer import to get
        // wrong without a local compiler to check it against (see
        // ROADMAP.md's Phase 4 entry on why that caution matters here
        // specifically).
        //
        // `GetCurrentProcess` is resolved once, here, and its handle
        // reused by Layer 3 below -- not because resolving it twice
        // would be unsafe, just because it's the same pseudo-handle
        // either way and there is no reason to pay for a second
        // resolution (cached or not) to get it.
        let handle: Option<HANDLE> =
            resolve_winapi_plain!("kernel32.dll", "GetCurrentProcess", GetCurrentProcessFn)
                .map(|f| f());

        if let (Some(handle), Some(check_remote_debugger_present)) = (
            handle,
            resolve_winapi_plain!(
                "kernel32.dll",
                "CheckRemoteDebuggerPresent",
                CheckRemoteDebuggerPresentFn
            ),
        ) {
            let mut present: i32 = 0;
            if check_remote_debugger_present(handle, &mut present) != 0 && present != 0 {
                return true;
            }
        }

        // Layer 3: a third, genuinely *independent* mechanism, not a
        // second call site of the same one -- the same reasoning as
        // pairing the Linux self-ptrace probe with a real `strace -f`
        // check rather than calling the probe twice. `IsDebuggerPresent`
        // and `CheckRemoteDebuggerPresent` above are themselves
        // documented as reading this same underlying signal through a
        // higher-level wrapper; asking the kernel directly via the
        // native API reaches past both wrappers, so an attacker who
        // defeats only the two above (e.g. patching the PEB's
        // `BeingDebugged` byte both of them read -- see this module's
        // top doc comment) does not thereby change what this call
        // reports.
        //
        // `GetCurrentProcess()`'s pseudo-handle (reused from Layer 2,
        // not reopened) is valid here too: Microsoft documents it as
        // usable anywhere a process handle is accepted, for the
        // lifetime of the process, with no `CloseHandle` needed.
        //
        // `ProcessDebugPort`'s queried value is a pointer-width
        // `DWORD_PTR`, hence `isize` for the output buffer, not `i32`.
        // Per Microsoft's own documentation: "a nonzero value indicates
        // that the process is being run under the control of a ring 3
        // debugger" -- a plain `!= 0` check, no special sentinel value
        // documented or needed.
        if let (Some(handle), Some(nt_query_information_process)) = (
            handle,
            resolve_winapi_plain!(
                "ntdll.dll",
                "NtQueryInformationProcess",
                NtQueryInformationProcessFn
            ),
        ) {
            let mut debug_port: isize = 0;
            let mut return_length: u32 = 0;
            let status = nt_query_information_process(
                handle,
                ProcessDebugPort,
                &mut debug_port as *mut isize as *mut core::ffi::c_void,
                core::mem::size_of::<isize>() as u32,
                &mut return_length,
            );
            // NTSTATUS convention: non-negative is success (`NT_SUCCESS`).
            // A failed query -- e.g. on some future Windows release that
            // changes this undocumented-by-contract native API's behavior
            // -- is read as "not detected," not "traced": the same fail-
            // open reasoning this module uses everywhere else, not a
            // special case invented for this one call.
            if status >= 0 && debug_port != 0 {
                return true;
            }
        }

        // Layer 4: a fourth, differently-sourced mechanism again --
        // see `probe_via_invalid_handle_close`'s own doc comment below
        // for what this actually checks, and just as importantly, for
        // what about it is and isn't independently confirmed.
        if probe_via_invalid_handle_close() {
            return true;
        }

        false
    }
}

/// Layer 4 of `probe_via_self_ptrace`'s Windows arm, added in Phase
/// 15b -- independent of Layers 1-3 above, which (per that function's
/// own doc comment) all ultimately read the same underlying
/// `BeingDebugged` signal through three different wrappers. This one
/// doesn't: closing a handle value that was never opened ordinarily
/// just fails quietly (`CloseHandle` returns `FALSE`,
/// `GetLastError() == ERROR_INVALID_HANDLE`, nothing else happens) --
/// but Check Point's anti-debug reference
/// (<https://anti-debug.checkpoint.com/techniques/object-handles.html>)
/// and Peter Ferrie's "Anti-Unpacker Tricks" series both document the
/// same real asymmetry: when a debugger is attached, the kernel
/// instead raises `STATUS_INVALID_HANDLE` as a genuine SEH exception
/// on that same close attempt, which an
/// `AddVectoredExceptionHandler`-registered callback can observe
/// directly.
///
/// **This is not "the VEH racing the debugger for the exception," and
/// an earlier draft of this project's own Phase 15b design doc in
/// ROADMAP.md said exactly that before it was caught and corrected.**
/// There's no race: whether the kernel raises the SEH exception *at
/// all* is the debugger-attached-dependent signal; dispatching an
/// already-raised exception through this process's own handler chain
/// (which a registered VEH is always part of, for every exception,
/// debugger or not) is a purely in-process step that happens before
/// anything is ever handed to the separate, external debug-event
/// pipeline a debugger's own front-end listens on. The VEH isn't
/// outrunning the debugger to the same signal -- it's reading an
/// earlier, purely internal one the debugger may never see at all.
///
/// **What's verified here, and what honestly isn't.** The exception's
/// identity (`EXCEPTION_INVALID_HANDLE`/`STATUS_INVALID_HANDLE`,
/// `0xC0000008`) and the general debugger-attached-vs-not asymmetry
/// both come from a real, named anti-debug reference, not from
/// nothing. What this project could *not* independently confirm from
/// primary Microsoft documentation (the relevant `gflags` reference
/// pages refused this sandbox's fetch tool mid-research -- see
/// ROADMAP.md's Phase 15b entry) is whether *every* supported Windows
/// version raises it on a perfectly ordinary debugger attach with no
/// extra configuration, as opposed to needing the separate
/// `FLG_ENABLE_CLOSE_EXCEPTIONS` gflag -- which is documented to force
/// the *same* exception even with **no** debugger attached at all,
/// for development use, and so doesn't by itself settle the
/// debugger-attached case either way. So this layer is wired in
/// exactly like every other layer in this module: additively,
/// fail-open, never load-bearing on its own -- if it never fires in
/// practice, detection still stands on Layers 1-3. Its real-world
/// behavior is exactly what this project's own `detects_real_debugger_
/// attach` test below empirically confirms on real `windows-latest`
/// CI runners, by exercising this function as part of
/// `probe_via_self_ptrace`'s combined result -- the same "verified
/// against the real thing, not just documentation" bar the rest of
/// this module holds itself to.
///
/// Fails open on registration failure specifically by never reaching
/// the `CloseHandle` call at all in that case: if `AddVectoredException
/// Handler` itself returns null, this returns `false` immediately.
/// Calling the bogus close with no handler registered would risk an
/// unhandled, process-killing crash on the rare system where
/// `FLG_ENABLE_CLOSE_EXCEPTIONS` happens to already be set for this
/// binary -- this check must never itself be the reason a clean
/// process crashes.
#[cfg(target_os = "windows")]
fn probe_via_invalid_handle_close() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, EXCEPTION_INVALID_HANDLE, HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, RemoveVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION,
        EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
    };

    // Function-local, not module-level: this flag exists only to hand
    // a result back from the C-callback-shaped `handler` below (which,
    // being a bare `extern "system" fn` and not a closure, cannot
    // capture anything) to the ordinary Rust code a few lines down
    // that registers and then reads it -- scoping it here keeps that
    // plumbing contained to the one function that actually needs it,
    // rather than a module-level static nothing else uses.
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    SEEN.store(false, core::sync::atomic::Ordering::SeqCst);

    // Deliberately minimal: an exception handler runs in a context
    // where allocating, locking, or doing anything non-trivial is
    // asking for trouble, so this reads two fields and sets one
    // atomic, nothing else -- no panics possible, which matters here
    // since unwinding across this `extern "system"` boundary on a
    // genuine panic would abort the process outright. Both pointer
    // hops get a defensive null check first: the OS is documented to
    // always supply valid ones, but "fail open (here: hand off to the
    // next handler) on anything unexpected" is this module's rule
    // everywhere else, not just the convenient cases.
    unsafe extern "system" fn handler(exception_info: *mut EXCEPTION_POINTERS) -> i32 {
        if exception_info.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let record = unsafe { (*exception_info).ExceptionRecord };
        if record.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if unsafe { (*record).ExceptionCode } == EXCEPTION_INVALID_HANDLE {
            SEEN.store(true, core::sync::atomic::Ordering::SeqCst);
            // Suppresses the exception rather than re-raising it: the
            // underlying `NtClose` has already run to completion by
            // the time this is raised, so resuming normal execution
            // right here is what lets the caller continue invisibly,
            // the same way "no debugger" execution never noticed
            // anything happened at all.
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    unsafe {
        // `1` = CALL_FIRST: this handler runs before any other VEH
        // already registered elsewhere in this process, so nothing
        // else gets a chance to swallow or mishandle the exception
        // ahead of it.
        let registration = AddVectoredExceptionHandler(1, Some(handler));
        if registration.is_null() {
            // Registration itself failed -- fail open, and critically,
            // skip the close below entirely (see this function's doc
            // comment for why calling it unguarded here would not be
            // safe).
            return false;
        }

        // The deliberately-bogus handle: never opened, never valid,
        // chosen only to be unmistakably not a real handle value.
        CloseHandle(0xDEADBEEF_usize as HANDLE);

        RemoveVectoredExceptionHandler(registration);
    }

    SEEN.load(core::sync::atomic::Ordering::SeqCst)
}

#[cfg(target_os = "macos")]
fn probe_via_self_ptrace() -> bool {
    // Name kept the same as the Linux/Windows versions for the same
    // reason the Windows arm's doc comment gives — this isn't a ptrace
    // call at all on this platform; see the module's top doc comment
    // for the full "why `proc_pidinfo`, not `sysctl`/`kinfo_proc`"
    // reasoning.
    unsafe {
        let mut info: libc::proc_bsdinfo = std::mem::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let ret = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut libc::proc_bsdinfo as *mut libc::c_void,
            size,
        );
        if ret <= 0 {
            // `proc_pidinfo` failed -- fail open, same reasoning as
            // every other unexpected-API-failure case in this module.
            // (Success convention confirmed against the `libproc`
            // crate's own real, tested usage of this exact call, not
            // guessed: `ret > 0` on success, see this module's top doc
            // comment.)
            return false;
        }

        // Not exposed by the `libc` crate (only the struct and the
        // `PROC_PIDTBSDINFO` flavor constant are) -- see the module's
        // top doc comment for exactly how this value was confirmed
        // against a real artifact instead of typed from memory.
        const PROC_FLAG_TRACED: u32 = 2;
        info.pbi_flags & PROC_FLAG_TRACED != 0
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn probe_via_self_ptrace() -> bool {
    // Not implemented yet outside Linux/Windows/macOS — see
    // ROADMAP.md. Fails open (reports "not traced") rather than
    // silently corrupting output on a platform this hasn't been
    // built/tested for.
    false
}

// --- Phase 5b: periodic re-checking, on top of the one-shot probe above ---
//
// See this module's top doc comment for the full writeup (the
// `PR_SET_DUMPABLE(0)`-vs-`PR_SET_PTRACER` finding in particular) of
// why `probe_via_self_ptrace()` above cannot simply be called again
// later to catch a debugger that attaches *after* the first check:
// once `anti_dump::harden_once()` has run, this process's own internal
// self-attach (the mechanism the probe is built on) is itself a
// ptrace attempt, and is blocked by the same dumpable-check that was
// hardening this process against everyone else. Re-running the probe
// after that point doesn't honestly re-answer the question — it just
// fails closed every time, which would misreport *every* process that
// correctly called `anti_dump::harden_once()` as permanently traced.
//
// `/proc/self/status`'s `TracerPid` field sidesteps this entirely: it
// is a plain file read of this process's own procfs entry, governed
// by ordinary file permissions, not by `__ptrace_may_access()` or any
// of its gates — the same property `detects_strace_attach`'s own
// parent-side wait loop above already relies on (reading a *child's*
// `TracerPid` from outside, specifically because that "cannot compete
// for the single tracer slot the way the child's own probe would" —
// see that test's comment). This applies the identical property to a
// process reading its *own* status instead.

#[cfg(target_os = "linux")]
fn is_traced_per_proc_self_status() -> bool {
    match std::fs::read_to_string("/proc/self/status") {
        Ok(contents) => contents
            .lines()
            .find_map(|line| line.strip_prefix("TracerPid:"))
            .and_then(|rest| rest.trim().parse::<u32>().ok())
            .is_some_and(|pid| pid != 0),
        // Couldn't read our own procfs entry — fail open, same
        // reasoning as every other unexpected-API-failure case in
        // this module.
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
static RECHECK_CALL_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "linux")]
static RECHECK_DETECTED: AtomicBool = AtomicBool::new(false);

/// Re-checks for a debugger roughly every `period` calls, instead of
/// on every single call — cheap on the hot `run()` path, while still
/// catching a debugger that attaches well after process start. Once
/// detected, stays detected: a process that was ever traced does not
/// get "un-flagged" just because the tracer later detaches, which
/// matches this module's existing fail-closed-once-triggered posture
/// elsewhere (see `probe_via_self_ptrace`'s own doc comments).
///
/// `period` is a call count, not a wall-clock duration, deliberately:
/// it keeps this deterministic and cheap to drive from a test with a
/// tiny period instead of a real sleep (see this file's test module),
/// and it scales naturally with how often `run()` itself executes
/// rather than firing on a fixed timer regardless of load.
#[cfg(target_os = "linux")]
fn periodic_recheck(period: u64) -> bool {
    if RECHECK_DETECTED.load(Ordering::Relaxed) {
        return true;
    }
    let count = RECHECK_CALL_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    // `is_multiple_of` (not `count % period != 0`) deliberately: it's
    // total rather than panicking for `period == 0`, and `period == 0`
    // then naturally means "never fires" — `count` is always >= 1
    // here, and only 0 is ever a multiple of 0.
    if !count.is_multiple_of(period) {
        return false;
    }
    if is_traced_per_proc_self_status() {
        RECHECK_DETECTED.store(true, Ordering::Relaxed);
        true
    } else {
        false
    }
}

/// Not implemented yet outside Linux — a named, open gap (see
/// ROADMAP.md's Phase 5b entry), not a silently-skipped one. The
/// one-shot `probe_via_self_ptrace()` check still runs in full on
/// Windows/macOS; only this *additional* periodic re-check on top of
/// it is Linux-only so far. Fails open, same reasoning as every other
/// not-yet-ported platform case in this module.
#[cfg(not(target_os = "linux"))]
fn periodic_recheck(_period: u64) -> bool {
    false
}

/// How often `is_being_traced()` re-checks for a debugger that
/// attached *after* the one-shot probe below already ran — see
/// `periodic_recheck`'s own doc comment for why this is a call count,
/// not a duration. 2000 is arbitrary but deliberately not "every
/// call": this runs on `run()`'s hot path, and a `/proc` read on every
/// single virtualized call would be a real, needless cost for a check
/// whose whole point is to catch something that, by definition, can
/// only usefully be noticed some nonzero wall-clock time after it
/// happens.
const DEFAULT_RECHECK_PERIOD: u64 = 2000;

static TRACED: OnceLock<bool> = OnceLock::new();

/// Is this process currently being traced by a debugger?
///
/// The first call runs the full one-shot probe above and caches it
/// forever — see the module-level doc comment for why. Every call
/// after that also feeds a cheap periodic re-check (`periodic_recheck`
/// above) that can catch a debugger attaching *later* in this
/// process's life, which the one-shot probe, by construction, only
/// ever gets to observe once.
pub fn is_being_traced() -> bool {
    if *TRACED.get_or_init(probe_via_self_ptrace) {
        return true;
    }
    if periodic_recheck(DEFAULT_RECHECK_PERIOD) {
        return true;
    }
    if code_watch_tripped() {
        return true;
    }
    // Phase 7b.2: a fourth, independent signal — see that section's
    // own module-level doc comment, right below the one for
    // `code_watch_tripped` just above, for what this catches that the
    // first three structurally cannot.
    timing_anomaly_detected()
}

// --- Phase 6a: a runtime, self-measured code-integrity watch, on top
// of the debugger-presence checks above ---
//
// Everything above this point asks "is some external tool (`ptrace`,
// a Windows debug API, `proc_pidinfo`) currently attached to this
// process." This is a different, complementary question: has this
// process's *own compiled code*, at a short, curated list of points
// this project cares most about, changed since the moment this
// process first checked? A software breakpoint is the single most
// common real reason that could happen — every mainstream debugger
// (gdb, lldb, WinDbg, x64dbg, ...) implements "break at this address"
// on x86/x86_64 by overwriting the target instruction's first byte
// with `0xCC` (`INT3`) and transparently restoring the original byte
// around each single-step. An earlier design for this exact mechanism
// scanned for that one specific byte value — this one does not, on
// purpose. Instead it captures a plain snapshot of each watched
// function's first several hundred to several thousand bytes (a
// per-function tier, see `MAX_WATCH_WINDOW_LEN`'s own doc comment)
// the first time any check in this module runs, and every later call
// asks only "do these bytes
// still match, exactly" — which catches a breakpoint byte just as
// well, but *also* a JMP-based hook, a NOP-slide, or any other patch
// to the watched bytes, without this project having to hand-maintain
// a list of "known bad" byte values across however many CPU
// architectures and toolchains it ever ends up building for. (The
// earlier byte-value-based design was also the one with a real,
// non-hypothetical false-positive risk worth naming: this project's
// own per-build randomization can shift a watched function's stack-
// frame size, and a `sub rsp, N` immediate whose byte encoding happens
// to contain `0xCC` for some unlucky `N` would have been
// indistinguishable from a real breakpoint. Comparing against a
// baseline captured from *this specific build's own real bytes*
// sidesteps that risk entirely, rather than asking every future build
// to get lucky.)
//
// This is also, deliberately, the one check in this whole module with
// *no* `#[cfg(target_os = ...)]` or `#[cfg(target_arch = ...)]` gate
// anywhere in it: reading a handful of bytes back from an address
// this process's own code already lives at needs no OS-specific API
// and no architecture-specific instruction, on any of the three
// platforms this project ships for — unlike every other check in this
// file, which goes to real lengths (three separate Windows APIs, a
// macOS-specific `libproc` call, a Linux `ptrace` dance) specifically
// because each platform's debugger-presence question has no portable
// answer. This one simply doesn't need platform-specific help to ask
// "do these bytes still match."
//
// **Honest limitations**:
// - The same time-of-check gap this module's own top doc comment
//   already names for the one-shot ptrace probe: if a patch is
//   already in place *before* the very first call that captures the
//   baseline, the baseline itself reflects the patched bytes, and
//   this can never flag them — it only ever compares against what it
//   first saw, not some externally-known-good reference it doesn't
//   have. Closing *that* specific gap is what a build-time-computed,
//   embedded golden checksum would buy instead (see ROADMAP.md's
//   Phase 6e entry) — deliberately out of scope for this mechanism,
//   which trades that for needing zero build-time cooperation.
// - Only watches the specific functions named in
//   `capture_watched_regions` below, never the whole binary — a patch
//   anywhere else goes unseen by this mechanism specifically (Phase
//   6e's job, not this one's).
// - A fixed number of bytes from each function's start, one tier per
//   function (see `MAX_WATCH_WINDOW_LEN`'s own doc comment). Phase 10b
//   found this mattered for real, not just in theory: a direct binary
//   patch to `vm_core::run` at its own `+0x4f1` (1,265 decimal bytes
//   in) sat well past the *original* shared 128-byte window and went
//   completely unseen. The windows were widened and tiered in response
//   (see `MAX_WATCH_WINDOW_LEN`'s own doc comment) to clear every
//   watched function's real, measured, *full* compiled length in a
//   shipped release build, with real margin on top.
//
//   **Stated plainly, because it would be easy to over-read the above
//   as "so Phase 10b's own attack is now caught" — it is not, and this
//   was re-verified, not assumed, by re-running Phase 10b's own
//   `patch_out_corruption.py` unmodified against a build with this
//   exact widened window and re-testing under a real `gdb` attach:**
//   the patched binary's output is still silently correct, identical
//   to before this change. Width and timing are two *independent*
//   reasons Phase 10b's own patch went unseen (this file's own
//   `redteam/phase10-binary-patch/README.md` already named both), and
//   fixing only one leaves a patch that triggers the other completely
//   invisible regardless. Phase 10b's patch is applied to the *file*,
//   before the process ever starts — which is exactly the first bullet
//   above's gap: whatever bytes are on disk when this module's lazy
//   baseline capture first runs *become* the baseline, patched or not,
//   with nothing to compare them against. A wider window changes which
//   bytes get captured as "normal"; it cannot change *when* they get
//   captured. What widening the window *does* buy, confirmed by a
//   dedicated test (`code_watch_tests::
//   detects_a_live_patch_deep_past_the_old_128_byte_window`): a
//   **live** patch — applied after this process has already started
//   and already captured a genuinely clean baseline, such as a
//   debugger inserting a breakpoint mid-run, deep inside a long
//   function — is now caught where the old 128-byte window could never
//   have reached it. That is a real, different, and narrower scenario
//   than the one Phase 10b actually built and demonstrated. See
//   ROADMAP.md's Phase 10b-followup entry for the full account of why
//   these are different threats and why conflating them would have
//   been a real overclaim.
//
//   What this still honestly doesn't cover even for that narrower
//   live-patch scenario: a function whose compiled length in some
//   *future* build exceeds the new margin (a new rustc, a deeper call
//   chain — see `MAX_WATCH_WINDOW_LEN`'s own doc comment), and a
//   non-release (debug) build, whose own measured `vm_core::run` alone
//   was found to run to roughly 12KB — far past any tier here — but
//   which this project has never shipped and whose coverage was never
//   this mechanism's goal (see `MAX_WATCH_WINDOW_LEN`'s doc comment for
//   why debug-build size was measured and then deliberately not the
//   thing sized against).
// - A sufficiently informed attacker who controls when and how they
//   patch can still win: patch, let this capture a "clean" baseline
//   deliberately before the real tampering, or avoid the watched
//   functions and their own watched window entirely. This raises the
//   bar; it does not make bypass impossible — the same honest framing
//   this file already applies to every other check in it.

/// How many bytes of each watched function this captures and later
/// re-compares — one tier per function (see `capture_watched_regions`
/// and the table below), not one shared value. See this section's
/// module-level discussion above for why a window's length does not
/// need to dodge any particular byte value to stay false-positive-free
/// — which is what allows every tier below to be sized generously
/// rather than tightly.
///
/// **History, kept rather than deleted, because the reasoning that
/// changed is as worth keeping as the reasoning that didn't:** a single
/// shared `WATCH_WINDOW_LEN` was originally `128`, chosen to clear a
/// real, measured 71-byte `gdb` prologue-skip landing offset with
/// margin (full story: this comment's own prior revisions, and
/// ROADMAP.md's Phase 6a entry). That number answered a *different*
/// question than this one now does — "how far in could a debugger's
/// own breakpoint-placement heuristic land" — and Phase 10b found, for
/// real, the question this mechanism actually needs answered: "how far
/// in could *any* patch land," which is bounded only by each watched
/// function's own full length, not by where a debugger happens to
/// prefer breaking. Phase 10b's direct binary patch sat at
/// `vm_core::run`'s own `+0x4f1` (1,265 decimal bytes in) — nowhere
/// near 128, and the patch went completely unseen (see ROADMAP.md's
/// Phase 10b entry and `redteam/phase10-binary-patch/README.md`).
///
/// **Re-measured for real against this project's own real
/// `--release` build of `example`** (`nm -S target/release/example |
/// c++filt`, the same binary Phase 10b's own patch targeted), not
/// assumed — every watched function's *actual* full compiled length,
/// and the tier chosen for it:
///
/// | function                             | measured length | tier (constant) |
/// |---------------------------------------|-----------------|------------------|
/// | `vm_core::run`                        | 1,910 B (0x776) | 3,072 (`RUN_WINDOW_LEN`) |
/// | `anti_debug::is_being_traced`         | 2,160 B (0x870) | 3,584 (`IS_BEING_TRACED_WINDOW_LEN`) |
/// | `anti_debug::probe_via_self_ptrace`   | 339 B (0x153)   | 768 (`PROBE_WINDOW_LEN`) |
/// | `anti_tamper::chunk_was_tampered`     | 34 B (0x22)     | 128 (`CHUNK_TAMPERED_WINDOW_LEN`) |
///
/// `is_being_traced` measures largest despite being short in source —
/// release-build inlining folds `periodic_recheck`/
/// `code_watch_tripped`/`timing_anomaly_detected`'s own logic directly
/// into it. Each tier clears its own function's measured length by
/// roughly +1KB of flat headroom (not a fixed multiplier — a bigger
/// function isn't obviously likelier to drift proportionally more in
/// *absolute* bytes from one rustc/dependency bump to the next, so a
/// flat margin is the more honest model here), for the same reason the
/// original 128-over-71 choice gave: a new rustc version, a changed
/// inlining decision, or a deeper call chain could shift any of these
/// again, and this project would rather have margin than need to
/// re-measure every release.
///
/// **Why tiered rather than one shared value sized to the largest
/// (4096, the first version of this fix actually built) — a real,
/// measured performance difference, not a style preference:** see
/// ROADMAP.md's Phase 10b-followup entry for the full A/B numbers.
/// Measured directly, same git-stash methodology as Phases 6c/6d/6e,
/// 2,000,000 `run()` calls on a minimal chunk, 6 runs each, averaged:
/// original shared 128-byte window ≈1.12µs/call; a single shared
/// 4096-byte window (the first version of this fix actually built)
/// ≈2.01µs/call — roughly +0.89µs/call, +79% relative, clearly outside
/// this mechanism's own run-to-run noise (unlike 6e's much smaller,
/// genuinely-noise-level effect) — because `unchanged()` runs on every
/// `is_being_traced()` call, and a uniform window means
/// `chunk_was_tampered` (34 real bytes) and `probe_via_self_ptrace`
/// (339 real bytes) were each paying to memcpy-and-compare 4096 bytes
/// apiece for no detection benefit. The tiers above move 7,552 bytes
/// of total memcpy'd-and-compared data per call across all four
/// functions combined, versus the uniform version's 16,384 — measured
/// at ≈1.64µs/call, roughly +0.52µs/call (+46% relative) over the
/// original baseline, cutting the uniform version's own *added* cost
/// by roughly 42%, for identical real coverage.
///
/// **A debug build's own `vm_core::run` was also measured, and
/// deliberately not sized against**: roughly 12KB (0x2f5b) — over 6×
/// larger than the release figure above, unoptimized code being what
/// it is. Sizing any tier to cover *that* would mean paying a far
/// larger window, on every build this project actually ships, to
/// protect a build profile this project has never shipped (see this
/// module's own top doc comment and `.github/workflows/ci.yml`:
/// release is what ships, release is what every red-team pass here has
/// targeted). That would be optimizing for the wrong artifact —
/// measured and rejected, not overlooked.
///
/// No tier covers every imaginable future build unconditionally —
/// covering a *specific build's* full measured length with margin is
/// not the same claim as covering any conceivable future length. See
/// this section's "Honest limitations" above for that distinction
/// stated plainly.
const MAX_WATCH_WINDOW_LEN: usize = IS_BEING_TRACED_WINDOW_LEN;
const RUN_WINDOW_LEN: usize = 3072;
const IS_BEING_TRACED_WINDOW_LEN: usize = 3584;
const PROBE_WINDOW_LEN: usize = 768;
const CHUNK_TAMPERED_WINDOW_LEN: usize = 128;

/// One function this module watches: a human-readable name (used only
/// by this file's own tests — never logged or exposed anywhere the
/// shipped program's own behavior could reveal it, so it gives an
/// attacker already reading the binary nothing a disassembler
/// wouldn't already tell them), its address, how many of its bytes
/// this specific entry actually watches (`len` — see
/// `capture_watched_regions`'s own doc comment for why this is
/// per-function rather than one shared value), and a snapshot of its
/// first `len` bytes, taken once, in a backing array sized to the
/// *largest* tier any entry uses (`MAX_WATCH_WINDOW_LEN`) so `Watched`
/// stays one plain, fixed-size, non-allocating type regardless of
/// which tier a given instance was captured with.
struct Watched {
    #[cfg_attr(not(test), allow(dead_code))]
    name: &'static str,
    addr: usize,
    len: usize,
    baseline: [u8; MAX_WATCH_WINDOW_LEN],
}

impl Watched {
    /// Captures `addr`'s current first `len` bytes as this region's
    /// baseline. `len` must be `<= MAX_WATCH_WINDOW_LEN` — every real
    /// call site below passes one of the named tier constants, each
    /// comfortably under that cap by construction; the `debug_assert!`
    /// exists to catch a future tier added above the cap loudly in
    /// testing, not because any call site today can violate it.
    ///
    /// # Safety requirement on callers
    /// `addr` must be a real function's own address in this same
    /// process — every call site below gets it by coercing a safe
    /// `fn` item to a function pointer and casting that to `usize`,
    /// never from anything derived from external input. The instant
    /// that coercion happens, Rust guarantees the address is backed
    /// by a real, dereferenceable copy of that function's compiled
    /// code, for as long as this process keeps running it: code pages
    /// are mapped once at load time and never move or get unmapped
    /// while still in use. Reading `len` bytes forward from a real
    /// function's own start, well within the same loaded, executable
    /// segment (confirmed directly against this project's own real
    /// release binary — `.text` has well over 300KB of headroom past
    /// every watched function's start, at every tier used here, not
    /// assumed to be enough), is exactly the kind of access the CPU
    /// itself already performs every time this process calls that
    /// function.
    fn capture(name: &'static str, addr: usize, len: usize) -> Watched {
        debug_assert!(len <= MAX_WATCH_WINDOW_LEN, "tier exceeds the shared backing capacity");
        let mut baseline = [0u8; MAX_WATCH_WINDOW_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(addr as *const u8, baseline.as_mut_ptr(), len);
        }
        Watched { name, addr, len, baseline }
    }

    /// Does this region's current memory still match its baseline?
    /// Only ever reads/compares this entry's own `len` bytes, not the
    /// full backing array — the point of the per-function tiers.
    fn unchanged(&self) -> bool {
        let mut current = [0u8; MAX_WATCH_WINDOW_LEN];
        // Safety: identical reasoning to `capture` above — `self.addr`
        // was captured there the same way, and the function it points
        // to is still the same mapped code it always was.
        unsafe {
            std::ptr::copy_nonoverlapping(self.addr as *const u8, current.as_mut_ptr(), self.len);
        }
        current[..self.len] == self.baseline[..self.len]
    }
}

/// The specific functions this module watches — a deliberately short,
/// curated list, not an attempt to cover the whole binary (see the
/// honest limitations above): this project's own debugger-presence
/// logic (`is_being_traced` itself and `probe_via_self_ptrace` — the
/// two functions an analyst specifically trying to defeat *this*
/// module would most plausibly want to patch or break on first),
/// `vm_core::run` (the single most obvious "break here" point for
/// anyone reverse-engineering this project's VM at all), and
/// `anti_tamper::chunk_was_tampered` (this project's other hardening
/// check, for the same reason). Each one is resolved through a real,
/// direct reference to that function item — not a string lookup — so
/// this cannot silently drift out of sync with a rename; a rename
/// that breaks one of these references fails the build loudly, the
/// same as any other real Rust reference would.
///
/// **Each function gets its own tier, not one shared window** — see
/// `MAX_WATCH_WINDOW_LEN`'s own doc comment for the measured numbers
/// and the real, measured performance reason this is tiered rather
/// than uniform.
fn capture_watched_regions() -> [Watched; 4] {
    // Every address goes through an explicit `as *const ()` first,
    // not straight to `usize` -- not just to silence rustc's own
    // `function_casts_as_integer` lint (confirmed by actually
    // building against this project's real toolchain, not assumed),
    // but because that's the honest, precise description of what's
    // happening: a function item coerced to a data pointer to its own
    // code, then widened to a plain address. Jumping straight to
    // `usize` glosses over that middle step.
    [
        Watched::capture("vm_core::run", crate::run as *const () as usize, RUN_WINDOW_LEN),
        Watched::capture(
            "vm_core::anti_debug::is_being_traced",
            is_being_traced as *const () as usize,
            IS_BEING_TRACED_WINDOW_LEN,
        ),
        Watched::capture(
            "vm_core::anti_debug::probe_via_self_ptrace",
            probe_via_self_ptrace as *const () as usize,
            PROBE_WINDOW_LEN,
        ),
        Watched::capture(
            "vm_core::anti_tamper::chunk_was_tampered",
            crate::anti_tamper::chunk_was_tampered as *const () as usize,
            CHUNK_TAMPERED_WINDOW_LEN,
        ),
    ]
}

static WATCHED: OnceLock<[Watched; 4]> = OnceLock::new();
static CODE_WATCH_TRIPPED: AtomicBool = AtomicBool::new(false);

/// Sticky, same reasoning as `periodic_recheck`'s own doc comment:
/// once any watched region is seen to have changed, this keeps
/// reporting `true` even if a later read would show the bytes back to
/// matching (e.g. a debugger restoring the original byte around a
/// single-step past its own breakpoint — the normal, expected
/// behavior of a breakpoint still in active use, not a sign that
/// nothing happened).
///
/// The first call here is also what captures every watched region's
/// baseline (`WATCHED.get_or_init`) — deliberately lazy rather than
/// run at process start: the very first call to `is_being_traced()`
/// (which is also this process's first call to `run()`, the only
/// place that calls it) is already the earliest point this project's
/// own code has a reason to run at all, so there is no earlier,
/// meaningfully "more trustworthy" moment to capture it from instead.
fn code_watch_tripped() -> bool {
    if CODE_WATCH_TRIPPED.load(Ordering::Relaxed) {
        return true;
    }
    let watched = WATCHED.get_or_init(capture_watched_regions);
    if watched.iter().any(|w| !w.unchanged()) {
        CODE_WATCH_TRIPPED.store(true, Ordering::Relaxed);
        true
    } else {
        false
    }
}

// --- Phase 7b.2: timing-based single-step/breakpoint detection ---
//
// Every check above this point asks either "is some external
// debugging tool currently attached" (the self-`ptrace` probe, its
// periodic `/proc/self/status` re-check) or "has this process's own
// compiled code changed at a specific, watched location" (the byte-
// watch just above). This is a third, different question, and — like
// the byte-watch, and for the same underlying reason — needs no OS-
// specific API to ask it: is something making *this process itself*
// take anomalously long to run a short, fixed unit of its own code,
// right now?
//
// A debugger single-stepping a process (the hardware trap flag, or
// repeated `PTRACE_SINGLESTEP`/the Windows/macOS equivalents) stops it
// dead after every single machine instruction and hands control to
// the debugger — a full kernel round-trip and context switch *per
// instruction*, before the next one ever runs. A breakpoint hit inside
// the timed region produces the same observable symptom for a simpler
// reason: execution just stops until a human or script resumes it.
// Either way, from *inside* the stepped process's own clock, a unit of
// work that should take microseconds instead takes measurably,
// dramatically longer — not a rounding difference, and (see the
// calibration discussion below) not something ordinary scheduler
// noise produces either.
//
// This is a genuinely different signal from everything above it, not
// a fifth coat of the same paint: the self-`ptrace` probe and its
// periodic re-check both detect *attachment* specifically, via the
// kernel's one-tracer-slot bookkeeping, and both are structurally
// blind to any tool that reaches a process by some other route (see
// this file's own honest-limitations notes above for named real
// examples). The byte-watch detects a *patch to specific watched
// bytes*, nowhere else. This mechanism detects neither — it detects
// the *act* of being paused or stepped, from first principles,
// regardless of how the controlling tool attached or whether it ever
// touches a single byte of this process's own compiled code.
//
// **Calibration, not a hardcoded constant**: "a few microseconds" is
// deliberately not baked in as a fixed expected duration anywhere
// below. Real hardware this project ships to varies by a wide margin,
// and this very sandbox is itself virtualized (see the hypervisor
// section right below this one) — virtualization alone can shift
// baseline timing by a measurable factor before any debugger is
// involved at all. Instead, the first several calls measure *this
// specific process's own* baseline timing for the exact same unit of
// work the real check later re-measures, and keep the **minimum**
// across those samples, not their mean: ordinary scheduler contention,
// a page fault, or a neighboring process (this project's own parallel
// test suite very much included) stealing a timeslice can only ever
// make one sample slower than the true floor, never faster. A single
// unlucky calibration sample can inflate a mean forever; it cannot
// push a minimum below what the true floor already is.
//
// **A second false-positive defense, found while designing this, not
// after a flaky test exposed it**: a single anomalously slow *sample*
// still has a real, mundane explanation this project cannot rule out
// — the same scheduler contention the paragraph above already names,
// at whatever one unlucky instant a periodic check happens to land on
// — and is not, on its own, distinguishable from one. A debugger that
// is actually single-stepping or sitting on a breakpoint does not
// produce one slow sample and then recover; it produces that one and
// every other sample taken while it is still attached. Requiring
// `TIMING_CONSECUTIVE_REQUIRED` anomalously-slow samples *in a row*
// (any single ordinary-fast sample resets the streak to zero) costs,
// at most, a few extra `TIMING_CHECK_PERIOD`-call delays before a real
// detection lands — negligible next to how long an actual debugging
// session runs — while making a transient scheduling hiccup during
// this project's own parallel test suite exponentially less likely to
// ever string together enough consecutive unlucky samples to trip it.
//
// **Honest limitations, written down rather than hidden, same as
// every other check in this file**:
// - Like `periodic_recheck` above, this runs on a call-count cadence
//   (`TIMING_CHECK_PERIOD`), not on every single `run()` call, for the
//   same hot-path-cost reason. A debugger that single-steps only
//   through code paths other than this specific probe's own, and
//   never once lands on a call where this probe happens to sample,
//   can evade it — the same "raises the bar, does not guarantee
//   catching everything" framing this project applies everywhere.
//   Concretely, though, a debugger being used the way this project's
//   stated threat (a professional attacker reverse-engineering unknown
//   code) actually works — single-stepping broadly through whatever
//   code is running, not surgically avoiding one named internal
//   function it has no way to know exists — routinely steps through
//   `run()` itself, and therefore through this probe, same as every
//   other check that lives on `is_being_traced()`'s call path.
// - A sufficiently informed attacker who knows this specific mechanism
//   exists can patch around it directly (skip the timed region
//   entirely under a scripted debugger session, or patch
//   `TIMING_ANOMALY_MULTIPLIER`'s compiled-in comparison once located).
//   This raises the bar; it does not make bypass impossible — nothing
//   in this project claims that.
// - Verified empirically against a real `PTRACE_SINGLESTEP` loop on
//   Linux only (see `timing_real_attach_tests` below, gated the same
//   way this file's other real-attach tests already are) — this
//   sandbox cannot run or attach anything Windows- or macOS-targeted,
//   the same standing limitation this file's top doc comment and
//   ROADMAP.md both already name for the platform-specific probes
//   above. The mechanism itself needs no OS-specific API (unlike those
//   probes), so it *runs* identically everywhere — only the real-
//   attack proof is Linux-only so far.

/// How many iterations of inert, data-dependent arithmetic the timed
/// unit of work below runs. Deliberately small: this runs on `run()`'s
/// own call path (gated to roughly once every `TIMING_CHECK_PERIOD`
/// calls, same reasoning as `DEFAULT_RECHECK_PERIOD` above), and a
/// debugger single-stepping through *production* code is exactly as
/// detectable stepping through 2,000 trivial loop iterations as
/// through 2,000,000 — the per-instruction stop cost a debugger pays
/// does not shrink just because this project asks for less of it, so
/// a larger number buys no real-world detection benefit, only added
/// no-debugger-present cost paid on every honest run.
const TIMED_WORK_ITERATIONS: u64 = 2_000;

/// Runs `TIMED_WORK_ITERATIONS` iterations of a small, data-dependent
/// computation and returns how long it took. This is the one
/// primitive both calibration and detection below are built from —
/// kept as its own function, rather than inlined into each caller, so
/// a test can call it directly and compare two raw durations, the
/// same reasoning `tamper_vm_corroboration_result` above is pulled out
/// as its own pure function for.
///
/// `std::hint::black_box` on both the loop's running input and its
/// final result — without it, this is exactly the kind of side-
/// effect-free integer loop LLVM is entitled to either constant-fold
/// at compile time or delete outright, which would make the "timed
/// work" measure nothing but the measurement overhead itself. The
/// same concern, and the same fix, as this project's own from-scratch
/// dispatch-throughput benchmark in `example`'s test suite (see
/// ROADMAP.md's Phase 7a entry) — checked there by direct LLVM-IR
/// inspection that the fix actually holds, not assumed to carry over
/// here by analogy alone, but the same standard-library guarantee
/// (`black_box` is documented to defeat exactly this class of
/// optimization) applies identically to both call sites.
fn timed_work_duration() -> Duration {
    let start = Instant::now();
    let mut acc: u64 = std::hint::black_box(0x9E37_79B9_7F4A_7C15u64);
    for i in 0..std::hint::black_box(TIMED_WORK_ITERATIONS) {
        // Not cryptographic, not meant to be — just inert, data-
        // dependent arithmetic, cheap enough to keep this probe's own
        // no-debugger-present cost low, and dependent enough on its
        // own running state that no two iterations collapse to the
        // same computation (which could otherwise let LLVM hoist or
        // merge them even behind `black_box`'s per-call barrier).
        acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(i | 1);
        acc ^= acc >> 29;
    }
    let _ = std::hint::black_box(acc);
    start.elapsed()
}

/// How many calibration samples to take before settling on a
/// baseline — see this section's module-level discussion above for
/// why the *minimum* across these, not their mean, is the real floor
/// this project cares about.
const CALIBRATION_SAMPLES: usize = 15;

/// This process's own calibrated baseline for `timed_work_duration`,
/// in nanoseconds — computed once, lazily, the same `OnceLock` pattern
/// `TRACED` and `WATCHED` above both use, and for the same reason:
/// there is no earlier, more trustworthy moment to calibrate from than
/// this process's own first real call, and recomputing it on every
/// check would make the calibration step itself the next thing an
/// attacker could single-step through to inflate the baseline on
/// purpose before the real detection ever runs.
///
/// Stored as a plain `u64` nanosecond count rather than a `Duration`
/// only because `OnceLock<Duration>` would offer nothing this doesn't,
/// and every comparison below wants a plain integer anyway.
static TIMING_BASELINE_NANOS: OnceLock<u64> = OnceLock::new();

fn calibrate_timing_baseline() -> u64 {
    (0..CALIBRATION_SAMPLES)
        .map(|_| timed_work_duration().as_nanos() as u64)
        .min()
        // `CALIBRATION_SAMPLES` is a compile-time constant > 0, so
        // `min()` over this non-empty iterator never actually hits
        // this fallback. `u64::MAX` as the fallback value means "if
        // this were ever somehow empty, never flag anything as
        // anomalous" (see `timing_anomaly_detected`'s `baseline != 0`
        // guard) — the same fail-open-leaning reasoning as every other
        // defensive branch in this module, not a value this project
        // expects to actually observe.
        .unwrap_or(u64::MAX)
}

static TIMING_CHECK_CALL_COUNT: AtomicU64 = AtomicU64::new(0);
static TIMING_CONSECUTIVE_ANOMALIES: AtomicU64 = AtomicU64::new(0);
static TIMING_ANOMALY_DETECTED: AtomicBool = AtomicBool::new(false);

/// Same amortized-cost reasoning as `periodic_recheck` above: running
/// `timed_work_duration` on *every* `run()` call would be needless
/// cost paid by every honest user, for a check whose whole point is
/// to catch something that, once present, stays observable for many
/// calls in a row — not just the one call that happens to sample it.
const TIMING_CHECK_PERIOD: u64 = 500;

/// How many consecutive anomalously-slow periodic samples this
/// requires before concluding "being stepped," rather than acting on
/// one slow sample alone — see this section's module-level discussion
/// above for why. Any single ordinary-fast sample resets the streak in
/// `timing_anomaly_detected` back to zero.
const TIMING_CONSECUTIVE_REQUIRED: u64 = 3;

/// How many times slower than this process's own calibrated baseline
/// a fresh sample has to come back, before it counts as one anomalous
/// sample toward `TIMING_CONSECUTIVE_REQUIRED`. Chosen with real
/// margin under a real, measured number, not assumed — `timing_real_
/// attach_tests::a_real_ptrace_single_step_loop_produces_a_massive_
/// slowdown_factor` below drives a real `PTRACE_SINGLESTEP` loop
/// against this exact function on this sandbox's own hardware and
/// measured a slowdown factor of **~140,000x–152,000x in `--release`
/// and ~489,000x–748,000x in debug**, across five separate runs split
/// across both profiles. `50` is enormous real margin under even the
/// single lowest of those five measurements (~140,000x), while still
/// clearing realistic scheduler-contention noise by a wide margin of
/// its own: an ordinary slow sample from contention (this project's
/// own parallel test suite very much included) is bounded by how long
/// a thread actually waits for a timeslice, not by a per-*instruction*
/// kernel round-trip multiplied across tens of thousands of
/// instructions, so it has no realistic path to 50x baseline at all,
/// let alone the five-to-six-figure factor a real single-stepper
/// actually produces. The same "measured, then chose a value with
/// real margin under it" discipline the watch-window tiers above were
/// already chosen with, against a different real measurement.
const TIMING_ANOMALY_MULTIPLIER: u64 = 50;

/// The pure comparison `timing_anomaly_detected` below is built from —
/// pulled out on its own specifically so a test can pin the actual
/// anomaly-vs-not-anomaly logic directly, without touching any of the
/// three shared statics `timing_anomaly_detected` reads and writes.
/// Same reasoning `tamper_vm_corroboration_result` above is its own
/// function for, and the same reason this project keeps finding for
/// *why*: this crate's test binary runs on multiple threads by
/// default, against process-wide shared state, so anything meant to
/// be asserted on exactly needs to not be one of those shared statics.
///
/// `baseline_nanos != 0`: guards a baseline this project does not
/// expect to actually observe (see `calibrate_timing_baseline`'s own
/// comment) but, if it ever did occur, multiplying zero by anything is
/// still zero — every nonzero `sample_nanos` would then compare as
/// "anomalous," a real false-positive-on-every-call risk this guard
/// exists specifically to close. `saturating_mul`: an extreme baseline
/// should never panic this process via integer overflow in a debug
/// build; it should instead just mean "nothing short of a near-
/// infinite sample would ever look anomalous," a safe, fail-open-
/// leaning direction for that edge to fail toward.
fn is_anomalously_slow(baseline_nanos: u64, sample_nanos: u64) -> bool {
    baseline_nanos != 0 && sample_nanos > baseline_nanos.saturating_mul(TIMING_ANOMALY_MULTIPLIER)
}

/// Sticky once tripped — same reasoning as `periodic_recheck` and
/// `code_watch_tripped` above: a process that was ever caught running
/// anomalously slowly through this probe, consistently, does not get
/// un-flagged just because a *later* sample comes back fast (e.g. a
/// debugger that detaches, or one that only single-steps for a while
/// before letting the rest run free).
fn timing_anomaly_detected() -> bool {
    if TIMING_ANOMALY_DETECTED.load(Ordering::Relaxed) {
        return true;
    }
    let count = TIMING_CHECK_CALL_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if !count.is_multiple_of(TIMING_CHECK_PERIOD) {
        return false;
    }
    let baseline = *TIMING_BASELINE_NANOS.get_or_init(calibrate_timing_baseline);
    let sample = timed_work_duration().as_nanos() as u64;
    if !is_anomalously_slow(baseline, sample) {
        TIMING_CONSECUTIVE_ANOMALIES.store(0, Ordering::Relaxed);
        return false;
    }
    let streak = TIMING_CONSECUTIVE_ANOMALIES.fetch_add(1, Ordering::Relaxed) + 1;
    if streak >= TIMING_CONSECUTIVE_REQUIRED {
        TIMING_ANOMALY_DETECTED.store(true, Ordering::Relaxed);
        true
    } else {
        false
    }
}

// --- Phase 6a: hypervisor detection (x86/x86_64 only) ---
//
// A second, independent native signal — but, unlike every check above
// it (including the code-integrity watch just above), this one is
// deliberately *not* folded into `is_being_traced()`'s result. Read
// the "why" below before wiring it into anything.
//
// Two independent CPUID-based data points, not one:
// - CPUID leaf 1, ECX bit 31 (the "hypervisor present" bit): Intel's
//   and AMD's own manuals both document this bit as reserved for
//   software use on real silicon, and every mainstream hypervisor
//   (KVM, Hyper-V, VMware, Xen, VirtualBox, Apple's own
//   Virtualization.framework) sets it for guests specifically so
//   paravirtualized guest software can detect virtualization — this
//   project is reading a documented, intended-for-this-purpose
//   signal, not abusing a side channel.
// - CPUID leaf `0x4000_0000`'s returned vendor-ID string (the same
//   three-register convention real CPUID leaf 0 uses for
//   "GenuineIntel"/"AuthenticAMD", just at a hypervisor-reserved leaf
//   number): a real hypervisor fills this with its own name
//   (`"KVMKVMKVM\0\0\0"`, `"Microsoft Hv"`, `"VMwareVMware"`,
//   `"XenVMMXenVMM"`, ...). This project's own development sandbox was
//   checked directly, not assumed — a disposable, standalone Rust
//   program (see ROADMAP.md's Phase 6a entry) confirmed bit 31 set and
//   `"KVMKVMKVM\0\0\0"` as the vendor string, i.e. this very sandbox
//   runs under KVM.
//
// **Why this is deliberately *not* folded into `is_being_traced()`,
// unlike every other check in this module**: unlike an attached
// debugger, "running inside a VM" is routine, completely legitimate,
// and *expected* for huge swathes of real deployments — including,
// concretely, two environments this exact project already depends on.
// GitHub Actions' own hosted runners (this project's own CI — see
// `.github/workflows/ci.yml`) are themselves VMs on every OS it tests
// against; and the user's actual deployment target for the real
// Telegram-bot product this crate protects (Railway) almost certainly
// runs this binary inside a container/VM too. OR-ing this signal into
// the existing corruption path the way every other check here does
// would make `run()` corrupt its own output on *every single real run
// this project has, CI included* — precisely the shape of false
// positive this project already got burned by once, for real, by
// Linux's Yama `ptrace_scope` (see this module's top doc comment): a
// signal that is individually correct and genuinely detects something
// real, whose presence does not, on its own, imply what this module
// would need it to imply.
/// Returns the hypervisor's self-reported vendor-ID bytes if CPUID
/// leaf 1's bit 31 is set, `None` otherwise. Private: `hypervisor_tests`
/// below reaches it via `use super::*;` for a more specific assertion
/// than `running_under_hypervisor`'s plain `bool` can express; nothing
/// outside this module needs the raw bytes.
#[cfg_attr(not(test), allow(dead_code))]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn hypervisor_vendor_id() -> Option<[u8; 12]> {
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__cpuid;
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__cpuid;

    // No `unsafe` block needed — confirmed directly against this
    // project's own installed toolchain rather than assumed from
    // documentation that might describe an older edition's signature:
    // `core::arch::{x86, x86_64}::__cpuid` is a safe function. This
    // makes sense once stated plainly: CPUID needs no privilege level
    // and no target-feature gate to call (unlike e.g. leaf 7's
    // extended-feature bits, gated behind real feature detection) —
    // it is the one instruction every x86/x86_64 CPU since the
    // mid-1990s guarantees is always available, including to detect
    // whether anything *else* is available at all.
    let leaf1 = __cpuid(1);
    if leaf1.ecx & (1 << 31) == 0 {
        // Bit unset: this CPU reports no hypervisor. Real silicon and
        // a hypervisor deliberately hiding this bit ("cloaking") both
        // land here — this function has no way to tell those two
        // apart, and says so rather than guessing.
        return None;
    }

    let hv = __cpuid(0x4000_0000);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&hv.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&hv.ecx.to_le_bytes());
    vendor[8..12].copy_from_slice(&hv.edx.to_le_bytes());
    Some(vendor)
}

/// Is this process currently running inside a VM/hypervisor, per
/// CPUID? See this section's module-level doc comment above for the
/// full reasoning — in short: implemented, `pub(crate)`, and tested
/// (see `hypervisor_tests` below) specifically so a *future*,
/// carefully-designed combination — one that requires this signal to
/// co-occur with an already-independently-triggered one, never
/// standing alone — can use it without redoing this research, but
/// deliberately not wired into `is_being_traced()` or anything else
/// in this crate yet, to avoid exactly the false-positive shape this
/// module's own history already warns about.
#[cfg_attr(not(test), allow(dead_code))]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) fn running_under_hypervisor() -> bool {
    hypervisor_vendor_id().is_some()
}

// Phase 7b: every other item in this file that isn't yet ported to a
// given platform says so explicitly and fails open (see
// `periodic_recheck`'s own `#[cfg(not(target_os = "linux"))]` stub
// just above `DEFAULT_RECHECK_PERIOD`) rather than simply not
// existing there -- this is that same stub for
// `running_under_hypervisor`, which above this point only exists
// `#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]`. Checked
// directly, not assumed: without this, the first real caller of this
// function from outside this file (Phase 7b, immediately below in
// `lib.rs`'s `run()`) would be a genuine aarch64 compile failure
// waiting for the moment CI (which this project ships Apple Silicon
// macOS runners on, per this file's own top doc comment) is
// unblocked -- exactly the kind of cross-platform mistake this
// project only ever confirms via CI, never assumes, caught here by
// checking this function's actual `#[cfg]` gate before calling it,
// not by running a build that happens to be x86_64.
#[cfg_attr(not(test), allow(dead_code))]
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) fn running_under_hypervisor() -> bool {
    false
}

// Phase 7b: a place for `run()` to record whether the *most recent*
// detected tamper (a traced process, a tampered chunk, or tampered
// control tables -- see `lib.rs`'s own combined condition) also
// co-occurred with a detected hypervisor, for a *future* consumer to
// read and report to the license server as metadata.
//
// **Phase 7c update, honestly recording a real scope narrowing, not
// silently letting this go stale**: Phase 7c's phone-home client (see
// `launcher/src/lib.rs`'s `resolve_decryption_key`/
// `fetch_full_key` -- named `fetch_server_key_half` before Phase 12's
// rename) is now built, and it is a pure, one-way key *fetch* -- `GET
// /v1/payload-key` (named `/v1/key-half` before that same rename),
// nothing more -- not a reporting channel; `license-server` has no
// endpoint to receive this or any other client-side metadata, and
// `launcher` never calls this accessor. The "report to the license
// server" idea this comment originally anticipated was never part of
// the owner's actual, locked-in Phase 7c design (see ROADMAP.md's
// Phase 7c entry) -- it was this file's own forward-looking guess
// about a plausible future use, written before that design existed,
// not a requirement anyone asked for. `last_tamper_was_vm_corroborated()`
// below stays `pub`
// and genuinely has no caller anywhere in this workspace today --
// checked directly with a grep across every `.rs` file here, not
// assumed -- only its own test exercises it; it carries no
// `#[allow(dead_code)]` because it is public API of this crate, which
// `dead_code` never flags regardless of in-workspace usage. Left here
// as exactly what it is: real, correct, tested machinery with no
// current caller, not a promise this project quietly broke. Building
// the actual report-to-server extension, if ever wanted, is named and
// scoped future work, not done here. Deliberately does **not** change
// anything about how `run()` computes its own return value: seriously
// considered, and rejected, wiring this into `corrupt_under_
// observation` itself for an extra twist specifically when
// corroborated, and found a real reason not to while designing it,
// not after shipping it -- `corrupt_under_observation`'s `Value::Bool`
// arm is `!b`, which is its own exact inverse, so applying it a second
// time to the same value would silently *undo* the corruption for
// every boolean result (the license-check return type this whole
// project exists to protect) rather than add anything. A plain
// recorded flag carries real information (this detected tamper
// happened inside a VM, which is official before `is_being_traced()`/
// `chunk_was_tampered`/`control_tables_were_tampered` are each already
// certain on their own, not probabilistic, so there is nothing for
// "corroboration" to raise the *confidence* of) without touching the
// one piece of logic where a boolean-specific edge case could make
// "more hardening" silently mean "the license check starts passing
// for real again." `Relaxed` is enough for the same reason every
// other scheduling/bookkeeping atomic in this crate uses it: single
// location, no synchronization of other state riding on this write.
static LAST_TAMPER_WAS_VM_CORROBORATED: AtomicBool = AtomicBool::new(false);

/// The actual decision, as a pure function of its one input plus the
/// live hypervisor check -- pulled out of `record_tamper_vm_
/// corroboration` below specifically so it can be unit-tested directly
/// without touching `LAST_TAMPER_WAS_VM_CORROBORATED`'s shared state.
/// That matters for a real, non-hypothetical reason: this crate's own
/// test binary runs tests on multiple threads by default, and several
/// other tests (anything that calls `vm_core::run()`) also drive this
/// same shared flag as a side effect -- the exact shape of test
/// -concurrency race Phase 6f already found once for a different
/// shared table. Testing this pure function instead sidesteps that
/// class of bug entirely rather than needing a new fix for it.
fn tamper_vm_corroboration_result(other_signal_fired: bool) -> bool {
    other_signal_fired && running_under_hypervisor()
}

/// Called by `run()` exactly once per call, with whether *any* of its
/// three existing tamper signals fired AND a hypervisor was detected
/// at the same time. `pub(crate)`: only `run()` itself should ever set
/// this.
pub(crate) fn record_tamper_vm_corroboration(other_signal_fired: bool) {
    LAST_TAMPER_WAS_VM_CORROBORATED.store(
        tamper_vm_corroboration_result(other_signal_fired),
        Ordering::Relaxed,
    );
}

/// Was the most recent call to `run()` both flagged by an existing
/// tamper signal *and* running inside a detected hypervisor? `false`
/// on a process that has never called `run()`, and `false` again on a
/// legitimate hypervisor-hosted deployment (Railway, GitHub Actions,
/// this project's own CI) that triggered none of the three real
/// signals in the first place -- this can only ever be `true` when
/// something was already independently wrong. Public (unlike the
/// setter above): this is the intended read side for a future
/// phone-home client outside this crate, the exact "future, carefully
/// -designed combination" `running_under_hypervisor`'s own doc comment
/// above already named as the reason this detection exists at all.
pub fn last_tamper_was_vm_corroborated() -> bool {
    LAST_TAMPER_WAS_VM_CORROBORATED.load(Ordering::Relaxed)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn reports_clean_when_not_traced() {
        // Sanity check for the normal case: nothing here is run under a
        // debugger, so this should be false. (If this ever flakes in a
        // CI sandbox that itself wraps test binaries in a tracer, that's
        // a real, useful signal, not a flaky test to silence.)
        //
        // Honest gap, written down rather than quietly left implicit:
        // this test — run inside a disposable forked child, single-
        // threaded at the moment it forks its own probe child — passed
        // on the same `ubuntu-latest` CI run where the real Yama-
        // restricted false positive (see this module's top doc comment)
        // showed up in the `example` crate's tests instead, which call
        // the cached `is_being_traced()` directly from the shared,
        // multi-threaded `cargo test` process. Both exercise the same
        // child-attaches-to-parent operation; only one reproduced the
        // failure. Unlike `detects_strace_attach` (see that test's own
        // comment, and this module's top doc comment), this one does
        // *not* have an explained mechanism: there's no external tracer
        // and no second Yama grant missing here, just this process
        // forking a child and asking whether it's traced — by the same
        // reasoning used everywhere else in this writeup, the unpatched
        // probe should have reported "traced" here too and failed the
        // `assert!(clean, ...)` below, and on the run that mattered it
        // didn't. The fix is verified against the failure that actually
        // happened (`example`'s tests, and the real `strace -f` check),
        // and this test still passes after the fix — it just never
        // pinned the regression itself, and exactly why it didn't is
        // left here as a genuinely open question, not a guessed answer
        // dressed up as a finding.
        //
        // Runs in a disposable forked child, not directly in this shared
        // test-binary process, and resets itself dumpable first: if some
        // sibling test already called `run()` (which calls
        // `anti_dump::harden_once()`) earlier in this same process, the
        // whole process — and anything it forks — would otherwise have
        // inherited `PR_SET_DUMPABLE(0)`, which (on a process without
        // `CAP_SYS_PTRACE`) makes `probe_via_self_ptrace`'s own internal
        // self-attach fail and get misread as "someone else is already
        // attached." That's not hypothetical, it's the exact interaction
        // documented in `anti_dump.rs` — this reset is what makes this
        // test's result depend only on whether a *real* tracer is
        // attached, not on which other tests happened to run first.
        let clean = unsafe {
            let mut fds = [0i32; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0, "pipe() failed");
            let (read_fd, write_fd) = (fds[0], fds[1]);
            let child = libc::fork();
            if child == 0 {
                libc::close(read_fd);
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
                let detected = probe_via_self_ptrace();
                let byte: u8 = u8::from(!detected);
                libc::write(write_fd, &byte as *const u8 as *const libc::c_void, 1);
                libc::close(write_fd);
                libc::_exit(0);
            }
            assert!(child > 0, "fork() failed");
            libc::close(write_fd);
            let mut buf: u8 = 0;
            let n = libc::read(read_fd, &mut buf as *mut u8 as *mut libc::c_void, 1);
            libc::close(read_fd);
            libc::waitpid(child, std::ptr::null_mut(), 0);
            assert_eq!(n, 1, "disposable child did not report a result");
            buf == 1
        };
        assert!(clean, "probe reported 'traced' on a clean, untraced process");
    }

    #[test]
    fn detects_strace_attach() {
        // Empirical, not asserted-and-hoped: actually launch a real
        // `strace -p` against a process and confirm the detector flips
        // to `true` while attached.
        //
        // That process is a *disposable forked child*, deliberately NOT
        // this shared test-binary process — an earlier version of this
        // test attached strace directly to `std::process::id()` (the
        // whole test binary), and that was a real, reproducible bug in
        // the test itself, not a hypothetical one: `cargo test` runs
        // every `#[test]` in this crate concurrently inside *one*
        // process, and `is_being_traced()` caches its answer for that
        // process's entire lifetime via a `OnceLock`. Attaching a
        // tracer to the whole process for this test's ~300ms+ window
        // meant that any sibling test calling `run()` for the first
        // time during that window raced this test, lost, and got `true`
        // cached for it permanently — corrupting that sibling's result
        // for the rest of the run. Looping `cargo test -p vm-core --lib`
        // about 15 times reproduced exactly that failure pattern (six
        // unrelated tests failing together) roughly 1 run in 7 before
        // this fix, and zero times in 20 after it — see ROADMAP.md's
        // Phase 3a entry. Scoping the real tracer to a disposable child
        // with its own PID and its own fresh statics removes the race
        // by construction instead of just making it rarer.
        unsafe {
            let mut fds = [0i32; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0, "pipe() failed");
            let (read_fd, write_fd) = (fds[0], fds[1]);

            // A second pipe, parent -> child this time: "strace has
            // actually attached now, go ahead and check." See the long
            // comment below, at the child's single `probe_via_self_
            // ptrace()` call, for why this exists instead of the child
            // just polling the probe itself in a loop (that was this
            // test's own first attempt at fixing the bug this comment
            // describes, and it made the real failure rate *worse*, not
            // better — left as a cautionary tale in ROADMAP.md, not
            // quietly erased).
            let mut go_fds = [0i32; 2];
            assert_eq!(libc::pipe(go_fds.as_mut_ptr()), 0, "pipe() failed");
            let (go_read_fd, go_write_fd) = (go_fds[0], go_fds[1]);

            let child = libc::fork();
            if child == 0 {
                // --- disposable child under test ---
                libc::close(read_fd);
                libc::close(go_write_fd);
                // Reset to dumpable in case this process inherited
                // PR_SET_DUMPABLE(0) from an earlier sibling test's call
                // into `run()` (see `anti_dump.rs`): on a process
                // without CAP_SYS_PTRACE, a non-dumpable target refuses
                // *any* ptrace attach, including the strace attempt the
                // parent is about to make below, which would make this
                // test fail for an unrelated reason.
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
                // A second, independent Yama grant, found only by fixing
                // the first one (see this module's top doc comment): the
                // parent below spawns `strace -p <this pid>` as a plain
                // child of the *test process* — a **sibling** of this
                // process, not its ancestor. Yama's restricted mode
                // allows a tracer to attach to its descendants or to a
                // tracer it was explicitly handed via PR_SET_PTRACER; a
                // sibling is neither, so without this call strace's own
                // attach attempt below was *also* silently failing under
                // Yama the whole time, on top of the probe's own bug.
                // This test still read as "passing" before the fix above
                // landed, for the wrong reason: the probe's own broken
                // self-check was *also* failing (fail-closed), which
                // happened to match this test's expected "detected"
                // outcome by coincidence, not because the real strace
                // attach was what got detected. PR_SET_PTRACER_ANY here
                // is deliberately the wide form (not a specific pid):
                // this process has nothing left to do for the rest of
                // its very short life but be probed, so there's nothing
                // meaningful to narrow the grant to.
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
                // Wait for the parent's signal that strace has actually
                // attached (see below), then call the probe **exactly
                // once** — not a sleep-then-check-once (that was the
                // original shape, and it lost a real race under genuine
                // CI contention: see the long comment on the parent's
                // wait loop below for the full story, including why this
                // test's *first* attempt at fixing that — polling the
                // probe itself in a loop, right here, instead of sleeping
                // once — made the real failure rate worse, not better).
                let mut go: u8 = 0;
                libc::read(go_read_fd, &mut go as *mut u8 as *mut libc::c_void, 1);
                libc::close(go_read_fd);
                let detected = probe_via_self_ptrace();
                let byte: u8 = u8::from(detected);
                libc::write(write_fd, &byte as *const u8 as *const libc::c_void, 1);
                libc::close(write_fd);
                libc::_exit(0);
            }
            assert!(child > 0, "fork() failed");
            libc::close(write_fd);
            libc::close(go_read_fd);

            let mut strace = match Command::new("strace")
                .args(["-p", &child.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(_) => {
                    eprintln!("strace not available in this environment — skipping");
                    libc::kill(child, libc::SIGKILL);
                    libc::waitpid(child, std::ptr::null_mut(), 0);
                    libc::close(read_fd);
                    libc::close(go_write_fd);
                    return;
                }
            };

            // Wait for strace's attach to actually land before telling
            // the child to check — by reading `/proc/<child>/status`'s
            // `TracerPid` field, a **plain file read, not a ptrace call**,
            // so this waiting mechanism itself cannot compete for the
            // single tracer slot the way the child's own probe would.
            //
            // That "would" is not hypothetical: this test's *first* fix
            // for the plain-sleep race below had the child poll
            // `probe_via_self_ptrace()` itself in a loop instead of
            // sleeping once. That made the real CI failure rate *worse*
            // (5 real concurrent-run failures out of 5, confirmed via
            // this repo's own diagnostic commit-comment step, not
            // guessed), not better — because `probe_via_self_ptrace()`
            // works by forking a grandchild that does a real
            // `PTRACE_ATTACH` onto this disposable child, and a process
            // only ever has *one* tracer slot. Polling the probe meant
            // the child was repeatedly trying to grab that same slot
            // itself, and since the child starts polling essentially
            // instantly while `strace` needs real process-spawn latency
            // (fork, exec, dynamic linking, arg parsing) to even issue
            // its own attach, the child's own grandchild reliably won
            // that race first — and once `strace`'s *own* attach attempt
            // then fails (`strace -p` does not retry; it just gives up),
            // nothing make it ever attach for the rest of the test, so
            // every later check correctly, honestly reported "not
            // traced" for the full timeout, every single time. Confirmed
            // by that first fix's own captured output: every failure ran
            // for ~3.05s — exactly this loop's timeout — not some
            // variable, load-dependent duration, which is what a probe
            // that's genuinely still waiting on `strace` would show.
            //
            // Checking `TracerPid` from outside has none of that problem
            // (it never calls `ptrace` itself), and once it's done its
            // one job here — confirming the real attach landed — the
            // child's own probe only ever runs once, same as the
            // original design's intent, just with a reliable signal for
            // *when* instead of a fixed guess.
            let status_path = format!("/proc/{child}/status");
            let strace_pid = strace.id();
            for _ in 0..150 {
                let tracer_matches = std::fs::read_to_string(&status_path)
                    .ok()
                    .and_then(|contents| {
                        contents
                            .lines()
                            .find_map(|line| line.strip_prefix("TracerPid:"))
                            .map(|rest| rest.trim().parse::<u32>())
                    })
                    .map(|parsed| parsed == Ok(strace_pid))
                    .unwrap_or(false);
                if tracer_matches {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            // Tell the child to check now regardless of whether the loop
            // above confirmed the attach or just timed out — a timeout
            // here means `strace` genuinely never managed to attach
            // within 3 seconds, which the child's own single check will
            // then correctly, honestly report as "not traced": a real
            // failure worth still asserting on, not one to silently wave
            // away.
            libc::write(go_write_fd, &1u8 as *const u8 as *const libc::c_void, 1);
            libc::close(go_write_fd);

            let mut buf: u8 = 0;
            let n = libc::read(read_fd, &mut buf as *mut u8 as *mut libc::c_void, 1);
            libc::close(read_fd);

            let _ = strace.kill();
            let _ = strace.wait();
            libc::waitpid(child, std::ptr::null_mut(), 0);

            assert_eq!(n, 1, "disposable child did not report a result");
            assert_eq!(
                buf, 1,
                "self-ptrace probe did not detect an active strace -p attach"
            );
        }
    }

    #[test]
    fn proc_self_status_reports_clean_when_not_traced() {
        // No forking needed here, unlike every test above and below:
        // reading this process's own `/proc/self/status` is a plain
        // file read, gated by ordinary file permissions, not by
        // ptrace access rules — so it needs none of the dumpable-flag
        // or Yama handling `probe_via_self_ptrace`'s tests require.
        // That difference is exactly what makes this mechanism usable
        // for a *periodic* re-check in the first place — see the
        // "Phase 5b" comment above `is_traced_per_proc_self_status`.
        assert!(
            !is_traced_per_proc_self_status(),
            "reported traced on a clean, untraced process"
        );
    }

    #[test]
    fn periodic_recheck_catches_a_debugger_that_attaches_after_earlier_checks_passed() {
        // This is the one test in this file that specifically proves
        // the gap Phase 5b exists to close: not "a debugger present
        // from the start gets detected" (already covered above, for
        // the one-shot probe) but "a debugger that attaches *later*,
        // after this process already made several earlier calls that
        // correctly found nothing, still gets caught." That ordering
        // — several clean calls, *then* a real attach, *then* the
        // very next check — is the part a purely one-shot, cache-
        // forever check (like `TRACED` above) can never provide by
        // construction.
        //
        // Same disposable-forked-child shape as `detects_strace_attach`
        // above, and for the same reasons: a real `strace -p` attach,
        // scoped to a throwaway child with its own fresh statics, not
        // this shared `cargo test` process. `periodic_recheck` and
        // `is_traced_per_proc_self_status` are called directly (same
        // as `probe_via_self_ptrace` above), bypassing `is_being_
        // traced()`'s own `OnceLock` entirely, so this test exercises
        // exactly the new mechanism and nothing else.
        //
        // `period = 5` is deliberately tiny, for a fast, deterministic
        // test — see `periodic_recheck`'s doc comment for why a call-
        // count period makes that possible without a real sleep.
        const PERIOD: u64 = 5;

        unsafe {
            let mut fds = [0i32; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0, "pipe() failed");
            let (read_fd, write_fd) = (fds[0], fds[1]);

            let mut go_fds = [0i32; 2];
            assert_eq!(libc::pipe(go_fds.as_mut_ptr()), 0, "pipe() failed");
            let (go_read_fd, go_write_fd) = (go_fds[0], go_fds[1]);

            let child = libc::fork();
            if child == 0 {
                // --- disposable child under test ---
                libc::close(read_fd);
                libc::close(go_write_fd);
                // Same two resets as `detects_strace_attach`'s child,
                // for the same reasons: a clean slate regardless of
                // what any earlier sibling test did to this shared
                // process before it forked.
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);

                // Calls 1..=4: strictly before the first period-5
                // boundary, so `periodic_recheck` returns `false`
                // without even reading `/proc` yet — and, at this
                // point in the test, genuinely nothing is attached.
                // `baseline_all_clean` is a sanity check that the
                // call-counting itself doesn't misfire early.
                let mut baseline_all_clean = true;
                for _ in 0..4 {
                    if periodic_recheck(PERIOD) {
                        baseline_all_clean = false;
                    }
                }

                // Signal "baseline done, go ahead and attach", then
                // block for the parent's "attach confirmed" signal
                // before making the 5th call — the same handshake
                // shape as `probe_via_self_ptrace`'s own child/parent
                // pipe above, and for the same reason: this must not
                // race the parent's `strace` spawn.
                libc::write(write_fd, &1u8 as *const u8 as *const libc::c_void, 1);
                let mut go: u8 = 0;
                libc::read(go_read_fd, &mut go as *mut u8 as *mut libc::c_void, 1);
                libc::close(go_read_fd);

                // Call #5: crosses the period-5 boundary for the
                // first time, with a real tracer now attached — this
                // is the actual assertion the test exists to make.
                let post_attach_result = periodic_recheck(PERIOD);

                let out = [u8::from(baseline_all_clean), u8::from(post_attach_result)];
                libc::write(write_fd, out.as_ptr() as *const libc::c_void, 2);
                libc::close(write_fd);
                libc::_exit(0);
            }
            assert!(child > 0, "fork() failed");
            libc::close(go_read_fd);

            // Wait for the child's "baseline done" byte before
            // spawning strace — no point racing its attach against
            // calls that are, by design, already decided to be clean.
            let mut ready: u8 = 0;
            let n_ready = libc::read(read_fd, &mut ready as *mut u8 as *mut libc::c_void, 1);
            assert_eq!(n_ready, 1, "disposable child did not signal readiness");

            let mut strace = match Command::new("strace")
                .args(["-p", &child.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(_) => {
                    eprintln!("strace not available in this environment — skipping");
                    libc::kill(child, libc::SIGKILL);
                    libc::waitpid(child, std::ptr::null_mut(), 0);
                    libc::close(read_fd);
                    libc::close(go_write_fd);
                    return;
                }
            };

            // Identical polling loop to `detects_strace_attach` above,
            // and for the identical reason given there in full: a
            // plain `/proc/<child>/status` file read from *outside*,
            // never a fixed sleep and never the child polling its own
            // probe, because either of those reintroduces the exact
            // races that test's own comment documents having already
            // hit in CI.
            let status_path = format!("/proc/{child}/status");
            let strace_pid = strace.id();
            for _ in 0..150 {
                let tracer_matches = std::fs::read_to_string(&status_path)
                    .ok()
                    .and_then(|contents| {
                        contents
                            .lines()
                            .find_map(|line| line.strip_prefix("TracerPid:"))
                            .map(|rest| rest.trim().parse::<u32>())
                    })
                    .map(|parsed| parsed == Ok(strace_pid))
                    .unwrap_or(false);
                if tracer_matches {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            libc::write(go_write_fd, &1u8 as *const u8 as *const libc::c_void, 1);
            libc::close(go_write_fd);

            let mut buf = [0u8; 2];
            let n = libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 2);
            libc::close(read_fd);

            let _ = strace.kill();
            let _ = strace.wait();
            libc::waitpid(child, std::ptr::null_mut(), 0);

            assert_eq!(n, 2, "disposable child did not report full results");
            assert_eq!(
                buf[0], 1,
                "periodic_recheck reported a debugger before any was attached"
            );
            assert_eq!(
                buf[1], 1,
                "periodic_recheck did not detect a debugger that attached after earlier clean calls"
            );
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;

    #[test]
    fn reports_clean_when_not_traced() {
        // The half of this module's Linux tests this one CAN verify
        // the same way, directly, with no process gymnastics needed:
        // nothing here is run under a debugger, so this should read
        // as clean. See `detects_real_debugger_attach` below for the
        // other half -- the real-attach counterpart to this test, the
        // way `detects_strace_attach` verifies the Linux path end to
        // end.
        assert!(
            !probe_via_self_ptrace(),
            "probe reported 'traced' on a clean, untraced process"
        );
    }

    /// Isolates Layer 4 (`probe_via_invalid_handle_close`, Phase 15b)
    /// specifically, the same way the test above isolates the combined
    /// probe: `detects_real_debugger_attach` below already exercises
    /// this layer as *part of* `probe_via_self_ptrace`'s whole result
    /// under a real attach, but if this one layer alone were ever to
    /// regress -- crash, panic, or mis-detect on an ordinary, clean,
    /// undebugged run -- this pins that failure to this function
    /// specifically rather than leaving it to be inferred from the
    /// other three layers' combined result.
    #[test]
    fn invalid_handle_close_reports_clean_when_not_traced() {
        assert!(
            !probe_via_invalid_handle_close(),
            "invalid-handle-close probe reported 'traced' on a clean, untraced process"
        );
    }

    /// Child-side half of `detects_real_debugger_attach` below. Polls
    /// the probe briefly and reports what it saw over stdout, then
    /// exits cleanly -- never panics, never blocks longer than its own
    /// short timeout. `#[ignore]`d so a normal `cargo test --workspace`
    /// run never invokes it directly (it would just report "false"
    /// after ~2 seconds and pass, harmlessly, but it exists to be
    /// re-exec'd and selected by exact name below, not run on its
    /// own). Windows has no `fork()`, so unlike the Linux tests above,
    /// this test binary re-execs *itself* (`std::env::current_exe()`)
    /// as the child under test, rather than forking -- the re-exec-self
    /// pattern ROADMAP.md named as planned, not yet written, before
    /// this commit.
    #[test]
    #[ignore]
    fn real_attach_probe_child_helper() {
        use std::io::Write;
        use std::time::{Duration, Instant};

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut detected = false;
        while Instant::now() < deadline {
            if probe_via_self_ptrace() {
                detected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // A distinctive marker, robust to whatever libtest framing text
        // surrounds it in the parent's captured stdout (`running 1
        // test`, `test ... ok`, etc.) -- the parent searches for this
        // substring rather than parsing libtest's own output format.
        println!("PROBE_RESULT:{detected}");
        let _ = std::io::stdout().flush();
    }

    /// The real-attach counterpart to `detects_strace_attach`'s Linux
    /// coverage: verifies all three Windows layers together (not just
    /// the untraced case `reports_clean_when_not_traced` above checks)
    /// against an actual `DebugActiveProcess` attach, empirically, not
    /// just asserted to work.
    ///
    /// Mechanics: attaching suspends every thread in the target process
    /// (documented behavior, confirmed against Microsoft's own
    /// `DebugActiveProcess` reference), and they only resume once the
    /// debugger continues the initial burst of debug events the attach
    /// generates (`CREATE_PROCESS_DEBUG_EVENT`, one
    /// `CREATE_THREAD_DEBUG_EVENT` per thread, one
    /// `LOAD_DLL_DEBUG_EVENT` per already-loaded DLL) plus a single
    /// breakpoint exception the system arranges as part of the same
    /// attach. So the child's own thread cannot call the probe *at
    /// all* -- debugged or not -- until a real event pump has run, not
    /// just until `DebugActiveProcess` itself returns; continuing every
    /// event (including that breakpoint) with `DBG_CONTINUE`, the
    /// documented "just let it run" response, is what makes the attach
    /// itself (which is what sets the flags the probe reads) visible
    /// to the child from the inside. This test has no interest in
    /// actually debugging the child beyond that.
    ///
    /// **Redesigned after a real hang, not shipped hopefully a second
    /// time**: this test's first version hung two separate real
    /// `windows-latest` CI jobs for 30+ minutes each, confirmed directly
    /// via `gh run view`'s job/step detail, both cancelled by hand --
    /// see ROADMAP.md's Phase 4 entry for the full incident, and for why
    /// a second attempt was deliberately *not* made in the same sitting
    /// that found it (this project's `detects_strace_attach` already
    /// shows what guessing twice in a row under time pressure costs).
    /// That version ran the debug-event pump on its own thread,
    /// independent of the main thread's own 15s watchdog timeout that
    /// killed the child directly -- two threads, never synchronized
    /// with each other, both able to touch the same debuggee's debug
    /// state at the same time. Root cause was never confirmed (this
    /// sandbox cannot attach a debugger to a hung CI job to find out),
    /// only hypothesized: either `pump.join()` blocking because
    /// `WaitForDebugEvent` never returned and `EXIT_PROCESS_DEBUG_EVENT`
    /// never arrived, or `child.wait()`/`child.kill()` themselves
    /// blocking on a still-actively-debugged process.
    ///
    /// This version addresses *both* halves of that hypothesis directly
    /// rather than guessing which one was real, by removing the
    /// conditions each needs to happen at all:
    /// - **No separate pump thread.** There is exactly one thread (this
    ///   one) that ever calls `WaitForDebugEvent`, `ContinueDebugEvent`,
    ///   decides whether to kill the child, or calls
    ///   `DebugActiveProcessStop` -- sequentially, in one loop, never
    ///   concurrently with itself. Every `WaitForDebugEvent` call is
    ///   bounded at 100ms, not infinite, so the same loop iteration also
    ///   re-checks an overall 15s deadline and polls (non-blockingly,
    ///   `try_recv`) the separate stdout-reader thread below for a
    ///   result. That reader thread is kept as its own thread, same as
    ///   before, specifically *because* it never touches the debuggee's
    ///   debug state at all (it only reads bytes from a pipe) -- it was
    ///   never implicated in the hang and isn't part of this fix.
    /// - **Detach before killing, not after.** However the loop above
    ///   ends, `DebugActiveProcessStop` now runs *before* any
    ///   `child.kill()`, so `TerminateProcess` (what `Child::kill()`
    ///   wraps) never has to act on a process Windows still considers
    ///   actively debugged -- the opposite order from the hung version,
    ///   a direct response to that hypothesis's second half.
    ///
    /// Every event the loop receives is `ContinueDebugEvent`'d in the
    /// same iteration it arrives, so the loop never exits leaving a
    /// pending, unacknowledged stop behind -- whatever ends it (the
    /// deadline, a channel result, or the child's own
    /// `EXIT_PROCESS_DEBUG_EVENT`), the debuggee is never left suspended
    /// waiting for an acknowledgment that's never coming.
    ///
    /// This is this project's first real attempt at fixing a confirmed
    /// hang rather than a wrong assertion. If it's still wrong, the
    /// same honest, fix-forward pattern applies again -- but every wait
    /// in it is now bounded by a short, explicit deadline specifically
    /// so a second wrong guess fails fast and visibly instead of
    /// consuming another 30 minutes of CI time (see also the new
    /// `timeout-minutes` on the CI workflow itself, added alongside
    /// this for exactly that "even if this is still wrong" case).
    #[test]
    fn detects_real_debugger_attach() {
        use std::io::{BufRead, BufReader, Read};
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        use windows_sys::Win32::Foundation::DBG_CONTINUE;
        use windows_sys::Win32::System::Diagnostics::Debug::{
            ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, WaitForDebugEvent,
            DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
        };

        let exe = std::env::current_exe().expect("current_exe() failed");
        let mut child = Command::new(exe)
            .args([
                "anti_debug::windows_tests::real_attach_probe_child_helper",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn re-exec'd child");

        let child_pid = child.id();

        // Attach as this child's debugger. If this fails -- it
        // shouldn't: debugging one's own child process needs no
        // special privilege on Windows (`SeDebugPrivilege` is only for
        // another user's or a system process), but this sandbox cannot
        // verify that empirically ahead of time, only reason about it
        // from documentation -- treat it the same honest way
        // `detects_strace_attach` treats a missing `strace`: skip,
        // don't fail, and say so.
        let attached = unsafe { DebugActiveProcess(child_pid) };
        if attached == 0 {
            eprintln!(
                "DebugActiveProcess({child_pid}) failed ({:?}) -- skipping, \
                 see this test's own doc comment",
                std::io::Error::last_os_error()
            );
            let _ = child.kill();
            let _ = child.wait();
            return;
        }

        // Reads the child's stdout for the result marker. Deliberately
        // the *only* other thread besides this one -- it never touches
        // the debuggee's debug state, so it cannot participate in the
        // race this test's doc comment describes.
        let stdout = child
            .stdout
            .take()
            .expect("no stdout handle on spawned child");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut result = None;
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                // A *substring* search, not `strip_prefix` (anchored at
                // the line's start): confirmed empirically, not assumed,
                // against a real libtest binary with `--nocapture` --
                // libtest prints `test <name> ... ` with no trailing
                // newline before the test body runs, so this marker
                // lands mid-line (`test ...::foo ... PROBE_RESULT:true`),
                // not alone on its own line. An anchored `strip_prefix`
                // would silently never match here.
                if let Some(idx) = line.find("PROBE_RESULT:") {
                    let value = line[idx + "PROBE_RESULT:".len()..].trim();
                    result = Some(value == "true");
                    break;
                }
            }
            let _ = tx.send(result);
        });

        // Single-threaded pump + result-check loop -- see this
        // function's own doc comment for why this replaces the
        // separate-pump-thread design that hung real CI.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut outcome = None;
        loop {
            if Instant::now() >= deadline {
                break;
            }
            let mut event = DEBUG_EVENT::default();
            let ok = unsafe { WaitForDebugEvent(&mut event, 100) };
            if ok != 0 {
                let is_exit = event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
                unsafe {
                    ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
                }
                if is_exit {
                    break; // child exited -- nothing left to pump
                }
            }
            match rx.try_recv() {
                Ok(result) => {
                    outcome = result;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        if outcome.is_none() {
            // One more bounded grace check: covers the ordinary race
            // where the loop above ended (deadline, or the child's own
            // exit event) in the same instant the reader thread was
            // sending its result, rather than treating that as a
            // failure.
            outcome = rx.recv_timeout(Duration::from_millis(500)).ok().flatten();
        }

        // Detach before killing, not after -- see this function's doc
        // comment for why the order matters this time.
        unsafe {
            DebugActiveProcessStop(child_pid);
        }
        if outcome.is_none() {
            let _ = child.kill();
        }
        let _ = child.wait();

        let mut stderr_text = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut stderr_text);
        }

        assert_eq!(
            outcome,
            Some(true),
            "child did not report being detected as debugged (outcome: {outcome:?}); \
             child stderr: {stderr_text}"
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn reports_clean_when_not_traced() {
        // No fork gymnastics needed, unlike the Linux tests above: this
        // platform's probe doesn't attach to anything itself (it just
        // asks the kernel about this process's own current state via
        // `proc_pidinfo`), so there's no self-referential tracer-slot
        // concern to route around by forking -- the same reasoning the
        // Windows version of this same test already uses.
        assert!(
            !probe_via_self_ptrace(),
            "probe reported 'traced' on a clean, untraced process"
        );
    }

    /// The real-attach counterpart to `detects_strace_attach` (Linux)
    /// and `detects_real_debugger_attach` (Windows): verifies the probe
    /// against an actual external debugger attach, empirically, not
    /// just asserted to work.
    ///
    /// **Deliberately shaped around the Windows hang** (see this
    /// module's top doc comment and `windows_tests::
    /// detects_real_debugger_attach`'s own comment for the full
    /// incident) rather than independently discovering the same lesson
    /// the hard way: that test hung real CI for 30+ minutes because two
    /// threads (a watchdog and a hand-rolled debug-event pump) both
    /// touched the same debuggee's lifecycle concurrently, with no
    /// bound that actually held in practice. This test has no pump
    /// thread and no watchdog thread at all -- the only two processes
    /// involved are this disposable child (which polls its *own*
    /// status in a tight, deadline-bounded loop and unconditionally
    /// reports over a pipe no matter what it saw) and a real external
    /// debugger (`lldb`, in batch mode) whose attach/continue/detach
    /// mechanics this project does not reimplement at all -- the same
    /// "use the real tool, don't hand-roll the protocol" reasoning
    /// `detects_strace_attach` already uses on Linux, chosen here
    /// specifically *instead of* hand-rolling `ptrace(PT_ATTACH or
    /// PT_ATTACHEXC, ...)` directly (see the module's top doc comment
    /// for the genuine, unresolved-without-a-real-Mac uncertainty that
    /// ruled that out: `PT_ATTACH`'s own man page says it has been
    /// replaced by `PT_ATTACHEXC`, whose stops arrive as Mach
    /// exceptions rather than a plain `waitpid`-visible stop, and this
    /// sandbox has no way to confirm which of those two this would
    /// actually need to handle).
    ///
    /// `lldb` is told to `continue` the attach (so the child keeps
    /// running, traced, instead of sitting stopped at the initial
    /// attach) and then to hold the attach open for a fixed, generous
    /// window via one `script import time; time.sleep(...)` batch
    /// command -- not relied on implicitly: lldb's own documented
    /// batch-mode behavior ("run the commands ... and then quit") says
    /// *when* lldb quits, but not what becomes of a still-running
    /// target at that point, and this project found no primary source
    /// that pins that down for the "left running" case specifically
    /// (only that a crash or signal-stop keeps batch mode open
    /// instead). Rather than guess which way that resolves, the sleep
    /// makes the attach's held-open duration an explicit, controlled
    /// fact this test sets itself, not an assumption about lldb's exit
    /// timing.
    ///
    /// Every wait here is bounded by an explicit deadline (the child's
    /// own poll loop; this test doesn't wait on anything else) for the
    /// same reason given throughout this module: so that if some part
    /// of the above reasoning is still wrong, this fails fast and
    /// visibly instead of hanging a CI job the way the Windows test
    /// once did.
    #[test]
    fn detects_real_debugger_attach() {
        unsafe {
            let mut fds = [0i32; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0, "pipe() failed");
            let (read_fd, write_fd) = (fds[0], fds[1]);

            let child = libc::fork();

            if child == 0 {
                // --- disposable child under test ---
                libc::close(read_fd);
                // Tight, deadline-bounded poll -- never an unbounded
                // wait. However this resolves, this child unconditionally
                // writes exactly one byte and exits; the parent's own
                // read below is therefore transitively bounded by this
                // deadline too, the same reasoning the Linux tests in
                // this file already rely on for their own disposable
                // children.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut detected = false;
                while std::time::Instant::now() < deadline {
                    if probe_via_self_ptrace() {
                        detected = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                let byte: u8 = u8::from(detected);
                libc::write(write_fd, &byte as *const u8 as *const libc::c_void, 1);
                libc::close(write_fd);
                libc::_exit(0);
            }
            assert!(child > 0, "fork() failed");
            libc::close(write_fd);

            let lldb = Command::new("lldb")
                .args([
                    "-b",
                    "-p",
                    &child.to_string(),
                    "-o",
                    "continue",
                    "-o",
                    "script import time; time.sleep(5)",
                    "-o",
                    "process detach",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();

            let mut lldb = match lldb {
                Ok(c) => c,
                Err(_) => {
                    eprintln!("lldb not available in this environment -- skipping");
                    libc::kill(child, libc::SIGKILL);
                    libc::waitpid(child, std::ptr::null_mut(), 0);
                    libc::close(read_fd);
                    return;
                }
            };

            let mut buf: u8 = 0;
            let n = libc::read(read_fd, &mut buf as *mut u8 as *mut libc::c_void, 1);
            libc::close(read_fd);

            let _ = lldb.kill();
            let _ = lldb.wait();
            libc::waitpid(child, std::ptr::null_mut(), 0);

            assert_eq!(n, 1, "disposable child did not report a result");
            assert_eq!(buf, 1, "self probe did not detect an active lldb attach");
        }
    }
}

/// Phase 6a: tests for the runtime code-integrity watch. Deliberately
/// **not** nested inside Linux-only `tests` above — this mechanism is
/// the one part of this whole module with no OS-specific code in it
/// at all (see its own module-level doc comment for why), so unlike
/// every other test module in this file, most of this one carries no
/// `target_os` gate either.
#[cfg(test)]
mod code_watch_tests {
    use super::*;

    /// A dedicated, do-nothing function that exists only so this test
    /// module has something safe to patch. Patching one of this
    /// project's own *real* watched functions (the ones
    /// `capture_watched_regions` actually uses in a real build) while
    /// that same function might be on this very test's own call stack
    /// would be a way to crash the test process, not a realistic
    /// simulation of anything — this sidesteps that entirely.
    ///
    /// `#[inline(never)]` so a real, standalone, addressable copy is
    /// guaranteed to exist even before considering the `as usize` cast
    /// below (belt and suspenders — see `Watched::capture`'s own doc
    /// comment for why the cast alone already forces that). The two
    /// odd-looking constants in its body are deliberate, not
    /// arbitrary: a trivial `x + 1` body is exactly the kind of tiny,
    /// generic-looking function a linker's identical-code-folding
    /// pass could plausibly merge with some unrelated function
    /// elsewhere in the binary that happens to compile to the same
    /// bytes — which would mean patching "this" function's bytes
    /// below actually patches whichever other function got folded
    /// into the same address too. A distinctive constant makes that
    /// coincidence implausible without having to check this build's
    /// actual linker flags to rule it out.
    #[inline(never)]
    fn patchable_canary(x: u8) -> u8 {
        x.wrapping_add(0x37).wrapping_mul(0x5B)
    }

    /// A second, *separate* dedicated dummy, used **only** by
    /// `detects_a_real_in_memory_patch_via_mprotect` below — never by
    /// `freshly_captured_region_reports_unchanged` or any other test
    /// that reads `patchable_canary`'s bytes expecting them to stay
    /// put. This exists because of a real, found-not-assumed bug: Rust
    /// runs a crate's `#[test]` functions concurrently, on multiple
    /// threads, by default, and `detects_a_real_in_memory_patch_via_
    /// mprotect` genuinely flips `patchable_canary`'s first byte for a
    /// short real window before restoring it. If that test and
    /// `freshly_captured_region_reports_unchanged` happen to interleave
    /// — the mutation landing between the other test's capture and its
    /// own "still unchanged" check — the latter sees a byte that
    /// briefly, legitimately changed for a *different* test's reason
    /// and fails, intermittently and non-deterministically. This was
    /// caught exactly the way this project catches this class of bug:
    /// not by inspection, but by actually rebuilding and re-running the
    /// full suite many times in a row (20 fresh rebuilds, Phase 6f) and
    /// hitting the one timing window where it manifested. Giving the
    /// one test that genuinely mutates memory its own exclusive target
    /// — the same isolation principle `patchable_canary` itself already
    /// exists for, one level further — removes the race entirely rather
    /// than papering over it with a retry or a lock.
    ///
    /// `#[cfg(any(target_os = "linux", target_os = "macos"))]`,
    /// matching its one real caller below exactly: found missing
    /// during Phase 15b's own cross-target work, by the same
    /// `cargo check --target x86_64-pc-windows-msvc` this project
    /// added for that phase -- without the gate, this is genuinely
    /// unused on Windows (its only caller is Linux/macOS-only), which
    /// `-D warnings` turns into a hard `dead_code` error the moment
    /// real Windows CI runs `--all-targets` again. A real, previously-
    /// undiscovered gap, not a hypothetical one: see ROADMAP.md's
    /// top-of-file note on the CI billing gap for why nothing had
    /// caught it until now.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[inline(never)]
    fn patchable_canary_for_mutation_test(x: u8) -> u8 {
        x.wrapping_add(0x6d).wrapping_mul(0x4b)
    }

    #[test]
    fn watched_struct_carries_its_given_name_for_diagnostics() {
        let w = Watched::capture("example-name", patchable_canary as *const () as usize, CHUNK_TAMPERED_WINDOW_LEN);
        assert_eq!(w.name, "example-name");
    }

    #[test]
    fn freshly_captured_region_reports_unchanged() {
        let w = Watched::capture("patchable_canary", patchable_canary as *const () as usize, CHUNK_TAMPERED_WINDOW_LEN);
        assert!(
            w.unchanged(),
            "a region that has not been touched since capture must report unchanged"
        );
    }

    #[test]
    fn capture_watched_regions_runs_without_panicking_and_every_region_starts_unchanged() {
        // Exercises the real, crate-wide list this project actually
        // ships with (`vm_core::run`, `is_being_traced`,
        // `probe_via_self_ptrace`, `anti_tamper::chunk_was_tampered`)
        // -- not just the dedicated canary above. This only checks
        // that resolving each real address and reading its bytes
        // succeeds cleanly; it deliberately does not patch any of
        // these four for real, for the reason `patchable_canary`'s own
        // doc comment above gives.
        let watched = capture_watched_regions();
        for w in &watched {
            assert!(
                w.unchanged(),
                "{} reported changed immediately after its own capture",
                w.name
            );
        }
    }

    #[test]
    fn code_watch_tripped_is_false_on_a_clean_process_and_stays_false() {
        // This drives the same shared `WATCHED`/`CODE_WATCH_TRIPPED`
        // statics `is_being_traced()` itself uses, so this test and
        // `reports_clean_when_not_traced` elsewhere in this binary's
        // test run are exercising shared process-global state --
        // same caveat already noted for `TRACED`/`RECHECK_*` by this
        // file's existing tests, not a new one introduced here.
        assert!(!code_watch_tripped());
        assert!(!code_watch_tripped());
    }

    // Linux and macOS only: both expose the POSIX `mprotect` this test
    // uses to temporarily make one code page writable. A Windows
    // equivalent (`VirtualProtect`) would need its own, separately
    // verified implementation -- this project's own Windows-support
    // history (see this file's top doc comment on the real hang a
    // hand-rolled Windows real-attach test once caused) is exactly why
    // that is named as open follow-up work here rather than written
    // blind and shipped unverified. The *logic* under test
    // (`Watched::unchanged`) is identical on every platform; only this
    // one test's ability to safely self-patch memory to exercise it
    // end-to-end is platform-limited.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn detects_a_real_in_memory_patch_via_mprotect() {
        let addr = patchable_canary_for_mutation_test as *const () as usize;
        let w = Watched::capture("patchable_canary_for_mutation_test", addr, CHUNK_TAMPERED_WINDOW_LEN);
        assert!(w.unchanged(), "sanity check before patching anything");

        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let page_start = addr & !(page_size - 1);

        unsafe {
            let rc = libc::mprotect(
                page_start as *mut libc::c_void,
                page_size,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            );
            if rc != 0 {
                // A real, confirmed restriction on macOS CI specifically
                // (found by this project's own CI, not assumed): modern
                // macOS -- `macos-latest` has been an arm64 (Apple
                // Silicon) hosted runner for a while now, confirmed by
                // this project's own CI output -- refuses to make a
                // code page simultaneously writable and executable for
                // an unsigned/ad-hoc-signed binary, a deliberate W^X /
                // hardened-runtime security policy, not a flake. This
                // mirrors how `detects_strace_attach`'s own real-tool
                // test above skips with an explanation rather than
                // failing when `lldb`/`strace` isn't available in a
                // given environment -- the *mechanism*
                // (`Watched::unchanged`) is still verified end-to-end on
                // every platform that permits this, and separately by
                // the live-`gdb` exercise in ROADMAP.md's Phase 6a entry
                // on real Linux release/debug builds; this one test
                // simply can't self-patch memory to prove it on a
                // platform whose OS deliberately forbids exactly that.
                eprintln!(
                    "mprotect(RWX) failed (errno {}) -- likely macOS's W^X/hardened-runtime policy refusing an unsigned test binary; skipping",
                    std::io::Error::last_os_error()
                );
                return;
            }

            let original = std::ptr::read(addr as *const u8);
            // Flips one byte inside the watched window to its
            // complement -- not literally 0xCC specifically, on
            // purpose: this section's own module-level doc comment
            // explains why this mechanism deliberately does not
            // special-case that one value, and this test proves
            // exactly that claim rather than only the narrower
            // "catches a breakpoint byte" one.
            std::ptr::write(addr as *mut u8, !original);

            let detected = !w.unchanged();

            // Restored before this function (or anything else in this
            // test binary) can call `patchable_canary_for_mutation_test`
            // again -- good hygiene, not load-bearing for the assertion
            // below, which already ran against the patched state
            // above. Using a dedicated, exclusively-owned target (see
            // its own doc comment above) is what actually closes the
            // race with concurrently-running tests, not this restore
            // step -- the restore narrows the window, it doesn't
            // remove it, since another thread could still observe the
            // mutated byte at any point before this line runs.
            std::ptr::write(addr as *mut u8, original);
            let restore_rc = libc::mprotect(
                page_start as *mut libc::c_void,
                page_size,
                libc::PROT_READ | libc::PROT_EXEC,
            );
            assert_eq!(restore_rc, 0, "failed to restore the page's original protection");

            assert!(
                detected,
                "flipping one byte inside the watched window was not detected"
            );
        }
    }

    /// A fourth dedicated dummy, used **only** by the test right below
    /// -- same per-test-canary isolation `patchable_canary` and
    /// `patchable_canary_for_mutation_test` already exist for, one
    /// level further. Not hand-measured to an exact compiled length on
    /// purpose -- see that test's own doc comment for why a byte
    /// landing past this specific function's real end, into whatever
    /// code the linker placed next, still proves exactly what the test
    /// claims.
    ///
    /// `#[cfg(any(target_os = "linux", target_os = "macos"))]` for the
    /// same reason, and found the same way, as
    /// `patchable_canary_for_mutation_test` just above.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[inline(never)]
    fn patchable_canary_deep_for_live_patch_test(x: u64) -> u64 {
        let mut v = x;
        for i in 0..64u64 {
            v = std::hint::black_box(v.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(13) ^ i);
        }
        v
    }

    /// Phase 10b found a real, measured reason the watch windows grew
    /// from a shared 128 bytes to per-function tiers (see
    /// `MAX_WATCH_WINDOW_LEN`'s own doc comment): a patch 1,265 bytes
    /// into `vm_core::run` sat completely outside the old window. This
    /// proves the *narrower* claim that widening actually buys, rather
    /// than assuming it from the constant change alone: a byte changed
    /// at that same real offset, **after** a clean baseline was already
    /// captured, is now detected where the old window could never have
    /// reached it. Deliberately **not** a claim that this closes Phase
    /// 10b's own demonstrated attack -- it doesn't, and the next
    /// section down says plainly why (baseline-after-patch, not window
    /// width, is what defeats that one; re-running Phase 10b's own
    /// redteam script against a build with this exact widened window
    /// confirmed its patched binary's output is still silently
    /// correct, same as before). What this test actually stands for: a
    /// **live** patch -- a debugger breakpoint or hook installed after
    /// the process has already started and already run its first
    /// check -- deep inside a long function, is a *different*,
    /// real scenario this change newly covers. This test's own local
    /// `Watched` deliberately uses `MAX_WATCH_WINDOW_LEN` rather than
    /// any one real function's own tier -- it's exercising the
    /// mechanism in general, on a synthetic canary, not standing in
    /// for `vm_core::run` specifically.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn detects_a_live_patch_deep_past_the_old_128_byte_window() {
        // Phase 10b's own real `vm_core::run` offset -- see
        // ROADMAP.md's Phase 10b entry and `RUN_WINDOW_LEN`'s own doc
        // comment. Reusing the exact number ties this test back to
        // the real finding instead of an arbitrary one.
        const DEEP_OFFSET: usize = 1265;
        // Both sides of each comparison are compile-time constants --
        // a `const` block catches a future constant change that
        // breaks this test's own premise at compile time, rather than
        // only when this specific test happens to run (clippy's own
        // `assertions_on_constants` lint flags a plain runtime
        // `assert!` here for exactly this reason).
        const { assert!(DEEP_OFFSET >= 128, "sanity: this offset must sit past the OLD window or this test proves nothing new") };
        const { assert!(DEEP_OFFSET < MAX_WATCH_WINDOW_LEN, "sanity: this offset must sit inside the NEW window or this test proves nothing") };

        let addr = patchable_canary_deep_for_live_patch_test as *const () as usize;
        let target = addr + DEEP_OFFSET;

        // Baseline captured BEFORE the patch below -- simulating a
        // live, mid-run patch, not Phase 10b's own pre-execution file
        // patch (see this test's own doc comment above).
        let w = Watched::capture(
            "patchable_canary_deep_for_live_patch_test",
            addr,
            MAX_WATCH_WINDOW_LEN,
        );
        assert!(w.unchanged(), "sanity check before patching anything");

        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let first_page = addr & !(page_size - 1);
        let last_page = target & !(page_size - 1);
        let region_start = first_page;
        let region_len = (last_page - first_page) + page_size;

        unsafe {
            let rc = libc::mprotect(
                region_start as *mut libc::c_void,
                region_len,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            );
            if rc != 0 {
                // Same real, confirmed macOS W^X restriction named in
                // detects_a_real_in_memory_patch_via_mprotect above --
                // not a flake, see that test's own comment.
                eprintln!(
                    "mprotect(RWX) failed (errno {}) -- likely macOS's W^X/hardened-runtime policy, same as detects_a_real_in_memory_patch_via_mprotect above; skipping",
                    std::io::Error::last_os_error()
                );
                return;
            }

            let original = std::ptr::read(target as *const u8);
            // Bitwise complement: guaranteed different from `original`
            // for every possible byte value, same as the sibling test.
            std::ptr::write(target as *mut u8, !original);

            let detected = !w.unchanged();

            std::ptr::write(target as *mut u8, original);
            let restore_rc = libc::mprotect(
                region_start as *mut libc::c_void,
                region_len,
                libc::PROT_READ | libc::PROT_EXEC,
            );
            assert_eq!(restore_rc, 0, "failed to restore the region's original protection");

            assert!(
                detected,
                "a byte changed {DEEP_OFFSET} bytes past the watched function's start -- past \
                 the OLD 128-byte window, inside the NEW {MAX_WATCH_WINDOW_LEN}-byte one -- was \
                 not detected"
            );
        }
    }
}

/// Phase 6a: tests for CPUID-based hypervisor detection. x86/x86_64
/// only, matching `hypervisor_vendor_id`/`running_under_hypervisor`'s
/// own gate -- on any other architecture (e.g. an ARM64 `macos-latest`
/// runner), this whole module is correctly absent rather than built
/// against a CPUID instruction that doesn't exist there.
#[cfg(all(test, any(target_arch = "x86", target_arch = "x86_64")))]
mod hypervisor_tests {
    use super::*;

    #[test]
    fn vendor_id_is_recognizable_ascii_when_a_hypervisor_is_detected() {
        if let Some(bytes) = hypervisor_vendor_id() {
            let s = String::from_utf8_lossy(&bytes);
            // `is_ascii_graphic()` alone is too strict -- it excludes
            // the space character, and a real vendor string can
            // legitimately contain one. Found for real, not guessed:
            // this project's own CI runs on GitHub Actions' Azure-
            // hosted Windows/Linux runners, whose vendor string is
            // `"Microsoft Hv"` -- a space right in the middle -- so
            // this exact assertion failed on every x86/x86_64 CI job
            // the first time this test actually ran somewhere other
            // than this project's own KVM-based dev sandbox (whose
            // `"KVMKVMKVM\0\0\0"` has no space to expose the bug).
            assert!(
                s.chars().all(|c| c.is_ascii_graphic() || c == ' ' || c == '\u{0}'),
                "hypervisor vendor id bytes were not recognizable ASCII: {bytes:?}"
            );
        }
        // If the bit were unset there would be nothing to assert here
        // -- this test's job is "whatever came back is sane," not "a
        // hypervisor must be present" (the next test covers that
        // claim, and says plainly why it's allowed to make it).
    }

    /// Environment-dependent on purpose, not a general claim about
    /// `running_under_hypervisor` itself: this project's actual CI
    /// (`.github/workflows/ci.yml`) runs every job on GitHub Actions'
    /// own hosted runners, themselves virtualized (Azure-hosted VMs)
    /// on every OS it tests against; and this project's own
    /// development sandbox was independently confirmed, directly, via
    /// a disposable standalone Rust program (not this test, and not
    /// assumed) to report the hypervisor bit set under KVM
    /// specifically -- see ROADMAP.md's Phase 6a entry for that
    /// program's real output. If this one test is ever run somewhere
    /// that genuinely is bare metal, it will legitimately fail here --
    /// that is this *test's* environmental assumption breaking, not a
    /// bug in `running_under_hypervisor`.
    #[test]
    fn this_project_s_own_dev_and_ci_environments_are_virtualized() {
        assert!(
            running_under_hypervisor(),
            "expected the CPUID hypervisor-present bit to be set in this project's own dev/CI environments"
        );
    }

    /// Phase 7b, the specific case the whole design is for: when some
    /// other, already-independent signal fired *and* we're inside a
    /// detected hypervisor (confirmed true in this project's own dev
    /// sandbox by the test just above), corroboration is `true`.
    #[test]
    fn corroboration_is_true_when_another_signal_fired_in_this_virtualized_sandbox() {
        assert!(
            tamper_vm_corroboration_result(true),
            "expected corroboration when another signal fired, in an environment already \
             confirmed to be virtualized"
        );
    }
}

/// Phase 7b: unlike `hypervisor_tests` above, these don't need the
/// x86/x86_64 gate -- `tamper_vm_corroboration_result` itself compiles
/// and runs on every architecture (it calls `running_under_hypervisor`,
/// which has a plain `false`-returning fallback on anything else -- see
/// that function's own `#[cfg(not(any(target_arch = "x86", target_arch
/// = "x86_64")))]` stub above), and this first test's claim holds
/// everywhere regardless of hypervisor status, by construction.
#[cfg(test)]
mod tamper_vm_corroboration_tests {
    use super::*;

    /// True on every architecture, with or without a real hypervisor:
    /// corroboration can never be `true` on its own, no matter what
    /// `running_under_hypervisor()` reports -- the one property this
    /// whole design exists to guarantee (see `tamper_vm_corroboration_
    /// result`'s own doc comment for why standing alone would be a real
    /// regression, not a hardening improvement).
    #[test]
    fn corroboration_is_always_false_when_no_other_signal_fired() {
        assert!(
            !tamper_vm_corroboration_result(false),
            "corroboration must never be true on its own, regardless of hypervisor status -- \
             that would corrupt output on every legitimate virtualized deployment, including \
             this project's own CI and the user's real Railway target"
        );
    }

    /// The stateful wrapper (`record_tamper_vm_corroboration`/`last_
    /// tamper_was_vm_corroborated`) is trivial store/load plumbing
    /// around the pure function tested above, and this crate's test
    /// binary runs tests on multiple threads by default against the
    /// one shared `LAST_TAMPER_WAS_VM_CORROBORATED` -- several other
    /// tests across this file and `lib.rs` call `vm_core::run()`,
    /// which also writes it as a side effect. So this test only pins
    /// the one claim that's safe to assert under real concurrent
    /// writers from elsewhere: recording `false` (the only value any
    /// *other* test's normal, untampered `run()` call will ever write)
    /// must read back `false`, not that a `true` this test wrote a
    /// moment ago is still `true` by the time it reads -- another
    /// thread's concurrent, legitimate `false` write could have landed
    /// in between, and that is not a bug.
    #[test]
    fn recording_false_reads_back_false() {
        record_tamper_vm_corroboration(false);
        assert!(!last_tamper_was_vm_corroborated());
    }
}

/// Phase 7b.2: sanity tests for the timing mechanism's own internal
/// logic -- no `#[cfg(target_os = ...)]` gate, matching `code_watch_
/// tests` above and for the same reason: nothing in `timed_work_
/// duration`, `calibrate_timing_baseline`, or `is_anomalously_slow`
/// calls any platform-specific API. The real proof that external
/// single-stepping actually produces the slowdown this whole
/// mechanism relies on lives separately, in `timing_real_attach_tests`
/// below (Linux-only, like this file's other real-attach tests) --
/// these tests only pin the mechanism's own logic, which is safe to
/// assert on exactly: unlike `timing_anomaly_detected` itself (shared,
/// process-wide statics -- see that function's own doc comment),
/// every function tested here is a pure computation with no shared
/// state, so nothing here can race against another concurrently-
/// running test the way this file has already found real bugs from
/// twice before (Phase 6f; the corroboration flag above).
#[cfg(test)]
mod timing_tests {
    use super::*;

    #[test]
    fn timed_work_duration_returns_a_nonzero_duration() {
        // Not a claim about *how much* time -- just that `black_box`
        // is doing its job and this isn't measuring an empty,
        // optimized-away loop. A loop that really runs
        // `TIMED_WORK_ITERATIONS` iterations of real multiply/xor work
        // takes measurably more than zero nanoseconds on every real
        // CPU this project ships to; `Duration::ZERO` here would be
        // the first sign the loop got folded away despite `black_box`.
        let d = timed_work_duration();
        assert!(
            d.as_nanos() > 0,
            "timed_work_duration measured exactly zero elapsed time -- suspicious the loop \
             was optimized away despite black_box"
        );
    }

    #[test]
    fn calibrate_timing_baseline_returns_a_sane_nonzero_value() {
        let baseline = calibrate_timing_baseline();
        assert!(baseline > 0, "calibration returned zero -- see timed_work_duration's own test");
        // Generous upper bound, not a tight performance assertion --
        // just a sanity ceiling catching "this returned a nonsense
        // huge number" (e.g. a unit mixup, nanos vs. millis) rather
        // than flagging any real timing variance on real hardware.
        assert!(
            baseline < 1_000_000_000,
            "calibrated baseline came back >= 1 full second for a {TIMED_WORK_ITERATIONS}\
             -iteration arithmetic loop ({baseline} ns) -- almost certainly a unit bug, not \
             real hardware timing"
        );
    }

    #[test]
    fn is_anomalously_slow_ignores_a_zero_baseline() {
        // The one case this project specifically guards against: a
        // zero baseline must never flag, no matter how large the
        // sample is -- see `is_anomalously_slow`'s own doc comment for
        // why a naive `sample > baseline * MULTIPLIER` would otherwise
        // flag *every* nonzero sample once the baseline is zero.
        assert!(
            !is_anomalously_slow(0, 1_000_000_000),
            "a zero baseline must never be treated as anomalous, regardless of the sample"
        );
    }

    #[test]
    fn is_anomalously_slow_requires_real_margin_not_just_any_increase() {
        let baseline = 1_000u64;
        assert!(
            !is_anomalously_slow(baseline, baseline + 1),
            "one nanosecond over baseline must not count as anomalous -- ordinary noise \
             produces exactly this shape of tiny increase constantly"
        );
        assert!(
            !is_anomalously_slow(baseline, baseline * TIMING_ANOMALY_MULTIPLIER),
            "exactly at the threshold must not count -- strictly greater than is required, \
             not greater-than-or-equal"
        );
        assert!(
            is_anomalously_slow(baseline, baseline * TIMING_ANOMALY_MULTIPLIER + 1),
            "one nanosecond past the threshold must count as anomalous"
        );
    }

    #[test]
    fn is_anomalously_slow_never_panics_on_an_extreme_baseline() {
        // `saturating_mul`'s own reason to exist -- see
        // `is_anomalously_slow`'s doc comment. A baseline this close
        // to `u64::MAX` times `TIMING_ANOMALY_MULTIPLIER` would
        // overflow a plain `*`, which panics in a debug build (this
        // project's own default `cargo test` profile) -- confirming
        // "does not panic" here is confirming the real fix, not the
        // absence of a test that would have caught its absence.
        let _ = is_anomalously_slow(u64::MAX - 1, u64::MAX);
    }
}

/// Phase 7b.2: the real-attack proof for the timing mechanism above --
/// same spirit, and the same Linux-only gate, as this file's other
/// real-attach tests (`tests::detects_strace_attach`). Builds a real
/// tracer/tracee pair with `PTRACE_TRACEME` and repeated
/// `PTRACE_SINGLESTEP` -- not a simulated or assumed slowdown -- and
/// directly measures, from *inside* the traced process's own clock,
/// what single-stepping through the exact same production
/// `timed_work_duration` function actually costs on this sandbox's
/// own real hardware.
///
/// Deliberately does **not** reuse `probe_via_self_ptrace`'s own
/// child-attaches-to-parent direction or its `PR_SET_PTRACER` dance:
/// this test needs the *opposite* relationship (the real parent
/// single-stepping its own real child), which is already the
/// direction Yama's default "restricted" `ptrace_scope` policy allows
/// with no extra grant at all (a tracer may attach to its own
/// descendants by default -- see this file's top doc comment for the
/// full Yama story and why the *other* direction needed a workaround).
/// Checked directly against that doc comment's own reasoning before
/// assuming this test would not hit the same wall, not discovered by
/// this test failing under a real Yama-restricted kernel the way the
/// original bug was.
#[cfg(all(test, target_os = "linux"))]
mod timing_real_attach_tests {
    use super::*;
    use std::ptr;

    /// Hard ceiling on how many individual `PTRACE_SINGLESTEP` round
    /// trips this test will issue before giving up -- chosen
    /// generously above what stepping through one real call to
    /// `timed_work_duration` could plausibly need (two `Instant::now`
    /// calls plus a `TIMED_WORK_ITERATIONS`-iteration loop, each
    /// iteration a handful of instructions, even fully unoptimized).
    /// Exists so a wrong assumption about how many instructions that
    /// takes fails this test fast and loudly -- a clear assertion
    /// failure -- instead of hanging CI, the exact failure mode this
    /// file's own top doc comment already warns every real-subprocess
    /// test in this project must avoid.
    const MAX_SINGLE_STEPS: u32 = 4_000_000;

    #[test]
    fn a_real_ptrace_single_step_loop_produces_a_massive_slowdown_factor() {
        // Baseline first, in this same (untraced) test process --
        // the exact production calibration logic, not a stand-in.
        let baseline_nanos = calibrate_timing_baseline();
        assert!(
            baseline_nanos > 0 && baseline_nanos < 1_000_000_000,
            "untraced baseline came back implausible ({baseline_nanos} ns) -- something is \
             wrong with timed_work_duration itself, not with this test's ptrace harness"
        );

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe() failed");
        let (read_fd, write_fd) = (fds[0], fds[1]);

        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork() failed");

        if child == 0 {
            // --- child: becomes the tracee ---
            unsafe {
                libc::close(read_fd);
                // PTRACE_TRACEME: this process's own *real parent*
                // becomes its tracer -- the descendant direction
                // Yama's default policy allows with no extra grant
                // (see this module's own doc comment above).
                libc::ptrace(libc::PTRACE_TRACEME, 0, ptr::null_mut::<libc::c_void>(), ptr::null_mut::<libc::c_void>());
                // Sync point 1: stop here and wait for the parent to
                // see it via `waitpid`, so single-stepping below
                // starts from a known, fully-settled point rather
                // than racing this child's own post-fork startup.
                libc::raise(libc::SIGSTOP);

                // --- everything from here to sync point 2 is what
                // the parent single-steps through, one real machine
                // instruction at a time ---
                let stepped = timed_work_duration();

                // Sync point 2: tell the parent the timed region is
                // over, so it can stop single-stepping (expensive,
                // and from here on pointless) and let the rest --
                // writing the result, exiting -- run free at full
                // speed.
                libc::raise(libc::SIGSTOP);

                let bytes = (stepped.as_nanos() as u64).to_le_bytes();
                libc::write(write_fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
                libc::close(write_fd);
                libc::_exit(0);
            }
        }

        // --- parent: the tracer ---
        unsafe { libc::close(write_fd) };

        // Wait for sync point 1.
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(r, child, "waitpid for the child's initial TRACEME stop failed");
        assert!(
            libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGSTOP,
            "child's first stop was not the expected TRACEME/SIGSTOP sync point \
             (raw status: {status})"
        );

        // Single-step until sync point 2 (the child's second
        // self-raised SIGSTOP), bounded by `MAX_SINGLE_STEPS`.
        let mut steps: u32 = 0;
        let mut reached_sync_point_2 = false;
        while steps < MAX_SINGLE_STEPS {
            steps += 1;
            let step_rc = unsafe {
                libc::ptrace(
                    libc::PTRACE_SINGLESTEP,
                    child,
                    ptr::null_mut::<libc::c_void>(),
                    ptr::null_mut::<libc::c_void>(),
                )
            };
            assert_eq!(step_rc, 0, "PTRACE_SINGLESTEP failed after {steps} steps");
            let r = unsafe { libc::waitpid(child, &mut status, 0) };
            assert_eq!(r, child, "waitpid after single-step #{steps} failed");
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                panic!(
                    "child exited/was killed after {steps} single-steps, before reaching sync \
                     point 2 (raw status: {status}) -- it should only ever exit *after* being \
                     let run free past sync point 2"
                );
            }
            if libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGSTOP {
                reached_sync_point_2 = true;
                break;
            }
            // Otherwise: an ordinary single-step trap (`SIGTRAP`) --
            // keep stepping.
        }
        assert!(
            reached_sync_point_2,
            "did not reach sync point 2 within {steps} single-steps -- MAX_SINGLE_STEPS is too \
             small for how many instructions timed_work_duration actually compiles to in this \
             build, or something about the sync protocol itself is wrong; not a hang, by \
             construction (bounded by the step count above), but needs a real look either way"
        );

        // Let the child run free for the rest (writing its result,
        // exiting) -- signal 0 so the pending SIGSTOP from sync point
        // 2 is swallowed, not redelivered.
        let cont_rc = unsafe {
            libc::ptrace(
                libc::PTRACE_CONT,
                child,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            )
        };
        assert_eq!(cont_rc, 0, "PTRACE_CONT after sync point 2 failed");

        // Read the child's self-measured stepped duration back over
        // the pipe -- a plain blocking read is fine here: the child
        // is running completely free at this point, and this is a
        // handful of bytes well within the pipe's default buffer.
        let mut buf = [0u8; 8];
        let n = unsafe { libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        assert_eq!(n, 8, "expected to read exactly 8 bytes (a u64) from the child");
        let stepped_nanos = u64::from_le_bytes(buf);
        unsafe { libc::close(read_fd) };

        // Reap the child, bounded -- same reasoning as every other
        // subprocess-spawning test in this file. A plain `WIFEXITED`
        // is the expected outcome; an unexpected extra stop (this
        // test requested no ptrace options that would cause one) is
        // tolerated by continuing the child rather than leaving it
        // stopped forever, not treated as success on its own.
        let reap_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < reap_deadline, "child did not exit within the reap deadline");
            let r = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if r == 0 {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            assert_eq!(r, child, "waitpid during reap returned an unexpected pid");
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                assert!(
                    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                    "child exited abnormally while being reaped (raw status: {status})"
                );
                break;
            }
            unsafe {
                libc::ptrace(
                    libc::PTRACE_CONT,
                    child,
                    ptr::null_mut::<libc::c_void>(),
                    ptr::null_mut::<libc::c_void>(),
                );
            }
        }

        let factor = stepped_nanos as f64 / baseline_nanos as f64;
        assert!(
            is_anomalously_slow(baseline_nanos, stepped_nanos),
            "a real PTRACE_SINGLESTEP run of timed_work_duration (baseline {baseline_nanos} ns, \
             stepped {stepped_nanos} ns, factor {factor:.1}x) was NOT flagged as anomalous by \
             this project's own detection logic -- TIMING_ANOMALY_MULTIPLIER \
             ({TIMING_ANOMALY_MULTIPLIER}) is set too high for what single-stepping on this \
             hardware actually produces"
        );
        // A second, independent, much more conservative check with a
        // hardcoded floor well under the production multiplier --
        // catches a *future* change to `TIMING_ANOMALY_MULTIPLIER`
        // itself silently eroding the real margin it was chosen with,
        // which the assertion above alone would not catch (it would
        // just start trivially passing against a now-higher
        // threshold instead of failing). `20.0` is deliberately far
        // below what this sandbox's own hardware actually produced
        // across five real runs split between both profiles while
        // choosing `TIMING_ANOMALY_MULTIPLIER` (~140,000x-152,000x in
        // `--release`, ~489,000x-748,000x in debug -- see that
        // constant's own doc comment for the full numbers) -- real
        // headroom for a slower CI machine or a future build to still
        // clear this floor by a wide margin, without the floor itself
        // being so loose it would silently accept a real regression.
        assert!(
            factor >= 20.0,
            "real single-stepping only produced a {factor:.1}x slowdown on this run -- \
             expected at least 20x, with real margin to spare under TIMING_ANOMALY_MULTIPLIER \
             ({TIMING_ANOMALY_MULTIPLIER})"
        );
    }
}
