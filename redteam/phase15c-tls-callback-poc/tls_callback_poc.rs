// Phase 15c proof-of-concept -- NOT part of vm-guard-rs's own source tree,
// and not wired into the cargo workspace or CI (see this directory's own
// README.md for why, and for exactly how this was built and run).
//
// Answers one narrow question, empirically rather than from documentation
// alone: does an ordinary Rust `#[used] #[unsafe(link_section = ".CRT$XLB")]`
// static actually get placed, and actually get *invoked by the OS loader*
// before `main` runs, the same way the classic MSVC-CRT TLS-callback trick
// works for C/C++? See ROADMAP.md's Phase 15a/15c entries for the full
// citation trail (rust-lang/rust#123907 in particular) and for exactly what
// this PoC does and doesn't settle.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

/// `DLL_PROCESS_ATTACH` -- the reason code documented for a module's
/// (here, the EXE's own) first TLS callback invocation at process
/// start, before anything else in that module runs.
const DLL_PROCESS_ATTACH: u32 = 1;

/// Sentinel stored before the callback has (or hasn't) run, chosen to
/// be distinguishable from every real `reason` value Microsoft
/// documents (1-3), so "still the initial value" and "the callback
/// ran with reason 0" (which isn't a documented reason code at all)
/// are never confused with each other.
const NOT_YET_RUN: u32 = u32::MAX;

/// Set by the callback below, read by `main`. A plain `AtomicU32`
/// rather than anything fancier: if the callback runs as early as the
/// PE TLS-callback mechanism promises (before the module's own other
/// code, including `main`, starts), the Rust runtime's own startup
/// (stdio, allocator, thread-locals) may not be fully ready yet --
/// this deliberately does nothing but store one raw value, the same
/// "minimal, no allocation, no formatting" discipline Phase 15b's VEH
/// handler already uses for the identical reason.
static CALLBACK_FIRED_WITH_REASON: AtomicU32 = AtomicU32::new(NOT_YET_RUN);

unsafe extern "system" fn tls_callback(_dll_handle: *mut c_void, reason: u32, _reserved: *mut c_void) {
    CALLBACK_FIRED_WITH_REASON.store(reason, Ordering::SeqCst);
}

/// The classic MSVC-CRT-compatible placement: a function pointer in a
/// specially-named section (`.CRT$XLB`, alphabetically between the
/// CRT's own reserved `.CRT$XLA`/`.CRT$XLZ` bookends) that a
/// TLS-callback-aware CRT startup groups together with every other
/// `.CRT$XL*` entry, in section-name sort order, into the array the
/// PE's `IMAGE_TLS_DIRECTORY` points the OS loader at.
#[used]
#[unsafe(link_section = ".CRT$XLB")]
static TLS_CALLBACK_PTR: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = tls_callback;

thread_local! {
    /// Forces the final binary to actually *have* a TLS directory at
    /// all -- deliberately, not relied on as an accidental side effect
    /// of whatever `std` itself happens to use thread-locals for
    /// internally today (empirically, removing this made no observed
    /// difference for this specific toolchain -- see the README's
    /// "negative control" result -- but this stays in as the honest,
    /// not-depending-on-an-implementation-detail version).
    static FORCE_TLS_DIRECTORY: u8 = 0xAB;
}

fn main() {
    // Touches the thread-local for real (not just declares it), so it
    // can't be optimized away as unused.
    let marker = FORCE_TLS_DIRECTORY.with(|v| *v);

    let reason = CALLBACK_FIRED_WITH_REASON.load(Ordering::SeqCst);
    let fired = reason == DLL_PROCESS_ATTACH;
    println!(
        "TLS_CALLBACK_FIRED:{fired} reason={reason} not_yet_run_sentinel={} thread_local_marker=0x{marker:02X}",
        reason == NOT_YET_RUN
    );
}
