//! Phase 15d: minimal, hand-rolled runtime Win32 API resolution ("IAT
//! obfuscation"). Replaces *statically* linking specific Windows API
//! functions -- which puts their literal names in the shipped binary's
//! import table, in plain text, for any static analysis tool to read --
//! with resolving them by name at runtime instead, through this one
//! small, carefully-reviewed indirection. The suspicious-looking names
//! themselves (`IsDebuggerPresent`, `SetKernelObjectSecurity`, ...) never
//! appear in the import table at all once a call site is converted; they
//! only ever exist as data (obfuscated strings, decoded at runtime by the
//! same VM this whole project is built around -- see `vm_macro::
//! obfuscate_str!`), not as import-table entries.
//!
//! ## Why `LoadLibraryA`, not `GetModuleHandleA`
//!
//! The design sketched in ROADMAP.md's Phase 15d entry before this file
//! existed considered `GetModuleHandleA` + `GetProcAddress` as the two
//! residual, generic imports this project would be left with.
//! `GetModuleHandleA` only ever returns a handle to a module that is
//! *already* loaded in the calling process -- it never loads anything
//! itself. That's harmless for `kernel32.dll` and `ntdll.dll`, which the
//! OS loader maps into every Win32 process unconditionally, before any
//! user code runs at all. It is **not** harmless for `advapi32.dll`:
//! today, `anti_dump.rs`'s security-descriptor functions are statically
//! linked, so the PE import table itself is what currently forces the
//! loader to load `advapi32.dll` at process start. Once those static
//! imports are removed -- the entire point of this module -- nothing
//! else in this project guarantees `advapi32.dll` gets loaded, so
//! `GetModuleHandleA("advapi32.dll")` could then silently return NULL,
//! and the anti-dump hardening that depends on it would silently stop
//! working, with no crash and no obvious signal that anything had
//! changed. This was caught here, before writing any call-site
//! conversion, not discovered later as a bug. `LoadLibraryA` does not
//! have this failure mode: it loads the module if it isn't already
//! loaded, or hands back the existing handle (with an incremented
//! reference count, never double-loading) if it is -- correct either
//! way, and the extra cost of calling it is irrelevant to this project's
//! performance goals. So `LoadLibraryA` is the one module-resolution
//! primitive this file uses, uniformly, for every module including
//! `kernel32.dll`/`ntdll.dll`, where it happens to be unnecessary but is
//! never wrong.
//!
//! This leaves exactly two generic, unremarkable imports visible in the
//! shipped binary's import table: `LoadLibraryA` and `GetProcAddress` --
//! both present in essentially every nontrivial Windows binary,
//! including ones with no anti-analysis logic at all, so neither name by
//! itself is a signal of anything. Fully hiding even these two (e.g. by
//! manually walking the process's PEB loaded-module list instead of
//! calling the loader API at all) was explicitly scoped out of Phase 15a
//! as its own separate, real sub-project -- not attempted here.
//!
//! **An honest limitation worth stating plainly, not glossed over:**
//! once every suspicious-named Windows API call in this project resolves
//! through this one mechanism, the shipped binary's import table becomes
//! *unusually small* -- essentially just `LoadLibraryA`/`GetProcAddress`
//! plus whatever the Rust standard library itself still statically
//! imports. A binary whose import table is that sparse, with almost
//! everything else resolved manually at runtime, is itself a well-known
//! pattern that static-analysis tools and experienced reverse engineers
//! specifically look for as a sign of packing or import obfuscation --
//! this trades away one detection vector (grep-able suspicious function
//! names) for a different, well-known one (an implausibly minimal import
//! table). That trade is still worth making -- the first vector is
//! trivial and automatable (any `strings`/`dumpbin /imports` pass finds
//! it instantly), while the second requires a human or heuristic
//! specifically looking for the *absence* pattern -- but it is not, and
//! was never going to be, invisibility.

// This entire module is only ever compiled on Windows -- see its
// `#[cfg(target_os = "windows")]` gate on the `mod winapi_resolve;`
// declaration in `lib.rs`, the same per-platform-module convention
// `anti_debug.rs`/`anti_dump.rs` already use for their own Windows-only
// `windows_sys::` imports (local to cfg-gated functions there; file-wide
// here, since every item in this file is Windows-only). That gate is
// what lets top-level `use windows_sys::...` appear here at all:
// `windows-sys` is a `[target.'cfg(target_os = "windows")'.dependencies]`
// dependency in Cargo.toml, not available to link against on any other
// target.
use std::ffi::CString;
use windows_sys::Win32::Foundation::FARPROC;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

/// Resolves `function` in `module` (loading `module` first via
/// `LoadLibraryA` if it is not already loaded -- see this file's top doc
/// comment for why that, and not `GetModuleHandleA`, is the right
/// primitive here). Returns `None` if either step fails: a bad name
/// (shouldn't happen for this project's own hardcoded, obfuscated
/// literals, but `CString::new` can fail on an embedded NUL in
/// principle), a module that can't be loaded, or a function that isn't
/// exported by it.
///
/// Every real call site in this project reaches this function with
/// `module`/`function` already decoded from `vm_macro::obfuscate_str!` --
/// that's where the actual name-hiding happens; this function itself
/// just does the resolution once the plaintext name is in hand.
pub(crate) fn resolve(module: &str, function: &str) -> FARPROC {
    let module_c = CString::new(module).ok()?;
    let function_c = CString::new(function).ok()?;
    unsafe {
        let hmodule = LoadLibraryA(module_c.as_ptr() as *const u8);
        if hmodule.is_null() {
            return None;
        }
        GetProcAddress(hmodule, function_c.as_ptr() as *const u8)
    }
}

/// Resolves and caches one Win32 API function pointer, by name, exactly
/// once per process, and casts it to its real, exact call signature --
/// the one piece of boilerplate every converted call site would
/// otherwise have to repeat by hand (and risk getting subtly wrong) on
/// its own. `$fn_type` must be the *exact* `unsafe extern "system" fn`
/// signature of the real Win32 API function being resolved: getting this
/// wrong is a genuine memory-safety hazard (calling through a function
/// pointer transmuted to the wrong signature is undefined behavior, not
/// a checked cast), so every invocation of this macro must copy its
/// signature from this project's own already-verified `windows-sys`
/// `use` statements or doc comments for that function -- never
/// re-derived from memory at the call site, the same discipline this
/// project applies to every other raw FFI signature (see Cargo.toml's
/// own comments on how each `windows-sys` feature/type was confirmed).
///
/// `$module`/`$func` are plain string literals here; they are run
/// through `vm_macro::obfuscate_str!` inside this macro's own expansion,
/// so callers write the real, readable name once and get both the
/// resolution *and* the hiding for free -- there is no second, separately
/// obfuscated copy to keep in sync by hand.
macro_rules! resolve_winapi {
    ($module:literal, $func:literal, $fn_type:ty) => {{
        static CACHE: ::std::sync::OnceLock<Option<$fn_type>> = ::std::sync::OnceLock::new();
        *CACHE.get_or_init(|| {
            let module_name: ::std::string::String = ::vm_macro::obfuscate_str!($module);
            let func_name: ::std::string::String = ::vm_macro::obfuscate_str!($func);
            crate::winapi_resolve::resolve(&module_name, &func_name)
                // `#[allow(unused_unsafe)]`: every real call site in this
                // project happens to already sit inside an outer `unsafe`
                // block (consistent with the rest of this module's raw-FFI
                // style), which makes this inner one textually redundant
                // there and triggers `unused_unsafe` -- but the `transmute`
                // itself always needs its own `unsafe`, regardless of the
                // caller's own block, so this is suppressed here rather
                // than at every call site (or by relying on callers to
                // always already be unsafe, which this macro must not
                // assume).
                .map(|f| {
                    #[allow(unused_unsafe)]
                    unsafe {
                        ::core::mem::transmute::<_, $fn_type>(f)
                    }
                })
        })
    }};
}
pub(crate) use resolve_winapi;

/// Identical to [`resolve_winapi!`] except `$module`/`$func` are used
/// *as plain string literals*, never run through `vm_macro::
/// obfuscate_str!`. Exists specifically for -- and only for -- call
/// sites reachable from `anti_debug::is_being_traced()`'s own call
/// graph (today: `probe_via_self_ptrace` and `probe_via_invalid_handle_
/// close` in `anti_debug.rs`). Using the obfuscating variant there is
/// not just a weaker form of hiding -- it is a genuine deadlock, found
/// by actually running the converted code under Wine, not reasoned
/// about in the abstract and guessed safe:
///
/// `obfuscate_str!` decodes its string by running it as a `Chunk`
/// through this crate's own VM (`vm_core::run`). Every `run()` call --
/// *every* one, for *any* chunk, including one that merely decodes a
/// string -- unconditionally evaluates `hardening_signals()`, which
/// unconditionally calls `anti_debug::is_being_traced()` as part of
/// this project's existing, already-shipped Phase 7b tamper-
/// corroboration design (see `lib.rs`'s own doc comment on
/// `hardening_signals` for why that call is unconditional there, by
/// design, independent of this bug). `is_being_traced()` computes its
/// answer exactly once per process, caching it in a `OnceLock<bool>`,
/// by calling `probe_via_self_ptrace()` from *inside* that `OnceLock`'s
/// own initializer closure. If `probe_via_self_ptrace()` itself needs
/// to decode an obfuscated string to resolve `IsDebuggerPresent` (or
/// any of its other three functions), it calls `obfuscate_str!` →
/// `run()` → `hardening_signals()` → `is_being_traced()` → the *same*
/// `OnceLock`, from the *same* thread, while that `OnceLock`'s
/// initializer is still running. `OnceLock::get_or_init` has no
/// re-entrancy support for exactly this shape of call -- re-entering it
/// from inside its own initializer, on the same thread, blocks
/// forever waiting for a lock that the same thread is already holding
/// and can never release. Confirmed directly: converting `probe_via_
/// self_ptrace`'s four functions to the obfuscating `resolve_winapi!`
/// first produced exactly this hang, reproduced in isolation down to a
/// single `assert!(!probe_via_self_ptrace())` test that otherwise does
/// nothing else at all, with eprintln!-based tracing confirming
/// `is_being_traced()`'s probe calling back into itself through this
/// exact path before this macro existed to break the cycle.
///
/// `anti_dump.rs`'s functions (the next conversions after `anti_debug.
/// rs`'s) have no such cycle -- `harden()`/`open_self()`/`read_dacl_
/// sddl()` are never called from `is_being_traced()`'s own call graph
/// -- so they use the real, obfuscating `resolve_winapi!` as originally
/// designed. This plain variant is the deliberate, narrow exception,
/// not a project-wide retreat from hiding these names: the import-table
/// entry (the thing IAT obfuscation actually targets) is still gone
/// either way: the only difference is whether the *module/function name
/// strings themselves* sit in `.rdata` in the clear (this macro) or
/// decoded at runtime from obfuscated bytes (`resolve_winapi!`). A
/// `strings` pass over the shipped binary still finds "IsDebuggerPresent"
/// either way for these four specifically -- an honest, narrower gap
/// than the obfuscating variant closes for every other converted
/// function, recorded here rather than glossed over.
macro_rules! resolve_winapi_plain {
    ($module:literal, $func:literal, $fn_type:ty) => {{
        static CACHE: ::std::sync::OnceLock<Option<$fn_type>> = ::std::sync::OnceLock::new();
        *CACHE.get_or_init(|| {
            crate::winapi_resolve::resolve($module, $func).map(|f| {
                #[allow(unused_unsafe)]
                unsafe {
                    ::core::mem::transmute::<_, $fn_type>(f)
                }
            })
        })
    }};
}
pub(crate) use resolve_winapi_plain;

#[cfg(test)]
mod windows_tests {
    // No `use super::resolve_winapi;` needed: `macro_rules!` macros are
    // textually scoped to their defining module and all its inline
    // descendants (this one, nested in the same file) automatically --
    // an explicit `use` here was tried first and flagged as a genuinely
    // unused import by `cargo check`, not assumed either way.

    /// Proves the whole mechanism end to end -- resolve, cache, cast,
    /// call -- against a real Win32 API function with the simplest
    /// possible signature (no arguments, a plain `u32` return), *before*
    /// any production call site in `anti_debug.rs`/`anti_dump.rs` is
    /// converted to use it. Compares the runtime-resolved call's result
    /// directly against the statically-linked version of the same
    /// function: a process's own ID obviously can't change between the
    /// two calls a few nanoseconds apart, so anything other than an
    /// exact match means this mechanism itself is broken, not that the
    /// OS did something surprising.
    #[test]
    fn resolves_and_calls_getcurrentprocessid_correctly() {
        type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;
        let resolved: Option<GetCurrentProcessIdFn> =
            resolve_winapi!("kernel32.dll", "GetCurrentProcessId", GetCurrentProcessIdFn);
        let f = resolved.expect("GetCurrentProcessId must resolve on every real Windows process");
        let via_resolve = unsafe { f() };
        let via_static = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
        assert_eq!(
            via_resolve, via_static,
            "runtime-resolved GetCurrentProcessId() disagreed with the statically-linked call"
        );

        // Second call: proves the `OnceLock` cache path (not just the
        // first, cold `get_or_init` path) also produces a correct,
        // callable function pointer.
        let f2 = resolve_winapi!("kernel32.dll", "GetCurrentProcessId", GetCurrentProcessIdFn)
            .expect("cached resolution must still succeed");
        assert_eq!(unsafe { f2() }, via_static);
    }

    /// A function name that genuinely doesn't exist must resolve to
    /// `None`, not panic, not UB, not a null-pointer call -- this is
    /// what every real call site's fallible path depends on.
    #[test]
    fn unknown_function_name_resolves_to_none() {
        type BogusFn = unsafe extern "system" fn() -> u32;
        let resolved: Option<BogusFn> = resolve_winapi!(
            "kernel32.dll",
            "ThisFunctionNameDoesNotExistInAnyRealDll",
            BogusFn
        );
        assert!(resolved.is_none());
    }

    /// The non-obfuscating sibling, exercised the same way as
    /// `resolves_and_calls_getcurrentprocessid_correctly` above, minus
    /// the obfuscation step -- proves `resolve_winapi_plain!` itself
    /// (the `$module`/`$func` literals passed straight through, no
    /// `obfuscate_str!`) resolves and calls correctly on its own,
    /// independent of the deadlock its own doc comment documents (that
    /// deadlock is specifically about calling the *obfuscating* macro
    /// from `is_being_traced()`'s call graph -- this test calls neither
    /// `is_being_traced()` nor anything it reaches, so there is nothing
    /// here for this variant's doc comment's concern to apply to; it's
    /// just confirming the plain variant's own mechanics work).
    #[test]
    fn plain_variant_resolves_and_calls_getcurrentprocessid_correctly() {
        type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;
        let resolved: Option<GetCurrentProcessIdFn> =
            resolve_winapi_plain!("kernel32.dll", "GetCurrentProcessId", GetCurrentProcessIdFn);
        let f = resolved.expect("GetCurrentProcessId must resolve on every real Windows process");
        let via_resolve = unsafe { f() };
        let via_static = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
        assert_eq!(
            via_resolve, via_static,
            "runtime-resolved GetCurrentProcessId() (plain variant) disagreed with the statically-linked call"
        );
    }
}
