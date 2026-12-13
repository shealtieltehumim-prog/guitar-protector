//! vm-macro — compile-time code generators for vm-guard-rs.
//!
//! Three macros live here today:
//!
//! - `obfuscate_str!("literal")` — encrypts a string literal at compile
//!   time with a fresh random XOR key *generated separately for every
//!   single macro invocation* (not just every build — every call site).
//!   As of Phase 3d, the *decode step* is no longer a plain three-line
//!   Rust loop sitting next to two obviously-paired byte arrays: every
//!   byte of the secret is decoded by its own tiny `vm_core::Chunk`, run
//!   through the exact same shared `vm_core::run` interpreter every
//!   `#[virtualize]`'d function uses, flattened the same way, with the
//!   same junk noise mixed in. Finding the ciphertext no longer means
//!   finding the plaintext — an analyst still has to recover that
//!   build's randomized opcode table and decode bytecode to even see
//!   that a XOR is happening, the same cost Phase 3c's red-team pass
//!   measured for recovering *any* virtualized logic in this binary.
//!   Honest caveat, unchanged from Phase 1 and not something this
//!   change touches: the underlying cipher is still plain XOR-with-a-
//!   key, which is not cryptographic secrecy by itself — moving *how*
//!   it's computed into the VM raises the cost of *finding* the XOR,
//!   it does not make the XOR itself stronger. See ROADMAP.md's Phase
//!   3d entry for why that distinction is also exactly why this
//!   replaced the originally-planned white-box AES upgrade: the
//!   published (Chow-Eisen-Johnson-van Oorschot-style) construction
//!   that name refers to is itself broken by known cryptanalysis
//!   (Billet-Gilbert-Ech-Chatbi and successors recover the AES key from
//!   it directly), so building it here would either take a genuinely
//!   enormous, dedicated cryptographic-engineering effort to even match
//!   that already-broken academic baseline, or ship something *labeled*
//!   "white-box AES" that doesn't deliver the security property the
//!   name implies — and shipping a misleadingly-named weak primitive is
//!   exactly the kind of overselling this whole project has refused to
//!   do everywhere else.
//!
//! - `obfuscate_bytes!([<u8 literals>])` — the same per-byte VM-scatter
//!   decode `obfuscate_str!` uses above, for a fixed-size raw byte array
//!   instead of a UTF-8 string. Its own doc comment (just above its
//!   definition) covers why it's a separate macro rather than a thin
//!   wrapper, and what it's for: closing the gap Phase 8b's own doc
//!   comment already named as the real fix for `launcher`'s embedded
//!   key material — no contiguous array of the secret's bytes, in any
//!   XOR'd form, left anywhere in the compiled binary.
//!
//! - `#[virtualize]` — an attribute macro that compiles the body of a
//!   restricted subset of Rust into a `vm_core::Chunk` at *compile
//!   time*, and replaces the function body with a call into
//!   `vm_core::run`. The function's real logic never exists as native
//!   machine code in the output binary — only as VM bytecode data,
//!   interpreted through the one generic dispatch loop in `vm-core`.
//!
//! Current scope (honest, written down on purpose): `#[virtualize]`
//! supports `i64`-like integers, `bool`, and (new, this change) `f64`
//! locals/params/returns; arithmetic, comparisons, the bitwise/logical
//! operators, `if`/`else`, `while`, and `let` — see ROADMAP.md for what's
//! next (virtualized-to-virtualized calls, a byte-slice `Value` variant)
//! and why it's scoped this way. Still missing: function calls from
//! inside a virtualized body, structs.
//!
//! Every local, parameter, and return value now has a compile-time
//! `ValueKind` (I64 / Bool / F64), tracked through `Scope` and threaded
//! through `compile_expr`'s return value. This is what lets a binary
//! operator pick the right opcode family (`OP_ADD` vs `OP_FADD`, etc.)
//! and reject nonsense Rust itself would also reject — mixing `i64` and
//! `f64` in one expression, arithmetic on `bool`, shifting a `f64`. Every
//! binary operator requires *both sides to have the same kind*, exactly
//! mirroring real Rust's own strictness (no implicit int/float
//! coercion); the bitwise family (`&`, `|`, `^`) is allowed on `I64` or
//! `Bool` (matching Rust, which implements `BitAnd`/`BitOr`/`BitXor`
//! for `bool` too), the *logical*, genuinely short-circuiting `&&`/`||`
//! spellings require `Bool` on both sides and nothing else (matching
//! Rust: these two are not overloadable and never accept `i64` — see
//! item 2 below for why they needed, and now have, their own compiler
//! path rather than sharing the bitwise family's), shifts are
//! `I64`-only, and arithmetic/comparisons extend naturally to `F64`.
//!
//! Two correctness issues surfaced *by* adding this kind-tracking,
//! fixed alongside it rather than left as newly-visible gaps:
//!
//! 1. Unary `!` previously always emitted the boolean-only `OP_NOT`,
//!    even for an `i64` operand — silently giving `!x` the wrong
//!    semantics for integers (real Rust's `!` is bitwise NOT on
//!    integers, e.g. `!5i64 == -6`, not "coerce to bool and flip").
//!    Fixed by adding a real `OP_BITNOT` opcode and dispatching on the
//!    operand's kind (see its own comment in `vm-core/build.rs`).
//!
//! 2. **Previously deliberately deferred, now fixed**: `&&`/`||` used
//!    to compile identically to bitwise `&`/`|` — both operands always
//!    compiled and combined unconditionally, with no short-circuit.
//!    Real Rust's `&&`/`||` short-circuit: the right operand is never
//!    *evaluated* once the left side already decides the result, so
//!    `y != 0 && x / y > 1` never evaluates `x / y` when `y == 0`. The
//!    old behavior compiled *both* sides unconditionally, so that exact
//!    guard pattern would panic here on `y == 0` where real Rust would
//!    not — a real, user-facing correctness gap, not a hypothetical
//!    one, since this is precisely the shape a license/pricing check
//!    (this project's own stated use case) tends to need.
//!
//!    Fixed in `compile_short_circuit` (see its own doc comment for the
//!    exact bytecode shape): `&&`/`||` are now intercepted at the very
//!    top of `Expr::Binary`'s match arm, *before* either operand is
//!    compiled, and the right operand's bytecode is only ever reached
//!    at runtime when the left side hasn't already decided the result
//!    — the same real conditional-jump technique `compile_if` already
//!    uses, reused rather than reinvented. Both operands must be `Bool`
//!    (matching real Rust: `&&`/`||` are not overloadable and never
//!    accept `i64`, unlike `&`/`|`/`^`, which stay on the unconditional
//!    path below and keep accepting `I64` or `Bool`, exactly as before
//!    — only the two short-circuiting spellings changed). Verified,
//!    not just written: `example/src/main.rs` adds `safe_ratio_check`
//!    (the exact `d != 0 && n / d > 1` guard pattern named above) and
//!    `is_zero_or_big` (the `||` mirror image), with tests asserting
//!    both the correct boolean result *and* that the division-by-zero
//!    case does not panic — the regression this fix exists to prevent,
//!    not just a bytecode-shape check.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{quote, ToTokens};
use rand::{Rng, RngCore};
use syn::{
    parse_macro_input, BinOp, Block, Expr, FnArg, ItemFn, Lit, Local, Pat, ReturnType, Stmt, Type,
    UnOp,
};

// ---------------------------------------------------------------------
// Phase 14d: picking stack vs. register encoding, per `Chunk`
// ---------------------------------------------------------------------

/// Decides, once per call -- so once per generated `vm_core::Chunk`:
/// once for each `#[virtualize]`'d function, and once for *each byte's*
/// own tiny decode chunk inside `obfuscate_str!`/`obfuscate_bytes!`'s
/// `byte_decoders` -- whether that chunk should end up stack-encoded
/// (the original, and still default, shape) or register-encoded (Phase
/// 14's second VM architecture, graduated to real use in 14d). This is
/// the direct extension of this file's own established pattern: a
/// fresh random choice at *every single macro invocation*, the exact
/// phrase this module's top doc comment already uses for
/// `obfuscate_str!`'s per-call XOR key, now covering a second axis.
///
/// **Why this decision lives here, in the proc-macro, rather than as a
/// `vmg_dispatch`-style `cfg` `vm-core/build.rs` picks and
/// `#[cfg(vmg_arch = "...")]`-gates** (the originally-sketched plan for
/// this phase): a custom `cfg` a crate's own `build.rs` declares via
/// `cargo::rustc-cfg` only ever applies to *that crate's own*
/// compilation. `vm_core::register`'s four `#[cfg(vmg_dispatch =
/// "...")]` blocks are exactly that kind of axis, and it is the right
/// tool there -- but it cannot reach across a crate boundary. The
/// decision this function makes is "should *this macro-generated code,
/// about to be spliced into some entirely different downstream crate*,
/// call `vm_core::lower()`" -- and no `cfg` `vm-core`'s own `build.rs`
/// sets is ever visible to that downstream crate, or to `vm-macro`
/// itself (a separate proc-macro crate with no dependency on `vm-core`'s
/// `build.rs` output at all). The proc-macro is already running at
/// exactly the right time -- while generating that downstream crate's
/// code -- to make this call directly, the same reason
/// `obfuscate_str!`'s key is picked here with `rand::thread_rng()`
/// rather than threaded in from `vm-core/build.rs`.
///
/// `VMG_FORCE_ARCH` mirrors `vm-core/build.rs`'s own
/// `VMG_FORCE_DISPATCH` escape hatch one level up the crate graph: unset
/// (every real build), the choice below is random; set to `"stack"` or
/// `"register"`, every chunk this proc-macro generates for the *whole*
/// compilation takes that one value, so CI can deliberately build and
/// test the example/launcher crates under each encoding on its own
/// rather than hoping a random per-chunk coin flip happens to cover
/// both.
fn vmg_pick_arch() -> &'static str {
    const VALID: [&str; 2] = ["stack", "register"];
    match std::env::var("VMG_FORCE_ARCH") {
        Ok(forced) if forced == "stack" => "stack",
        Ok(forced) if forced == "register" => "register",
        Ok(forced) => panic!("VMG_FORCE_ARCH={forced:?} is not one of {VALID:?}"),
        Err(_) => {
            if rand::thread_rng().gen_bool(0.5) {
                "register"
            } else {
                "stack"
            }
        }
    }
}

/// Wraps a `finish_expr` token tree that evaluates to a stack-encoded
/// `vm_core::Chunk` (always a `__b.finish()` call at every current call
/// site) in `vm_core::flatten()`, then -- when `vmg_pick_arch()` picks
/// `"register"` for this particular call -- also in `vm_core::lower()`,
/// which turns that freshly-flattened stack chunk into a register-
/// encoded one. `vm_core::run()` already dispatches on `Chunk::encoding`
/// automatically (see its own doc comment in `lib.rs`), so no generated
/// call site downstream of this ever needs to know or care which
/// encoding it actually got -- the exact same `::vm_core::run(__chunk,
/// &__args)` call works unchanged either way.
fn vmg_wrap_flatten(finish_expr: TokenStream2) -> TokenStream2 {
    match vmg_pick_arch() {
        "register" => quote! { ::vm_core::lower(::vm_core::flatten(#finish_expr)) },
        _ => quote! { ::vm_core::flatten(#finish_expr) },
    }
}

// ---------------------------------------------------------------------
// obfuscate_str!
// ---------------------------------------------------------------------

#[proc_macro]
pub fn obfuscate_str(input: TokenStream) -> TokenStream {
    let lit = parse_macro_input!(input as syn::LitStr);
    let plaintext = lit.value();

    let mut rng = rand::thread_rng();
    let mut key = vec![0u8; plaintext.len().max(1)];
    rng.fill_bytes(&mut key);

    let cipher: Vec<u8> = plaintext
        .as_bytes()
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect();
    let cipher_len = cipher.len();

    // One tiny `Chunk` per byte, not one `Chunk` for the whole string:
    // `vm_core::Value` has no byte-array/slice variant yet (see
    // ROADMAP.md's leftover Phase 2 item), and every individual byte
    // fits as a plain `Value::I64` without needing one. For the short
    // secrets this macro is actually for (API keys, license strings —
    // not multi-kilobyte text) N calls into the shared interpreter costs
    // low single-digit microseconds total; see this file's module doc
    // comment for why that's the right trade rather than blocking this
    // whole improvement on extending `Value` first.
    //
    // `key.iter().cycle()` reproduces the exact same wraparound the
    // Phase-1 version computed by hand (`key[i % key.len()]`): zipped
    // against `cipher.iter()`, its i-th element *is* `key[i % key.len()]`.
    //
    // `emit_junk` (Phase 5f) takes a `&Scope` so it can add a
    // parameter-sourced junk shape when a real I64 parameter is
    // available to read. This per-byte decode chunk has no function
    // parameters or named locals at all -- it only ever pushes two
    // inline constants and XORs them -- so there is no `Scope` to
    // hand it here, only an empty stand-in. That's not a workaround:
    // `emit_junk` already falls back to its original two
    // structurally-constant-only shapes whenever no qualifying I64
    // parameter slot exists (see its body), and an empty `locals`
    // with `param_count: 0` is exactly that "none available" input,
    // the same as it would be for any real zero-parameter function.
    let __no_params_scope = Scope { locals: Vec::new(), param_count: 0 };

    let byte_decoders: Vec<TokenStream2> = cipher
        .iter()
        .zip(key.iter().cycle())
        .map(|(&c, &k)| {
            // Reuses the exact same junk-injection pass `#[virtualize]`
            // wires into real functions (see `emit_junk` below) — same
            // noise, same probability, same two structurally different
            // shapes — so a per-byte decode chunk doesn't stand out as
            // suspiciously barer than every other chunk in the binary.
            let mut stmts: Vec<TokenStream2> = Vec::new();
            emit_junk(&mut stmts, &__no_params_scope);
            stmts.push(quote! { __b.load_const(::vm_core::Value::I64(#c as i64)); });
            emit_junk(&mut stmts, &__no_params_scope);
            stmts.push(quote! { __b.load_const(::vm_core::Value::I64(#k as i64)); });
            emit_junk(&mut stmts, &__no_params_scope);
            stmts.push(quote! {
                __b.op(::vm_core::OP_XOR);
                __b.op(::vm_core::OP_RET);
            });
            // Phase 14d: this byte's own independent stack-vs-register
            // coin flip (see `vmg_wrap_flatten`'s doc comment) -- computed
            // here, at proc-macro-expansion time, and spliced in as
            // already-decided tokens; `quote!` below never sees a call to
            // `vmg_wrap_flatten` itself, only its result.
            let __flatten_expr = vmg_wrap_flatten(quote! { __b.finish() });
            quote! {
                {
                    let mut __b = ::vm_core::ChunkBuilder::new(0);
                    #(#stmts)*
                    let __chunk = #__flatten_expr;
                    let __byte: u8 = match ::vm_core::run(&__chunk, &[]) {
                        ::vm_core::Value::I64(__i) => __i as u8,
                        _ => 0u8,
                    };
                    __vmg_bytes.push(__byte);
                }
            }
        })
        .collect();

    let expanded = quote! {
        {
            let mut __vmg_bytes: ::std::vec::Vec<u8> = ::std::vec::Vec::with_capacity(#cipher_len);
            #(#byte_decoders)*
            // `from_utf8_lossy`, deliberately not `from_utf8(..).expect(..)`:
            // under a detected debugger, `vm_core::run` (via its existing
            // `corrupt_under_observation`) silently corrupts *every* byte
            // this decodes, which would almost never form valid UTF-8
            // again. Panicking right there would be exactly the kind of
            // loud, debugger-triggered tell this whole project has
            // deliberately avoided everywhere else (see `vm_core::run`'s
            // own doc comment) — it would hand an analyst a precise
            // breakpoint-and-backtrace shortcut straight to "anti-debug is
            // active, and here is a secret string." Lossy conversion keeps
            // the program looking completely ordinary either way: the
            // exact original text when clean, silently-garbled text when
            // traced — the same "stay quiet, corrupt the value, never
            // crash" contract every other virtualized result in this
            // codebase already follows.
            ::std::string::String::from_utf8_lossy(&__vmg_bytes).into_owned()
        }
    };
    expanded.into()
}

// ---------------------------------------------------------------------
// obfuscate_bytes!
// ---------------------------------------------------------------------

/// `obfuscate_bytes!([b0, b1, ..., bN])` — hides a fixed-size literal
/// byte array behind the same per-byte VM-interpreter scatter
/// `obfuscate_str!` uses (see this module's own top doc comment for the
/// full reasoning: a fresh random XOR key generated at *this macro
/// invocation*, each byte decoded by its own tiny junk-laden
/// `vm_core::Chunk` run through the shared `vm_core::run` interpreter,
/// so there is no contiguous ciphertext array anywhere in `.rodata` for
/// a disassembler to pattern-match against).
///
/// Built for `launcher`'s `KEY_MATERIAL`/`LICENSE_SERVER_URL`-shaped
/// secrets: build.rs-generated raw bytes that previously had to live as
/// a plain `const [u8; N]` (findable exactly the way Phase 8a's
/// red-team pass found it) or, after Phase 8b, as two separate plain
/// `const` XOR shares (still two contiguous, vector-loadable arrays —
/// see ROADMAP.md's Phase 8b entry for why that was only a partial
/// fix, by its own admission). This closes the gap that entry already
/// named as the real fix.
///
/// A separate macro from `obfuscate_str!`, not a thin wrapper around
/// it, because the two outputs have genuinely different shapes: a
/// `String` must survive being reinterpreted as UTF-8 (lossily, on
/// purpose — see `obfuscate_str!`'s own doc comment for why), which raw
/// key material should never be asked to do — it is not text, and
/// forcing a UTF-8 round-trip on it would corrupt bytes that happen to
/// decode to an invalid sequence even when nothing was ever detected.
/// This returns a plain `[u8; N]`, with `N` fixed at macro-expansion
/// time to however many elements the caller wrote.
///
/// The input is a literal array expression of integer byte values,
/// e.g. `obfuscate_bytes!([0x54, 0x3d, 0x95, /* ... */])` — not an
/// arbitrary expression, since the whole point is a value the macro
/// itself can see and re-encode at compile time.
#[proc_macro]
pub fn obfuscate_bytes(input: TokenStream) -> TokenStream {
    let array = parse_macro_input!(input as syn::ExprArray);
    let parsed: syn::Result<Vec<u8>> = array
        .elems
        .iter()
        .map(|elem| match elem {
            Expr::Lit(syn::ExprLit { lit: Lit::Int(i), .. }) => i.base10_parse::<u8>(),
            other => Err(syn::Error::new_spanned(
                other,
                "obfuscate_bytes! expects a literal array of integer byte values, \
                 e.g. obfuscate_bytes!([1, 2, 3])",
            )),
        })
        .collect();
    let plaintext: Vec<u8> = match parsed {
        Ok(bytes) => bytes,
        Err(e) => return e.to_compile_error().into(),
    };

    let mut rng = rand::thread_rng();
    let mut key = vec![0u8; plaintext.len().max(1)];
    rng.fill_bytes(&mut key);

    let cipher: Vec<u8> = plaintext
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect();
    let cipher_len = cipher.len();

    // Same reasoning as `obfuscate_str!`'s own `__no_params_scope` just
    // above its `byte_decoders` — an empty `Scope` is the correct "no
    // parameters available" input to `emit_junk`, not a workaround.
    let __no_params_scope = Scope { locals: Vec::new(), param_count: 0 };

    let byte_decoders: Vec<TokenStream2> = cipher
        .iter()
        .zip(key.iter().cycle())
        .map(|(&c, &k)| {
            let mut stmts: Vec<TokenStream2> = Vec::new();
            emit_junk(&mut stmts, &__no_params_scope);
            stmts.push(quote! { __b.load_const(::vm_core::Value::I64(#c as i64)); });
            emit_junk(&mut stmts, &__no_params_scope);
            stmts.push(quote! { __b.load_const(::vm_core::Value::I64(#k as i64)); });
            emit_junk(&mut stmts, &__no_params_scope);
            stmts.push(quote! {
                __b.op(::vm_core::OP_XOR);
                __b.op(::vm_core::OP_RET);
            });
            // Phase 14d: see `obfuscate_str!`'s identical comment just
            // above its own `vmg_wrap_flatten` call -- same reasoning,
            // same independence per byte.
            let __flatten_expr = vmg_wrap_flatten(quote! { __b.finish() });
            quote! {
                {
                    let mut __b = ::vm_core::ChunkBuilder::new(0);
                    #(#stmts)*
                    let __chunk = #__flatten_expr;
                    let __byte: u8 = match ::vm_core::run(&__chunk, &[]) {
                        ::vm_core::Value::I64(__i) => __i as u8,
                        _ => 0u8,
                    };
                    __vmg_bytes.push(__byte);
                }
            }
        })
        .collect();

    let expanded = quote! {
        {
            let mut __vmg_bytes: ::std::vec::Vec<u8> = ::std::vec::Vec::with_capacity(#cipher_len);
            #(#byte_decoders)*
            // `__vmg_bytes` has pushed exactly `#cipher_len` elements --
            // one per byte decoder above, by construction -- so this
            // conversion cannot actually fail. It's still written as a
            // fallible `try_into` with a quiet all-zero fallback instead
            // of `.unwrap()`/`.expect()`, purely so a future change to
            // this macro that broke that invariant would degrade instead
            // of panicking. Unlike `obfuscate_str!`'s lossy-UTF8 choice,
            // this isn't guarding against `corrupt_under_observation`
            // (that path still produces exactly `#cipher_len` bytes, just
            // wrong ones) -- it's ordinary defensive coding, not a
            // detected-debugger "tell" concern.
            let __vmg_array: [u8; #cipher_len] = match __vmg_bytes.try_into() {
                ::std::result::Result::Ok(__arr) => __arr,
                ::std::result::Result::Err(_) => [0u8; #cipher_len],
            };
            __vmg_array
        }
    };
    expanded.into()
}

// ---------------------------------------------------------------------
// #[virtualize]
// ---------------------------------------------------------------------

#[proc_macro_attribute]
pub fn virtualize(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let func = parse_macro_input!(item as ItemFn);
    match expand_virtualize(func) {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

/// The compile-time type of a virtualized value. Tracked per-local (via
/// `Scope`) and threaded through `compile_expr`'s return value so binary
/// and unary operators can pick the right opcode family and reject
/// cross-kind nonsense at macro-expansion time, exactly like `rustc`
/// would for the equivalent native code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ValueKind {
    I64,
    Bool,
    F64,
}

struct Scope {
    // name -> (local slot index, value kind)
    locals: Vec<(String, u8, ValueKind)>,
    /// How many of `locals`' leading entries are the function's own
    /// parameters, set once in `expand_virtualize` right after they're
    /// declared (relying on the existing, `run()`-enforced invariant
    /// that parameters always occupy slots `0..param_count`
    /// contiguously, in declaration order). `0` until that point.
    ///
    /// This exists so `emit_opaque` and `emit_junk` can restrict
    /// themselves to `slot < param_count` — i.e. parameters only,
    /// never a `let`-bound local — when picking a local whose runtime
    /// value they read. A parameter is unconditionally live for the
    /// entire function; a `let` declared inside an `if`/`while`
    /// branch is not, if that branch didn't execute on this call, and
    /// `Scope` has no per-block nesting (`compile_if`/`compile_while`
    /// thread the same `&mut Scope` through every branch), so a local
    /// declared in one branch stays visible to `scope.locals` for
    /// everything compiled afterward regardless of whether that
    /// branch actually ran. Reading such a local here would reach
    /// `as_i64()`'s `other => panic!` branch on a still-`Value::Unit`
    /// slot — a real, if narrow, crash risk found while building
    /// Phase 5f's `emit_junk` extension, fixed here for `emit_opaque`
    /// too rather than left in already-shipped (Phase 3a/5e) code now
    /// that it's been noticed. See ROADMAP.md's Phase 5f entry for the
    /// full account, including why a *full* fix (tracking per-block
    /// nesting so a top-level, unconditionally-executed `let` could
    /// still qualify) was left as a named follow-up rather than done
    /// here too.
    param_count: u8,
}

impl Scope {
    /// Binds `name` to a value of `kind`: reuses the existing slot (and
    /// updates its recorded kind) if this name already has one in this
    /// scope — real Rust shadowing (`let x = 5; let x = x > 3;`) reuses
    /// the same physical slot in this VM but is still a logically new
    /// binding, so the kind must update too — otherwise allocates a
    /// fresh slot. Returns the slot index either way.
    fn declare(&mut self, name: &str, kind: ValueKind) -> u8 {
        if let Some(entry) = self.locals.iter_mut().find(|(n, _, _)| n == name) {
            entry.2 = kind;
            return entry.1;
        }
        let idx = self.locals.len() as u8;
        self.locals.push((name.to_string(), idx, kind));
        idx
    }

    /// Looks up an already-declared local's slot and kind together —
    /// used everywhere a name is *read* (an expression path) or
    /// re-assigned (`x = ...`), as opposed to `declare`, which is only
    /// for a genuine new binding (a `let` or a function parameter).
    fn lookup(&self, name: &str) -> Option<(u8, ValueKind)> {
        self.locals
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, slot, kind)| (*slot, *kind))
    }
}

fn expand_virtualize(func: ItemFn) -> syn::Result<TokenStream2> {
    let vis = &func.vis;
    let sig = &func.sig;
    let fn_name = &sig.ident;
    let inputs = &sig.inputs;

    let mut scope = Scope { locals: Vec::new(), param_count: 0 };
    let mut param_names: Vec<String> = Vec::new();
    let mut param_kinds: Vec<ValueKind> = Vec::new();
    for arg in inputs {
        let kind = classify_arg(arg)?;
        if let FnArg::Typed(pt) = arg {
            if let Pat::Ident(pi) = &*pt.pat {
                let name = pi.ident.to_string();
                scope.declare(&name, kind);
                param_names.push(name);
                param_kinds.push(kind);
            }
        }
    }
    // Parameters are always `scope.locals`' leading entries, declared
    // above in declaration order and nowhere else before this point —
    // so `scope.locals.len()` here is exactly the parameter count, and
    // recording it now is what lets `emit_opaque`/`emit_junk` later
    // tell "a parameter" apart from "a let-bound local" (see
    // `Scope::param_count`'s own doc comment for why that matters).
    scope.param_count = scope.locals.len() as u8;
    // Reserves one scratch local slot, right after the real parameters
    // and before any real `let` gets a chance to claim this same index
    // — `emit_junk`'s new local-touching junk shape (Phase 5f) always
    // writes here, and nothing reading `scope.param_count` as "real
    // locals end here" will ever treat this slot as a genuine one. The
    // name is irrelevant to every reader of `scope.param_count` (it's
    // excluded by *index*, not by name), but still can't collide with
    // a real user binding by construction: Rust identifiers the
    // `#[virtualize]`'d source can produce don't include this exact
    // leading-double-underscore spelling in practice, the same
    // accepted-by-convention assumption this file already relies on
    // for `__b`/`__chunk`/the `__vmg_chunk_*` host-function name.
    scope.declare("__vmg_junk_scratch", ValueKind::I64);
    let ret_kind: Option<ValueKind> = match &sig.output {
        ReturnType::Default => None,
        ReturnType::Type(_, ty) => Some(classify_type(ty, ty)?),
    };

    let mut builder_stmts: Vec<TokenStream2> = Vec::new();
    compile_fn_body(&func.block, &mut scope, &mut builder_stmts)?;
    // Implicit halt in case the virtualized body falls through without
    // an explicit `return` on every path (the caller gets Value::Unit
    // converted to the zero value — see call-site codegen below).
    builder_stmts.push(quote! { __b.op(::vm_core::OP_HALT); });

    let locals_count = scope.locals.len();
    let host_fn_name = syn::Ident::new(&format!("__vmg_chunk_{fn_name}"), fn_name.span());

    let load_args: Vec<TokenStream2> = param_names
        .iter()
        .zip(param_kinds.iter())
        .map(|(name, kind)| {
            let ident = syn::Ident::new(name, fn_name.span());
            match kind {
                // The real parameter type may be any of the integer-like
                // types `classify_type` accepts (i32, u64, usize, ...),
                // so this still needs a normalizing `as i64` cast. Bool
                // and F64 params are only ever recognized when the real
                // declared type is exactly `bool` / `f64` (see
                // `classify_type`), so no cast is needed for either —
                // unlike the previous version of this match, which cast
                // bool params through `as i64` too, losing nothing
                // correctness-wise (the VM already coerces freely) but
                // adding a needless, slightly misleading cast now that
                // real kind information is available to do this exactly.
                ValueKind::I64 => quote! { ::vm_core::Value::I64(#ident as i64) },
                ValueKind::Bool => quote! { ::vm_core::Value::Bool(#ident) },
                ValueKind::F64 => quote! { ::vm_core::Value::F64(#ident) },
            }
        })
        .collect();

    let ret_ty = match &sig.output {
        ReturnType::Default => quote! { () },
        ReturnType::Type(_, ty) => quote! { #ty },
    };
    let convert_result = match ret_kind {
        None => quote! { ; },
        Some(ValueKind::Bool) => quote! {
            match __result { ::vm_core::Value::Bool(b) => b, ::vm_core::Value::I64(i) => i != 0, _ => false }
        },
        Some(ValueKind::F64) => quote! {
            match __result { ::vm_core::Value::F64(f) => f, ::vm_core::Value::I64(i) => i as f64, _ => 0.0 }
        },
        Some(ValueKind::I64) => quote! {
            match __result { ::vm_core::Value::I64(i) => i as _, ::vm_core::Value::Bool(b) => b as i64 as _, _ => 0 as _ }
        },
    };

    // Phase 14d: one stack-vs-register coin flip (or `VMG_FORCE_ARCH`
    // override) per `#[virtualize]`'d function -- see `vmg_wrap_flatten`'s
    // doc comment above for the full reasoning. `#fn_name`'s own body
    // below never needed to change at all: `vm_core::run` already
    // dispatches on `Chunk::encoding` automatically, so the exact same
    // `::vm_core::run(__chunk, &__args)` call works whichever encoding
    // `#host_fn_name` actually produced.
    let __flatten_expr = vmg_wrap_flatten(quote! { __b.finish() });

    let expanded = quote! {
        fn #host_fn_name() -> ::vm_core::Chunk {
            let mut __b = ::vm_core::ChunkBuilder::new(#locals_count);
            #(#builder_stmts)*
            #__flatten_expr
        }

        #vis fn #fn_name(#inputs) -> #ret_ty {
            static __VMG_CHUNK: ::std::sync::OnceLock<::vm_core::Chunk> = ::std::sync::OnceLock::new();
            let __chunk = __VMG_CHUNK.get_or_init(#host_fn_name);
            let __args = [ #(#load_args),* ];
            let __result = ::vm_core::run(__chunk, &__args);
            #convert_result
        }
    };

    Ok(expanded)
}

/// Classifies a type annotation (a parameter's or a return type's) into
/// a `ValueKind`, or rejects it. All integer-like types fold into the
/// single `ValueKind::I64` (this VM has one integer representation
/// internally regardless of the Rust-level width/signedness at the
/// signature boundary — a pre-existing simplification, unchanged by
/// this function's rename from the old `check_type_is_i64_or_bool`).
fn classify_type(ty: &Type, span_src: &dyn ToTokens) -> syn::Result<ValueKind> {
    if let Type::Path(p) = ty {
        let name = p.path.segments.last().map(|s| s.ident.to_string());
        match name.as_deref() {
            Some("bool") => return Ok(ValueKind::Bool),
            Some("f64") => return Ok(ValueKind::F64),
            Some("i64") | Some("i32") | Some("u32") | Some("u64") | Some("usize")
            | Some("isize") => return Ok(ValueKind::I64),
            _ => {}
        }
    }
    Err(syn::Error::new_spanned(
        span_src,
        "#[virtualize] only supports i64-like integer, bool, and f64 types — see ROADMAP.md",
    ))
}

fn classify_arg(arg: &FnArg) -> syn::Result<ValueKind> {
    match arg {
        FnArg::Receiver(r) => Err(syn::Error::new_spanned(
            r,
            "#[virtualize] does not support methods with `self` yet",
        )),
        FnArg::Typed(pt) => classify_type(&pt.ty, &pt.ty),
    }
}

/// Mutation pass, wired in automatically: with some probability, emit a
/// junk instruction at this point in the stream. Called at every
/// statement boundary and around every control-flow decision point, so
/// junk ends up genuinely interleaved with real logic rather than
/// clustered in one easy-to-skip region. The probability and the choice
/// among the structurally different junk shapes are both decided here,
/// at macro-expansion time (i.e. at `cargo build` time) — so, combined
/// with the opcode-table randomization in `vm-core`, no two builds of
/// the same source produce byte-identical junk placement either.
///
/// Phase 5f added a third shape, `junk_local`, available only when a
/// qualifying local exists: unlike `junk`/`junk_arith`, it reads a
/// *real* local's current runtime value rather than an inline
/// immediate, so proving it's dead requires real dataflow analysis
/// (see `ChunkBuilder::junk_local`'s own doc comment and ROADMAP.md's
/// Phase 5f entry), not a one-line peephole rule like the other two
/// shapes fall to. Restricted to `slot < scope.param_count` — i.e. the
/// function's own parameters, never a `let`-bound local — for the same
/// reason `emit_opaque`'s filter below was tightened to match: a
/// parameter is unconditionally live for the whole function, while a
/// `let` declared inside an `if`/`while` branch is not when that
/// branch didn't execute, and `Scope` has no per-block nesting to tell
/// the difference.
fn emit_junk(out: &mut Vec<TokenStream2>, scope: &Scope) {
    let mut rng = rand::thread_rng();
    if !rng.gen_bool(0.45) {
        return;
    }
    let i64_param_slots: Vec<u8> = scope
        .locals
        .iter()
        .take(scope.param_count as usize)
        .filter(|(_, _, k)| *k == ValueKind::I64)
        .map(|(_, slot, _)| *slot)
        .collect();

    let shape = if i64_param_slots.is_empty() {
        rng.gen_range(0..2)
    } else {
        rng.gen_range(0..3)
    };
    match shape {
        0 => {
            let filler: i64 = rng.gen_range(-1_000_000..1_000_000);
            out.push(quote! { __b.junk(#filler); });
        }
        1 => {
            let a: i16 = rng.gen();
            let b: i16 = rng.gen();
            out.push(quote! { __b.junk_arith(#a, #b); });
        }
        _ => {
            let src = i64_param_slots[rng.gen_range(0..i64_param_slots.len())];
            let filler: i32 = rng.gen();
            let dst = scope.param_count; // the one reserved scratch slot
            out.push(quote! { __b.junk_local(#src, #filler, #dst); });
        }
    }
}

/// Phase-3 anti-CFG-reconstruction pass: with some probability, emit a
/// real `opaque_true_guard` branch — unlike plain junk, this produces a
/// genuine conditional jump with a *reachable-looking* decoy arm (ending
/// in its own `RET`, so it looks exactly like a legitimate early-exit
/// branch), guarded by a predicate that is mathematically always true
/// but depends on a runtime local value rather than a foldable constant.
/// See `ChunkBuilder::opaque_true_guard`'s doc comment for exactly why
/// that distinction matters against tools that reconstruct the control-
/// flow graph from jump instructions (Ghidra, IDA) rather than just
/// reading bytes linearly.
///
/// Phase 5e: which identity gets used is itself chosen at random here,
/// from `OpaquePredicate`'s whole library, every time this function
/// actually decides to emit a guard — not always the same one. Before
/// Phase 5e there was exactly one identity in the whole binary, so a
/// single pattern-matching rule, once written, recognized every opaque
/// guard at once; picking independently per insertion site removes
/// that shortcut, the same way `emit_junk`'s two structurally different
/// junk shapes already do for junk blocks.
///
/// Must use `I64`-kind locals specifically: every `OpaquePredicate`
/// variant is pure integer arithmetic, so a `Bool`-kind local works too
/// today only by the VM's own lenient `as_i64` coercion (not a real
/// reason to rely on it going forward), while an `F64`-kind local would
/// reach `as_i64`'s `other => panic!` branch at runtime — a real bug
/// this would otherwise have shipped the moment any virtualized
/// function's *first* local happened to be an `f64` parameter, caught
/// here precisely because `f64` locals are now possible at all.
///
/// Phase 5f: also restricted to `slot < scope.param_count` — i.e. the
/// function's own parameters, never a `let`-bound local — which is a
/// real (if narrow) correctness fix, not just new-code hygiene carried
/// over from `emit_junk`. `compile_if`/`compile_while` thread the same
/// `&mut Scope` through every branch with no per-block nesting, so a
/// `let` declared inside one branch stays visible in `scope.locals` to
/// everything compiled afterward, whether or not that branch actually
/// ran. Before this fix, a guard inserted after such an `if` could
/// have picked that local as `v`, and if the branch that declares it
/// didn't execute on this call, its slot would still hold the initial
/// `Value::Unit` — hitting `as_i64()`'s `other => panic!` branch at
/// runtime. Found while restricting `emit_junk` the same way for Phase
/// 5f, not by this ever actually firing: no current `#[virtualize]`'d
/// function declares a `let` inside a branch and then reaches an
/// opaque-guard insertion point after it, so this was a latent gap in
/// already-shipped (Phase 3a/5e) code, not an observed failure — fixed
/// here now that it's been noticed rather than left for whoever hits
/// it first. A fuller fix (tracking per-block nesting so a top-level,
/// unconditionally-executed `let` could still qualify, recovering some
/// of the diversity this costs — e.g. `tier_discount_percent`'s
/// `discount`, a top-level `let` not a branch-local one, no longer
/// qualifies despite being perfectly safe) is a named follow-up, not
/// done here: parameters alone already fully restore safety, and nothing
/// currently shipped relies on a `let`-bound local being eligible.
fn emit_opaque(out: &mut Vec<TokenStream2>, scope: &Scope) {
    let mut rng = rand::thread_rng();
    if !rng.gen_bool(0.25) {
        return;
    }
    let i64_slots: Vec<u8> = scope
        .locals
        .iter()
        .take(scope.param_count as usize)
        .filter(|(_, _, k)| *k == ValueKind::I64)
        .map(|(_, slot, _)| *slot)
        .collect();
    let Some(&slot_a) = i64_slots.first() else {
        return; // no integer-kind local available to build any guard on
    };

    // The three one-local identities are always available once *any*
    // I64 local exists; the two two-local identities additionally need
    // a second, distinct I64 slot. Building the candidate list
    // explicitly like this (rather than special-casing "2+ slots
    // available") keeps every identity equally likely to be picked
    // whenever it qualifies, rather than quietly favoring the
    // one-local ones just because they're always in the list.
    enum Pick {
        EvenProduct,
        SuccessorSquare,
        DiffOfSquares,
        BinomialSquare,
        DiffOfSquaresTwoLocal,
    }
    let mut choices = vec![Pick::EvenProduct, Pick::SuccessorSquare, Pick::DiffOfSquares];
    if i64_slots.len() >= 2 {
        choices.push(Pick::BinomialSquare);
        choices.push(Pick::DiffOfSquaresTwoLocal);
    }
    let predicate_tokens = match &choices[rng.gen_range(0..choices.len())] {
        Pick::EvenProduct => quote! { ::vm_core::OpaquePredicate::EvenProduct(#slot_a) },
        Pick::SuccessorSquare => quote! { ::vm_core::OpaquePredicate::SuccessorSquare(#slot_a) },
        Pick::DiffOfSquares => quote! { ::vm_core::OpaquePredicate::DiffOfSquares(#slot_a) },
        Pick::BinomialSquare => {
            let slot_b = i64_slots[1];
            quote! { ::vm_core::OpaquePredicate::BinomialSquare(#slot_a, #slot_b) }
        }
        Pick::DiffOfSquaresTwoLocal => {
            let slot_b = i64_slots[1];
            quote! { ::vm_core::OpaquePredicate::DiffOfSquaresTwoLocal(#slot_a, #slot_b) }
        }
    };

    let decoy_const: i64 = rng.gen_range(-500_000..500_000);
    let tok = syn::Ident::new(
        &format!("__opq_{}", out.len()),
        proc_macro2::Span::call_site(),
    );
    out.push(quote! { let #tok = __b.opaque_true_guard(#predicate_tokens); });
    out.push(quote! { __b.load_const(::vm_core::Value::I64(#decoy_const)); });
    out.push(quote! { __b.op(::vm_core::OP_RET); });
    out.push(quote! { __b.patch_jump_here(#tok); });
}

fn compile_block(block: &Block, scope: &mut Scope, out: &mut Vec<TokenStream2>) -> syn::Result<()> {
    for stmt in &block.stmts {
        emit_junk(out, scope);
        emit_opaque(out, scope);
        compile_stmt(stmt, scope, out)?;
    }
    emit_junk(out, scope);
    Ok(())
}

/// Like `compile_block`, but treats the block as being in *tail
/// position*: if its last statement is a trailing expression with no
/// semicolon (Rust's implicit return), that value becomes the function's
/// return value — exactly as if the user had written `return <expr>;`.
/// This is used both for the function's own outer body and, recursively,
/// for `if { .. } else { .. }` used as the final expression of a
/// function (the extremely common "tail if-else" idiom).
fn compile_fn_body(
    block: &Block,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
) -> syn::Result<()> {
    let n = block.stmts.len();
    for (i, stmt) in block.stmts.iter().enumerate() {
        emit_junk(out, scope);
        emit_opaque(out, scope);
        let is_last = i + 1 == n;
        if is_last {
            if let Stmt::Expr(expr, None) = stmt {
                match expr {
                    // Tail `if ... else ...`: each branch returns on its
                    // own, so no join point / no value needs to survive
                    // past the if — much simpler than general SSA-style
                    // expression compilation, and correct because RET
                    // unconditionally exits the dispatch loop.
                    Expr::If(e) if e.else_branch.is_some() => {
                        compile_tail_if(e, scope, out)?;
                        continue;
                    }
                    Expr::While(_) | Expr::Assign(_) | Expr::Return(_) | Expr::If(_) => {
                        // Falls through to the generic statement path
                        // below (no usable tail value).
                    }
                    _ => {
                        compile_expr(expr, scope, out)?;
                        out.push(quote! { __b.op(::vm_core::OP_RET); });
                        continue;
                    }
                }
            }
        }
        compile_stmt(stmt, scope, out)?;
    }
    Ok(())
}

fn compile_tail_if(
    e: &syn::ExprIf,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
) -> syn::Result<()> {
    let cond_kind = compile_expr(&e.cond, scope, out)?;
    require_bool_condition(cond_kind, &e.cond)?;
    let jf = syn::Ident::new(
        &format!("__tjf_{}", out.len()),
        proc_macro2::Span::call_site(),
    );
    out.push(quote! { let #jf = __b.jump(::vm_core::OP_JMP_IF_FALSE); });
    compile_fn_body(&e.then_branch, scope, out)?;
    out.push(quote! { __b.patch_jump_here(#jf); });
    let (_, else_branch) = e
        .else_branch
        .as_ref()
        .expect("compile_tail_if requires an else branch");
    match &**else_branch {
        Expr::Block(eb) => compile_fn_body(&eb.block, scope, out)?,
        Expr::If(ei) => compile_tail_if(ei, scope, out)?,
        other => return Err(syn::Error::new_spanned(other, "unsupported else form")),
    }
    Ok(())
}

fn compile_stmt(stmt: &Stmt, scope: &mut Scope, out: &mut Vec<TokenStream2>) -> syn::Result<()> {
    match stmt {
        Stmt::Local(local) => compile_local(local, scope, out),
        Stmt::Expr(expr, _semi) => compile_expr_stmt(expr, scope, out),
        other => Err(syn::Error::new_spanned(
            other,
            "#[virtualize]: unsupported statement form",
        )),
    }
}

fn compile_local(local: &Local, scope: &mut Scope, out: &mut Vec<TokenStream2>) -> syn::Result<()> {
    let name = match &local.pat {
        Pat::Ident(pi) => pi.ident.to_string(),
        Pat::Type(pt) => match &*pt.pat {
            Pat::Ident(pi) => pi.ident.to_string(),
            _ => return Err(syn::Error::new_spanned(local, "unsupported `let` pattern")),
        },
        _ => return Err(syn::Error::new_spanned(local, "unsupported `let` pattern")),
    };
    if let Some(init) = &local.init {
        // Compile the initializer *before* declaring the new binding:
        // if this `let` shadows an existing same-named local (e.g.
        // `let x = x > 3;`), the right-hand `x` must still resolve to
        // the *old* slot/kind while it's being compiled — declaring the
        // new one first would make the right-hand side see its own
        // not-yet-really-assigned new kind instead.
        let kind = compile_expr(&init.expr, scope, out)?;
        let slot = scope.declare(&name, kind);
        out.push(quote! { __b.store_local(#slot); });
    } else {
        // No initializer: default to I64 until (and unless) a later
        // assignment gives it a real kind. A known, narrow rough edge:
        // `let x; x = 2.5;` reports a confusing kind-mismatch error on
        // that first assignment rather than inferring F64, because
        // there is no real "unknown until first write" tracking here —
        // this project's own style already always writes an initializer
        // (`let x: f64 = 0.0;`) everywhere, so this hasn't been worth
        // the extra complexity of per-local optional-kind tracking.
        scope.declare(&name, ValueKind::I64);
    }
    Ok(())
}

/// A statement-position expression: `if`/`while` (control flow, no value
/// used) or a bare assignment/return, each compiled for side effect only.
fn compile_expr_stmt(
    expr: &Expr,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
) -> syn::Result<()> {
    match expr {
        Expr::If(e) => compile_if(e, scope, out, false),
        Expr::While(e) => compile_while(e, scope, out),
        Expr::Assign(a) => {
            let name = match &*a.left {
                Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
                _ => None,
            }
            .ok_or_else(|| {
                syn::Error::new_spanned(&a.left, "only `ident = expr` assignment is supported")
            })?;
            let (slot, existing_kind) = scope.lookup(&name).ok_or_else(|| {
                syn::Error::new_spanned(&a.left, format!("assignment to undeclared local `{name}`"))
            })?;
            let new_kind = compile_expr(&a.right, scope, out)?;
            if new_kind != existing_kind {
                return Err(syn::Error::new_spanned(
                    &a.right,
                    format!(
                        "cannot assign a {new_kind:?}-kind value to `{name}`, which is {existing_kind:?} — matching real Rust, a local's type cannot change"
                    ),
                ));
            }
            out.push(quote! { __b.store_local(#slot); });
            Ok(())
        }
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                // The returned kind isn't checked against the function's
                // own declared return type here — a known, bounded gap
                // (see this file's module doc comment for why threading
                // the function's return kind through every statement-
                // compiling function was scoped out of this change). An
                // early `return` of the wrong kind doesn't crash: the
                // call site's `convert_result` match already handles
                // whatever `Value` variant shows up, the same lenient
                // boundary that existed before this change.
                compile_expr(e, scope, out)?;
            } else {
                out.push(quote! { __b.load_const(::vm_core::Value::Unit); });
            }
            out.push(quote! { __b.op(::vm_core::OP_RET); });
            Ok(())
        }
        other => Err(syn::Error::new_spanned(
            other,
            "#[virtualize]: unsupported expression statement",
        )),
    }
}

fn require_bool_condition(kind: ValueKind, span: &dyn ToTokens) -> syn::Result<()> {
    if kind != ValueKind::Bool {
        return Err(syn::Error::new_spanned(
            span,
            format!(
                "expected a bool condition, found {kind:?} — matching real Rust's `if`/`while`"
            ),
        ));
    }
    Ok(())
}

fn compile_if(
    e: &syn::ExprIf,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
    _as_value: bool,
) -> syn::Result<()> {
    let cond_kind = compile_expr(&e.cond, scope, out)?;
    require_bool_condition(cond_kind, &e.cond)?;
    emit_junk(out, scope);
    let jf = syn::Ident::new(
        &format!("__jf_{}", out.len()),
        proc_macro2::Span::call_site(),
    );
    out.push(quote! { let #jf = __b.jump(::vm_core::OP_JMP_IF_FALSE); });
    compile_block(&e.then_branch, scope, out)?;
    if let Some((_, else_branch)) = &e.else_branch {
        let je = syn::Ident::new(
            &format!("__je_{}", out.len()),
            proc_macro2::Span::call_site(),
        );
        out.push(quote! { let #je = __b.jump(::vm_core::OP_JMP); });
        out.push(quote! { __b.patch_jump_here(#jf); });
        match &**else_branch {
            Expr::Block(eb) => compile_block(&eb.block, scope, out)?,
            Expr::If(ei) => compile_if(ei, scope, out, _as_value)?,
            other => return Err(syn::Error::new_spanned(other, "unsupported else form")),
        }
        out.push(quote! { __b.patch_jump_here(#je); });
    } else {
        out.push(quote! { __b.patch_jump_here(#jf); });
    }
    Ok(())
}

fn compile_while(
    e: &syn::ExprWhile,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
) -> syn::Result<()> {
    let start = syn::Ident::new(
        &format!("__loop_{}", out.len()),
        proc_macro2::Span::call_site(),
    );
    out.push(quote! { let #start = __b.label(); });
    emit_junk(out, scope);
    let cond_kind = compile_expr(&e.cond, scope, out)?;
    require_bool_condition(cond_kind, &e.cond)?;
    let exit = syn::Ident::new(
        &format!("__exit_{}", out.len()),
        proc_macro2::Span::call_site(),
    );
    out.push(quote! { let #exit = __b.jump(::vm_core::OP_JMP_IF_FALSE); });
    compile_block(&e.body, scope, out)?;
    out.push(quote! { __b.jump_to(::vm_core::OP_JMP, #start); });
    out.push(quote! { __b.patch_jump_here(#exit); });
    Ok(())
}

fn require_same_kind(
    op_desc: &str,
    left: ValueKind,
    right: ValueKind,
    span: &dyn ToTokens,
) -> syn::Result<()> {
    if left != right {
        return Err(syn::Error::new_spanned(
            span,
            format!(
                "cannot use {op_desc} between {left:?} and {right:?} — #[virtualize] requires both sides of a binary operator to have the same type, matching real Rust (no implicit int/float coercion)"
            ),
        ));
    }
    Ok(())
}

/// Compiles `&&`/`||` with real short-circuit evaluation: the right
/// operand's bytecode only ever runs when the left operand hasn't
/// already decided the result — exactly matching real Rust, including
/// *which side effects happen* (this restricted subset's only
/// expression-level side effect today is a panic — integer division or
/// remainder by zero — which is precisely why this matters: see this
/// file's module doc comment's item 2 for the real guard pattern this
/// fixes, `y != 0 && x / y > 1`, and `example/src/main.rs`'s
/// `safe_ratio_check`/`is_zero_or_big` for the regression tests).
///
/// Bytecode shape, built once per call site (`L` is the one patch
/// target both the short-circuited and the fall-through path converge
/// on):
/// ```text
/// compile(left)      ; -> [left]
/// DUP                 ; -> [left, left]
/// JMP_IF_<cond>  L    ; pops one copy of `left`
/// POP                 ; (fall-through only) drop the leftover copy
/// compile(right)      ; -> [right]      (right's bytecode lives here)
/// L:
/// ```
/// For `&&`, `<cond>` is `JMP_IF_FALSE`: a false `left` already decides
/// the whole expression is `false`, and that falsity is sitting right
/// there as `left`'s own surviving duplicate — nothing left to compute,
/// so the jump fires and lands past `right`'s bytecode entirely, never
/// executing it. For `||` it's the mirror image (`JMP_IF_TRUE`, decides
/// "true" the same way, same surviving duplicate). Either path leaves
/// exactly one value on the stack by the time it reaches `L` — the
/// taken-jump path via the surviving duplicate, the fall-through path
/// via "pop the duplicate, then push whatever `right` computes" — which
/// is what lets both converge on one shared patch target instead of
/// needing the general join-point/SSA machinery `compile_expr`'s
/// `Expr::Block`/`Expr::If` arms still honestly don't have (this is a
/// narrow, exact fix for these two operators specifically, not that
/// larger feature).
///
/// Reuses `ChunkBuilder::jump`/`patch_jump_here` as-is — the same
/// conditional-jump primitive `compile_if`/`compile_while` already use
/// — rather than inventing a second way to do the same thing.
fn compile_short_circuit(
    b: &syn::ExprBinary,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
) -> syn::Result<ValueKind> {
    let left_kind = compile_expr(&b.left, scope, out)?;
    require_bool_condition(left_kind, &b.left)?;
    emit_junk(out, scope);
    out.push(quote! { __b.op(::vm_core::OP_DUP); });
    let jump_op = match b.op {
        BinOp::And(_) => quote! { ::vm_core::OP_JMP_IF_FALSE },
        BinOp::Or(_) => quote! { ::vm_core::OP_JMP_IF_TRUE },
        _ => unreachable!("compile_short_circuit is only ever called for BinOp::And/Or"),
    };
    let tok = syn::Ident::new(&format!("__sc_{}", out.len()), proc_macro2::Span::call_site());
    out.push(quote! { let #tok = __b.jump(#jump_op); });
    out.push(quote! { __b.op(::vm_core::OP_POP); });
    emit_junk(out, scope);
    let right_kind = compile_expr(&b.right, scope, out)?;
    require_bool_condition(right_kind, &b.right)?;
    out.push(quote! { __b.patch_jump_here(#tok); });
    Ok(ValueKind::Bool)
}

/// Compiles an expression that *produces a value* left on the VM stack,
/// returning that value's compile-time `ValueKind`.
fn compile_expr(
    expr: &Expr,
    scope: &mut Scope,
    out: &mut Vec<TokenStream2>,
) -> syn::Result<ValueKind> {
    match expr {
        Expr::Lit(l) => match &l.lit {
            Lit::Int(i) => {
                let v: i64 = i.base10_parse()?;
                out.push(quote! { __b.load_const(::vm_core::Value::I64(#v)); });
                Ok(ValueKind::I64)
            }
            Lit::Bool(b) => {
                let v = b.value;
                out.push(quote! { __b.load_const(::vm_core::Value::Bool(#v)); });
                Ok(ValueKind::Bool)
            }
            Lit::Float(f) => {
                let v: f64 = f.base10_parse()?;
                out.push(quote! { __b.load_const(::vm_core::Value::F64(#v)); });
                Ok(ValueKind::F64)
            }
            other => Err(syn::Error::new_spanned(
                other,
                "unsupported literal — see ROADMAP.md",
            )),
        },
        Expr::Path(p) => {
            let name = p
                .path
                .get_ident()
                .ok_or_else(|| syn::Error::new_spanned(p, "unsupported path expression"))?
                .to_string();
            let (slot, kind) = scope.lookup(&name).ok_or_else(|| {
                syn::Error::new_spanned(p, format!("use of undeclared local `{name}`"))
            })?;
            out.push(quote! { __b.load_local(#slot); });
            Ok(kind)
        }
        Expr::Paren(p) => compile_expr(&p.expr, scope, out),
        Expr::Unary(u) => {
            let kind = compile_expr(&u.expr, scope, out)?;
            match u.op {
                UnOp::Neg(_) => match kind {
                    ValueKind::F64 => {
                        out.push(quote! { __b.op(::vm_core::OP_FNEG); });
                        Ok(ValueKind::F64)
                    }
                    ValueKind::I64 => {
                        out.push(quote! { __b.op(::vm_core::OP_NEG); });
                        Ok(ValueKind::I64)
                    }
                    ValueKind::Bool => Err(syn::Error::new_spanned(
                        u,
                        "cannot apply unary `-` to bool, matching real Rust",
                    )),
                },
                // Rust overloads `!`: logical NOT on bool, bitwise NOT on
                // integers (`!5i64 == -6`, not a boolean flip) — see this
                // file's module doc comment for the bug this distinction
                // caught (OP_NOT was previously used for both).
                UnOp::Not(_) => match kind {
                    ValueKind::Bool => {
                        out.push(quote! { __b.op(::vm_core::OP_NOT); });
                        Ok(ValueKind::Bool)
                    }
                    ValueKind::I64 => {
                        out.push(quote! { __b.op(::vm_core::OP_BITNOT); });
                        Ok(ValueKind::I64)
                    }
                    ValueKind::F64 => Err(syn::Error::new_spanned(
                        u,
                        "cannot apply unary `!` to f64, matching real Rust",
                    )),
                },
                _ => Err(syn::Error::new_spanned(u, "unsupported unary operator")),
            }
        }
        Expr::Binary(b) => {
            // `&&`/`||` must not reach the eager "compile both sides
            // unconditionally" path at all — seeing either of them
            // here before anything else is compiled is exactly what
            // makes the short-circuit fix in `compile_short_circuit`
            // real rather than cosmetic (see that function's own doc
            // comment, and this file's module doc comment's item 2,
            // for the full story and the bug this closes). `&`/`|`/`^`
            // (BitAnd/BitOr/BitXor) are NOT short-circuiting in real
            // Rust either, so they fall through to the unconditional
            // path below, unchanged.
            if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) {
                return compile_short_circuit(b, scope, out);
            }

            let left_kind = compile_expr(&b.left, scope, out)?;
            emit_junk(out, scope);
            let right_kind = compile_expr(&b.right, scope, out)?;

            // Comparisons: same-kind required on both sides (I64, Bool,
            // or F64 — real Rust allows comparing two bools, e.g.
            // `false < true`, and that extends naturally to F64), result
            // is always Bool.
            if matches!(
                b.op,
                BinOp::Eq(_)
                    | BinOp::Ne(_)
                    | BinOp::Lt(_)
                    | BinOp::Le(_)
                    | BinOp::Gt(_)
                    | BinOp::Ge(_)
            ) {
                require_same_kind("a comparison", left_kind, right_kind, b)?;
                let op = match (b.op, left_kind) {
                    (BinOp::Eq(_), ValueKind::F64) => quote! { OP_FCMP_EQ },
                    (BinOp::Ne(_), ValueKind::F64) => quote! { OP_FCMP_NE },
                    (BinOp::Lt(_), ValueKind::F64) => quote! { OP_FCMP_LT },
                    (BinOp::Le(_), ValueKind::F64) => quote! { OP_FCMP_LE },
                    (BinOp::Gt(_), ValueKind::F64) => quote! { OP_FCMP_GT },
                    (BinOp::Ge(_), ValueKind::F64) => quote! { OP_FCMP_GE },
                    (BinOp::Eq(_), _) => quote! { OP_CMP_EQ },
                    (BinOp::Ne(_), _) => quote! { OP_CMP_NE },
                    (BinOp::Lt(_), _) => quote! { OP_CMP_LT },
                    (BinOp::Le(_), _) => quote! { OP_CMP_LE },
                    (BinOp::Gt(_), _) => quote! { OP_CMP_GT },
                    (BinOp::Ge(_), _) => quote! { OP_CMP_GE },
                    _ => unreachable!("the matches! guard above restricts b.op to the six comparison ops handled here"),
                };
                out.push(quote! { __b.op(::vm_core::#op); });
                return Ok(ValueKind::Bool);
            }

            // Arithmetic: I64 or F64 only — Rust has no +,-,*,/,% for bool.
            if matches!(
                b.op,
                BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_) | BinOp::Rem(_)
            ) {
                require_same_kind("arithmetic", left_kind, right_kind, b)?;
                if left_kind == ValueKind::Bool {
                    return Err(syn::Error::new_spanned(
                        b,
                        "arithmetic operators are not supported on bool, matching real Rust",
                    ));
                }
                let op = match (b.op, left_kind) {
                    (BinOp::Add(_), ValueKind::F64) => quote! { OP_FADD },
                    (BinOp::Sub(_), ValueKind::F64) => quote! { OP_FSUB },
                    (BinOp::Mul(_), ValueKind::F64) => quote! { OP_FMUL },
                    (BinOp::Div(_), ValueKind::F64) => quote! { OP_FDIV },
                    (BinOp::Rem(_), ValueKind::F64) => quote! { OP_FREM },
                    (BinOp::Add(_), _) => quote! { OP_ADD },
                    (BinOp::Sub(_), _) => quote! { OP_SUB },
                    (BinOp::Mul(_), _) => quote! { OP_MUL },
                    (BinOp::Div(_), _) => quote! { OP_DIV },
                    (BinOp::Rem(_), _) => quote! { OP_REM },
                    _ => unreachable!("the matches! guard above restricts b.op to the five arithmetic ops handled here"),
                };
                out.push(quote! { __b.op(::vm_core::#op); });
                return Ok(left_kind);
            }

            // Bitwise AND/OR/XOR — `&`/`|`/`^` only. `&&`/`||` used to
            // share this path (and this comment used to say so); they
            // don't anymore — see `compile_short_circuit` and this
            // file's module doc comment's item 2 for why that changed
            // and what it fixed. Rust implements these three for bool
            // too (`true & false` type-checks), so I64 or Bool,
            // same-kind only, both mapped onto the one existing opcode
            // family either way (the VM's `as_i64`/`as_bool` coercion
            // already treats bool as 0/1 for these ops — no need for a
            // separate bool-specific opcode, unlike +,-,*,/ which must
            // stay int/float-separate so a disassembler can't blur the
            // two).
            if matches!(b.op, BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::BitXor(_)) {
                require_same_kind("a bitwise operator", left_kind, right_kind, b)?;
                if left_kind == ValueKind::F64 {
                    return Err(syn::Error::new_spanned(
                        b,
                        "bitwise operators are not supported on f64, matching real Rust",
                    ));
                }
                let op = match b.op {
                    BinOp::BitAnd(_) => quote! { OP_AND },
                    BinOp::BitOr(_) => quote! { OP_OR },
                    BinOp::BitXor(_) => quote! { OP_XOR },
                    _ => unreachable!(
                        "the matches! guard above restricts b.op to the ops handled here"
                    ),
                };
                out.push(quote! { __b.op(::vm_core::#op); });
                return Ok(left_kind);
            }

            // Shifts: I64 only — Rust doesn't implement Shl/Shr for bool
            // or f64.
            if matches!(b.op, BinOp::Shl(_) | BinOp::Shr(_)) {
                require_same_kind("a shift", left_kind, right_kind, b)?;
                if left_kind != ValueKind::I64 {
                    return Err(syn::Error::new_spanned(
                        b,
                        "shift operators require integer operands, matching real Rust",
                    ));
                }
                let op = match b.op {
                    BinOp::Shl(_) => quote! { OP_SHL },
                    BinOp::Shr(_) => quote! { OP_SHR },
                    _ => unreachable!(
                        "the matches! guard above restricts b.op to the ops handled here"
                    ),
                };
                out.push(quote! { __b.op(::vm_core::#op); });
                return Ok(ValueKind::I64);
            }

            Err(syn::Error::new_spanned(b, "unsupported binary operator"))
        }
        Expr::Block(eb) => {
            compile_block(&eb.block, scope, out)?;
            // Honest caveat, pre-existing and not touched by this change:
            // `compile_block` only compiles statements for side effect —
            // a bare `{ .. }` used as a *value* (e.g. `let x = { 5 };`)
            // does not actually leave that tail expression's value on
            // the stack. I64 here is a placeholder kind, not a verified
            // one, for exactly that reason; nothing in the current
            // example/tests relies on a block-as-value in non-tail
            // position.
            Ok(ValueKind::I64)
        }
        Expr::If(e) => {
            compile_if(e, scope, out, true)?;
            // Same honest caveat as the Expr::Block arm just above:
            // `compile_if` doesn't leave a joined value on the stack for
            // an if-expression used in non-tail position either (only
            // `compile_tail_if` — the function's own trailing if/else —
            // actually produces a used value, via two separate RETs
            // rather than a real join). Pre-existing, not newly
            // introduced or fixed here.
            Ok(ValueKind::I64)
        }
        other => Err(syn::Error::new_spanned(
            other,
            "#[virtualize]: unsupported expression — see ROADMAP.md for what's supported",
        )),
    }
}
