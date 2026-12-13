//! vm-core: the runtime engine.
//!
//! This crate does **not** know anything about Rust syntax or macros — it
//! only knows how to execute a `Chunk` (a flat byte-encoded instruction
//! stream + a constant pool) against a stack machine. Higher layers
//! (the `vm-macro` proc-macro crate, or hand-written code using
//! `ChunkBuilder` directly) are responsible for turning real logic into a
//! `Chunk`.
//!
//! Keeping the interpreter this dumb is intentional: the entire point of
//! virtualizing a function is that a disassembler only ever sees this one
//! generic dispatch loop, over and over, for every virtualized function in
//! the binary — never the actual business logic, which lives purely as
//! *data* in the constant pool and instruction bytes.

// Phase 15d: `vm-macro`'s `obfuscate_str!`/`obfuscate_bytes!` always emit
// fully-qualified `::vm_core::...` paths (`ChunkBuilder`, `run`, `Value`,
// `OP_XOR`/`OP_RET`), written that way so the same macro works correctly
// from *any* crate that depends on vm-core -- which this crate itself now
// also wants to, to hide Windows API name strings behind the same
// mechanism (see `winapi_resolve`). Without this line, `::vm_core::` fails
// to resolve from inside vm-core's own source (confirmed directly, not
// assumed: `cannot find vm_core in the crate root`, E0433) because a
// crate is not automatically present in its own extern prelude under its
// own name. `extern crate self as vm_core;` is the standard, stable fix
// for exactly this "macro-generated path must work both inside and
// outside its defining crate" situation -- not a workaround specific to
// this project.
extern crate self as vm_core;

mod opcodes {
    include!(concat!(env!("OUT_DIR"), "/opcodes.rs"));
}
pub use opcodes::*;

mod flatten;
pub use flatten::flatten;

// Phase P23: the route-B VM substrate — an x86-64-oriented register machine
// that lifted native code compiles down to. Separate from the route-A
// typed-stack VM above so neither disturbs the other.
pub mod x64vm;

mod register;
// Phase 14d: the one function from `register` that genuinely needs to
// be public -- `vm-macro`'s generated code (in whatever downstream
// crate actually uses `#[virtualize]`/`obfuscate_str!`/
// `obfuscate_bytes!`) calls this directly to turn a freshly-`flatten()`'d
// stack-encoded `Chunk` into a register-encoded one, when that call
// site's own random pick (or `VMG_FORCE_ARCH`) says to. The `register`
// module itself stays private -- its lowering pass's internal helpers
// (`block_depths`, `is_binaryish`, ...) are not part of this crate's
// public API, only this one entry point is.
pub use register::lower;

pub mod anti_debug;
pub mod anti_dump;
pub mod anti_tamper;
mod binary_integrity;
mod native_junk;
// Phase 15d: every item in this module is Windows-only (it resolves real
// Win32 API functions by name at runtime) -- gated at the module level,
// the same way the file's own top-of-file doc comment explains, rather
// than cfg-gating each `use windows_sys::...` individually the way
// `anti_debug.rs`/`anti_dump.rs` do for their per-platform *functions*
// (those files have non-Windows arms too; this one doesn't).
#[cfg(target_os = "windows")]
mod winapi_resolve;

use std::collections::HashMap;
use std::fmt;

/// A runtime value. Extended in Phase 2 with `F64` (see ROADMAP.md for
/// the leftover-item writeup); bytes/references remain future work.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    I64(i64),
    Bool(bool),
    Str(String),
    F64(f64),
    Unit,
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::I64(v) => write!(f, "{v}"),
            Value::Bool(v) => write!(f, "{v}"),
            Value::Str(v) => write!(f, "{v}"),
            Value::F64(v) => write!(f, "{v}"),
            Value::Unit => write!(f, "()"),
        }
    }
}

impl Value {
    fn as_i64(&self) -> i64 {
        match self {
            Value::I64(v) => *v,
            Value::Bool(b) => *b as i64,
            other => panic!("vm: expected integer, found {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::I64(v) => *v != 0,
            other => panic!("vm: expected bool, found {other:?}"),
        }
    }

    /// Deliberately does **not** coerce from `I64`, unlike `as_i64`'s
    /// own coercion from `Bool` above: the macro layer keeps int and
    /// float strictly separate at compile time (see vm-macro's
    /// `ValueKind` and its binary-op type check), so a well-formed,
    /// macro-generated chunk never calls this on an `I64`. Silently
    /// coercing here would paper over a macro-side bug that should
    /// instead be a loud `other => panic!` — the same "fail loud on an
    /// internal invariant violation, fail quiet only on an externally-
    /// observable signal like a debugger" distinction `run()`'s own
    /// doc comment draws for anti-debug corruption.
    fn as_f64(&self) -> f64 {
        match self {
            Value::F64(v) => *v,
            other => panic!("vm: expected float, found {other:?}"),
        }
    }
}

/// A host function callable from virtualized bytecode via `CALL_HOST`.
/// This is the escape hatch that lets virtualized logic call back into
/// ordinary, non-virtualized Rust (println!, your own API, etc.).
pub type HostFn = fn(&[Value]) -> Value;

/// Which instruction-encoding family `Chunk::code` is actually written
/// in -- Phase 14's register-based alternative to the stack machine
/// every opcode handler above this enum assumes. Deliberately a
/// per-`Chunk`, runtime-checked tag rather than an implicit per-build
/// assumption: `ChunkBuilder::finish()` always produces `Stack`
/// (completely unchanged from every build before Phase 14, so every
/// existing test and every `#[virtualize]`'d function keeps working
/// with zero changes), and only `register::lower()` -- called
/// explicitly, never automatically from `finish()` or `flatten()` --
/// ever produces `Register`. `run()` reads this tag and dispatches to
/// the matching interpreter body; see its own doc comment for why that
/// explicit, checked dispatch is safer than inferring the encoding
/// from a compile-time cfg (a cfg can't stop a hand-built, un-lowered
/// stack chunk from reaching `run()` in a register-mode build, which
/// would otherwise silently misinterpret its bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encoding {
    #[default]
    Stack,
    Register,
}

/// One compiled unit of virtualized logic: a flat instruction stream, a
/// constant pool, and the host-function table it's allowed to call into.
#[derive(Clone, Default)]
pub struct Chunk {
    pub code: Vec<u8>,
    pub consts: Vec<Value>,
    pub hosts: Vec<HostFn>,
    /// Number of local variable slots this chunk needs.
    pub locals: usize,
    /// Which encoding `code` is actually written in. See `Encoding`'s
    /// own doc comment.
    pub encoding: Encoding,
    /// A checksum over `code` + `consts`, sealed fresh by whichever
    /// function actually assembles the final `Chunk` (`finish()`
    /// below, or `flatten()` in `flatten.rs` — see `anti_tamper`'s
    /// module doc comment for why it's *both*) and re-verified at
    /// every `run()` call. Deliberately not `pub`: the only thing
    /// reading or writing this field from outside this crate's own
    /// construction sites and `anti_tamper` could do is help forge a
    /// match, which is the one thing this field exists to make harder.
    pub(crate) checksum: u64,
}

impl fmt::Debug for Chunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chunk")
            .field("code_len", &self.code.len())
            .field("consts", &self.consts)
            .field("locals", &self.locals)
            .field("encoding", &self.encoding)
            .field("checksum", &format_args!("{:#x}", self.checksum))
            .finish()
    }
}

/// One of a small library of independent "mathematically always true,
/// but depends on a real runtime value rather than a foldable
/// constant" predicates for `ChunkBuilder::opaque_true_guard` — see
/// that method's own doc comment for why having a *library* of these,
/// not just one, is the whole point (Phase 5e in ROADMAP.md): a single
/// identity means a single pattern-matching rule, once written,
/// recognizes every opaque guard in the binary at once.
///
/// Every two-local variant below is a pure algebraic (ring) identity —
/// true by direct expansion, with no divisibility or modular-
/// arithmetic claim involved — specifically so it needs no case-by-
/// case argument for why it survives this VM's `wrapping_*` i64
/// arithmetic: a ring identity holds in *every* commutative ring, and
/// `i64` under wrapping arithmetic (i.e. `Z/2^64Z`) is one. `EvenProduct`
/// is the one exception — it *is* a modular-arithmetic claim (`... % 2
/// == 0`), safe here only because 2 itself divides 2^64 evenly. A
/// modulus with an odd factor (3, 5, 6, ...) would **not** be safe the
/// same way: the wraparound can silently break divisibility by
/// anything that doesn't divide a power of 2 (e.g. the tempting
/// "`v*v*v - v` is always divisible by 6" identity was considered and
/// rejected for exactly this reason, confirmed by brute-force property
/// testing across ~200k random `i64` values before any of this
/// shipped, not just assumed from the algebra). That's exactly why
/// every variant added after `EvenProduct` deliberately avoids modular
/// claims altogether rather than reaching for a second one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaquePredicate {
    /// `(v*v + v) % 2 == 0` — `v*(v+1)` is always even (one of any two
    /// consecutive integers is). The original Phase-3a identity.
    EvenProduct(u8),
    /// `(v+1)*(v+1) - (v*v + 2*v + 1) == 0` — direct expansion of
    /// `(v+1)^2`. One local.
    SuccessorSquare(u8),
    /// `(v-1)*(v+1) - (v*v - 1) == 0` — difference of squares. One
    /// local; a structurally different instruction sequence from
    /// `SuccessorSquare` despite the shared "expand and cancel" shape.
    DiffOfSquares(u8),
    /// `(a+b)*(a+b) - (a*a + 2*(a*b) + b*b) == 0` — the binomial square
    /// identity, across *two* independent locals rather than one, so
    /// an analyst can no longer assume every opaque guard in the
    /// binary reads exactly one local slot.
    BinomialSquare(u8, u8),
    /// `(a-b)*(a+b) - (a*a - b*b) == 0` — difference of squares again,
    /// but across two locals; structurally different bytecode from
    /// `BinomialSquare` despite the shared "squares" family.
    DiffOfSquaresTwoLocal(u8, u8),
}

/// Builds a `Chunk` instruction-by-instruction. This is the stable API
/// that both hand-written protected code *and* the future `#[virtualize]`
/// proc-macro emit calls into — the macro is just a code generator that
/// produces calls to this builder instead of native Rust.
pub struct ChunkBuilder {
    code: Vec<u8>,
    consts: Vec<Value>,
    hosts: Vec<HostFn>,
    locals: usize,
}

impl ChunkBuilder {
    pub fn new(locals: usize) -> Self {
        Self {
            code: Vec::new(),
            consts: Vec::new(),
            hosts: Vec::new(),
            locals,
        }
    }

    fn push_u8(&mut self, b: u8) -> usize {
        self.code.push(b);
        self.code.len() - 1
    }
    fn push_u16(&mut self, v: u16) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }
    fn push_i32(&mut self, v: i32) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn const_idx(&mut self, v: Value) -> u16 {
        self.consts.push(v);
        (self.consts.len() - 1) as u16
    }

    pub fn host_idx(&mut self, f: HostFn) -> u16 {
        self.hosts.push(f);
        (self.hosts.len() - 1) as u16
    }

    pub fn op(&mut self, opcode: u8) -> &mut Self {
        self.push_u8(opcode);
        self
    }

    pub fn load_const(&mut self, v: Value) -> &mut Self {
        self.push_u8(OP_LOAD_CONST);
        let idx = self.const_idx(v);
        self.push_u16(idx);
        self
    }

    pub fn load_local(&mut self, slot: u8) -> &mut Self {
        self.push_u8(OP_LOAD_LOCAL);
        self.push_u8(slot);
        self
    }

    pub fn store_local(&mut self, slot: u8) -> &mut Self {
        self.push_u8(OP_STORE_LOCAL);
        self.push_u8(slot);
        self
    }

    pub fn call_host(&mut self, host: HostFn, argc: u8) -> &mut Self {
        self.push_u8(OP_CALL_HOST);
        let idx = self.host_idx(host);
        self.push_u16(idx);
        self.push_u8(argc);
        self
    }

    /// Emits a forward jump with a placeholder offset and returns a patch
    /// token; call `patch_jump` once you know the real target.
    pub fn jump(&mut self, opcode: u8) -> usize {
        self.push_u8(opcode);
        let at = self.code.len();
        self.push_i32(0); // placeholder
        at
    }

    pub fn patch_jump_here(&mut self, at: usize) {
        let target = self.code.len() as i32;
        let from = (at + 4) as i32;
        let rel = target - from;
        self.code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }

    pub fn label(&self) -> usize {
        self.code.len()
    }

    pub fn jump_to(&mut self, opcode: u8, target: usize) {
        self.push_u8(opcode);
        let from = (self.code.len() + 4) as i32;
        let rel = target as i32 - from;
        self.push_i32(rel);
    }

    /// Injects a harmless "junk" instruction block: push a constant,
    /// immediately pop it. Net effect on VM state: none. Cost to an
    /// analyst reading the disassembly: real, non-zero time spent
    /// proving that this block is in fact dead weight.
    pub fn junk(&mut self, filler: i64) -> &mut Self {
        self.push_u8(OP_JUNK_PUSH_POP);
        let idx = self.const_idx(Value::I64(filler));
        self.push_u16(idx);
        self
    }

    /// A second, differently-shaped junk instruction: entirely
    /// self-contained (operands inline in the bytecode, not the constant
    /// pool; no stack interaction at all). Having two structurally
    /// different junk shapes — not just two instances of the same one —
    /// means an analyst can't write one simple peephole rule ("drop any
    /// push-immediately-followed-by-pop") and consider junk handled.
    pub fn junk_arith(&mut self, a: i16, b: i16) -> &mut Self {
        self.push_u8(OP_JUNK_ARITH);
        self.code.extend_from_slice(&a.to_le_bytes());
        self.code.extend_from_slice(&b.to_le_bytes());
        self
    }

    /// A third, structurally different junk shape (Phase 5e): unlike
    /// `junk`/`junk_arith` above, this one genuinely reads a *real*
    /// local's current runtime value (`src_slot`) and writes a real,
    /// non-trivial computed result into `dst_slot` — exactly the same
    /// `LOAD_LOCAL` / arithmetic / `STORE_LOCAL` shape any real
    /// `x = y * k + y`-style statement compiles to. The only thing
    /// that makes it junk rather than real code is that `dst_slot` is
    /// a dedicated scratch slot the caller guarantees nothing else
    /// ever reads (see `vm-macro`'s `emit_junk`, which always passes
    /// the one scratch slot reserved per function for exactly this).
    /// Proving *that* — that this particular local is written here and
    /// genuinely never read anywhere else in the whole function —
    /// requires real liveness/dataflow analysis across the entire
    /// instruction stream, not a one-line peephole rule like "this
    /// touches only constants" catches `junk`/`junk_arith` with. The
    /// caller is responsible for picking a `src_slot` that is
    /// *unconditionally* live at this point (a parameter is always
    /// safe; a `let`-bound local declared inside an `if`/`while`
    /// branch is not, if this instruction could be reached without
    /// that branch having executed — see `vm-macro`'s own doc comment
    /// on why it restricts itself to parameters only).
    pub fn junk_local(&mut self, src_slot: u8, filler: i32, dst_slot: u8) -> &mut Self {
        self.push_u8(OP_JUNK_LOCAL);
        self.push_u8(src_slot);
        self.push_i32(filler);
        self.push_u8(dst_slot);
        self
    }

    /// Emits one of `OpaquePredicate`'s library of mathematically-
    /// guaranteed-always-true identities (picked by the caller — see
    /// `vm-macro`'s `emit_opaque`, which picks one at random per
    /// insertion site, from whichever variants the available locals
    /// support) plus the conditional jump that uses it. Crucially,
    /// every variant depends on a real local/parameter value rather
    /// than a compile-time constant, so no amount of constant folding
    /// resolves any of them statically — a tool (or a human) has to
    /// actually notice the relevant identity to know the "false"
    /// branch it guards is unreachable. That is the real distinction
    /// from a plain decoy block: a decoy block is referenced by
    /// *nothing*, so any CFG-reconstruction tool immediately sees it
    /// as dead; this branch *is* a legitimate conditional successor of
    /// a real jump instruction, so the same tool will initially treat
    /// it as reachable, just like a real `if`/`else` arm.
    ///
    /// Caller's required layout, exactly like `jump()`: this function
    /// itself emits the predicate plus the conditional jump; the
    /// caller then emits the decoy block (instructions that must never
    /// actually execute) immediately after, and finally calls
    /// `patch_jump_here` on the returned token once the decoy is
    /// finished — that patched target is where real code resumes.
    /// Because every predicate here is always true, the jump **must**
    /// be `JMP_IF_TRUE`, so the always-taken case is "skip the decoy,
    /// land on real code" and the never-taken fallthrough is "fall
    /// into the decoy." (An earlier version of this function used
    /// `JMP_IF_FALSE` here — backwards: since the condition is never
    /// false, that jump never fired, so execution always fell straight
    /// into the decoy and returned garbage. Caught by stress-testing
    /// the compiled example binary, not by the unit tests, which never
    /// exercised this function at all — see the regression test added
    /// right below and ROADMAP.md's Phase 3a entry for the full story.
    /// Every variant added in Phase 5e reuses this exact same final
    /// three instructions — `load_const(0)`, `CMP_EQ`,
    /// `jump(OP_JMP_IF_TRUE)` — specifically so that lesson can't
    /// un-apply itself to a new identity by accident.)
    pub fn opaque_true_guard(&mut self, predicate: OpaquePredicate) -> usize {
        match predicate {
            OpaquePredicate::EvenProduct(v) => {
                self.load_local(v);
                self.load_local(v);
                self.op(OP_MUL); // v*v
                self.load_local(v);
                self.op(OP_ADD); // v*v + v  ==  v*(v+1)
                self.load_const(Value::I64(2));
                self.op(OP_REM); // (v*(v+1)) % 2  -- always 0
            }
            OpaquePredicate::SuccessorSquare(v) => {
                self.load_local(v);
                self.load_const(Value::I64(1));
                self.op(OP_ADD); // v+1
                self.op(OP_DUP);
                self.op(OP_MUL); // (v+1)*(v+1)
                self.load_local(v);
                self.load_local(v);
                self.op(OP_MUL); // v*v
                self.load_local(v);
                self.load_const(Value::I64(2));
                self.op(OP_MUL); // 2*v
                self.op(OP_ADD); // v*v + 2*v
                self.load_const(Value::I64(1));
                self.op(OP_ADD); // v*v + 2*v + 1
                self.op(OP_SUB); // (v+1)^2 - (v*v + 2*v + 1)  -- always 0
            }
            OpaquePredicate::DiffOfSquares(v) => {
                self.load_local(v);
                self.load_const(Value::I64(1));
                self.op(OP_SUB); // v-1
                self.load_local(v);
                self.load_const(Value::I64(1));
                self.op(OP_ADD); // v+1
                self.op(OP_MUL); // (v-1)*(v+1)
                self.load_local(v);
                self.load_local(v);
                self.op(OP_MUL); // v*v
                self.load_const(Value::I64(1));
                self.op(OP_SUB); // v*v - 1
                self.op(OP_SUB); // (v-1)*(v+1) - (v*v - 1)  -- always 0
            }
            OpaquePredicate::BinomialSquare(a, b) => {
                self.load_local(a);
                self.load_local(b);
                self.op(OP_ADD); // a+b
                self.op(OP_DUP);
                self.op(OP_MUL); // (a+b)*(a+b)
                self.load_local(a);
                self.load_local(a);
                self.op(OP_MUL); // a*a
                self.load_local(a);
                self.load_local(b);
                self.op(OP_MUL); // a*b
                self.load_const(Value::I64(2));
                self.op(OP_MUL); // 2*(a*b)
                self.op(OP_ADD); // a*a + 2*(a*b)
                self.load_local(b);
                self.load_local(b);
                self.op(OP_MUL); // b*b
                self.op(OP_ADD); // a*a + 2*(a*b) + b*b
                self.op(OP_SUB); // (a+b)^2 - (a*a + 2*(a*b) + b*b)  -- always 0
            }
            OpaquePredicate::DiffOfSquaresTwoLocal(a, b) => {
                self.load_local(a);
                self.load_local(b);
                self.op(OP_SUB); // a-b
                self.load_local(a);
                self.load_local(b);
                self.op(OP_ADD); // a+b
                self.op(OP_MUL); // (a-b)*(a+b)
                self.load_local(a);
                self.load_local(a);
                self.op(OP_MUL); // a*a
                self.load_local(b);
                self.load_local(b);
                self.op(OP_MUL); // b*b
                self.op(OP_SUB); // a*a - b*b
                self.op(OP_SUB); // (a-b)*(a+b) - (a*a - b*b)  -- always 0
            }
        }
        self.load_const(Value::I64(0));
        self.op(OP_CMP_EQ); // always true
        self.jump(OP_JMP_IF_TRUE)
    }

    pub fn finish(self) -> Chunk {
        let checksum = anti_tamper::compute_checksum(&self.code, &self.consts);
        Chunk {
            code: self.code,
            consts: self.consts,
            hosts: self.hosts,
            locals: self.locals,
            encoding: Encoding::Stack,
            checksum,
        }
    }
}

/// Executes a `Chunk` and returns its final stack top (or `Value::Unit` if
/// the chunk halted with an empty stack).
///
/// If a debugger is detected (see `anti_debug`) *or* the chunk's bytes
/// no longer match the checksum they were sealed with (see
/// `anti_tamper`) *or* this build's own control tables no longer match
/// the checksum build.rs embedded for them (see `binary_integrity`),
/// the *real* bytecode still runs normally start to finish — bailing
/// out early or skipping execution would itself be an obvious,
/// timing-visible tell. Only the final returned value is quietly
/// corrupted afterwards, so what an attacker single-stepping through —
/// or patching bytes in — sees is a function that executes completely
/// normally and then happens to be wrong, not a function that visibly
/// notices them and refuses to run. All three conditions feed the
/// exact same corruption path on purpose: a tampered chunk, a tampered
/// control table, and a traced process must all be indistinguishable
/// from the outside.
///
/// **Phase 7b**: a fourth signal, `anti_debug::running_under_
/// hypervisor()`, is read here too, but deliberately does *not* get
/// OR-ed into the three above, and does not change what this function
/// returns at all. See that function's own doc comment for why: VMs
/// are routine, legitimate, and expected for huge swathes of real
/// deployments this project already depends on (its own CI, and the
/// user's real Railway deployment target), so standing alone it would
/// corrupt output on every single legitimate run. It's recorded here
/// purely as corroborating metadata (`anti_debug::record_tamper_vm_
/// corroboration`, readable back via `anti_debug::last_tamper_was_vm_
/// corroborated`) for a future consumer -- see that function's doc
/// comment for the full reasoning, including a self-cancellation bug
/// this design deliberately avoids by not touching
/// `corrupt_under_observation` at all.
/// Reads the three tamper/trace signals and performs the one-time
/// process hardening, exactly as `run()` always has. Split out as its
/// own function (Phase 14c) purely so the register-mode interpreter in
/// `register.rs` shares this *exact* preamble rather than a second,
/// separately-maintained copy of it — the same "one body, every
/// dispatch shape calls into it" reasoning this codebase already
/// applies to `add_impl`/`fadd_impl` and friends, one level up.
pub(crate) fn hardening_signals(chunk: &Chunk) -> (bool, bool, bool) {
    let traced = anti_debug::is_being_traced();
    let tampered = anti_tamper::chunk_was_tampered(chunk);
    let control_tables_tampered = binary_integrity::control_tables_were_tampered();
    anti_debug::record_tamper_vm_corroboration(traced || tampered || control_tables_tampered);
    // Order matters here and is enforced again defensively inside
    // `harden_once()` itself: the one-time debugger probe above must
    // resolve *before* this hardens the process, or hardening breaks
    // the probe's own mechanism on any realistic (non-root) deployment
    // — see `anti_dump`'s module doc comment for the full story.
    anti_dump::harden_once();
    (traced, tampered, control_tables_tampered)
}

/// Quietly corrupts `result` when any of the three signals fired,
/// otherwise passes it through unchanged. The other half of
/// `hardening_signals`'s split -- see that function's own doc comment.
pub(crate) fn finalize_result(
    result: Value,
    traced: bool,
    tampered: bool,
    control_tables_tampered: bool,
) -> Value {
    if traced || tampered || control_tables_tampered {
        corrupt_under_observation(result)
    } else {
        result
    }
}

/// Executes a `Chunk` and returns its final stack top (or `Value::Unit` if
/// the chunk halted with an empty stack).
///
/// If a debugger is detected (see `anti_debug`) *or* the chunk's bytes
/// no longer match the checksum they were sealed with (see
/// `anti_tamper`) *or* this build's own control tables no longer match
/// the checksum build.rs embedded for them (see `binary_integrity`),
/// the *real* bytecode still runs normally start to finish — bailing
/// out early or skipping execution would itself be an obvious,
/// timing-visible tell. Only the final returned value is quietly
/// corrupted afterwards, so what an attacker single-stepping through —
/// or patching bytes in — sees is a function that executes completely
/// normally and then happens to be wrong, not a function that visibly
/// notices them and refuses to run.
///
/// **Phase 14c**: which interpreter body actually runs is decided by
/// `chunk.encoding`, checked at runtime, not by a per-build cfg -- see
/// `Encoding`'s own doc comment for why a runtime-checked, per-`Chunk`
/// tag is the safer choice here than an implicit compile-time
/// assumption.
pub fn run(chunk: &Chunk, args: &[Value]) -> Value {
    match chunk.encoding {
        Encoding::Stack => run_stack(chunk, args),
        Encoding::Register => register::run_register(chunk, args),
    }
}

/// The original stack-machine interpreter -- every opcode handler
/// below this point, across all four `vmg_dispatch` shapes, is
/// completely unchanged by Phase 14; `run()` above just routes to this
/// by name now instead of being it directly.
fn run_stack(chunk: &Chunk, args: &[Value]) -> Value {
    let (traced, tampered, control_tables_tampered) = hardening_signals(chunk);
    let mut stack: Vec<Value> = Vec::with_capacity(16);
    let mut locals: Vec<Value> = vec![Value::Unit; chunk.locals];
    for (i, a) in args.iter().enumerate() {
        if i < locals.len() {
            locals[i] = a.clone();
        }
    }

    let code = &chunk.code;
    let mut ip: usize = 0;

    macro_rules! read_u8 {
        () => {{
            let b = code[ip];
            ip += 1;
            b
        }};
    }
    // Only the `jump_table` shape's own match arms still read u16/i32
    // operands through these -- `binary_search` and `threaded` read
    // every operand through `threaded_dispatch`'s own `vm_read_u16`/
    // `vm_read_i32` instead (their handlers are standalone functions,
    // which can't close over this function's locals the way a macro
    // defined right here can), so for either of those two builds these
    // two would otherwise sit genuinely unused -- a real
    // `-D warnings`-breaking `unused_macros` warning, not a hypothetical
    // one; confirmed by actually building with each shape forced on.
    #[cfg(vmg_dispatch = "jump_table")]
    macro_rules! read_u16 {
        () => {{
            let v = u16::from_le_bytes([code[ip], code[ip + 1]]);
            ip += 2;
            v
        }};
    }
    #[cfg(vmg_dispatch = "jump_table")]
    macro_rules! read_i32 {
        () => {{
            let v = i32::from_le_bytes([code[ip], code[ip + 1], code[ip + 2], code[ip + 3]]);
            ip += 4;
            v
        }};
    }

    // Phase 5g: which of these three blocks actually compiles into this
    // binary is chosen once, per build, by build.rs (see its
    // `DISPATCH_KINDS` comment) and wired in here via mutually
    // exclusive `#[cfg(vmg_dispatch = "...")]` gates -- exactly one of
    // the three exists in any given compiled artifact, the same way
    // exactly one opcode-byte permutation does. This first block is
    // the original Phase 2/3 shape, completely unchanged: Phase 3c's
    // real-binary red-team pass (see ROADMAP.md) confirmed LLVM
    // compiles this exact `match`-with-guards into one genuine jump
    // table every time, which is precisely the fixed, always-findable
    // shape this phase exists to stop being the *only* option.
    #[cfg(vmg_dispatch = "jump_table")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            // Unreachable by construction (the predicate above is always
            // true) -- shaped like a plausible alternate instruction-
            // pointer recovery path rather than an obvious panic, so it
            // isn't an immediate giveaway the way `unreachable!()` would
            // be. See `native_junk`'s module doc comment (Phase 6c).
            ip = ip.wrapping_add(1);
            continue;
        }

        // Single generic dispatch loop — this `match` is the *only* shape
        // a disassembler ever sees, no matter which of your real
        // functions is currently executing through it.
        match op {
            x if x == OP_NOP => {}
            x if x == OP_JUNK_PUSH_POP => {
                let idx = read_u16!();
                let _ = &chunk.consts[idx as usize]; // touched, discarded
            }
            x if x == OP_JUNK_ARITH => {
                // Fully self-contained: two inline i16 operands, a real
                // computation genuinely performed, result genuinely
                // discarded. No stack / const-pool footprint at all —
                // structurally unlike OP_JUNK_PUSH_POP on purpose.
                let a = i16::from_le_bytes([code[ip], code[ip + 1]]);
                ip += 2;
                let b = i16::from_le_bytes([code[ip], code[ip + 1]]);
                ip += 2;
                let _ = std::hint::black_box(a.wrapping_mul(b).wrapping_add(a));
            }
            x if x == OP_JUNK_LOCAL => {
                // Reads a *real* local's current value (not an inline
                // immediate like OP_JUNK_ARITH) and writes a computed
                // result into another local slot -- real stack-machine
                // state changes, unlike either junk shape above, which
                // is exactly what makes this one require actual
                // dataflow analysis (not a peephole rule) to recognize
                // as dead. See `ChunkBuilder::junk_local`'s doc comment.
                let src = read_u8!();
                let filler = read_i32!();
                let dst = read_u8!();
                let v = locals[src as usize].as_i64();
                let computed = v.wrapping_mul(filler as i64).wrapping_add(v);
                locals[dst as usize] = Value::I64(computed);
            }
            x if x == OP_HALT => break,
            x if x == OP_LOAD_CONST => {
                let idx = read_u16!();
                stack.push(chunk.consts[idx as usize].clone());
            }
            x if x == OP_LOAD_LOCAL => {
                let slot = read_u8!();
                stack.push(locals[slot as usize].clone());
            }
            x if x == OP_STORE_LOCAL => {
                let slot = read_u8!();
                let v = stack.pop().expect("vm: stack underflow on STORE_LOCAL");
                locals[slot as usize] = v;
            }
            x if x == OP_POP => {
                stack.pop();
            }
            x if x == OP_DUP => {
                let v = stack.last().expect("vm: stack underflow on DUP").clone();
                stack.push(v);
            }
            x if x == OP_SWAP => {
                let len = stack.len();
                stack.swap(len - 1, len - 2);
            }
            x if x == OP_ADD => bin_i64(&mut stack, add_impl),
            x if x == OP_SUB => bin_i64(&mut stack, sub_impl),
            x if x == OP_MUL => bin_i64(&mut stack, mul_impl),
            x if x == OP_DIV => bin_i64(&mut stack, div_impl),
            x if x == OP_REM => bin_i64(&mut stack, rem_impl),
            x if x == OP_AND => bin_i64(&mut stack, and_impl),
            x if x == OP_OR => bin_i64(&mut stack, or_impl),
            x if x == OP_XOR => bin_i64(&mut stack, xor_impl),
            x if x == OP_SHL => bin_i64(&mut stack, shl_impl),
            x if x == OP_SHR => bin_i64(&mut stack, shr_impl),
            x if x == OP_NEG => {
                let v = stack.pop().unwrap().as_i64();
                stack.push(Value::I64(neg_impl(v)));
            }
            x if x == OP_NOT => {
                let v = stack.pop().unwrap().as_bool();
                stack.push(Value::Bool(not_impl(v)));
            }
            // Integer bitwise NOT, split out from OP_NOT above rather than
            // overloading it -- see vm-macro's module doc comment and
            // build.rs's OP_BITNOT comment for the real bug this split
            // fixed (`!x` on an i64 previously went through OP_NOT's
            // boolean coercion instead of real Rust's bitwise-NOT
            // semantics, e.g. `!5i64 == -6`).
            x if x == OP_BITNOT => {
                let v = stack.pop().unwrap().as_i64();
                stack.push(Value::I64(bitnot_impl(v)));
            }
            x if x == OP_CMP_EQ => bin_cmp(&mut stack, eq_impl),
            x if x == OP_CMP_NE => bin_cmp(&mut stack, ne_impl),
            x if x == OP_CMP_LT => bin_cmp(&mut stack, lt_impl),
            x if x == OP_CMP_LE => bin_cmp(&mut stack, le_impl),
            x if x == OP_CMP_GT => bin_cmp(&mut stack, gt_impl),
            x if x == OP_CMP_GE => bin_cmp(&mut stack, ge_impl),
            // f64 arithmetic/comparison -- a separate opcode family from
            // the integer ops above; see build.rs's OPCODES list comment
            // for why. No wrapping-on-overflow story needed here the way
            // the integer ops have one (IEEE-754 float overflow just
            // produces +-inf, not UB or a panic).
            x if x == OP_FADD => bin_f64(&mut stack, fadd_impl),
            x if x == OP_FSUB => bin_f64(&mut stack, fsub_impl),
            x if x == OP_FMUL => bin_f64(&mut stack, fmul_impl),
            x if x == OP_FDIV => bin_f64(&mut stack, fdiv_impl),
            x if x == OP_FREM => bin_f64(&mut stack, frem_impl),
            x if x == OP_FNEG => {
                let v = stack.pop().unwrap().as_f64();
                stack.push(Value::F64(fneg_impl(v)));
            }
            x if x == OP_FCMP_EQ => bin_fcmp(&mut stack, feq_impl),
            x if x == OP_FCMP_NE => bin_fcmp(&mut stack, fne_impl),
            x if x == OP_FCMP_LT => bin_fcmp(&mut stack, flt_impl),
            x if x == OP_FCMP_LE => bin_fcmp(&mut stack, fle_impl),
            x if x == OP_FCMP_GT => bin_fcmp(&mut stack, fgt_impl),
            x if x == OP_FCMP_GE => bin_fcmp(&mut stack, fge_impl),
            x if x == OP_JMP => {
                let rel = read_i32!();
                ip = (ip as i64 + rel as i64) as usize;
            }
            x if x == OP_JMP_IF_FALSE => {
                let rel = read_i32!();
                let cond = stack.pop().unwrap().as_bool();
                if !cond {
                    ip = (ip as i64 + rel as i64) as usize;
                }
            }
            x if x == OP_JMP_IF_TRUE => {
                let rel = read_i32!();
                let cond = stack.pop().unwrap().as_bool();
                if cond {
                    ip = (ip as i64 + rel as i64) as usize;
                }
            }
            x if x == OP_CALL_HOST => {
                let idx = read_u16!();
                let argc = read_u8!();
                let start = stack.len() - argc as usize;
                let call_args: Vec<Value> = stack.split_off(start);
                let f = chunk.hosts[idx as usize];
                stack.push(f(&call_args));
            }
            x if x == OP_RET => break,
            other => panic!("vm: illegal opcode byte {other} at ip {ip}"),
        }
    }

    // Second shape: a binary-search comparison cascade. Every opcode's
    // actual logic lives in `threaded_dispatch`'s handler functions
    // (shared with the third shape below, so there is exactly one copy
    // of each opcode's real behavior to keep in sync, not three) --
    // only *how a byte finds its handler* differs here: a sorted
    // `(byte, handler)` table, searched with `slice::binary_search_by_key`,
    // which compiles to a bisecting sequence of comparisons, not an
    // indirect jump through a table. The table is sorted once up front
    // (47 elements, negligible next to running any real bytecode) since
    // the byte *values* are only known once build.rs's generated consts
    // are compiled in -- there is no need to sort at compile time too.
    #[cfg(vmg_dispatch = "binary_search")]
    {
        let mut table = threaded_dispatch::RAW_HANDLER_PAIRS;
        table.sort_unstable_by_key(|&(byte, _)| byte);
        loop {
            if ip >= code.len() {
                break;
            }
            let op = read_u8!();
            let _ = native_junk::junk();
            if !native_junk::opaque() {
                // Unreachable by construction -- see the `jump_table`
                // block above for why this shape (rather than
                // `unreachable!()`) was chosen. Phase 6c.
                ip = ip.wrapping_add(1);
                continue;
            }
            let idx = table
                .binary_search_by_key(&op, |&(byte, _)| byte)
                .unwrap_or_else(|_| panic!("vm: illegal opcode byte {op} at ip {ip}"));
            let (_, handler) = table[idx];
            if !handler(&mut stack, &mut locals, code, &mut ip, chunk) {
                break;
            }
        }
    }

    // Third shape: indirect threaded code. `HANDLERS` is a flat array
    // of real function pointers, one per opcode, indexed directly by
    // the opcode byte -- dispatch is one indirect *call* through that
    // table (`HANDLERS[op as usize](...)`), not an indirect *jump*
    // within one giant function the way the jump-table shape is, and
    // not a comparison cascade either. Each handler is its own small
    // compiled function; the optimizer cannot inline through an
    // indirect call it can't resolve at compile time, so this
    // genuinely does not collapse back into either of the other two
    // shapes.
    #[cfg(vmg_dispatch = "threaded")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            // Unreachable by construction -- see the `jump_table` block
            // above for why this shape (rather than `unreachable!()`)
            // was chosen. Phase 6c.
            ip = ip.wrapping_add(1);
            continue;
        }
        if !threaded_dispatch::HANDLERS[op as usize](&mut stack, &mut locals, code, &mut ip, chunk)
        {
            break;
        }
    }

    // Fourth shape: meta-virtualized dispatch (Phase 5h). Same indirect
    // *call* through a function-pointer table as the `threaded` shape
    // just above -- the difference is which table, and how the index
    // into it is produced. `threaded` indexes `HANDLERS` directly with
    // the real opcode byte, so that one table's size and the lookup
    // itself still visibly say "an N-opcode interpreter lives here."
    // Here the byte is first run through `meta::resolve` -- a short,
    // per-build-random chain of modular `Add`/`Mul` steps (see
    // `meta`'s module doc comment for why each step is a verified
    // bijection, and why composing bijections is itself one) -- and
    // *that* result indexes `meta::META_HANDLERS`, a second table built
    // so that `META_HANDLERS[resolve(op)]` always equals `HANDLERS[op]`.
    // `resolve` itself is a generic-looking two-case match over a short
    // loop, carrying none of the "N things exist" shape the lookup
    // tables themselves have.
    #[cfg(vmg_dispatch = "meta")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            // Unreachable by construction -- see the `jump_table` block
            // above for why this shape (rather than `unreachable!()`)
            // was chosen. Phase 6c.
            ip = ip.wrapping_add(1);
            continue;
        }
        let idx = meta::resolve(op) as usize;
        if !meta::META_HANDLERS[idx](&mut stack, &mut locals, code, &mut ip, chunk) {
            break;
        }
    }

    // Fifth shape (Phase 16a): `generated_tree_lookup` (re-exported from
    // the `opcodes` module via its `pub use opcodes::*;` at the top of
    // this file, same as `OPCODE_COUNT`/`VMG_DISPATCH_NAME` and every
    // other build.rs-generated item) is literal Rust source `build.rs`
    // itself writes out fresh, randomly shaped, every build (see its
    // own doc comment on `generate_dispatch_tree` in `vm-core/build.rs`
    // for the generator and exactly what varies build to build) --
    // unlike every shape above, which all route through one fixed,
    // statically-compiled mechanism and vary only the data fed into it.
    // Once that tree confirms `op` is a real, in-range byte, dispatch
    // itself is the same direct `HANDLERS[op as usize]` indirect call
    // the `threaded` shape above already uses -- this shape's entire
    // contribution is *how* that confirmation happens, not a second,
    // different way of calling the handler once found.
    #[cfg(vmg_dispatch = "generated_tree")]
    loop {
        if ip >= code.len() {
            break;
        }
        let op = read_u8!();
        let _ = native_junk::junk();
        if !native_junk::opaque() {
            // Unreachable by construction -- see the `jump_table` block
            // above for why this shape (rather than `unreachable!()`)
            // was chosen. Phase 6c.
            ip = ip.wrapping_add(1);
            continue;
        }
        let idx = generated_tree_lookup(op)
            .unwrap_or_else(|| panic!("vm: illegal opcode byte {op} at ip {ip}"));
        if !threaded_dispatch::HANDLERS[idx as usize](&mut stack, &mut locals, code, &mut ip, chunk)
        {
            break;
        }
    }

    let result = stack.pop().unwrap_or(Value::Unit);
    finalize_result(result, traced, tampered, control_tables_tampered)
}

/// Phase 5g: the shared handler library behind two of the three
/// dispatch shapes (`binary_search` and `threaded` — the original
/// `jump_table` shape above needs none of this, and this whole module
/// is `#[cfg]`'d away entirely for a build that picked it, so a
/// jump-table build's binary carries zero bytes of this code). Each
/// opcode's real behavior is written exactly once here, as a small
/// standalone function with a uniform signature — not duplicated once
/// per dispatch shape — so `binary_search` and `threaded` can never
/// silently drift apart from each other; only *how a byte finds its
/// handler* differs between them (see the two `#[cfg]` blocks in
/// `run()` above), never what the handler does once found.
///
/// Every handler body is a direct transcription of the matching
/// `x if x == OP_FOO => { ... }` arm in the `jump_table` shape above —
/// same operations, same existing `bin_i64`/`bin_cmp`/`bin_f64`/
/// `bin_fcmp` helpers, same semantics — just taking its operands as
/// explicit parameters instead of closing over `run()`'s locals, since
/// a real standalone `fn` (needed for a genuine function-pointer table)
/// can't do that. Returns `true` to keep looping, `false` to stop
/// (`OP_HALT`/`OP_RET`, matching the two `break` arms above).
// clippy's `ptr_arg` correctly notices that a handful of individual
// handlers below only ever index into their `locals`/`stack` parameter
// (never push/pop), so *that one function in isolation* could take
// `&mut [Value]` instead of `&mut Vec<Value>` -- true, but beside the
// point here: every handler must share *one exact* function signature
// to populate a single `[HandlerFn; OPCODE_COUNT]` array of real
// function pointers, so narrowing any individual handler's parameter
// type, even where that handler alone wouldn't need the full `Vec`
// API, would stop it fitting in that array at all. Allowed module-wide
// rather than four scattered inline suppressions, since the actual
// reason is this one shared structural constraint, not four unrelated
// per-function judgment calls.
#[allow(clippy::ptr_arg)]
#[cfg(any(
    vmg_dispatch = "binary_search",
    vmg_dispatch = "threaded",
    vmg_dispatch = "meta",
    vmg_dispatch = "generated_tree"
))]
mod threaded_dispatch {
    use super::*;

    #[inline]
    fn vm_read_u8(code: &[u8], ip: &mut usize) -> u8 {
        let b = code[*ip];
        *ip += 1;
        b
    }

    #[inline]
    fn vm_read_u16(code: &[u8], ip: &mut usize) -> u16 {
        let v = u16::from_le_bytes([code[*ip], code[*ip + 1]]);
        *ip += 2;
        v
    }

    #[inline]
    fn vm_read_i32(code: &[u8], ip: &mut usize) -> i32 {
        let v = i32::from_le_bytes([
            code[*ip],
            code[*ip + 1],
            code[*ip + 2],
            code[*ip + 3],
        ]);
        *ip += 4;
        v
    }

    pub(super) type HandlerFn =
        fn(&mut Vec<Value>, &mut Vec<Value>, &[u8], &mut usize, &Chunk) -> bool;

    fn h_illegal(_s: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        panic!("vm: illegal opcode byte at ip {}", *ip)
    }

    fn h_nop(_s: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        true
    }
    fn h_halt(_s: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        false
    }
    fn h_load_const(stack: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, chunk: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let idx = vm_read_u16(code, ip);
        stack.push(chunk.consts[idx as usize].clone());
        true
    }
    fn h_load_local(stack: &mut Vec<Value>, locals: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let slot = vm_read_u8(code, ip);
        stack.push(locals[slot as usize].clone());
        true
    }
    fn h_store_local(stack: &mut Vec<Value>, locals: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let slot = vm_read_u8(code, ip);
        let v = stack.pop().expect("vm: stack underflow on STORE_LOCAL");
        locals[slot as usize] = v;
        true
    }
    fn h_pop(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        stack.pop();
        true
    }
    fn h_dup(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let v = stack.last().expect("vm: stack underflow on DUP").clone();
        stack.push(v);
        true
    }
    fn h_swap(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let len = stack.len();
        stack.swap(len - 1, len - 2);
        true
    }
    fn h_add(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, add_impl);
        true
    }
    fn h_sub(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, sub_impl);
        true
    }
    fn h_mul(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, mul_impl);
        true
    }
    fn h_div(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, div_impl);
        true
    }
    fn h_rem(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, rem_impl);
        true
    }
    fn h_neg(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let v = stack.pop().unwrap().as_i64();
        stack.push(Value::I64(neg_impl(v)));
        true
    }
    fn h_and(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, and_impl);
        true
    }
    fn h_or(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, or_impl);
        true
    }
    fn h_xor(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, xor_impl);
        true
    }
    fn h_not(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let v = stack.pop().unwrap().as_bool();
        stack.push(Value::Bool(not_impl(v)));
        true
    }
    fn h_shl(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, shl_impl);
        true
    }
    fn h_shr(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_i64(stack, shr_impl);
        true
    }
    fn h_cmp_eq(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_cmp(stack, eq_impl);
        true
    }
    fn h_cmp_ne(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_cmp(stack, ne_impl);
        true
    }
    fn h_cmp_lt(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_cmp(stack, lt_impl);
        true
    }
    fn h_cmp_le(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_cmp(stack, le_impl);
        true
    }
    fn h_cmp_gt(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_cmp(stack, gt_impl);
        true
    }
    fn h_cmp_ge(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_cmp(stack, ge_impl);
        true
    }
    fn h_bitnot(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let v = stack.pop().unwrap().as_i64();
        stack.push(Value::I64(bitnot_impl(v)));
        true
    }
    fn h_fadd(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_f64(stack, fadd_impl);
        true
    }
    fn h_fsub(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_f64(stack, fsub_impl);
        true
    }
    fn h_fmul(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_f64(stack, fmul_impl);
        true
    }
    fn h_fdiv(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_f64(stack, fdiv_impl);
        true
    }
    fn h_frem(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_f64(stack, frem_impl);
        true
    }
    fn h_fneg(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let v = stack.pop().unwrap().as_f64();
        stack.push(Value::F64(fneg_impl(v)));
        true
    }
    fn h_fcmp_eq(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_fcmp(stack, feq_impl);
        true
    }
    fn h_fcmp_ne(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_fcmp(stack, fne_impl);
        true
    }
    fn h_fcmp_lt(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_fcmp(stack, flt_impl);
        true
    }
    fn h_fcmp_le(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_fcmp(stack, fle_impl);
        true
    }
    fn h_fcmp_gt(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_fcmp(stack, fgt_impl);
        true
    }
    fn h_fcmp_ge(stack: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        bin_fcmp(stack, fge_impl);
        true
    }
    fn h_jmp(_s: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let rel = vm_read_i32(code, ip);
        *ip = (*ip as i64 + rel as i64) as usize;
        true
    }
    fn h_jmp_if_false(stack: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let rel = vm_read_i32(code, ip);
        let cond = stack.pop().unwrap().as_bool();
        if !cond {
            *ip = (*ip as i64 + rel as i64) as usize;
        }
        true
    }
    fn h_jmp_if_true(stack: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let rel = vm_read_i32(code, ip);
        let cond = stack.pop().unwrap().as_bool();
        if cond {
            *ip = (*ip as i64 + rel as i64) as usize;
        }
        true
    }
    fn h_call_host(stack: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, chunk: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let idx = vm_read_u16(code, ip);
        let argc = vm_read_u8(code, ip);
        let start = stack.len() - argc as usize;
        let call_args: Vec<Value> = stack.split_off(start);
        let f = chunk.hosts[idx as usize];
        stack.push(f(&call_args));
        true
    }
    fn h_ret(_s: &mut Vec<Value>, _l: &mut Vec<Value>, _c: &[u8], _ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        false
    }
    fn h_junk_push_pop(_s: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, chunk: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let idx = vm_read_u16(code, ip);
        let _ = &chunk.consts[idx as usize];
        true
    }
    fn h_junk_arith(_s: &mut Vec<Value>, _l: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let a = i16::from_le_bytes([code[*ip], code[*ip + 1]]);
        *ip += 2;
        let b = i16::from_le_bytes([code[*ip], code[*ip + 1]]);
        *ip += 2;
        let _ = std::hint::black_box(a.wrapping_mul(b).wrapping_add(a));
        true
    }
    fn h_junk_local(_s: &mut Vec<Value>, locals: &mut Vec<Value>, code: &[u8], ip: &mut usize, _ch: &Chunk) -> bool {
        let _ = crate::native_junk::junk();
        let src = vm_read_u8(code, ip);
        let filler = vm_read_i32(code, ip);
        let dst = vm_read_u8(code, ip);
        let v = locals[src as usize].as_i64();
        let computed = v.wrapping_mul(filler as i64).wrapping_add(v);
        locals[dst as usize] = Value::I64(computed);
        true
    }

    /// Indexed directly by opcode byte value — `HANDLERS[OP_FOO as usize]`
    /// is `h_foo` for every real *stack*-mode opcode, for every one of
    /// the original 47 slots: build.rs's byte permutation is a bijection
    /// over `0..OPCODE_COUNT` (see its `indices.shuffle(...)`), so every
    /// one of those 47 indices genuinely gets overwritten with a real
    /// handler here.
    ///
    /// **Phase 14d correction**: that is no longer "every index below" —
    /// `OPCODE_COUNT` also covers the 40 register-mode (`R_*`) opcode
    /// byte values added in Phase 14c, and this table's construction
    /// below only ever assigns the original 47 stack opcodes, on
    /// purpose: a stack-encoded `Chunk` (the only kind this `run_stack`
    /// interpreter ever executes) never contains an `R_*` byte, by
    /// construction of `register::lower` (it only ever *produces*
    /// register-encoded output, never stack-encoded output containing
    /// `R_*` bytes). So those 40 slots are left at `h_illegal` and stay
    /// there — a real, reachable-in-principle fill value for this table
    /// specifically, not a transient one, though still practically
    /// unreachable, since no stack-mode code path ever encodes one of
    /// those bytes. (`register_dispatch::HANDLERS`, this table's
    /// register-mode counterpart in `register.rs`, is the mirror image:
    /// it populates the 40 `R_*` slots and leaves the original 47
    /// stack-only slots at its own `rh_illegal`, for the same reason.)
    pub(super) const HANDLERS: [HandlerFn; OPCODE_COUNT] = {
        let mut t: [HandlerFn; OPCODE_COUNT] = [h_illegal; OPCODE_COUNT];
        t[OP_NOP as usize] = h_nop;
        t[OP_HALT as usize] = h_halt;
        t[OP_LOAD_CONST as usize] = h_load_const;
        t[OP_LOAD_LOCAL as usize] = h_load_local;
        t[OP_STORE_LOCAL as usize] = h_store_local;
        t[OP_POP as usize] = h_pop;
        t[OP_DUP as usize] = h_dup;
        t[OP_SWAP as usize] = h_swap;
        t[OP_ADD as usize] = h_add;
        t[OP_SUB as usize] = h_sub;
        t[OP_MUL as usize] = h_mul;
        t[OP_DIV as usize] = h_div;
        t[OP_REM as usize] = h_rem;
        t[OP_NEG as usize] = h_neg;
        t[OP_AND as usize] = h_and;
        t[OP_OR as usize] = h_or;
        t[OP_XOR as usize] = h_xor;
        t[OP_NOT as usize] = h_not;
        t[OP_SHL as usize] = h_shl;
        t[OP_SHR as usize] = h_shr;
        t[OP_CMP_EQ as usize] = h_cmp_eq;
        t[OP_CMP_NE as usize] = h_cmp_ne;
        t[OP_CMP_LT as usize] = h_cmp_lt;
        t[OP_CMP_LE as usize] = h_cmp_le;
        t[OP_CMP_GT as usize] = h_cmp_gt;
        t[OP_CMP_GE as usize] = h_cmp_ge;
        t[OP_JMP as usize] = h_jmp;
        t[OP_JMP_IF_FALSE as usize] = h_jmp_if_false;
        t[OP_JMP_IF_TRUE as usize] = h_jmp_if_true;
        t[OP_CALL_HOST as usize] = h_call_host;
        t[OP_RET as usize] = h_ret;
        t[OP_FADD as usize] = h_fadd;
        t[OP_FSUB as usize] = h_fsub;
        t[OP_FMUL as usize] = h_fmul;
        t[OP_FDIV as usize] = h_fdiv;
        t[OP_FREM as usize] = h_frem;
        t[OP_FNEG as usize] = h_fneg;
        t[OP_FCMP_EQ as usize] = h_fcmp_eq;
        t[OP_FCMP_NE as usize] = h_fcmp_ne;
        t[OP_FCMP_LT as usize] = h_fcmp_lt;
        t[OP_FCMP_LE as usize] = h_fcmp_le;
        t[OP_FCMP_GT as usize] = h_fcmp_gt;
        t[OP_FCMP_GE as usize] = h_fcmp_ge;
        t[OP_BITNOT as usize] = h_bitnot;
        t[OP_JUNK_PUSH_POP as usize] = h_junk_push_pop;
        t[OP_JUNK_ARITH as usize] = h_junk_arith;
        t[OP_JUNK_LOCAL as usize] = h_junk_local;
        t
    };

    /// `(byte, handler)` pairs, derived mechanically from `HANDLERS`
    /// above rather than hand-listed a second time (nothing to let
    /// drift out of sync): since `HANDLERS` is already indexed by byte
    /// value, `HANDLERS[i]` *is* "the handler for byte `i`" for every
    /// `i`. Left unsorted here — `run()`'s `binary_search` block sorts
    /// its own copy once per call before searching it, since the byte
    /// values are only known once build.rs's generated consts are
    /// compiled in, not at the time this array itself is assembled.
    ///
    /// Narrowed to just the `binary_search` build (not the module's
    /// own blanket `any(...)` gate above): the `threaded` shape only
    /// ever reads `HANDLERS` directly, so on a build that picked
    /// `threaded`, this one extra table would sit completely unused —
    /// a real `dead_code` warning under `-D warnings`, caught by
    /// actually building with `threaded` forced on rather than assumed
    /// away.
    #[cfg(vmg_dispatch = "binary_search")]
    pub(super) const RAW_HANDLER_PAIRS: [(u8, HandlerFn); OPCODE_COUNT] = {
        let mut t: [(u8, HandlerFn); OPCODE_COUNT] = [(0, h_illegal); OPCODE_COUNT];
        let mut i = 0;
        while i < OPCODE_COUNT {
            t[i] = (i as u8, HANDLERS[i]);
            i += 1;
        }
        t
    };
}

// Phase 5h: the fourth `vmg_dispatch` shape. Lives in its own file
// (`meta.rs`) rather than inline here since it is conceptually a layer
// *on top of* `threaded_dispatch`'s handler library (it builds
// `META_HANDLERS` from `threaded_dispatch::HANDLERS`) rather than a
// fourth peer sitting beside `HANDLERS`/`RAW_HANDLER_PAIRS` inside that
// module -- see `meta`'s own module doc comment for the full design.
// Gated the same way `threaded_dispatch` itself effectively is for this
// shape: only compiled in for a build that actually picked "meta",
// so neither this module nor its contribution to `threaded_dispatch`'s
// own cfg gate above costs a non-"meta" build anything.
#[cfg(vmg_dispatch = "meta")]
mod meta;

/// Produces a plausible-looking but wrong value once a debugger has
/// been detected. Deliberately *not* a constant/zero/panic — those are
/// exactly the tells an attacker who suspects anti-debug logic goes
/// looking for first. `bool` flips (a license check that now always
/// fails looks like "my license is bad," not "something detected me");
/// integers get a small input-independent-looking perturbation.
///
/// Honestly labelled as a first-pass heuristic, not the sophisticated
/// "corrupt one intermediate value deep inside the computation so even
/// comparing against a known-good trace is hard" approach real
/// commercial protectors use — that's Phase 3 scope (see ROADMAP.md).
fn corrupt_under_observation(v: Value) -> Value {
    match v {
        Value::Bool(b) => Value::Bool(!b),
        Value::I64(i) => Value::I64(i.wrapping_mul(7).wrapping_add(13)),
        // Same "small, plausible-looking perturbation" spirit as the
        // I64 case above, not a dedicated float-specific design: a tiny
        // multiplicative-plus-additive nudge that's wrong for (almost)
        // every input, including zero, without risking a NaN/infinity
        // result for any finite input -- which would itself be an
        // obvious tell the way a hardcoded sentinel would be.
        Value::F64(f) => Value::F64(f * 1.0000001 + 1e-6),
        other => other,
    }
}

// Phase 13: the first instruction-level metamorphism primitive. Shared
// by every `vmg_dispatch` shape (the jump_table match arm above and
// `threaded_dispatch::h_add` both call this, not two hand-written
// copies of the same arithmetic -- see build.rs's `HANDLER_ADD_VARIANTS`
// doc comment for the full reasoning and ROADMAP.md's Phase 13 entry for
// the design). Exactly one of three `#[cfg(handler_add_variant = ..)]`
// bodies compiles in for any given build, chosen by build.rs the same
// way `vmg_dispatch` is -- the two below, plus a third, "generated"
// (Phase 17), that isn't written here at all: it's literal source
// build.rs's own `generate_chunked_adder` writes fresh into `opcodes.rs`
// every time it's picked, reaching this same name (`add_impl`) via this
// file's `pub use opcodes::*;` at the top, exactly the way
// `generated_tree_lookup` already does for the dispatch tree. No third
// `fn add_impl` appears below for the same reason no fourth or fifth
// dispatch block appears for `generated_tree` above -- there's nothing
// fixed here to write.
#[cfg(handler_add_variant = "direct")]
#[inline]
fn add_impl(a: i64, b: i64) -> i64 {
    a.wrapping_add(b)
}

// A 64-step ripple-carry adder over the operands' individual bits --
// ordinary binary addition with carry propagation, the same algorithm a
// hardware adder circuit implements, applied here bit by bit in a loop
// instead of in one native ADD instruction. `au`/`bu` are the *bit
// patterns* of `a`/`b` reinterpreted as `u64` (not their numeric
// values as unsigned integers -- for a negative `a`, `au` is `a`'s
// two's-complement representation), which is exactly what makes this
// correct for wrapping signed addition: fixed-width binary addition on
// the two's-complement bit pattern *is* wrapping signed addition, by
// the standard construction two's complement exists to make true.
#[cfg(handler_add_variant = "bitwise")]
#[inline]
fn add_impl(a: i64, b: i64) -> i64 {
    let (au, bu) = (a as u64, b as u64);
    let mut carry = 0u64;
    let mut result = 0u64;
    let mut i = 0;
    while i < 64 {
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        result |= (abit ^ bbit ^ carry) << i;
        carry = (abit & bbit) | (carry & (abit ^ bbit));
        i += 1;
    }
    result as i64
}

// Phase 13b: the second instruction-level primitive, same shared-by-
// every-dispatch-shape wiring as `add_impl` above. Picked independently
// of `add_impl`'s own variant (its own `handler_sub_variant` cfg, not
// reused from `handler_add_variant`) -- `SUB` and `ADD` are unrelated
// opcodes with no correctness dependency between their chosen forms, so
// coupling their selection would only reduce the real number of
// distinct per-build combinations for no benefit. See build.rs's
// `HANDLER_SUB_VARIANTS` doc comment and ROADMAP.md's Phase 13b entry.
//
// Phase 18 adds a third, "generated" value -- same "no third `fn
// sub_impl` written here, build.rs's own `generate_chunked_subtractor`
// writes it fresh into `opcodes.rs` every time it's picked" relationship
// `add_impl`'s own comment above already describes for `ADD`'s third
// value.
#[cfg(handler_sub_variant = "direct")]
#[inline]
fn sub_impl(a: i64, b: i64) -> i64 {
    a.wrapping_sub(b)
}

// A 64-step ripple-*borrow* subtractor -- the standard full-subtractor
// formula (`diff = a ^ b ^ borrow_in`, `borrow_out = (!a & (b |
// borrow_in)) | (b & borrow_in)`, all on individual bits), deliberately
// not "negate `b`, then reuse `add_impl`'s carry chain": that would
// make this a disguised second copy of `add_impl`'s own logic rather
// than a genuinely different computation, the same reasoning
// `MetaOp::Sub`'s own doc comment in build.rs already applies to why a
// *reflection* is a different algebraic shape from `Add`/`Mul`, not a
// third way of writing one of them. `abit ^ 1`, not `!abit`, is this
// bit's logical NOT -- `abit` holds a plain 0-or-1 `u64`, and a real
// `!` would flip every one of its 64 bits, not just this one.
#[cfg(handler_sub_variant = "bitwise")]
#[inline]
fn sub_impl(a: i64, b: i64) -> i64 {
    let (au, bu) = (a as u64, b as u64);
    let mut borrow = 0u64;
    let mut result = 0u64;
    let mut i = 0;
    while i < 64 {
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        let not_abit = abit ^ 1;
        result |= (abit ^ bbit ^ borrow) << i;
        borrow = (not_abit & (bbit | borrow)) | (bbit & borrow);
        i += 1;
    }
    result as i64
}

// Phase 13c: the third instruction-level primitive, same independent,
// shared-by-every-dispatch-shape wiring as `add_impl`/`sub_impl` above
// (its own `handler_mul_variant` cfg).
#[cfg(handler_mul_variant = "direct")]
#[inline]
fn mul_impl(a: i64, b: i64) -> i64 {
    a.wrapping_mul(b)
}

// Shift-and-add multiplication -- the standard binary long-
// multiplication algorithm a hardware shift-add multiplier implements:
// walk `b`'s bits one at a time, and whenever a bit is set, add `a`
// shifted left by that bit's position into a running total. A
// genuinely different algorithm from `add_impl`/`sub_impl`'s own carry/
// borrow chains, not a third copy of either (it uses addition as a
// building block, the same way a real hardware multiplier circuit is
// built from adders, but the *shift-and-conditionally-accumulate*
// structure is what makes this recognizably a multiplier, not an
// adder). Correct for wrapping signed multiplication for the same
// reason `add_impl`'s bitwise form is correct for wrapping signed
// addition: two's-complement truncated multiplication is
// representation-and-sign-agnostic -- the low 64 bits of the true product are
// identical whether `a`/`b` are read as signed or unsigned, so doing
// the whole computation in `u64` and reinterpreting the result is exact,
// not an approximation.
#[cfg(handler_mul_variant = "bitwise")]
#[inline]
fn mul_impl(a: i64, b: i64) -> i64 {
    let (au, bu) = (a as u64, b as u64);
    let mut result = 0u64;
    let mut i = 0;
    while i < 64 {
        if (bu >> i) & 1 == 1 {
            result = result.wrapping_add(au.wrapping_shl(i as u32));
        }
        i += 1;
    }
    result as i64
}

// Phase 13d: `DIV`'s own independent `handler_div_variant` cfg. The
// first handler where "match the built-in operator exactly" is a real
// constraint beyond pure arithmetic: division by zero must panic, with
// the exact same message `wrapping_div` itself produces (confirmed
// empirically, not assumed -- "attempt to divide by zero", from
// `core::num`'s own internal panic site), not merely "produce some
// panic." Division by zero is deliberately not routed into the
// algorithm below at all; it's checked and rejected up front, since
// unsigned restoring division run with a zero divisor would not
// naturally panic on its own (the loop condition never involves a true
// division operator), it would just quietly compute a meaningless
// result (the dividend's magnitude back out as the "quotient"). That
// would be silently wrong rather than loudly matching the operator's
// real contract, so it gets an explicit check instead of being left to
// chance.
#[cfg(handler_div_variant = "direct")]
#[inline]
fn div_impl(a: i64, b: i64) -> i64 {
    a.wrapping_div(b)
}

// Restoring binary long division -- the schoolbook bit-by-bit long-
// division algorithm, run on unsigned magnitudes and sign-recombined
// at the end, rather than a single hardware `div` instruction. A
// genuinely different computational shape from `add_impl`/`sub_impl`'s
// single-pass carry/borrow chains and from `mul_impl`'s shift-and-add
// accumulation: each of division's 64 steps itself contains a
// comparison and a conditional subtraction against a *shifting
// remainder*, not a fixed per-bit combine. Not built from any of
// `add_impl`/`sub_impl`/`mul_impl` either (it uses plain `u64`
// subtraction as its own internal primitive, the same way `mul_impl`'s
// bitwise form above already uses plain `u64` addition as its own
// internal primitive -- an algorithm's genuine independence is about
// its overall structure, not about which basic ops it's built from),
// so `handler_div_variant` stays free to be selected independently of
// every other handler's own variant, same as all of them are from each
// other.
//
// `i64::unsigned_abs()` sidesteps the one magnitude edge case that
// would otherwise need special handling: `i64::MIN`'s magnitude,
// 2^63, does not fit in an `i64` but does fit exactly in a `u64`, and
// `unsigned_abs()` is defined to produce exactly that `u64` value
// rather than panicking or wrapping the way plain negation would.
//
// Sign recombination: truncating division's sign rule is "negative
// when exactly one operand is negative," so the unsigned quotient is
// negated via `wrapping_neg` (not a plain `-`) whenever `a` and `b`
// disagree in sign. `wrapping_neg` is what makes the one true overflow
// case -- `i64::MIN / -1`, whose true magnitude (2^63) does not fit in
// an `i64` -- come out correct rather than panicking: both operands are
// negative there, so the signs *agree* and no negation even happens;
// the unsigned quotient `2^63u64` is simply reinterpreted bit-for-bit
// as `i64`, which is already `i64::MIN` by two's-complement
// construction -- the same self-wrapping reinterpretation
// `add_impl`/`mul_impl`'s bitwise forms already rely on for their own
// overflow cases, not a special case bolted on here.
#[cfg(handler_div_variant = "bitwise")]
#[inline]
fn div_impl(a: i64, b: i64) -> i64 {
    assert!(b != 0, "attempt to divide by zero");
    let dividend = a.unsigned_abs();
    let divisor = b.unsigned_abs();
    let mut quotient: u64 = 0;
    let mut remainder: u64 = 0;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        remainder = (remainder << 1) | ((dividend >> i) & 1);
        if remainder >= divisor {
            remainder -= divisor;
            quotient |= 1 << i;
        }
    }
    let negative = (a < 0) != (b < 0);
    if negative {
        (quotient as i64).wrapping_neg()
    } else {
        quotient as i64
    }
}

// Phase 13e: `REM`'s own independent `handler_rem_variant` cfg. Same
// division-by-zero contract as `DIV` -- confirmed empirically during
// 13d's own research, not assumed identical just because the two
// opcodes are related: a one-line Rust program calling
// `10i64.wrapping_rem(0)` confirmed the real panic message is
// `"attempt to calculate the remainder with a divisor of zero"`, a
// genuinely different string from `DIV`'s own `"attempt to divide by
// zero"`, not a copy-paste guess.
#[cfg(handler_rem_variant = "direct")]
#[inline]
fn rem_impl(a: i64, b: i64) -> i64 {
    a.wrapping_rem(b)
}

// Restoring binary long division again, same algorithm `div_impl`'s
// own bitwise form already uses -- but this is a self-contained second
// copy of that loop, computing the remainder it leaves behind rather
// than the quotient it builds up, and deliberately not a call into
// `div_impl` to retrieve that remainder. Calling `div_impl` here would
// make `handler_rem_variant`'s own compiled form depend on whatever
// `handler_div_variant` happened to pick that build -- exactly the
// kind of cross-handler coupling `sub_impl`'s doc comment already
// rejected once for reusing `add_impl`, and the same reasoning applies
// here even though `DIV` and `REM` are mathematically related in a way
// `ADD` and `SUB` never were: the remainder is still its own
// independently-selected, independently-compiled computation, not a
// byproduct extracted from `DIV`'s build-time choice.
//
// Sign rule for truncating division's remainder: it takes the sign of
// the *dividend*, never the divisor (`-7 % 2 == -1`, `7 % -2 == 1`),
// unlike the quotient's "negative when signs disagree" rule above. The
// unsigned remainder this loop produces is always strictly less than
// `divisor`, which is at most `2^63` (`i64::MIN`'s own magnitude) --
// so it's always at most `2^63 - 1`, fits as a non-negative `i64` with
// room to spare, and negating it (when `a` is negative) can never
// overflow the way negating the quotient sometimes can. No
// `wrapping_neg` is needed here for that reason, though using it
// anyway would have been harmless.
#[cfg(handler_rem_variant = "bitwise")]
#[inline]
fn rem_impl(a: i64, b: i64) -> i64 {
    assert!(
        b != 0,
        "attempt to calculate the remainder with a divisor of zero"
    );
    let dividend = a.unsigned_abs();
    let divisor = b.unsigned_abs();
    let mut remainder: u64 = 0;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        remainder = (remainder << 1) | ((dividend >> i) & 1);
        if remainder >= divisor {
            remainder -= divisor;
        }
    }
    if a < 0 {
        -(remainder as i64)
    } else {
        remainder as i64
    }
}

// Phase 13f: `NEG`'s own independent `handler_neg_variant` cfg -- the
// first single-operand opcode this phase has touched (`ADD` through
// `REM` all combine two stack values; `NEG` only has one). That
// changes what "variant selection" is even varying -- there's no
// second operand whose role could shift, only one value and one
// output -- but it doesn't change the goal: two real, independently
// selected compiled forms for the same handler.
//
// A real pre-existing inconsistency found and fixed while doing this,
// not assumed away: the original handler body (both call sites, since
// Phase 1) was a bare `-v`, not `v.wrapping_neg()` the way every
// sibling integer opcode already goes through its own `wrapping_*`
// call (`ADD`/`SUB`/`MUL` via `add_impl`/`sub_impl`/`mul_impl`,
// `DIV`/`REM` via `div_impl`/`rem_impl`). Checked empirically, not
// assumed: `-v` on `i64::MIN` panics in a debug build (the profile
// `cargo test` uses) but silently wraps back to `i64::MIN` in a
// release build, since Rust's overflow checks are debug-only --
// a real, if narrow, pre-existing debug/release behavioral
// inconsistency, invisible until something actually negates
// `i64::MIN` at runtime. `neg_impl`'s `"direct"` form below fixes this
// in passing, by going through `wrapping_neg` like every sibling
// opcode already does, rather than leaving it as a separate
// inconsistency this phase would otherwise have had to carry forward
// into two now-selectable variants instead of fixing once.
//
// Phase 18 adds a third, "generated" value, the same shared
// `generate_chunked_subtractor` call (with `zero_a = true`) `sub_impl`'s
// own comment above describes -- no third `fn neg_impl` written here
// either.
#[cfg(handler_neg_variant = "direct")]
#[inline]
fn neg_impl(v: i64) -> i64 {
    v.wrapping_neg()
}

// Two's-complement negation specialized from `sub_impl`'s own
// ripple-borrow subtractor to a fixed "a" operand of all-zero bits --
// not a coincidental resemblance, the same way 13e's own doc comment
// already named `DIV`/`REM`'s kinship: negation *is* zero minus the
// value (`-v == 0 - v`; Rust's own standard library implements
// `wrapping_neg` internally the same way), not merely similar to it.
// With `abit` fixed at `0` throughout, `sub_impl`'s own borrow formula
// `(not_abit & (bbit | borrow)) | (bbit & borrow)` reduces
// algebraically to `bbit | borrow` (`not_abit` is always `1` when
// `abit` is always `0`), and its result formula `abit ^ bbit ^ borrow`
// reduces to `bbit ^ borrow`. Concretely, this copies `v`'s bits
// unchanged from the lowest bit up through (and including) the lowest
// set bit, then inverts every bit above that -- the textbook
// "copy through the first 1, invert the rest" two's-complement
// negation algorithm, a genuinely different computational shape from
// the other common identity (`(!v).wrapping_add(1)`, invert-then-add
// with carry propagation the *other* direction). Not a function call
// into `sub_impl` either, for the same reason 13e already gave for
// `REM` not calling `div_impl`: a call would make `handler_neg_variant`
// a function of whatever `handler_sub_variant` happened to pick that
// build, collapsing two axes meant to stay independent. Verified
// directly on `i64::MIN` (whose only set bit is bit 63: every lower
// bit copies through as `0`, bit 63 itself copies through as the `1`
// it already is since `borrow` is still `0` going into that last
// iteration, and the loop ends there -- reproducing `i64::MIN` exactly,
// the same self-consistent overflow-case behavior every other bitwise
// handler body in this phase already relies on) and on `0` (no bits
// set, `borrow` never becomes `1`, every bit copies through as `0`).
#[cfg(handler_neg_variant = "bitwise")]
#[inline]
fn neg_impl(v: i64) -> i64 {
    let bu = v as u64;
    let mut borrow = 0u64;
    let mut result = 0u64;
    let mut i = 0;
    while i < 64 {
        let bbit = (bu >> i) & 1;
        result |= (bbit ^ borrow) << i;
        borrow |= bbit;
        i += 1;
    }
    result as i64
}

// Phase 13g: `AND`/`OR`/`XOR`'s own independent cfgs, grouped into one
// phase rather than three separate ones (breaking 13a-13f's
// one-opcode-per-phase cadence, on purpose, named here rather than
// quietly done) -- see this group's shared design reasoning below,
// which is genuinely one insight applied three times, not three
// separate design questions each deserving their own write-up.
//
// **Why this phase's design question is different from every one
// before it.** `ADD` through `NEG` all had some cross-bit interaction
// to vary -- a carry or borrow chain, a shifting remainder, a
// propagating sign. `AND`/`OR`/`XOR` have none: each output bit
// depends only on the same-position input bits, completely
// independently of every other bit. A bit-by-bit loop over 64
// positions, the shape every arithmetic handler in this phase already
// uses, would add nothing real here -- it would just be the same
// single-bit operation repeated 64 times with no new state threading
// through it, busywork rather than a genuinely different computation.
//
// **What's actually different and real: De Morgan's laws.** `a & b ==
// !(!a | !b)` and `a | b == !(!a & !b)` are standard Boolean algebra
// identities, not invented for this project -- recoding one bitwise
// operator in terms of a *different* native operator plus `NOT` is
// exactly the building-block technique real-world "mixed boolean
// arithmetic" (MBA) obfuscation uses, so this phase's bitwise-op
// handlers are, for the first time, drawing on a technique with a name
// in the actual obfuscation literature rather than reconstructing
// arithmetic from first principles. `XOR` follows the same idea: `a ^
// b == (a | b) & !(a & b)` (true in exactly one of the two operands,
// not both) recodes it in terms of `OR`, `AND`, and `NOT` with no
// native `XOR` anywhere in its own compiled body.
//
// **Why using the other operators directly, rather than this
// project's own `or_impl`/`and_impl`, is not the coupling 13b already
// rejected.** `and_impl`'s bitwise form below uses Rust's raw `|` and
// `!` operators inline, not a call to `or_impl` -- the same
// "basic native ops are fine as internal primitives, calling another
// handler's own *selected* function is what collapses independence"
// line 13c's own `mul_impl` doc comment already drew (its bitwise form
// uses raw `wrapping_add` as a primitive, with zero dependency on
// whatever `handler_add_variant` picked that build). So even when,
// say, `handler_or_variant` happens to pick `"bitwise"` for `OR`
// itself in some build, `and_impl`'s own `"bitwise"` body still
// compiles its raw `|` as a plain native OR instruction regardless --
// there is no call edge between any of these three functions, and all
// three cfgs stay genuinely, independently selectable (8 real
// combinations of the three, same as every prior independent triple).
//
// Phase 18 adds a third, "generated" value to each of the three --
// build.rs's own `generate_chunked_bitop` writes each one fresh into
// `opcodes.rs`, applying the operator's native form across a random
// partition of the 64 bits and OR-combining the per-chunk results,
// rather than one whole-word instruction. No third `fn` written here
// for any of the three, same "nothing fixed to write" reasoning
// `add_impl`'s own comment gives for `ADD`'s third value -- see
// `generate_chunked_bitop`'s own doc comment in build.rs for why this
// is a real third shape despite there being no carry/borrow to
// generalize for these bit-position-independent opcodes.
#[cfg(handler_and_variant = "direct")]
#[inline]
fn and_impl(a: i64, b: i64) -> i64 {
    a & b
}

#[cfg(handler_and_variant = "bitwise")]
#[inline]
fn and_impl(a: i64, b: i64) -> i64 {
    !(!a | !b)
}

#[cfg(handler_or_variant = "direct")]
#[inline]
fn or_impl(a: i64, b: i64) -> i64 {
    a | b
}

#[cfg(handler_or_variant = "bitwise")]
#[inline]
fn or_impl(a: i64, b: i64) -> i64 {
    !(!a & !b)
}

#[cfg(handler_xor_variant = "direct")]
#[inline]
fn xor_impl(a: i64, b: i64) -> i64 {
    a ^ b
}

#[cfg(handler_xor_variant = "bitwise")]
#[inline]
fn xor_impl(a: i64, b: i64) -> i64 {
    (a | b) & !(a & b)
}

// Phase 13h: `SHL`/`SHR`'s own independent cfgs -- a genuinely
// different design question from 13g's, not a continuation of it.
// `AND`/`OR`/`XOR` are per-bit-independent: every output bit depends
// only on the *same-position* input bits, which is exactly why a
// bit-by-bit loop would have added nothing (13g's own doc comment
// covers why). A shift breaks that independence on purpose -- it
// moves bits *between* positions -- so a bit-by-bit reconstruction
// loop is, for the first time since `DIV`/`REM`, a real structural
// difference from a single hardware shift instruction rather than
// busywork.
//
// **Confirmed empirically before relying on it, not assumed**: a
// throwaway Rust program checked what `wrapping_shl`/`wrapping_shr`
// actually do with out-of-range shift amounts (negative, `>= 64`,
// `i64::MIN`/`i64::MAX`) -- they mask the shift amount to `(b as u32)
// & 63` rather than saturating or panicking (`b = 64` behaves exactly
// like `b = 0`; `b = -1` behaves exactly like `b = 63`, since `-1i64
// as u32 == 0xFFFF_FFFF` and `0xFFFF_FFFF & 63 == 63`), and
// `wrapping_shr` on `i64` is the *arithmetic* (sign-extending) right
// shift, not a logical one -- confirmed by shifting a negative value
// repeatedly and watching it converge to `-1` (all bits set), not `0`,
// as the shift amount approaches 63. Both `"bitwise"` forms below
// reproduce this masking explicitly, up front, rather than hoping
// their own bit-by-bit loop happens to agree with it by accident.
//
// **Using `<<`/`>>` as single-bit extraction primitives inside the
// loop is not circular**, for the same reason `mul_impl`'s own
// bitwise form already uses `wrapping_shl` as an internal primitive
// (building `MUL` out of per-bit `SHL`-by-a-loop-index steps) without
// that being a disguised reuse of `SHL` itself: the forbidden thing,
// throughout this whole phase, has only ever been calling *another
// handler's own cfg-selected function* (which would couple two
// independent axes together), never using a basic native operator as
// a building block. Extracting or placing one bit at a time via `(x
// >> pos) & 1` / `bit << pos` is such a primitive, not the variable-
// amount shift this phase is varying -- the actual difference in
// shape is the 64-iteration conditional reconstruction loop itself,
// which a single hardware shift instruction has no equivalent of.
#[cfg(handler_shl_variant = "direct")]
#[inline]
fn shl_impl(a: i64, b: i64) -> i64 {
    a.wrapping_shl(b as u32)
}

#[cfg(handler_shl_variant = "bitwise")]
#[inline]
fn shl_impl(a: i64, b: i64) -> i64 {
    let shift = (b as u32) & 63;
    let au = a as u64;
    let mut result = 0u64;
    let mut j: u32 = 0;
    while j < 64 {
        if j >= shift {
            let src_bit = (au >> (j - shift)) & 1;
            result |= src_bit << j;
        }
        j += 1;
    }
    result as i64
}

#[cfg(handler_shr_variant = "direct")]
#[inline]
fn shr_impl(a: i64, b: i64) -> i64 {
    a.wrapping_shr(b as u32)
}

// Arithmetic (sign-extending) right shift, reconstructed bit by bit:
// output bit `j` comes from source bit `j + shift` when that position
// is still within range, and from the source's own sign bit (bit 63)
// -- copied, not computed, since two's complement sign extension is
// defined as literally repeating that one bit -- for every position
// the shift pushed past the top. This is `SHR`'s own independent
// cfg, not `SHL`'s mirrored: it needs the extra sign-extension branch
// `SHL`'s own loop above never does, since `SHL` always vacates its
// low bits with plain `0`s while `SHR` vacates its high bits with a
// copy of whichever sign bit the original value already had.
#[cfg(handler_shr_variant = "bitwise")]
#[inline]
fn shr_impl(a: i64, b: i64) -> i64 {
    let shift = (b as u32) & 63;
    let au = a as u64;
    let sign_bit = (au >> 63) & 1;
    let mut result = 0u64;
    let mut j: u32 = 0;
    while j < 64 {
        let src_pos = j + shift;
        let src_bit = if src_pos < 64 {
            (au >> src_pos) & 1
        } else {
            sign_bit
        };
        result |= src_bit << j;
        j += 1;
    }
    result as i64
}

// Phase 13i: the first opcodes in this phase whose *result* is a
// `bool`, not an `i64` -- `EQ`/`NE`, bundled into one phase for the
// same reason `AND`/`OR`/`XOR` were: they share exactly one design
// insight, not two unrelated ones. Equality between two 64-bit values
// is, at bottom, "no bit position differs" -- so the "bitwise" form
// below doesn't reach for a single native `== 0` test on the XOR of
// the two values (that would just be the native equality compare
// again, one level removed); it reconstructs the test itself, folding
// every one of the 64 XORed bits into a single accumulator with a
// 64-iteration loop, a real different compiled shape from a single
// native compare instruction. The lone `== 0`/`!= 0` at the very end
// compares a single accumulator *bit* (always exactly 0 or 1, never
// anything else) to a constant -- the same kind of trivial single-bit
// primitive `SHL`/`SHR`'s own loops already used for `j >= shift`,
// not a reuse of the 64-bit equality test this phase is varying.
//
// Phase 18 adds a third, "generated" value to both `EQ` and `NE` --
// build.rs's own `generate_chunked_fold` folds a random partition's
// worth of chunks of the XORed difference instead of 64 individual
// bits, the same coarser-grained-but-honestly-equivalent fold
// `generate_chunked_bitop`'s own comment describes for `AND`/`OR`/
// `XOR` above. No third `fn eq_impl`/`fn ne_impl` written here.
#[cfg(handler_eq_variant = "direct")]
#[inline]
fn eq_impl(a: i64, b: i64) -> bool {
    a == b
}

#[cfg(handler_eq_variant = "bitwise")]
#[inline]
fn eq_impl(a: i64, b: i64) -> bool {
    let diff = (a as u64) ^ (b as u64);
    let mut acc = 0u64;
    let mut i = 0;
    while i < 64 {
        acc |= (diff >> i) & 1;
        i += 1;
    }
    acc == 0
}

#[cfg(handler_ne_variant = "direct")]
#[inline]
fn ne_impl(a: i64, b: i64) -> bool {
    a != b
}

// `NE`'s own independent cfg -- a self-contained second copy of
// `eq_impl`'s own XOR-then-fold loop above, not a function call into
// `eq_impl`. Calling `eq_impl` and negating its result would couple
// `NE`'s variant selection to `EQ`'s own choice (if `handler_eq_variant`
// picks `"direct"` for some build, `NE`'s `"bitwise"` body would
// silently stop being bitwise too) -- exactly the cross-handler
// coupling 13b already rejected for building `SUB` from `ADD`, and if
// anything a tighter, more tempting-to-take shortcut here than that
// one was, since `NE` truly is just `!EQ` mathematically (an even
// closer identity than `DIV`/`REM`'s shared division process, which
// itself was only allowed as two independent *copies* of one loop
// shape, never a call from one into the other).
#[cfg(handler_ne_variant = "bitwise")]
#[inline]
fn ne_impl(a: i64, b: i64) -> bool {
    let diff = (a as u64) ^ (b as u64);
    let mut acc = 0u64;
    let mut i = 0;
    while i < 64 {
        acc |= (diff >> i) & 1;
        i += 1;
    }
    acc != 0
}

// Phase 13j: `CMP_LT`/`CMP_LE`/`CMP_GT`/`CMP_GE` -- the four ordering
// comparisons, a genuinely different design question from 13i's
// `EQ`/`NE`. Equality is symmetric and sign-independent: "no bit
// differs" doesn't care which operand is which, or whether either one
// is negative. Ordering is neither -- two's complement's sign bit
// means a value's raw bit pattern does *not* sort the same way its
// signed meaning does (e.g. `-1i64`'s raw bits, all-ones, are the
// *largest* possible `u64`, even though `-1 < 0`), so a genuinely
// different second form has to actually confront that, not just fold
// bits the way `EQ`/`NE` could.
//
// **Confirmed empirically before relying on it, not assumed** -- the
// same discipline `DIV`/`REM`'s panic contract, `NEG`'s debug/release
// gap, and `SHL`/`SHR`'s masking/sign-extension were each checked
// under, rather than assumed, before writing a "bitwise" body into
// stone: a throwaway Rust program verified that XORing both operands'
// sign bit (`^ 0x8000_0000_0000_0000`) before comparing them as plain
// `u64`s recovers the correct signed ordering, across every signed/
// unsigned-boundary edge case (`i64::MIN`, `i64::MIN + 1`, `-1`, `0`,
// `1`, `i64::MAX`, all paired with each other) and 200,000 random
// pairs -- this is the standard "sign-bias" trick radix sorts and
// some comparator hardware use for signed integers, not something
// invented from scratch for this phase.
//
// Each of the four functions below is its own fully self-contained
// 64-iteration MSB-first bit-serial magnitude comparator over the
// sign-bias-corrected operands -- a real hardware-comparator-style
// computational shape, genuinely different from a single native
// `cmp`-and-branch instruction, the same bar every "bitwise" body in
// this phase has been held to. None of the four calls any of the
// other three's function, or `eq_impl`/`ne_impl`'s -- each reimplements
// the same loop shape independently, specialized only in which branch
// value it returns when a differing bit is found and what it returns
// if the loop runs to completion (meaning the two operands were
// exactly equal). Calling, say, `gt_impl` as `lt_impl` with its
// arguments swapped would couple `GT`'s variant selection to `LT`'s
// own choice -- the same cross-handler coupling 13b already rejected
// for building `SUB` from `ADD`, now with four closely related
// functions instead of two, which makes it a more tempting shortcut
// to take, not a safer one.
//
// Phase 18 adds a third, "generated" value to all four -- build.rs's
// own `generate_chunked_comparator` generalizes the same sign-bias-
// corrected MSB-first scan to a random partition of chunks instead of
// 64 individual bits, returning at the first chunk (most significant
// first) where the two operands' extracted values differ. No third
// `fn lt_impl`/`fn le_impl`/`fn gt_impl`/`fn ge_impl` written here,
// same reasoning as every other opcode in this file that got a third
// value this phase.
#[cfg(handler_lt_variant = "direct")]
#[inline]
fn lt_impl(a: i64, b: i64) -> bool {
    a < b
}

#[cfg(handler_lt_variant = "bitwise")]
#[inline]
fn lt_impl(a: i64, b: i64) -> bool {
    let au = (a as u64) ^ 0x8000_0000_0000_0000;
    let bu = (b as u64) ^ 0x8000_0000_0000_0000;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return bbit != 0;
        }
    }
    false
}

#[cfg(handler_le_variant = "direct")]
#[inline]
fn le_impl(a: i64, b: i64) -> bool {
    a <= b
}

#[cfg(handler_le_variant = "bitwise")]
#[inline]
fn le_impl(a: i64, b: i64) -> bool {
    let au = (a as u64) ^ 0x8000_0000_0000_0000;
    let bu = (b as u64) ^ 0x8000_0000_0000_0000;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return bbit != 0;
        }
    }
    true
}

#[cfg(handler_gt_variant = "direct")]
#[inline]
fn gt_impl(a: i64, b: i64) -> bool {
    a > b
}

#[cfg(handler_gt_variant = "bitwise")]
#[inline]
fn gt_impl(a: i64, b: i64) -> bool {
    let au = (a as u64) ^ 0x8000_0000_0000_0000;
    let bu = (b as u64) ^ 0x8000_0000_0000_0000;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return abit != 0;
        }
    }
    false
}

#[cfg(handler_ge_variant = "direct")]
#[inline]
fn ge_impl(a: i64, b: i64) -> bool {
    a >= b
}

#[cfg(handler_ge_variant = "bitwise")]
#[inline]
fn ge_impl(a: i64, b: i64) -> bool {
    let au = (a as u64) ^ 0x8000_0000_0000_0000;
    let bu = (b as u64) ^ 0x8000_0000_0000_0000;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return abit != 0;
        }
    }
    true
}

// Phase 13k: the first opcodes in this phase to touch the float
// (`f64`) family rather than `i64`/`bool` -- `FNEG`/`FSUB`, a
// genuinely different design question from every integer handler
// before them. Two's complement negation/subtraction have exact,
// finite bit-level algorithms (ripple-borrow, specialized for `NEG`)
// because integers are exact; IEEE 754 `f64` arithmetic is not --
// addition, subtraction, multiplication and division all require
// exponent alignment, mantissa shifting, and *rounding* to the
// nearest representable value, with their own NaN/infinity/subnormal
// propagation rules on top. Hand-rolling a from-scratch software
// implementation of that correctly is a real, substantial, genuinely
// error-prone undertaking in its own right (it's why real compilers
// and CPUs lean on carefully-validated soft-float libraries rather
// than ad hoc code) -- not a reasonable thing to improvise at this
// phase's own pace, and not attempted here. What *is* available,
// safely, for exactly these two opcodes: IEEE 754 defines negation as
// nothing more than flipping the sign bit -- a real, different
// compiled shape (an XOR on the raw bit pattern) from the native
// unary-minus instruction, not an approximation of it.
//
// **Confirmed empirically before relying on it, not assumed** -- the
// same discipline every prior "bitwise" body in this phase was held
// to: a throwaway Rust program checked `f64::from_bits(x.to_bits() ^
// 0x8000_0000_0000_0000)` against native `-x` *bit-for-bit* (`to_bits()`
// equality, not `==`, since `NaN != NaN` under `==` even when the
// exact representations genuinely match) across zero, negative zero,
// infinities, both quiet- and signalling-shaped NaN bit patterns,
// subnormals, and 1,000,000+ random raw bit patterns -- zero
// mismatches. `FSUB`'s own independent cfg builds on that same
// confirmed fact rather than calling `fneg_impl` (which would couple
// `FSUB`'s variant selection to `FNEG`'s own choice, the same
// cross-handler coupling 13b already rejected for `SUB`-from-`ADD`):
// its own self-contained sign-bit flip, followed by the plain native
// `+` operator -- a real different instruction sequence (flip-then-
// add vs. a single native subtract) from the `"direct"` variant,
// confirmed bit-for-bit identical to native `a - b` across the same
// edge cases and two independent million-plus-pair random sweeps for
// every *non*-NaN-involving pair. A second real finding, caught while
// writing that very verification rather than assumed away: when `b`
// is NaN-shaped, `a - b` and `a + (-b)` can land on two *different*
// NaN bit patterns (differing only in the NaN's own otherwise-
// meaningless sign bit) under an unoptimized build -- present with
// plain `rustc` and no `-O`, gone once `-O` is added. Not a
// correctness bug: IEEE 754 assigns no meaning to a NaN's sign bit or
// payload through arithmetic, so "NaN stays NaN" is the only
// guarantee either form owes, and both always keep it; see this
// file's own `fsub_results_equivalent` test helper, which checks
// exactly that guarantee rather than a stronger, accidental one — the
// same kind of correction `rem_impl`'s `i64::MIN % -1` edge case and
// `neg_impl`'s debug/release gap already needed earlier in this
// phase. (A tempting third candidate, writing `FADD`
// as `-((-a) + (-b))`, was tried and empirically rejected: 941
// mismatches out of 2,000,000 random pairs, so it does not belong
// here -- see the "What's next" note below for the honest account of
// everything attempted for `FADD`/`FMUL`/`FDIV`/`FREM` and why none
// of it held up.)
#[cfg(handler_fneg_variant = "direct")]
#[inline]
fn fneg_impl(v: f64) -> f64 {
    -v
}

#[cfg(handler_fneg_variant = "bitwise")]
#[inline]
fn fneg_impl(v: f64) -> f64 {
    f64::from_bits(v.to_bits() ^ 0x8000_0000_0000_0000)
}

#[cfg(handler_fsub_variant = "direct")]
#[inline]
fn fsub_impl(a: f64, b: f64) -> f64 {
    a - b
}

#[cfg(handler_fsub_variant = "bitwise")]
#[inline]
fn fsub_impl(a: f64, b: f64) -> f64 {
    let neg_b = f64::from_bits(b.to_bits() ^ 0x8000_0000_0000_0000);
    a + neg_b
}

// Phase 13l: `FCMP_EQ`/`FCMP_NE`/`FCMP_LT`/`FCMP_LE`/`FCMP_GT`/`FCMP_GE`
// -- the float comparison family, and a genuinely different design
// question from 13k's `FNEG`/`FSUB` even though both touch `f64`.
// Float *arithmetic* has no exact finite bit-level algorithm (real
// rounding is involved, which is why `FADD`/`FMUL`/`FDIV`/`FREM` were
// honestly deferred rather than faked). Float *comparison* is
// different: IEEE 754 orders finite, non-NaN `f64` values exactly the
// way their sign-magnitude bit pattern would suggest, once two
// wrinkles are corrected for -- the same wrinkles 13j's integer `LT`/
// `LE`/`GT`/`GE` had to confront for two's-complement's sign bit, now
// for a different encoding. This is the standard technique behind
// float-aware radix sorts (often credited to Michael Herf): (1) a
// positive float's raw bits already sort correctly as unsigned
// integers, so set its sign bit to make it compare as "greater than
// any negative"; (2) a negative float's raw bits sort *backwards*
// (more negative = numerically smaller but bit-pattern-larger, the
// mirror image of two's complement), so flip every bit instead of
// just one. Neither step touches rounding -- it's a pure bit
// transform of an already-exact representation, not a recomputation
// of an inexact one, which is exactly why this phase can do float
// comparisons safely while it can't yet do float addition.
//
// **A real bug found and fixed before relying on this, not assumed
// correct** -- the same discipline every "bitwise" body in this phase
// has been held to caught a genuine mistake here: the two-step
// transform above, applied naively, disagrees with native `==` on
// `0.0` vs. `-0.0` (IEEE 754 defines them as equal; their raw bit
// patterns, `0x0` and `0x8000...0`, are not the same, and are not
// even each other's bitwise-NOT, so step (1) vs. step (2) sends them
// to two different transformed values that don't compare equal as
// `u64`s). Fixed by normalizing signed zero to one canonical bit
// pattern (plain `0`) before the sign-dependent transform runs at
// all. Re-verified clean after the fix, via a throwaway scratchpad
// program, across the full all-pairs product of 22 special values
// (zero, negative zero, both infinities, quiet- and signalling-shaped
// NaN bit patterns, subnormals, `f64::MIN`/`MAX`) and 1,000,000
// random raw-bit-pattern pairs, checked against all six native
// comparisons at once -- zero mismatches, confirmed under *both*
// optimized (`-O`) and unoptimized (plain `rustc`) compilation. That
// second check mattered: 13k's `FSUB` turned out to have a real
// unoptimized-build-only divergence (a NaN's sign bit propagating
// differently depending on optimization level), so this phase could
// not assume float-related bit tricks are automatically safe across
// optimization levels just because they were confirmed once under
// `-O` -- it had to check unoptimized compilation again here, and
// did, before writing this comment.
//
// NaN is handled by never letting the bit transform see it in the
// first place. IEEE 754 defines every ordered comparison against NaN
// as "unordered": `==`, `<`, `<=`, `>`, `>=` are all false when either
// operand is NaN, and only `!=` is true. Each function below checks
// `is_nan()` on both operands up front and returns that fixed answer
// immediately when either is NaN, rather than ever feeding a NaN's
// bit pattern through the ordering transform -- a NaN's sign bit and
// payload carry no ordering meaning under IEEE 754 (the same fact
// `FSUB`'s own NaN finding in 13k already relied on), so there is
// nothing for the transform to correctly recover there, only ways to
// get it wrong.
//
// Each of the six functions below is its own fully self-contained
// NaN-check-then-transform-then-64-iteration-MSB-first-bit-serial-
// comparator, independently reimplementing the same shape rather than
// calling each other or `eq_impl`/`ne_impl`/`lt_impl`/`le_impl`/
// `gt_impl`/`ge_impl` (which operate on `i64`, not `f64`, and couldn't
// be called here even if that weren't also forbidden cross-handler
// coupling) -- continuing the exact rule 13j already established for
// the closely-related integer quadruple, now across six functions
// instead of four. The comparator loop itself never uses a native
// multi-bit comparison on the transformed `u64` keys, matching the
// same "no native compare hiding inside the bitwise body" bar 13j's
// integer comparators were held to, rather than taking the simpler
// (and separately confirmed-correct) shortcut of a single native
// `u64 <` on the transformed keys.
#[cfg(handler_feq_variant = "direct")]
#[inline]
fn feq_impl(a: f64, b: f64) -> bool {
    a == b
}

#[cfg(handler_feq_variant = "bitwise")]
#[inline]
fn feq_impl(a: f64, b: f64) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let araw = a.to_bits();
    let araw = if araw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { araw };
    let au = if araw & 0x8000_0000_0000_0000 != 0 { !araw } else { araw | 0x8000_0000_0000_0000 };
    let braw = b.to_bits();
    let braw = if braw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { braw };
    let bu = if braw & 0x8000_0000_0000_0000 != 0 { !braw } else { braw | 0x8000_0000_0000_0000 };
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return false;
        }
    }
    true
}

#[cfg(handler_fne_variant = "direct")]
#[inline]
fn fne_impl(a: f64, b: f64) -> bool {
    a != b
}

#[cfg(handler_fne_variant = "bitwise")]
#[inline]
fn fne_impl(a: f64, b: f64) -> bool {
    if a.is_nan() || b.is_nan() {
        return true;
    }
    let araw = a.to_bits();
    let araw = if araw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { araw };
    let au = if araw & 0x8000_0000_0000_0000 != 0 { !araw } else { araw | 0x8000_0000_0000_0000 };
    let braw = b.to_bits();
    let braw = if braw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { braw };
    let bu = if braw & 0x8000_0000_0000_0000 != 0 { !braw } else { braw | 0x8000_0000_0000_0000 };
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return true;
        }
    }
    false
}

#[cfg(handler_flt_variant = "direct")]
#[inline]
fn flt_impl(a: f64, b: f64) -> bool {
    a < b
}

#[cfg(handler_flt_variant = "bitwise")]
#[inline]
fn flt_impl(a: f64, b: f64) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let araw = a.to_bits();
    let araw = if araw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { araw };
    let au = if araw & 0x8000_0000_0000_0000 != 0 { !araw } else { araw | 0x8000_0000_0000_0000 };
    let braw = b.to_bits();
    let braw = if braw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { braw };
    let bu = if braw & 0x8000_0000_0000_0000 != 0 { !braw } else { braw | 0x8000_0000_0000_0000 };
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return bbit != 0;
        }
    }
    false
}

#[cfg(handler_fle_variant = "direct")]
#[inline]
fn fle_impl(a: f64, b: f64) -> bool {
    a <= b
}

#[cfg(handler_fle_variant = "bitwise")]
#[inline]
fn fle_impl(a: f64, b: f64) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let araw = a.to_bits();
    let araw = if araw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { araw };
    let au = if araw & 0x8000_0000_0000_0000 != 0 { !araw } else { araw | 0x8000_0000_0000_0000 };
    let braw = b.to_bits();
    let braw = if braw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { braw };
    let bu = if braw & 0x8000_0000_0000_0000 != 0 { !braw } else { braw | 0x8000_0000_0000_0000 };
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return bbit != 0;
        }
    }
    true
}

#[cfg(handler_fgt_variant = "direct")]
#[inline]
fn fgt_impl(a: f64, b: f64) -> bool {
    a > b
}

#[cfg(handler_fgt_variant = "bitwise")]
#[inline]
fn fgt_impl(a: f64, b: f64) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let araw = a.to_bits();
    let araw = if araw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { araw };
    let au = if araw & 0x8000_0000_0000_0000 != 0 { !araw } else { araw | 0x8000_0000_0000_0000 };
    let braw = b.to_bits();
    let braw = if braw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { braw };
    let bu = if braw & 0x8000_0000_0000_0000 != 0 { !braw } else { braw | 0x8000_0000_0000_0000 };
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return abit != 0;
        }
    }
    false
}

#[cfg(handler_fge_variant = "direct")]
#[inline]
fn fge_impl(a: f64, b: f64) -> bool {
    a >= b
}

#[cfg(handler_fge_variant = "bitwise")]
#[inline]
fn fge_impl(a: f64, b: f64) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let araw = a.to_bits();
    let araw = if araw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { araw };
    let au = if araw & 0x8000_0000_0000_0000 != 0 { !araw } else { araw | 0x8000_0000_0000_0000 };
    let braw = b.to_bits();
    let braw = if braw & 0x7fff_ffff_ffff_ffff == 0 { 0 } else { braw };
    let bu = if braw & 0x8000_0000_0000_0000 != 0 { !braw } else { braw | 0x8000_0000_0000_0000 };
    let mut i = 64;
    while i > 0 {
        i -= 1;
        let abit = (au >> i) & 1;
        let bbit = (bu >> i) & 1;
        if abit != bbit {
            return abit != 0;
        }
    }
    true
}

// Phase 13m: `BITNOT`/`NOT` -- the last two opcodes in this phase's
// non-float set, done last because both only have exactly one native
// operator to begin with (`!`), unlike `AND`/`OR`/`XOR` (13g), which
// could recode each other via De Morgan's laws precisely because all
// three operators already existed to recombine. There's no second
// native operator to borrow here, so each needed its own, narrower
// answer to "what else, concretely, computes this" rather than a
// shared trick.
//
// `BITNOT` operates on the full 64-bit `i64` domain, the same domain
// `SHL`/`SHR`/`EQ`/`NE`/`LT`/`LE`/`GT`/`GE` already reconstruct bit by
// bit rather than reach for one alternate native instruction. A
// single-expression candidate was considered and rejected before
// writing anything here: `x ^ -1i64` is literally what two's-
// complement bitwise NOT already reduces to on hardware with no
// dedicated NOT opcode, which puts it too close to the same "clever
// recombination that's secretly still the same operation" trap
// `FADD`'s rejected `-((-a)+(-b))` fell into in 13k -- not proven
// unsafe the way that candidate was (there's no rounding, overflow,
// or sign asymmetry here to trip on), but not clearly a *different
// compiled shape* either, which is the actual bar every "bitwise"
// body in this phase has been held to, not just "produces the same
// answer." What's shipped instead: a 64-iteration bit-serial loop
// that flips and reassembles each bit individually (`bit ^ 1` as the
// single-bit primitive -- a basic native op used as an internal
// building block, the same precedent `shl_impl`/`shr_impl`'s
// single-bit `<<`/`>>` extraction already set in 13h), a real,
// different instruction sequence -- a loop with no whole-word NOT or
// XOR-against-all-ones anywhere in it -- from the native unary `!`.
//
// `NOT` operates on `bool`, a two-value domain with genuinely only
// one bit of information -- the narrowest case this phase has faced,
// narrower even than `EQ`/`NE`'s 64-bit fold. Its "bitwise" form
// casts through `u8`, XORs against `1`, then compares back to
// nonzero: a real different instruction sequence (an extend, an XOR,
// and a compare) from a single native boolean-negation instruction --
// the same "recode via a different native operator" move already
// used for `AND`/`OR`/`XOR`, just with only one other operator (`^`)
// available to reach for instead of the three-way De Morgan swap 13g
// had.
//
// Neither calls the other, or any other handler's own function --
// the same independence rule every prior opcode in this phase has
// kept.
//
// Phase 18 adds a third, "generated" value to `BITNOT` alone, not
// `NOT` -- the same `generate_chunked_bitop` generator `AND`/`OR`/`XOR`
// use above, with `ChunkedBitOp::Not` selecting its one-operand form.
// `NOT`'s own single-`bool` domain has no 2-to-8-chunk partition of 64
// bits to pick in the first place (build.rs's own `HANDLER_NOT_VARIANTS`
// comment says so explicitly) -- it keeps its original two values, not
// a third one skipped by oversight.
#[cfg(handler_bitnot_variant = "direct")]
#[inline]
fn bitnot_impl(x: i64) -> i64 {
    !x
}

#[cfg(handler_bitnot_variant = "bitwise")]
#[inline]
fn bitnot_impl(x: i64) -> i64 {
    let xu = x as u64;
    let mut result = 0u64;
    let mut i = 0;
    while i < 64 {
        let bit = (xu >> i) & 1;
        result |= (bit ^ 1) << i;
        i += 1;
    }
    result as i64
}

#[cfg(handler_not_variant = "direct")]
#[inline]
fn not_impl(v: bool) -> bool {
    !v
}

#[cfg(handler_not_variant = "bitwise")]
#[inline]
fn not_impl(v: bool) -> bool {
    (v as u8 ^ 1) != 0
}

// Phase 13n: `FREM`, the first of the four float-arithmetic opcodes
// honestly deferred back in 13k, picked up now that the owner decided
// the real soft-float engineering cost is worth paying, starting
// hardest-first per their own standing instruction. `FREM` is the
// hardest of the four for a reason specific to it: `FADD`/`FMUL`/
// `FDIV` all need genuine *rounding* (IEEE 754 round-to-nearest-even
// on an inexact mathematical result), which is the well-trodden
// "exponent-align, wide-multiply-or-divide, round via guard/round/
// sticky bits" territory every soft-float library implements the same
// way. `FREM` doesn't need rounding at all -- the IEEE remainder of
// two exactly-representable finite floats is itself always exactly
// representable, a real mathematical fact this phase leaned on rather
// than assumed -- but getting that *exact* value out requires a
// genuinely different kind of work: a multi-step reduction that can
// take anywhere from zero to roughly two thousand iterations depending
// on how far apart the two operands' binary exponents are (the full
// range of a finite `f64` exponent), each iteration operating on raw
// significand bits rather than one wide single-shot operation the way
// multiply or divide can. That open-ended iteration count, plus needing
// to get subnormal-result reconstruction exactly right with no
// rounding to paper over a one-bit mistake, is why this one was judged
// hardest rather than `FDIV`.
//
// The algorithm (the same one real libm `fmod` implementations use,
// just written here with native 64-bit integers instead of the
// two-32-bit-word split older C implementations needed before 64-bit
// integer types were standard): decompose both operands into a signed
// binary exponent and a 53-bit significand with the implicit leading
// bit explicitly set (subnormal inputs get normalized the same way,
// just starting from a different base exponent). Then reduce the
// dividend's significand through a restoring-division-style loop --
// the same "compare, conditionally subtract, then shift" shape this
// project's own integer `div_impl`/`rem_impl` bitwise bodies already
// use (13c/13d), just operating on the significand-with-tracked-
// exponent representation instead of a plain integer -- bringing the
// dividend's exponent down to the divisor's one bit at a time. What's
// left afterward is the exact remainder's significand at the
// divisor's exponent, which is then renormalized (or, for a small
// enough result, deliberately left denormalized into the subnormal
// encoding) and reassembled into the final `f64` bit pattern with the
// original dividend's sign -- IEEE 754 defines `fmod`'s result as
// always taking the sign of its first operand, confirmed empirically
// below rather than assumed.
//
// **Confirmed empirically before relying on it, not assumed correct**
// -- the same discipline every "bitwise" body in this project has
// been held to, now exercised on a genuinely new category of
// algorithm rather than a known trick: a throwaway scratchpad program
// implementing exactly this algorithm was checked against native `%`
// bit-for-bit (treating "both NaN" as equivalent the same way 13k's
// `fsub_results_equivalent` already established, since NaN's exact
// bit pattern carries no required meaning) across the full all-pairs
// product of a hand-picked special-value set (signed zero, both
// infinities, several NaN shapes, subnormals, extreme magnitudes),
// a deliberately targeted set of near-threshold and exact-multiple
// cases (to directly exercise the `|a| < |b|` early return, the
// exact-zero-remainder case, and subnormal-result reconstruction),
// 2,000,000 random raw-bit-pattern pairs (stressing extreme exponent
// gaps and every special-value category at once), and a second
// 1,000,000-pair random pass using realistic, everyday-looking
// magnitudes rather than raw bits (so the "ordinary application code"
// distribution is covered too, not only extreme ones) -- 0 mismatches
// across all ~3,000,000+ checks, confirmed under *both* optimized
// (`-O`) and unoptimized (plain `rustc`) compilation, the same two-
// optimization-level check 13k's `FSUB` finding and 13l's comparison-
// trick re-check both showed this phase can no longer skip for
// anything float-related.
//
// `decompose`/`assemble` are nested inside `frem_impl`'s own
// "bitwise" body rather than defined as separate top-level functions
// -- keeping them genuinely private to this one handler's own second
// form (the same self-containment every opcode in this phase has
// kept, not shared general-purpose float-decomposition infrastructure
// other handlers could end up quietly depending on) and avoiding a
// dead-code warning on whichever build picks `"direct"` instead.
#[cfg(handler_frem_variant = "direct")]
#[inline]
fn frem_impl(a: f64, b: f64) -> f64 {
    a % b
}

#[cfg(handler_frem_variant = "bitwise")]
fn frem_impl(a: f64, b: f64) -> f64 {
    // Returns (exp, mant) with mant always a 53-bit value, bit 52
    // set, such that |value| == mant as f64 * 2^(exp - 52). Caller
    // must never pass a zero or non-finite bit pattern.
    fn decompose(bits: u64) -> (i64, u64) {
        let exp_field = ((bits >> 52) & 0x7FF) as i64;
        let mant_field = bits & 0x000F_FFFF_FFFF_FFFF;
        if exp_field == 0 {
            let mut mant = mant_field;
            let mut exp: i64 = -1022;
            while mant & (1u64 << 52) == 0 {
                mant <<= 1;
                exp -= 1;
            }
            (exp, mant)
        } else {
            (exp_field - 1023, mant_field | (1u64 << 52))
        }
    }

    // Inverse of `decompose`, with exact (never rounded) subnormal
    // flushing -- exact because `frem_impl`'s own remainder
    // construction never produces a value needing more precision than
    // the target encoding has room for, confirmed by this very
    // function's zero-mismatch empirical record above.
    fn assemble(sign: bool, mut exp: i64, mut mant: u64) -> f64 {
        if mant == 0 {
            return if sign { -0.0 } else { 0.0 };
        }
        while mant & (1u64 << 52) == 0 {
            mant <<= 1;
            exp -= 1;
        }
        while mant >= (1u64 << 53) {
            mant >>= 1;
            exp += 1;
        }
        let mut exp_field = exp + 1023;
        if exp_field <= 0 {
            let shift = (1 - exp_field) as u32;
            if shift >= 64 {
                return if sign { -0.0 } else { 0.0 };
            }
            mant >>= shift;
            exp_field = 0;
        } else if exp_field >= 0x7FF {
            return if sign { f64::NEG_INFINITY } else { f64::INFINITY };
        }
        let mant_field = if exp_field == 0 { mant } else { mant & 0x000F_FFFF_FFFF_FFFF };
        let bits = ((sign as u64) << 63) | ((exp_field as u64) << 52) | mant_field;
        f64::from_bits(bits)
    }

    if a.is_nan() || b.is_nan() {
        return f64::NAN;
    }
    if a.is_infinite() {
        return f64::NAN;
    }
    if b == 0.0 {
        return f64::NAN;
    }
    if b.is_infinite() {
        return a;
    }
    if a == 0.0 {
        return a;
    }

    let a_sign = a.is_sign_negative();
    let (a_exp0, a_mant0) = decompose(a.to_bits());
    let (b_exp, b_mant) = decompose(b.to_bits());

    if (a_exp0, a_mant0) < (b_exp, b_mant) {
        return a;
    }

    let mut rem_mant = a_mant0;
    let mut rem_exp = a_exp0;
    while rem_exp > b_exp {
        if rem_mant >= b_mant {
            rem_mant -= b_mant;
        }
        rem_mant <<= 1;
        rem_exp -= 1;
    }
    if rem_mant >= b_mant {
        rem_mant -= b_mant;
    }
    assemble(a_sign, rem_exp, rem_mant)
}

// Phase 13o: `FDIV`, the second of the four float-arithmetic opcodes,
// and the first in this phase that actually needs real IEEE 754
// rounding -- the thing `FREM` (13n) specifically got to skip. Unlike
// `FREM`'s open-ended exponent-driven reduction, `FDIV`'s own
// restoring-division loop is bounded by mantissa width alone (at most
// 54 iterations, not ~2000), but every one of those bits has to be
// combined into a single correctly-rounded answer via guard and
// sticky bits, including through the subnormal boundary -- the part
// this phase had never had to do before.
//
// The algorithm: decompose both operands into (signed exponent,
// 53-bit significand with the implicit bit set) exactly as `FREM`
// already does. Since both significands lie in `[2^52, 2^53)`, their
// true ratio `Q = a_mant / b_mant` always lies in `(0.5, 2)` -- never
// zero, never exactly 2. If `a_mant >= b_mant`, `Q` is in `[1, 2)`
// and its leading bit (the "ones" place) is a forced `1`; the
// restoring-division loop below then generates `Q`'s remaining 53
// fractional bits directly (52 mantissa-continuation bits plus 1
// guard bit). If `a_mant < b_mant`, `Q` is in `(0.5, 1)`, so its
// *first* fractional bit is itself a forced `1` (this is what "greater
// than one half" means in binary) -- the loop has to run one bit
// longer here (54 iterations, not 53) to throw that forced bit away
// and still come out with 52 mantissa-continuation bits plus a guard
// bit, and the result's exponent is one lower than in the other case
// to account for the extra implicit left-shift. Both branches are the
// same "compare the shifting remainder against the divisor, subtract
// and record a 1 if it fits, otherwise record a 0, then shift" loop
// `div_impl`/`rem_impl`'s own bitwise bodies and `frem_impl`'s
// reduction loop already use -- not a new algorithm family, the same
// one applied to a significand-with-tracked-exponent instead of a
// plain integer, same as `frem_impl`'s own doc comment already notes
// for its own loop.
//
// After the loop, `full_q` packs the implicit leading `1` and all 53
// generated bits into one 54-bit integer. For a *normal*-range result
// (exponent `>= -1022`, this project's own normal/subnormal boundary,
// matching `decompose`'s convention), the top 53 bits of `full_q` are
// the candidate mantissa, the bottom bit is the guard bit, and
// whatever nonzero remainder is left over after the loop (`sticky_tail`)
// is the sticky bit -- textbook round-to-nearest-even from here: round
// up only if the guard bit is set *and* (the sticky bit is set, or the
// candidate mantissa's own low bit is set, i.e. round-to-even on an
// exact tie). A round-up can carry the candidate mantissa all the way
// to `2^53`; `pack` below renormalizes that one case by shifting right
// once and bumping the exponent, the same single-step fixup a round-up
// carry out of the top of any fixed-width adder needs.
//
// For a result that underflows the normal range, the exact same guard/
// sticky construction is re-run at a *coarser*, exponent-independent
// grid: `s = -1022 - exp_result` bits of what would have been
// mantissa precision are pushed below the rounding boundary instead of
// discarded outright, exactly the "fewer significant bits survive the
// deeper the underflow" shape gradual underflow is defined to have.
// This was the one real design mistake caught before any of this
// shipped (see the verification note below) -- the first version
// mistakenly shifted the *rounded* result back left by `s` before
// handing it to `pack`, which is backwards: the correctly-rounded
// subnormal significand is just the smaller, already-shifted `kept`
// value itself, used directly against the fixed subnormal exponent
// `-1022`, with no further shift. `pack` is intentionally the same
// single small function for both the normal and subnormal paths (sign,
// exponent, mantissa in) -- it doesn't know or care which path produced
// its input, the same "one assembly step, not two" design `frem_impl`'s
// own `assemble` already uses.
//
// **A real design mistake caught before trusting this, not found by
// luck** -- unlike `FREM`'s clean first-pass empirical record, the
// subnormal-shift direction bug described above was caught while
// *deriving* the algorithm on paper, by checking a concrete boundary
// case (the largest value that should round to the smallest subnormal,
// worked out by hand, exponent by exponent) before any code was
// written against it, rather than by a scratchpad program's mismatch
// count after the fact. The scratchpad program itself (implementing
// the corrected version) then came out bit-for-bit correct on its
// first run: an all-pairs sweep over a hand-picked special-value set
// (signed zero, both infinities, several NaN shapes, the smallest and
// largest subnormals, `f64::MAX`/`MIN_POSITIVE`), a deliberately
// targeted set exercising the subnormal and overflow boundaries
// directly, 5,000,000 random raw-bit-pattern pairs, 2,000,000
// realistic-magnitude random pairs, and a further 2,000,000 pairs
// deliberately constructed with a wide dividend/divisor exponent gap
// to force subnormal and zero *results* specifically (the boundary
// this handler's own rounding logic is riskiest around) -- 0
// mismatches across all ~9,000,000 checks, confirmed under *both*
// optimized (`-O`) and unoptimized (plain `rustc`) compilation, the
// same two-optimization-level discipline every float handler in this
// phase has been held to since 13k's `FSUB` finding. A `debug_assert!`
// in the scratchpad confirming the `a_mant < b_mant` case's forced
// leading bit is genuinely always `1` (not just assumed) also held
// across every one of those checks under the unoptimized build, where
// `debug_assert!` is live.
//
// `decompose`/`pack` are nested inside `fdiv_impl`'s own `"bitwise"`
// body, not shared with `frem_impl`'s own identically-named nested
// helpers -- the same self-containment rule every opcode in this phase
// has kept, now doubly relevant here since `FDIV`'s `pack` also has to
// do real rounding that `FREM`'s `assemble` never needed to.
#[cfg(handler_fdiv_variant = "direct")]
#[inline]
fn fdiv_impl(a: f64, b: f64) -> f64 {
    a / b
}

#[cfg(handler_fdiv_variant = "bitwise")]
fn fdiv_impl(a: f64, b: f64) -> f64 {
    fn decompose(bits: u64) -> (i64, u64) {
        let exp_field = ((bits >> 52) & 0x7FF) as i64;
        let mant_field = bits & 0x000F_FFFF_FFFF_FFFF;
        if exp_field == 0 {
            let mut mant = mant_field;
            let mut exp: i64 = -1022;
            while mant & (1u64 << 52) == 0 {
                mant <<= 1;
                exp -= 1;
            }
            (exp, mant)
        } else {
            (exp_field - 1023, mant_field | (1u64 << 52))
        }
    }

    // `mant` is in `(0, 1<<53]`; `exp` is the "normal-style" exponent
    // as if `mant` were always in `[2^52, 2^53)`. Handles the single
    // possible round-up-carry renormalization, the overflow-to-
    // infinity range check, and packing a genuinely subnormal `mant`
    // (caller passes `exp == -1022` with `mant < 2^52` directly as the
    // subnormal mantissa field) all in one place.
    fn pack(sign: bool, mut exp: i64, mut mant: u64) -> f64 {
        if mant == 0 {
            return if sign { -0.0 } else { 0.0 };
        }
        if mant >= (1u64 << 53) {
            mant >>= 1;
            exp += 1;
        }
        if mant >= (1u64 << 52) {
            let exp_field = exp + 1023;
            if exp_field >= 0x7FF {
                return if sign { f64::NEG_INFINITY } else { f64::INFINITY };
            }
            let mantissa_field = mant & 0x000F_FFFF_FFFF_FFFF;
            let bits = ((sign as u64) << 63) | ((exp_field as u64) << 52) | mantissa_field;
            f64::from_bits(bits)
        } else {
            let bits = ((sign as u64) << 63) | mant;
            f64::from_bits(bits)
        }
    }

    if a.is_nan() || b.is_nan() {
        return f64::NAN;
    }
    if a.is_infinite() && b.is_infinite() {
        return f64::NAN;
    }
    let result_sign = a.is_sign_negative() != b.is_sign_negative();
    if a.is_infinite() {
        return if result_sign { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    if b.is_infinite() {
        return if result_sign { -0.0 } else { 0.0 };
    }
    if b == 0.0 {
        if a == 0.0 {
            return f64::NAN;
        }
        return if result_sign { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    if a == 0.0 {
        return if result_sign { -0.0 } else { 0.0 };
    }

    let (a_exp, a_mant) = decompose(a.to_bits());
    let (b_exp, b_mant) = decompose(b.to_bits());

    let case1 = a_mant >= b_mant;
    let (rem0, exp_result): (u64, i64) = if case1 {
        (a_mant - b_mant, a_exp - b_exp)
    } else {
        (a_mant, a_exp - b_exp - 1)
    };

    let iters: u32 = if case1 { 53 } else { 54 };
    let mut rem = rem0;
    let mut fbits: u64 = 0;
    let mut i = 0;
    while i < iters {
        rem <<= 1;
        fbits <<= 1;
        if rem >= b_mant {
            rem -= b_mant;
            fbits |= 1;
        }
        i += 1;
    }
    let sticky_tail = rem != 0;

    let f: u64 = if case1 {
        fbits
    } else {
        debug_assert_eq!((fbits >> 53) & 1, 1, "forced leading bit must be 1");
        fbits & ((1u64 << 53) - 1)
    };

    let full_q: u64 = (1u64 << 53) | f;

    let (mant_for_pack, exp_for_pack): (u64, i64) = if exp_result >= -1022 {
        let mant53 = full_q >> 1;
        let guard = full_q & 1;
        let round_up = guard == 1 && (sticky_tail || (mant53 & 1) == 1);
        (mant53 + if round_up { 1 } else { 0 }, exp_result)
    } else {
        let s: i64 = -1022 - exp_result;
        let s_clamped: u32 = s.min(60) as u32;
        let kept = full_q >> (1 + s_clamped);
        let guard = (full_q >> s_clamped) & 1;
        let below_mask: u64 = (1u64 << s_clamped) - 1;
        let sticky = sticky_tail || (full_q & below_mask) != 0;
        let round_up = guard == 1 && (sticky || (kept & 1) == 1);
        (kept + if round_up { 1 } else { 0 }, -1022)
    };

    pack(result_sign, exp_for_pack, mant_for_pack)
}

// Phase 13p: `FMUL`, the third of the four float-arithmetic opcodes.
// Easier than `FDIV` in one specific sense -- no long division loop,
// just a single wide multiply -- but it introduces a problem this
// phase has never had to solve before: the exact product of two
// 53-bit significands can be up to 106 bits wide, far past anything
// a native `u64` can hold. `mul_impl`'s own bitwise form (13c) already
// does a *narrow*, wrapping shift-and-add multiply; this is the exact
// same shift-and-add idea, just carried out across a 128-bit-wide
// (two-`u64`-word) accumulator instead of a single wrapping one, since
// nothing here can be allowed to silently drop high bits the way a
// 64-bit wrapping multiply deliberately does. No native `u128` and no
// native wide-multiply instruction is used anywhere -- the double-word
// accumulation (add-with-carry between the two `u64` words) is built
// from ordinary 64-bit arithmetic the same way `frem_impl`'s reduction
// loop and `fdiv_impl`'s subnormal shift are each built from ordinary
// 64-bit arithmetic rather than reaching for something wider.
//
// Both significands lie in `[2^52, 2^53)`, so their exact product
// always lies in `[2^104, 2^106)` -- never less, never more. That
// leaves exactly two possible normalizations, distinguished by a
// single bit (bit 105 of the 106-bit-wide product, i.e. bit 41 of the
// high accumulator word): if it's set, the product occupies the full
// 106 bits and the result's mantissa is the top 53 bits after
// dropping the low 53; if it's clear, the product occupies 105 bits
// and the mantissa is the top 53 bits after dropping the low 52 --
// the same "two cases, one bit apart" shape `fdiv_impl`'s own
// `a_mant >= b_mant` split already has, for the same underlying
// reason (both operands' significands are confined to a known,
// narrow range before the operation even starts).
//
// From there, rounding and the subnormal boundary are handled exactly
// the way `fdiv_impl` already worked them out: guard bit, sticky bit,
// round-to-nearest-even, and -- for a result that underflows the
// normal exponent range -- the same "shift the whole wide value right
// first, folding what falls off into an extra sticky flag, then apply
// the same mantissa/guard/sticky extraction to what's left" technique,
// generalized here to span both 64-bit words instead of just one,
// since a 106-bit value can need shifting by more than fits in a
// single word. `extract`'s own two pieces matter here in a way they
// didn't for `fdiv_impl`'s single-word case: the dropped (guard +
// sticky-contributing) bits are always low enough to live entirely in
// the low word for the drop amounts this handler ever uses (52 or
// 53), but the *kept* mantissa bits genuinely do span both words for
// the "bit 105 set" case -- a distinction worth getting right on
// paper before trusting it, not by accident.
//
// **Confirmed empirically before relying on any of this, not assumed
// correct** -- the same discipline every float handler in this phase
// has been held to: a throwaway scratchpad program implementing
// exactly this algorithm was checked against native `*` bit-for-bit
// (treating "both NaN" as equivalent, same relaxation `fdiv_results_
// equivalent` already established) across an all-pairs special-value
// sweep, a targeted set exercising both normalization cases and the
// subnormal/overflow boundaries, 5,000,000 random raw-bit-pattern
// pairs, 2,000,000 realistic-magnitude random pairs, and a further
// 3,000,000 pairs deliberately constructed with both operands pushed
// toward either extreme-small or extreme-large exponents at once (to
// force underflow and overflow specifically, the riskiest territory for
// a multiply, unlike division's single-operand-driven risk) -- 0
// mismatches across all ~10,900,000 checks, confirmed under *both*
// optimized (`-O`) and unoptimized (plain `rustc`) compilation. Two
// `debug_assert!`s confirming the double-word accumulation never
// overflows past 128 bits (a real invariant for this operation --
// the exact product of two 53-bit values can never exceed 106 bits,
// so the carry chain should never need a bit the two words don't
// have) held across every one of those checks under the unoptimized
// build, where `debug_assert!` is live.
//
// `decompose`/`pack`/`shr128_sticky`/`extract` are nested inside
// `fmul_impl`'s own `"bitwise"` body, not shared with `fdiv_impl`'s or
// `frem_impl`'s identically-shaped or identically-named nested
// helpers -- the same self-containment rule every opcode in this
// phase has kept.
#[cfg(handler_fmul_variant = "direct")]
#[inline]
fn fmul_impl(a: f64, b: f64) -> f64 {
    a * b
}

#[cfg(handler_fmul_variant = "bitwise")]
fn fmul_impl(a: f64, b: f64) -> f64 {
    fn decompose(bits: u64) -> (i64, u64) {
        let exp_field = ((bits >> 52) & 0x7FF) as i64;
        let mant_field = bits & 0x000F_FFFF_FFFF_FFFF;
        if exp_field == 0 {
            let mut mant = mant_field;
            let mut exp: i64 = -1022;
            while mant & (1u64 << 52) == 0 {
                mant <<= 1;
                exp -= 1;
            }
            (exp, mant)
        } else {
            (exp_field - 1023, mant_field | (1u64 << 52))
        }
    }

    fn pack(sign: bool, mut exp: i64, mut mant: u64) -> f64 {
        if mant == 0 {
            return if sign { -0.0 } else { 0.0 };
        }
        if mant >= (1u64 << 53) {
            mant >>= 1;
            exp += 1;
        }
        if mant >= (1u64 << 52) {
            let exp_field = exp + 1023;
            if exp_field >= 0x7FF {
                return if sign { f64::NEG_INFINITY } else { f64::INFINITY };
            }
            let mantissa_field = mant & 0x000F_FFFF_FFFF_FFFF;
            let bits = ((sign as u64) << 63) | ((exp_field as u64) << 52) | mantissa_field;
            f64::from_bits(bits)
        } else {
            let bits = ((sign as u64) << 63) | mant;
            f64::from_bits(bits)
        }
    }

    // Generic 128-bit (as `hi`,`lo`) right shift by `n` (0..=127),
    // returning the shifted pair and whether any bit shifted out was
    // set -- the sticky contribution from this shift alone.
    fn shr128_sticky(hi: u64, lo: u64, n: u32) -> (u64, u64, bool) {
        if n == 0 {
            return (hi, lo, false);
        }
        if n >= 128 {
            return (0, 0, hi != 0 || lo != 0);
        }
        if n >= 64 {
            let sh = n - 64;
            let new_lo = hi >> sh;
            let sticky = lo != 0 || (hi & ((1u64 << sh) - 1)) != 0;
            (0, new_lo, sticky)
        } else {
            let new_lo = (lo >> n) | (hi << (64 - n));
            let new_hi = hi >> n;
            let sticky = (lo & ((1u64 << n) - 1)) != 0;
            (new_hi, new_lo, sticky)
        }
    }

    // `drop_bits` is always 52 or 53 here. Returns the top bits of
    // `(hi,lo) >> drop_bits` (always fits in a `u64` for this
    // handler's own inputs), the guard bit, and the sticky bit (OR of
    // every dropped bit below the guard bit).
    fn extract(hi: u64, lo: u64, drop_bits: u32) -> (u64, bool, bool) {
        let mant = (lo >> drop_bits) | (hi << (64 - drop_bits));
        let guard = ((lo >> (drop_bits - 1)) & 1) != 0;
        let sticky = (lo & ((1u64 << (drop_bits - 1)) - 1)) != 0;
        (mant, guard, sticky)
    }

    if a.is_nan() || b.is_nan() {
        return f64::NAN;
    }
    let result_sign = a.is_sign_negative() != b.is_sign_negative();
    if (a.is_infinite() && b == 0.0) || (b.is_infinite() && a == 0.0) {
        return f64::NAN;
    }
    if a.is_infinite() || b.is_infinite() {
        return if result_sign { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    if a == 0.0 || b == 0.0 {
        return if result_sign { -0.0 } else { 0.0 };
    }

    let (a_exp, a_mant) = decompose(a.to_bits());
    let (b_exp, b_mant) = decompose(b.to_bits());

    let mut hi: u64 = 0;
    let mut lo: u64 = 0;
    let mut i: u32 = 0;
    while i < 53 {
        if (b_mant >> i) & 1 == 1 {
            let shifted_lo = a_mant.wrapping_shl(i);
            let shifted_hi = if i == 0 { 0 } else { a_mant >> (64 - i) };
            let (new_lo, c1) = lo.overflowing_add(shifted_lo);
            let (new_hi_tmp, c2) = hi.overflowing_add(shifted_hi);
            let (new_hi, c3) = new_hi_tmp.overflowing_add(if c1 { 1 } else { 0 });
            debug_assert!(!c2 && !c3, "fmul product must fit in 128 bits");
            lo = new_lo;
            hi = new_hi;
        }
        i += 1;
    }

    let bit105 = (hi >> 41) & 1;
    let (base_drop, result_exp_normal): (u32, i64) = if bit105 == 1 {
        (53, a_exp + b_exp + 1)
    } else {
        (52, a_exp + b_exp)
    };

    let (mant_for_pack, exp_for_pack): (u64, i64) = if result_exp_normal >= -1022 {
        let (mant, guard, sticky) = extract(hi, lo, base_drop);
        let round_up = guard && (sticky || (mant & 1) == 1);
        (mant + if round_up { 1 } else { 0 }, result_exp_normal)
    } else {
        let s: i64 = -1022 - result_exp_normal;
        let s_clamped: u32 = s.min(120) as u32;
        let (hi2, lo2, shifted_sticky) = shr128_sticky(hi, lo, s_clamped);
        let (mant, guard, sticky0) = extract(hi2, lo2, base_drop);
        let sticky = sticky0 || shifted_sticky;
        let round_up = guard && (sticky || (mant & 1) == 1);
        (mant + if round_up { 1 } else { 0 }, -1022)
    };

    pack(result_sign, exp_for_pack, mant_for_pack)
}

// Phase 13q: `FADD`, the fourth and last of the four float-arithmetic
// opcodes, closing out Phase 13 at 31 of 31 real/computational
// opcodes. The most "textbook" shape of the three rounding-requiring
// handlers in this phase -- no division loop (`fdiv_impl`), no wide
// multiply (`fmul_impl`) -- just exponent alignment, an integer
// add-or-subtract on the aligned mantissas, and one rounding step. But
// it's also the first handler in this phase to face a risk neither
// `fdiv_impl` nor `fmul_impl` ever had to: when the operands have
// opposite signs, this is an *effective subtraction* of two
// magnitudes, which can catastrophically cancel -- the result's
// leading bits can collapse to zero across a wide range, something
// that can never happen to a quotient or a product.
//
// The alignment step widens both significands by 2 extra low bits
// (room for a guard bit plus a combined round/sticky bit) and shifts
// whichever operand has the smaller exponent right by the exponent
// gap, folding anything shifted out into a sticky flag -- the same
// "shift with sticky" shape `fdiv_impl`'s subnormal path and
// `fmul_impl`'s `shr128_sticky` already use, just single-word here
// since both widened significands fit in one `u64`.
//
// The one genuinely new piece of reasoning this handler needed, worked
// out on paper *before* writing the subtraction code, not discovered
// by trial and error after: when subtracting, if the operand that got
// shifted during alignment turns out to be the smaller of the two
// (the subtrahend), the shift dropped a fractional remainder that the
// subtrahend's *true* value still carries -- meaning the integer
// subtraction as computed is an over-estimate by that remainder, and
// needs an explicit "borrow 1, force sticky" correction (this is the
// standard technique described in floating-point literature as the
// guard/round/sticky borrow adjustment). The question this raises is
// whether that borrow can ever underflow (try to subtract 1 from an
// already-zero difference) -- and it provably can't, given both
// significands are always normalized into `[2^52, 2^53)`: shifting
// *either* widened significand right by even a single bit (any
// nonzero exponent gap) always drops its value strictly below the
// *other*, unshifted one's minimum, so an exact tie between the two
// aligned values is only possible when the exponent gap is exactly
// zero -- and a zero gap means no shift happened at all, hence no
// sticky bit could have been set to trigger the borrow in the first
// place. So whenever the borrow actually applies, the pre-borrow
// difference is provably at least 1, and the borrow is always safe.
// That same "zero gap only" fact is also why catastrophic multi-bit
// cancellation is harmless here rather than a hidden-precision-loss
// bug: severe cancellation (many leading zero bits after the
// subtraction, needing a large renormalizing left-shift) can only
// occur when the exponent gap was small enough to begin with that
// nothing of substance was shifted away in the first place -- the
// subtraction in that regime is exact, so renormalizing by however
// many bits are needed loses no information at all, unlike `fdiv_
// impl`'s or `fmul_impl`'s rounding, which only ever drops genuinely
// insignificant bits.
//
// After the add-or-subtract, the result is renormalized with a
// generic "shift until the leading bit sits at a fixed position"
// loop -- unlike `fdiv_impl`'s and `fmul_impl`'s single-step overflow
// check, this one has to run in *either* direction and by an
// arbitrary number of bits, since addition can carry out by at most 1
// bit but subtraction's cancellation can need many -- folding any bit
// shifted out during a rightward renormalization into the sticky flag
// the same way the alignment shift already does. From there, rounding
// and the subnormal boundary follow the exact guard/sticky/round-to-
// nearest-even shape `fdiv_impl` and `fmul_impl` already established.
//
// Zero and infinity are special-cased before any of this, since
// `decompose` (the same per-handler-duplicated significand-extraction
// helper every float handler in this phase has its own copy of) would
// loop forever trying to normalize a zero mantissa: both infinite ->
// matching-sign infinity or NaN (opposite signs); either infinite ->
// that infinity; both zero -> IEEE 754's round-to-nearest rule for a
// zero sum (same sign keeps it, opposite signs give `+0.0`); one zero
// -> the other operand unchanged.
//
// **Confirmed empirically before relying on any of this, not
// assumed correct** -- the same discipline every float handler in
// this phase has been held to, with extra weight given specifically
// to the cancellation risk this handler alone faces: a throwaway
// scratchpad program implementing exactly this algorithm was checked
// against native `+` bit-for-bit (treating "both NaN" as equivalent)
// across an all-pairs special-value sweep, a hand-constructed targeted
// set of near-cancellation pairs spanning exponent gaps 0 through 60
// (specifically exercising the borrow-adjustment logic above), 5,000,000
// random raw-bit-pattern pairs, 2,000,000 realistic-magnitude random
// pairs, a dedicated 3,000,000-pair near-cancellation stress sweep
// (same-ish magnitude, opposite signs, small random exponent deltas,
// to deliberately hammer the catastrophic-cancellation renormalization
// path), and 2,000,000 pairs deliberately pushed toward extreme
// exponents to force underflow/overflow -- 0 mismatches across all
// ~12,623,000 checks, confirmed under *both* optimized (`-O`) and
// unoptimized (plain `rustc`) compilation.
//
// `decompose`/`pack`/`shr_sticky` are nested inside `fadd_impl`'s own
// `"bitwise"` body, not shared with any other handler's identically-
// shaped or identically-named nested helpers -- the same
// self-containment rule every opcode in this phase has kept.
#[cfg(handler_fadd_variant = "direct")]
#[inline]
fn fadd_impl(a: f64, b: f64) -> f64 {
    a + b
}

#[cfg(handler_fadd_variant = "bitwise")]
fn fadd_impl(a: f64, b: f64) -> f64 {
    fn decompose(bits: u64) -> (i64, u64) {
        let exp_field = ((bits >> 52) & 0x7FF) as i64;
        let mant_field = bits & 0x000F_FFFF_FFFF_FFFF;
        if exp_field == 0 {
            let mut mant = mant_field;
            let mut exp: i64 = -1022;
            while mant & (1u64 << 52) == 0 {
                mant <<= 1;
                exp -= 1;
            }
            (exp, mant)
        } else {
            (exp_field - 1023, mant_field | (1u64 << 52))
        }
    }

    fn pack(sign: bool, mut exp: i64, mut mant: u64) -> f64 {
        if mant == 0 {
            return if sign { -0.0 } else { 0.0 };
        }
        if mant >= (1u64 << 53) {
            mant >>= 1;
            exp += 1;
        }
        if mant >= (1u64 << 52) {
            let exp_field = exp + 1023;
            if exp_field >= 0x7FF {
                return if sign { f64::NEG_INFINITY } else { f64::INFINITY };
            }
            let mantissa_field = mant & 0x000F_FFFF_FFFF_FFFF;
            let bits = ((sign as u64) << 63) | ((exp_field as u64) << 52) | mantissa_field;
            f64::from_bits(bits)
        } else {
            let bits = ((sign as u64) << 63) | mant;
            f64::from_bits(bits)
        }
    }

    // Single-word right shift by `n` (any `n >= 0`), returning the
    // shifted value and whether any shifted-out bit was set.
    fn shr_sticky(x: u64, n: i64) -> (u64, bool) {
        if n <= 0 {
            return (x, false);
        }
        if n >= 64 {
            return (0, x != 0);
        }
        let n = n as u32;
        let shifted = x >> n;
        let sticky = (x & ((1u64 << n) - 1)) != 0;
        (shifted, sticky)
    }

    if a.is_nan() || b.is_nan() {
        return f64::NAN;
    }
    let a_sign = a.is_sign_negative();
    let b_sign = b.is_sign_negative();
    if a.is_infinite() && b.is_infinite() {
        return if a_sign == b_sign { a } else { f64::NAN };
    }
    if a.is_infinite() {
        return a;
    }
    if b.is_infinite() {
        return b;
    }
    if a == 0.0 && b == 0.0 {
        return if a_sign == b_sign { a } else { 0.0 };
    }
    if a == 0.0 {
        return b;
    }
    if b == 0.0 {
        return a;
    }

    let (a_exp, a_mant) = decompose(a.to_bits());
    let (b_exp, b_mant) = decompose(b.to_bits());

    let a_wide = a_mant << 2;
    let b_wide = b_mant << 2;

    let diff = a_exp - b_exp;
    let (a_aligned, b_aligned, shift_sticky, common_exp): (u64, u64, bool, i64) = if diff >= 0 {
        let (shifted, sticky) = shr_sticky(b_wide, diff);
        (a_wide, shifted, sticky, a_exp)
    } else {
        let (shifted, sticky) = shr_sticky(a_wide, -diff);
        (shifted, b_wide, sticky, b_exp)
    };
    let shifted_happened = diff != 0;

    let mut result_mag: u64;
    let result_sign: bool;
    let mut final_sticky: bool;

    if a_sign == b_sign {
        result_mag = a_aligned + b_aligned;
        result_sign = a_sign;
        final_sticky = shift_sticky;
    } else if a_aligned == b_aligned {
        // Only reachable when `diff == 0` (see the doc comment above):
        // an exact cancellation, no information was ever shifted away.
        result_mag = 0;
        result_sign = false;
        final_sticky = false;
    } else if a_aligned > b_aligned {
        result_mag = a_aligned - b_aligned;
        result_sign = a_sign;
        if shifted_happened && shift_sticky {
            result_mag -= 1;
            final_sticky = true;
        } else {
            final_sticky = shift_sticky;
        }
    } else {
        result_mag = b_aligned - a_aligned;
        result_sign = b_sign;
        if shifted_happened && shift_sticky {
            result_mag -= 1;
            final_sticky = true;
        } else {
            final_sticky = shift_sticky;
        }
    }

    if result_mag == 0 {
        return if result_sign { -0.0 } else { 0.0 };
    }

    let mut exp = common_exp;
    while result_mag < (1u64 << 54) {
        result_mag <<= 1;
        exp -= 1;
    }
    while result_mag >= (1u64 << 55) {
        if result_mag & 1 == 1 {
            final_sticky = true;
        }
        result_mag >>= 1;
        exp += 1;
    }
    // `result_mag` now normalized into `[2^54, 2^55)`.

    let (mant_for_pack, exp_for_pack): (u64, i64) = if exp >= -1022 {
        let guard = (result_mag >> 1) & 1;
        let sticky = ((result_mag & 1) != 0) || final_sticky;
        let mant53 = result_mag >> 2;
        let round_up = guard == 1 && (sticky || (mant53 & 1) == 1);
        (mant53 + if round_up { 1 } else { 0 }, exp)
    } else {
        let s = -1022 - exp;
        let (shifted_mag, extra_sticky) = shr_sticky(result_mag, s);
        let guard = (shifted_mag >> 1) & 1;
        let sticky = ((shifted_mag & 1) != 0) || final_sticky || extra_sticky;
        let mant_sub = shifted_mag >> 2;
        let round_up = guard == 1 && (sticky || (mant_sub & 1) == 1);
        (mant_sub + if round_up { 1 } else { 0 }, -1022)
    };

    pack(result_sign, exp_for_pack, mant_for_pack)
}

fn bin_i64(stack: &mut Vec<Value>, f: impl Fn(i64, i64) -> i64) {
    let b = stack.pop().unwrap().as_i64();
    let a = stack.pop().unwrap().as_i64();
    stack.push(Value::I64(f(a, b)));
}

fn bin_cmp(stack: &mut Vec<Value>, f: impl Fn(i64, i64) -> bool) {
    let b = stack.pop().unwrap().as_i64();
    let a = stack.pop().unwrap().as_i64();
    stack.push(Value::Bool(f(a, b)));
}

fn bin_f64(stack: &mut Vec<Value>, f: impl Fn(f64, f64) -> f64) {
    let b = stack.pop().unwrap().as_f64();
    let a = stack.pop().unwrap().as_f64();
    stack.push(Value::F64(f(a, b)));
}

fn bin_fcmp(stack: &mut Vec<Value>, f: impl Fn(f64, f64) -> bool) {
    let b = stack.pop().unwrap().as_f64();
    let a = stack.pop().unwrap().as_f64();
    stack.push(Value::Bool(f(a, b)));
}

#[allow(dead_code)]
fn _silence_unused(_m: HashMap<u8, u8>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_double(args: &[Value]) -> Value {
        Value::I64(args[0].as_i64() * 2)
    }

    #[test]
    fn add_two_locals() {
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_ADD).op(OP_RET);
        let chunk = b.finish();
        let result = run(&chunk, &[Value::I64(3), Value::I64(4)]);
        assert_eq!(result, Value::I64(7));
    }

    #[test]
    fn branching_max() {
        // fn max(a, b) { if a > b { a } else { b } }
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_CMP_GT);
        let jf = b.jump(OP_JMP_IF_FALSE);
        b.load_local(0).op(OP_RET);
        b.patch_jump_here(jf);
        b.load_local(1).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(run(&chunk, &[Value::I64(10), Value::I64(3)]), Value::I64(10));
        assert_eq!(run(&chunk, &[Value::I64(1), Value::I64(9)]), Value::I64(9));
    }

    #[test]
    fn loop_sum_to_n() {
        // fn sum_to_n(n) { let mut acc = 0; let mut i = 0;
        //   while i < n { acc += i; i += 1 } acc }
        // locals: 0 = n, 1 = acc, 2 = i
        let mut b = ChunkBuilder::new(3);
        b.load_const(Value::I64(0)).store_local(1); // acc = 0
        b.load_const(Value::I64(0)).store_local(2); // i = 0
        let loop_start = b.label();
        b.load_local(2).load_local(0).op(OP_CMP_LT);
        let exit = b.jump(OP_JMP_IF_FALSE);
        b.load_local(1).load_local(2).op(OP_ADD).store_local(1); // acc += i
        b.load_local(2)
            .load_const(Value::I64(1))
            .op(OP_ADD)
            .store_local(2); // i += 1
        b.jump_to(OP_JMP, loop_start);
        b.patch_jump_here(exit);
        b.load_local(1).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(run(&chunk, &[Value::I64(5)]), Value::I64(10)); // 0+1+2+3+4
    }

    #[test]
    fn f64_arithmetic_and_comparison() {
        // fn calc(a, b) { if a * b > 10.0 { a + b } else { a - b } }
        let mut b = ChunkBuilder::new(2);
        b.load_local(0).load_local(1).op(OP_FMUL);
        b.load_const(Value::F64(10.0)).op(OP_FCMP_GT);
        let jf = b.jump(OP_JMP_IF_FALSE);
        b.load_local(0).load_local(1).op(OP_FADD).op(OP_RET);
        b.patch_jump_here(jf);
        b.load_local(0).load_local(1).op(OP_FSUB).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(
            run(&chunk, &[Value::F64(4.0), Value::F64(5.0)]),
            Value::F64(9.0) // 4*5=20 > 10, so 4+5
        );
        assert_eq!(
            run(&chunk, &[Value::F64(1.0), Value::F64(2.0)]),
            Value::F64(-1.0) // 1*2=2, not > 10, so 1-2
        );
    }

    #[test]
    fn f64_neg_div_rem() {
        let mut b = ChunkBuilder::new(1);
        b.load_local(0).op(OP_FNEG).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(run(&chunk, &[Value::F64(3.5)]), Value::F64(-3.5));

        let mut b2 = ChunkBuilder::new(2);
        b2.load_local(0).load_local(1).op(OP_FDIV).op(OP_RET);
        let chunk2 = b2.finish();
        assert_eq!(
            run(&chunk2, &[Value::F64(7.0), Value::F64(2.0)]),
            Value::F64(3.5)
        );

        let mut b3 = ChunkBuilder::new(2);
        b3.load_local(0).load_local(1).op(OP_FREM).op(OP_RET);
        let chunk3 = b3.finish();
        assert_eq!(
            run(&chunk3, &[Value::F64(7.5), Value::F64(2.0)]),
            Value::F64(1.5)
        );
    }

    /// OP_BITNOT is real bitwise NOT on an integer (`!5i64 == -6`), not
    /// OP_NOT's boolean coercion (which would wrongly give `false`/`0`
    /// for any nonzero input) — see this function's sibling bug writeup
    /// in vm-macro's module doc comment and build.rs's OP_BITNOT comment.
    #[test]
    fn bitnot_is_real_bitwise_not() {
        let mut b = ChunkBuilder::new(1);
        b.load_local(0).op(OP_BITNOT).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(run(&chunk, &[Value::I64(5)]), Value::I64(!5i64));
        assert_eq!(run(&chunk, &[Value::I64(!5i64)]), Value::I64(5));
        assert_eq!(run(&chunk, &[Value::I64(0)]), Value::I64(-1));
        assert_eq!(run(&chunk, &[Value::I64(-1)]), Value::I64(0));
    }

    #[test]
    fn call_host_function() {
        let mut b = ChunkBuilder::new(1);
        b.load_local(0).call_host(host_double, 1).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(run(&chunk, &[Value::I64(21)]), Value::I64(42));
    }

    #[test]
    fn junk_instructions_are_truly_inert() {
        let mut b = ChunkBuilder::new(1);
        b.junk(0xDEAD);
        b.load_local(0).junk(0xBEEF).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(run(&chunk, &[Value::I64(7)]), Value::I64(7));
    }

    /// `junk_local` writes to a dedicated scratch slot (here, slot 1 --
    /// the real local is slot 0) that the real program never reads as
    /// part of computing its actual result. Unlike `junk`/`junk_arith`
    /// above, it genuinely reads a real local and performs a real
    /// computation with real stack-machine state changes -- the thing
    /// this test exists to confirm is that none of that leaks into the
    /// function's actual, observable output.
    #[test]
    fn junk_local_does_not_affect_the_final_result() {
        let mut b = ChunkBuilder::new(2);
        b.junk_local(0, 0xDEAD, 1);
        b.load_local(0).junk_local(0, 0xBEEF, 1).op(OP_RET);
        let chunk = b.finish();
        for v in [-12345_i64, -1, 0, 1, 12345] {
            assert_eq!(run(&chunk, &[Value::I64(v)]), Value::I64(v));
        }
    }

    /// The real distinction `junk_local` has from `junk`/`junk_arith`
    /// (see its own doc comment and ROADMAP.md's Phase 5f entry) is
    /// that it genuinely depends on a real local's *current runtime
    /// value* -- not an inline immediate baked in at build time. This
    /// test proves that directly: two different inputs to the same
    /// source local must produce two different values written to the
    /// scratch slot, matching the documented formula exactly, rather
    /// than (say) silently collapsing to a build-time constant.
    #[test]
    fn junk_local_genuinely_depends_on_the_source_locals_runtime_value() {
        let mut b = ChunkBuilder::new(2);
        b.junk_local(0, 7, 1);
        b.load_local(1).op(OP_RET); // expose the scratch slot directly
        let chunk = b.finish();
        for v in [-999_i64, -1, 0, 1, 999, i64::MAX, i64::MIN] {
            let want = v.wrapping_mul(7).wrapping_add(v);
            assert_eq!(
                run(&chunk, &[Value::I64(v)]),
                Value::I64(want),
                "junk_local's computed value for src={v} did not match the \
                 documented v.wrapping_mul(filler).wrapping_add(v) formula"
            );
        }
    }

    #[test]
    fn opaque_guard_always_skips_decoy_and_reaches_real_code() {
        // Mirrors exactly the pattern vm-macro's `emit_opaque` generates:
        // opaque_true_guard(slot) -> decoy (a RET with an obviously-wrong
        // sentinel) -> patch_jump_here -> real code. The predicate is
        // "always true for any integer", so the decoy must NEVER be the
        // value actually returned — checked across negative, zero, and
        // positive locals, not just one value, since the whole point of
        // the guard is that it holds for *any* integer.
        //
        // This directly targets a real bug that shipped past every other
        // test in this file: `opaque_true_guard` used to emit
        // `OP_JMP_IF_TRUE`'s opposite, `OP_JMP_IF_FALSE` — since the
        // condition is never false, that jump never fired, so execution
        // fell straight through into the decoy and returned garbage on
        // every single call where the macro happened to insert a guard.
        // None of the other unit tests caught it because none of them
        // exercised `opaque_true_guard` at all; it was only caught by
        // running the actual compiled `example` binary and noticing the
        // output was wrong. This test exists so that gap can't repeat.
        let mut b = ChunkBuilder::new(1);
        let tok = b.opaque_true_guard(OpaquePredicate::EvenProduct(0));
        b.load_const(Value::I64(-999_999)).op(OP_RET); // decoy: must never fire
        b.patch_jump_here(tok);
        b.load_local(0)
            .load_const(Value::I64(2))
            .op(OP_MUL)
            .op(OP_RET); // real code: v*2
        let chunk = b.finish();
        for v in [-12345_i64, -2, -1, 0, 1, 2, 3, 100, 12345] {
            assert_eq!(
                run(&chunk, &[Value::I64(v)]),
                Value::I64(v * 2),
                "opaque_true_guard let the decoy fire for v={v} instead of \
                 reaching the real continuation"
            );
        }
    }

    /// Same rigor as `opaque_guard_always_skips_decoy_and_reaches_real_code`
    /// above (the exact bug that test exists to catch — a flipped
    /// `JMP_IF_TRUE`/`JMP_IF_FALSE` — is just as possible to reintroduce
    /// in any new `OpaquePredicate` variant as it was in the original
    /// one), applied to every identity Phase 5e added. One-local
    /// variants reuse this same single-local harness; two-local
    /// variants get their own harness right below so both input slots
    /// are genuinely exercised, not just the first.
    #[test]
    fn every_one_local_opaque_predicate_always_skips_its_decoy() {
        let predicates = [
            OpaquePredicate::EvenProduct(0),
            OpaquePredicate::SuccessorSquare(0),
            OpaquePredicate::DiffOfSquares(0),
        ];
        for predicate in predicates {
            let mut b = ChunkBuilder::new(1);
            let tok = b.opaque_true_guard(predicate);
            b.load_const(Value::I64(-999_999)).op(OP_RET); // decoy: must never fire
            b.patch_jump_here(tok);
            b.load_local(0)
                .load_const(Value::I64(2))
                .op(OP_MUL)
                .op(OP_RET); // real code: v*2
            let chunk = b.finish();
            for v in [
                i64::MIN,
                i64::MIN + 1,
                -12345,
                -2,
                -1,
                0,
                1,
                2,
                3,
                100,
                12345,
                i64::MAX - 1,
                i64::MAX,
            ] {
                assert_eq!(
                    run(&chunk, &[Value::I64(v)]),
                    Value::I64(v.wrapping_mul(2)),
                    "{predicate:?} let the decoy fire for v={v} instead of \
                     reaching the real continuation"
                );
            }
        }
    }

    #[test]
    fn every_two_local_opaque_predicate_always_skips_its_decoy() {
        let predicates = [
            OpaquePredicate::BinomialSquare(0, 1),
            OpaquePredicate::DiffOfSquaresTwoLocal(0, 1),
        ];
        for predicate in predicates {
            let mut b = ChunkBuilder::new(2);
            let tok = b.opaque_true_guard(predicate);
            b.load_const(Value::I64(-999_999)).op(OP_RET); // decoy: must never fire
            b.patch_jump_here(tok);
            b.load_local(0)
                .load_local(1)
                .op(OP_ADD)
                .op(OP_RET); // real code: a+b
            let chunk = b.finish();
            for (a, bb) in [
                (i64::MIN, i64::MAX),
                (-12345, 54321),
                (-2, -3),
                (0, 0),
                (1, -1),
                (5, 7),
                (i64::MAX, i64::MAX),
            ] {
                assert_eq!(
                    run(&chunk, &[Value::I64(a), Value::I64(bb)]),
                    Value::I64(a.wrapping_add(bb)),
                    "{predicate:?} let the decoy fire for (a={a}, b={bb}) instead \
                     of reaching the real continuation"
                );
            }
        }
    }

    #[test]
    fn run_corrupts_output_when_chunk_is_tampered_after_construction() {
        // Mirrors the already-documented "corrupt, don't crash or bail
        // early" contract `run()` applies when a debugger is detected
        // (see `run`'s own doc comment) -- a direct post-construction
        // mutation of `chunk.consts` is the simplest possible stand-in
        // for "an attacker patched this chunk's bytes in memory", and
        // the checksum sealed at `finish()` time is exactly what
        // catches it. `anti_tamper` has its own focused unit tests for
        // the checksum math itself; this one instead checks the full
        // path through `run()`, the same level this file already
        // tests `traced`-style behavior at.
        let mut b = ChunkBuilder::new(1);
        b.load_local(0).op(OP_RET);
        let mut chunk = b.finish();
        let honest = run(&chunk, &[Value::I64(5)]);
        assert_eq!(honest, Value::I64(5), "sanity check: untampered chunk returns the real value");

        chunk.consts.push(Value::I64(999)); // never read by this chunk's code; purely a tamper probe
        let tampered = run(&chunk, &[Value::I64(5)]);
        assert_ne!(
            tampered, honest,
            "a chunk whose consts changed after construction must not silently \
             return the same honest value"
        );
    }

    /// Phase 7b's actual point, proven end to end rather than just by
    /// code review: this project's own dev sandbox is independently
    /// confirmed virtualized (`anti_debug::hypervisor_tests::this_
    /// project_s_own_dev_and_ci_environments_are_virtualized`), so this
    /// test runs with `anti_debug::running_under_hypervisor()` real and
    /// `true` the whole time -- exactly the condition that, if
    /// hypervisor presence were ever OR-ed into `run()`'s combined
    /// tamper check the naive way, would corrupt every single result
    /// here (and on the user's real Railway deployment, and in this
    /// project's own CI). An honest, untampered chunk must still come
    /// back correct.
    #[test]
    fn run_is_not_corrupted_by_hypervisor_presence_alone() {
        let mut b = ChunkBuilder::new(1);
        b.load_local(0).op(OP_RET);
        let chunk = b.finish();
        assert_eq!(
            run(&chunk, &[Value::I64(42)]),
            Value::I64(42),
            "an untampered chunk was corrupted even though nothing was actually traced, \
             tampered, or had its control tables patched -- hypervisor presence alone must \
             never trip the corruption path (see run()'s own Phase 7b doc comment)"
        );
    }

    // Deliberately **not** tested here: "a real tampered run, in this
    // confirmed-virtualized sandbox, sets `anti_debug::last_tamper_
    // was_vm_corroborated()` to true." That claim is true (the wiring
    // in `run()` is a one-line, by-inspection-correct call to
    // `anti_debug::record_tamper_vm_corroboration`), but asserting it
    // here, against the real shared `LAST_TAMPER_WAS_VM_CORROBORATED`
    // static, would race against every *other* test in this module
    // that also calls `run()` with an honest chunk (which legitimately
    // writes `false` to that same shared flag as a side effect) --
    // this binary runs tests on multiple threads by default, so
    // another thread's concurrent, correct `false` write could land
    // between this test's `run()` call and its very next read, exactly
    // the class of test-concurrency race Phase 6f already found and
    // fixed once for a different shared table. The meaningful logic
    // (the AND itself) is instead pinned race-free, against a pure
    // function with no shared state, by `anti_debug::tamper_vm_
    // corroboration_tests` -- see that module for why.

    #[test]
    fn opcode_table_is_a_real_permutation() {
        // every opcode byte must be unique and in range — catches a
        // broken build.rs before it ever reaches the interpreter.
        let mut seen = [false; OPCODE_COUNT];
        for name in OPCODE_NAMES.iter() {
            assert!(!name.is_empty(), "unmapped opcode slot in generated table");
        }
        for byte in [
            OP_NOP,
            OP_HALT,
            OP_LOAD_CONST,
            OP_LOAD_LOCAL,
            OP_STORE_LOCAL,
            OP_POP,
            OP_DUP,
            OP_SWAP,
            OP_ADD,
            OP_SUB,
            OP_MUL,
            OP_DIV,
            OP_REM,
            OP_NEG,
            OP_AND,
            OP_OR,
            OP_XOR,
            OP_NOT,
            OP_SHL,
            OP_SHR,
            OP_CMP_EQ,
            OP_CMP_NE,
            OP_CMP_LT,
            OP_CMP_LE,
            OP_CMP_GT,
            OP_CMP_GE,
            OP_JMP,
            OP_JMP_IF_FALSE,
            OP_JMP_IF_TRUE,
            OP_CALL_HOST,
            OP_RET,
            OP_JUNK_PUSH_POP,
            OP_JUNK_ARITH,
            OP_JUNK_LOCAL,
            OP_FADD,
            OP_FSUB,
            OP_FMUL,
            OP_FDIV,
            OP_FREM,
            OP_FNEG,
            OP_FCMP_EQ,
            OP_FCMP_NE,
            OP_FCMP_LT,
            OP_FCMP_LE,
            OP_FCMP_GT,
            OP_FCMP_GE,
            OP_BITNOT,
        ] {
            assert!(!seen[byte as usize], "duplicate opcode byte {byte}");
            seen[byte as usize] = true;
        }
    }

    // Phase 13: `add_impl` must behave exactly like `wrapping_add` for
    // every input, whichever of the three `handler_add_variant` bodies
    // this build actually compiled in -- on the "direct" build this
    // holds trivially by construction, but on a "bitwise" build it is a
    // real correctness check of the hand-written ripple-carry adder
    // against Rust's own trusted reference, not an assumption. On a
    // "generated" build (Phase 17) it's the same real check again, now
    // against this specific build's randomly-chunked adder -- build.rs's
    // own `generate_chunked_adder` already self-checks the same
    // construction at build time (see its doc comment), but this test
    // still runs unconditionally against the actual compiled function,
    // not a stand-in for that check, just one more independent
    // confirmation of it. Edge cases first
    // (the values most likely to break a bit-level carry chain: the
    // identity-ish small values, the two-sided MIN/MAX boundary, and the
    // one pair that actually wraps), then a seeded run of random pairs so
    // this isn't only checking the handful of cases easy to think of by
    // hand. Seeded, not `thread_rng()`, so a failure is reproducible --
    // the same discipline build.rs already applies to every per-build
    // random choice it makes, just inverted here (fixed, not fresh) since
    // a test needs the opposite property its target doesn't.
    #[test]
    fn add_impl_matches_wrapping_add_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, 1),
            (1, 0),
            (1, 1),
            (-1, 1),
            (-1, -1),
            (i64::MAX, 0),
            (i64::MIN, 0),
            (i64::MAX, 1),  // wraps to i64::MIN
            (i64::MIN, -1), // wraps to i64::MAX
            (i64::MAX, i64::MAX),
            (i64::MIN, i64::MIN),
        ];
        for &(a, b) in cases {
            assert_eq!(
                add_impl(a, b),
                a.wrapping_add(b),
                "add_impl({a}, {b}) != {a}.wrapping_add({b}) [variant: {HANDLER_ADD_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn add_impl_matches_wrapping_add_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13_0add_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                add_impl(a, b),
                a.wrapping_add(b),
                "add_impl({a}, {b}) != {a}.wrapping_add({b}) [variant: {HANDLER_ADD_VARIANT_NAME}]"
            );
        }
    }

    // Deliberately redundant with the two tests above, the same way
    // `resolve_is_a_bijection_over_every_real_opcode` is deliberately
    // redundant with meta.rs's own test: confirms, from the actual
    // compiled interpreter's own output (through a real `run()` call,
    // every `vmg_dispatch` shape included), that OP_ADD still computes
    // the right answer end to end -- not just that the isolated helper
    // function does.
    #[test]
    fn op_add_end_to_end_matches_wrapping_add() {
        let cases: &[(i64, i64, i64)] = &[
            (2, 3, 5),
            (-5, 3, -2),
            (i64::MAX, 1, i64::MIN),
            (i64::MIN, -1, i64::MAX),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_ADD).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_ADD({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, add variant: {HANDLER_ADD_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13b: same three-test discipline as `add_impl`'s own tests
    // above, independently, for `sub_impl`.
    #[test]
    fn sub_impl_matches_wrapping_sub_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, 1),
            (1, 0),
            (1, 1),
            (-1, 1),
            (-1, -1),
            (i64::MAX, 0),
            (i64::MIN, 0),
            (i64::MIN, 1),  // wraps to i64::MAX
            (i64::MAX, -1), // wraps to i64::MIN
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MAX),
        ];
        for &(a, b) in cases {
            assert_eq!(
                sub_impl(a, b),
                a.wrapping_sub(b),
                "sub_impl({a}, {b}) != {a}.wrapping_sub({b}) [variant: {HANDLER_SUB_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn sub_impl_matches_wrapping_sub_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13b_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                sub_impl(a, b),
                a.wrapping_sub(b),
                "sub_impl({a}, {b}) != {a}.wrapping_sub({b}) [variant: {HANDLER_SUB_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_sub_end_to_end_matches_wrapping_sub() {
        let cases: &[(i64, i64, i64)] = &[
            (5, 3, 2),
            (-5, 3, -8),
            (i64::MIN, 1, i64::MAX),
            (i64::MAX, -1, i64::MIN),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_SUB).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_SUB({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, sub variant: {HANDLER_SUB_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13c: same three-test discipline, independently, for `mul_impl`.
    #[test]
    fn mul_impl_matches_wrapping_mul_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, 1),
            (1, 0),
            (1, 1),
            (-1, 1),
            (-1, -1),
            (2, 3),
            (-2, 3),
            (i64::MAX, 0),
            (i64::MIN, 0),
            (i64::MAX, 1),
            (i64::MIN, 1),
            (i64::MAX, 2),  // overflows/wraps
            (i64::MIN, 2),  // overflows/wraps
            (i64::MIN, -1), // the classic overflow case: wraps back to MIN
            (i64::MAX, i64::MAX),
            (i64::MIN, i64::MIN),
        ];
        for &(a, b) in cases {
            assert_eq!(
                mul_impl(a, b),
                a.wrapping_mul(b),
                "mul_impl({a}, {b}) != {a}.wrapping_mul({b}) [variant: {HANDLER_MUL_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn mul_impl_matches_wrapping_mul_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13c_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                mul_impl(a, b),
                a.wrapping_mul(b),
                "mul_impl({a}, {b}) != {a}.wrapping_mul({b}) [variant: {HANDLER_MUL_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_mul_end_to_end_matches_wrapping_mul() {
        let cases: &[(i64, i64, i64)] = &[
            (5, 3, 15),
            (-5, 3, -15),
            (i64::MIN, -1, i64::MIN), // the classic overflow case
            (i64::MAX, 2, -2),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_MUL).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_MUL({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, mul variant: {HANDLER_MUL_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13d: same three-test discipline, independently, for
    // `div_impl` -- plus a fourth test specific to `DIV`, since it's the
    // first handler with an input that must panic rather than produce a
    // wrapped value. `b == 0` is deliberately excluded from both the
    // edge-case table and the random-pair sweep below (it's covered on
    // its own in `div_impl_panics_on_division_by_zero`), since asserting
    // `div_impl(a, 0) == a.wrapping_div(0)` would itself panic on the
    // right-hand side before the comparison ever ran.
    #[test]
    fn div_impl_matches_wrapping_div_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 1),
            (0, -1),
            (1, 1),
            (1, -1),
            (-1, 1),
            (-1, -1),
            (7, 2),
            (-7, 2),
            (7, -2),
            (-7, -2),
            (i64::MAX, 1),
            (i64::MIN, 1),
            (i64::MAX, -1),
            (i64::MIN, -1), // the classic overflow case: wraps back to MIN
            (i64::MAX, i64::MAX),
            (i64::MIN, i64::MIN),
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MAX),
            (5, i64::MIN), // |divisor| far exceeds |dividend|
            (-5, i64::MIN),
        ];
        for &(a, b) in cases {
            assert_eq!(
                div_impl(a, b),
                a.wrapping_div(b),
                "div_impl({a}, {b}) != {a}.wrapping_div({b}) [variant: {HANDLER_DIV_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn div_impl_matches_wrapping_div_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d_5eed_u64);
        let mut checked = 0;
        while checked < 10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            if b == 0 {
                continue; // covered separately; see this test's own doc comment above
            }
            assert_eq!(
                div_impl(a, b),
                a.wrapping_div(b),
                "div_impl({a}, {b}) != {a}.wrapping_div({b}) [variant: {HANDLER_DIV_VARIANT_NAME}]"
            );
            checked += 1;
        }
    }

    // `div_impl`'s own contract, not just `a.wrapping_div(b)`'s: both
    // variants must panic on a zero divisor, with the exact message the
    // native operator itself produces (confirmed empirically before
    // writing this test, not assumed) -- "attempt to divide by zero" is
    // the real panic text `core::num`'s own internal division-by-zero
    // check emits, for `/` and for `wrapping_div` alike.
    #[test]
    #[should_panic(expected = "attempt to divide by zero")]
    fn div_impl_panics_on_division_by_zero() {
        let _ = div_impl(10, 0);
    }

    #[test]
    fn op_div_end_to_end_matches_wrapping_div() {
        let cases: &[(i64, i64, i64)] = &[
            (7, 2, 3),
            (-7, 2, -3),
            (7, -2, -3),
            (-7, -2, 3),
            (i64::MIN, -1, i64::MIN), // the classic overflow case
            (i64::MAX, 1, i64::MAX),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_DIV).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_DIV({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, div variant: {HANDLER_DIV_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13e: same four-test discipline as `div_impl`, independently,
    // for `rem_impl`. `b == 0` is excluded from the edge-case table and
    // the random-pair sweep for the same reason it was for `div_impl` --
    // it's covered on its own in `rem_impl_panics_on_remainder_by_zero`,
    // with its own confirmed panic message, genuinely different text
    // from `div_impl`'s own.
    #[test]
    fn rem_impl_matches_wrapping_rem_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 1),
            (0, -1),
            (1, 1),
            (1, -1),
            (-1, 1),
            (-1, -1),
            (7, 2),
            (-7, 2),
            (7, -2),
            (-7, -2),
            (i64::MAX, 1),
            (i64::MIN, 1),
            (i64::MAX, -1),
            (i64::MIN, -1), // division's overflow case; remainder is exactly 0 here
            (i64::MAX, i64::MAX),
            (i64::MIN, i64::MIN),
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MAX),
            (5, i64::MIN), // |divisor| far exceeds |dividend|
            (-5, i64::MIN),
        ];
        for &(a, b) in cases {
            assert_eq!(
                rem_impl(a, b),
                a.wrapping_rem(b),
                "rem_impl({a}, {b}) != {a}.wrapping_rem({b}) [variant: {HANDLER_REM_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn rem_impl_matches_wrapping_rem_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13e_5eed_u64);
        let mut checked = 0;
        while checked < 10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            if b == 0 {
                continue; // covered separately; see this test's own doc comment above
            }
            assert_eq!(
                rem_impl(a, b),
                a.wrapping_rem(b),
                "rem_impl({a}, {b}) != {a}.wrapping_rem({b}) [variant: {HANDLER_REM_VARIANT_NAME}]"
            );
            checked += 1;
        }
    }

    // `rem_impl`'s own contract: both variants must panic on a zero
    // divisor, with the exact message the native operator produces --
    // confirmed empirically during 13d's own research (not assumed from
    // `div_impl`'s similar-but-different message) as "attempt to
    // calculate the remainder with a divisor of zero".
    #[test]
    #[should_panic(expected = "attempt to calculate the remainder with a divisor of zero")]
    fn rem_impl_panics_on_remainder_by_zero() {
        let _ = rem_impl(10, 0);
    }

    #[test]
    fn op_rem_end_to_end_matches_wrapping_rem() {
        let cases: &[(i64, i64, i64)] = &[
            (7, 2, 1),
            (-7, 2, -1),
            (7, -2, 1),
            (-7, -2, -1),
            (i64::MIN, -1, 0), // division's overflow case; remainder is exactly 0
            (i64::MAX, 1, 0),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_REM).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_REM({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, rem variant: {HANDLER_REM_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13f: same discipline as `div_impl`/`rem_impl`, adapted to a
    // single operand -- no "random pairs" here, just random values,
    // since `neg_impl` only ever has one input. No panic test either:
    // unlike `DIV`/`REM`, `NEG` has no input that's semantically
    // special enough to need rejecting; `wrapping_neg` is total over
    // every `i64`, including `i64::MIN`, which is exactly the point of
    // this phase's own fix away from the original bare `-v`.
    #[test]
    fn neg_impl_matches_wrapping_neg_on_edge_cases() {
        let cases: &[i64] = &[0, 1, -1, 2, -2, i64::MAX, i64::MIN, i64::MIN + 1];
        for &v in cases {
            assert_eq!(
                neg_impl(v),
                v.wrapping_neg(),
                "neg_impl({v}) != {v}.wrapping_neg() [variant: {HANDLER_NEG_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn neg_impl_matches_wrapping_neg_on_random_values() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13f_5eed_u64);
        for _ in 0..10_000 {
            let v: i64 = rng.gen();
            assert_eq!(
                neg_impl(v),
                v.wrapping_neg(),
                "neg_impl({v}) != {v}.wrapping_neg() [variant: {HANDLER_NEG_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_neg_end_to_end_matches_wrapping_neg() {
        let cases: &[(i64, i64)] = &[
            (5, -5),
            (-5, 5),
            (0, 0),
            (i64::MAX, i64::MIN + 1),
            (i64::MIN, i64::MIN), // the classic overflow case: wraps back to MIN
        ];
        for &(v, expected) in cases {
            let mut bld = ChunkBuilder::new(1);
            bld.load_local(0).op(OP_NEG).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(v)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_NEG({v}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, neg variant: {HANDLER_NEG_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13g: same discipline as every prior handler, applied to
    // `AND`/`OR`/`XOR` -- no panic test and no "overflow case" for any
    // of the three, since bitwise ops have no overflow concept at all
    // (every output bit depends only on the same-position input bits,
    // never on neighboring bits or on magnitude).
    #[test]
    fn and_impl_matches_native_and_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, -1),
            (-1, -1),
            (0b1010, 0b1100),
            (i64::MAX, i64::MIN),
            (i64::MAX, -1),
            (i64::MIN, -1),
        ];
        for &(a, b) in cases {
            assert_eq!(
                and_impl(a, b),
                a & b,
                "and_impl({a}, {b}) != {a} & {b} [variant: {HANDLER_AND_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn and_impl_matches_native_and_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13a7_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                and_impl(a, b),
                a & b,
                "and_impl({a}, {b}) != {a} & {b} [variant: {HANDLER_AND_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_and_end_to_end_matches_native_and() {
        let cases: &[(i64, i64, i64)] = &[
            (0b1010, 0b1100, 0b1000),
            (-1, 5, 5),
            (0, i64::MAX, 0),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_AND).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_AND({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, and variant: {HANDLER_AND_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn or_impl_matches_native_or_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, -1),
            (-1, -1),
            (0b1010, 0b1100),
            (i64::MAX, i64::MIN),
            (i64::MAX, -1),
            (i64::MIN, -1),
        ];
        for &(a, b) in cases {
            assert_eq!(
                or_impl(a, b),
                a | b,
                "or_impl({a}, {b}) != {a} | {b} [variant: {HANDLER_OR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn or_impl_matches_native_or_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x0b17_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                or_impl(a, b),
                a | b,
                "or_impl({a}, {b}) != {a} | {b} [variant: {HANDLER_OR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_or_end_to_end_matches_native_or() {
        let cases: &[(i64, i64, i64)] = &[
            (0b1010, 0b1100, 0b1110),
            (-1, 5, -1),
            (0, i64::MAX, i64::MAX),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_OR).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_OR({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, or variant: {HANDLER_OR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn xor_impl_matches_native_xor_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, -1),
            (-1, -1),
            (0b1010, 0b1100),
            (i64::MAX, i64::MIN),
            (i64::MAX, -1),
            (i64::MIN, -1),
        ];
        for &(a, b) in cases {
            assert_eq!(
                xor_impl(a, b),
                a ^ b,
                "xor_impl({a}, {b}) != {a} ^ {b} [variant: {HANDLER_XOR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn xor_impl_matches_native_xor_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x0c0a_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                xor_impl(a, b),
                a ^ b,
                "xor_impl({a}, {b}) != {a} ^ {b} [variant: {HANDLER_XOR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_xor_end_to_end_matches_native_xor() {
        let cases: &[(i64, i64, i64)] = &[
            (0b1010, 0b1100, 0b0110),
            (-1, 5, -6),
            (0, i64::MAX, i64::MAX),
        ];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_XOR).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_XOR({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, xor variant: {HANDLER_XOR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn shl_impl_matches_wrapping_shl_on_edge_cases() {
        // Deliberately includes shift amounts outside 0..64 (64, 65, -1,
        // i64::MIN, i64::MAX) and i64::MIN/i64::MAX as the value being
        // shifted -- exactly the cases the doc comment above says were
        // confirmed empirically (masking to `(b as u32) & 63`) rather than
        // assumed, so the test has to actually exercise them.
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (1, 0),
            (1, 1),
            (1, 63),
            (1, 64),
            (1, 65),
            (1, -1),
            (-1, 1),
            (-1, 63),
            (i64::MAX, 1),
            (i64::MIN, 1),
            (i64::MIN, 63),
            (5, 64),
            (5, -1),
            (1, i64::MIN),
            (1, i64::MAX),
            (0b1010, 4),
        ];
        for &(a, b) in cases {
            assert_eq!(
                shl_impl(a, b),
                a.wrapping_shl(b as u32),
                "shl_impl({a}, {b}) != {a}.wrapping_shl({b} as u32) [variant: {HANDLER_SHL_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn shl_impl_matches_wrapping_shl_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x5411_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                shl_impl(a, b),
                a.wrapping_shl(b as u32),
                "shl_impl({a}, {b}) != {a}.wrapping_shl({b} as u32) [variant: {HANDLER_SHL_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_shl_end_to_end_matches_wrapping_shl() {
        let cases: &[(i64, i64, i64)] = &[(1, 3, 8), (-1, 1, -2), (5, 64, 5)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_SHL).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_SHL({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, shl variant: {HANDLER_SHL_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn shr_impl_matches_wrapping_shr_on_edge_cases() {
        // Deliberately includes negative values (sign-extension is the
        // whole point of the "bitwise" body's extra branch) and the same
        // out-of-range shift amounts as the `SHL` edge cases above.
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (1, 0),
            (-1, 0),
            (-1, 1),
            (-1, 63),
            (-8, 1),
            (-8, 2),
            (-8, 3),
            (i64::MIN, 1),
            (i64::MIN, 63),
            (i64::MAX, 1),
            (i64::MAX, 63),
            (5, 64),
            (5, -1),
            (-5, 64),
            (-5, -1),
            (1, i64::MIN),
            (1, i64::MAX),
        ];
        for &(a, b) in cases {
            assert_eq!(
                shr_impl(a, b),
                a.wrapping_shr(b as u32),
                "shr_impl({a}, {b}) != {a}.wrapping_shr({b} as u32) [variant: {HANDLER_SHR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn shr_impl_matches_wrapping_shr_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x5412_5eed_u64);
        for _ in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = rng.gen();
            assert_eq!(
                shr_impl(a, b),
                a.wrapping_shr(b as u32),
                "shr_impl({a}, {b}) != {a}.wrapping_shr({b} as u32) [variant: {HANDLER_SHR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_shr_end_to_end_matches_wrapping_shr() {
        let cases: &[(i64, i64, i64)] = &[(8, 3, 1), (-8, 1, -4), (-1, 63, -1)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_SHR).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_SHR({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, shr variant: {HANDLER_SHR_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn eq_impl_matches_native_eq_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, 1),
            (1, 0),
            (-1, -1),
            (-1, 1),
            (i64::MAX, i64::MAX),
            (i64::MIN, i64::MIN),
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MAX),
        ];
        for &(a, b) in cases {
            assert_eq!(
                eq_impl(a, b),
                a == b,
                "eq_impl({a}, {b}) != ({a} == {b}) [variant: {HANDLER_EQ_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn eq_impl_matches_native_eq_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x1371_5eed_u64);
        // A plain uniform random pair would almost never land on a
        // genuinely equal pair, so half the iterations deliberately
        // feed `eq_impl` the *same* value twice -- otherwise this test
        // would exercise the "not equal" path 10,000 times and the
        // "equal" path essentially never.
        for i in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = if i % 2 == 0 { a } else { rng.gen() };
            assert_eq!(
                eq_impl(a, b),
                a == b,
                "eq_impl({a}, {b}) != ({a} == {b}) [variant: {HANDLER_EQ_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_cmp_eq_end_to_end_matches_native_eq() {
        let cases: &[(i64, i64, bool)] = &[(5, 5, true), (5, 6, false), (-1, -1, true)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_CMP_EQ).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_bool(),
                expected,
                "OP_CMP_EQ({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, eq variant: {HANDLER_EQ_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn ne_impl_matches_native_ne_on_edge_cases() {
        let cases: &[(i64, i64)] = &[
            (0, 0),
            (0, 1),
            (1, 0),
            (-1, -1),
            (-1, 1),
            (i64::MAX, i64::MAX),
            (i64::MIN, i64::MIN),
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MAX),
        ];
        for &(a, b) in cases {
            assert_eq!(
                ne_impl(a, b),
                a != b,
                "ne_impl({a}, {b}) != ({a} != {b}) [variant: {HANDLER_NE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn ne_impl_matches_native_ne_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x1372_5eed_u64);
        for i in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = if i % 2 == 0 { a } else { rng.gen() };
            assert_eq!(
                ne_impl(a, b),
                a != b,
                "ne_impl({a}, {b}) != ({a} != {b}) [variant: {HANDLER_NE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_cmp_ne_end_to_end_matches_native_ne() {
        let cases: &[(i64, i64, bool)] = &[(5, 5, false), (5, 6, true), (-1, -1, false)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_CMP_NE).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_bool(),
                expected,
                "OP_CMP_NE({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, ne variant: {HANDLER_NE_VARIANT_NAME}]"
            );
        }
    }

    // Shared edge-case list for all four ordering comparisons -- every
    // signed/unsigned-boundary value paired with every other one, the
    // same set the scratchpad sign-bias verification program used
    // before any of this phase's four "bitwise" bodies were written.
    const CMP_EDGE_VALUES: &[i64] = &[
        i64::MIN,
        i64::MIN + 1,
        -2,
        -1,
        0,
        1,
        2,
        i64::MAX - 1,
        i64::MAX,
    ];

    #[test]
    fn lt_impl_matches_native_lt_on_edge_cases() {
        for &a in CMP_EDGE_VALUES {
            for &b in CMP_EDGE_VALUES {
                assert_eq!(
                    lt_impl(a, b),
                    a < b,
                    "lt_impl({a}, {b}) != ({a} < {b}) [variant: {HANDLER_LT_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn lt_impl_matches_native_lt_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x137a_5eed_u64);
        for i in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = if i % 4 == 0 { a } else { rng.gen() };
            assert_eq!(
                lt_impl(a, b),
                a < b,
                "lt_impl({a}, {b}) != ({a} < {b}) [variant: {HANDLER_LT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_cmp_lt_end_to_end_matches_native_lt() {
        let cases: &[(i64, i64, bool)] = &[(5, 6, true), (6, 5, false), (5, 5, false), (-1, 0, true)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_CMP_LT).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_bool(),
                expected,
                "OP_CMP_LT({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, lt variant: {HANDLER_LT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn le_impl_matches_native_le_on_edge_cases() {
        for &a in CMP_EDGE_VALUES {
            for &b in CMP_EDGE_VALUES {
                assert_eq!(
                    le_impl(a, b),
                    a <= b,
                    "le_impl({a}, {b}) != ({a} <= {b}) [variant: {HANDLER_LE_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn le_impl_matches_native_le_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x137b_5eed_u64);
        for i in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = if i % 4 == 0 { a } else { rng.gen() };
            assert_eq!(
                le_impl(a, b),
                a <= b,
                "le_impl({a}, {b}) != ({a} <= {b}) [variant: {HANDLER_LE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_cmp_le_end_to_end_matches_native_le() {
        let cases: &[(i64, i64, bool)] = &[(5, 6, true), (6, 5, false), (5, 5, true), (-1, 0, true)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_CMP_LE).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_bool(),
                expected,
                "OP_CMP_LE({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, le variant: {HANDLER_LE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn gt_impl_matches_native_gt_on_edge_cases() {
        for &a in CMP_EDGE_VALUES {
            for &b in CMP_EDGE_VALUES {
                assert_eq!(
                    gt_impl(a, b),
                    a > b,
                    "gt_impl({a}, {b}) != ({a} > {b}) [variant: {HANDLER_GT_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn gt_impl_matches_native_gt_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x137c_5eed_u64);
        for i in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = if i % 4 == 0 { a } else { rng.gen() };
            assert_eq!(
                gt_impl(a, b),
                a > b,
                "gt_impl({a}, {b}) != ({a} > {b}) [variant: {HANDLER_GT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_cmp_gt_end_to_end_matches_native_gt() {
        let cases: &[(i64, i64, bool)] = &[(6, 5, true), (5, 6, false), (5, 5, false), (0, -1, true)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_CMP_GT).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_bool(),
                expected,
                "OP_CMP_GT({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, gt variant: {HANDLER_GT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn ge_impl_matches_native_ge_on_edge_cases() {
        for &a in CMP_EDGE_VALUES {
            for &b in CMP_EDGE_VALUES {
                assert_eq!(
                    ge_impl(a, b),
                    a >= b,
                    "ge_impl({a}, {b}) != ({a} >= {b}) [variant: {HANDLER_GE_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn ge_impl_matches_native_ge_on_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x137d_5eed_u64);
        for i in 0..10_000 {
            let a: i64 = rng.gen();
            let b: i64 = if i % 4 == 0 { a } else { rng.gen() };
            assert_eq!(
                ge_impl(a, b),
                a >= b,
                "ge_impl({a}, {b}) != ({a} >= {b}) [variant: {HANDLER_GE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_cmp_ge_end_to_end_matches_native_ge() {
        let cases: &[(i64, i64, bool)] = &[(6, 5, true), (5, 6, false), (5, 5, true), (0, -1, true)];
        for &(a, b, expected) in cases {
            let mut bld = ChunkBuilder::new(2);
            bld.load_local(0).load_local(1).op(OP_CMP_GE).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(a), Value::I64(b)]);
            assert_eq!(
                result.as_bool(),
                expected,
                "OP_CMP_GE({a}, {b}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, ge variant: {HANDLER_GE_VARIANT_NAME}]"
            );
        }
    }

    // Shared edge-case list for the float handlers below -- every
    // value the scratchpad sign-bit-flip verification program used
    // before `fneg_impl`/`fsub_impl`'s "bitwise" bodies were written:
    // signed zero, both infinities, two differently-shaped NaN bit
    // patterns (negative and a non-default payload), the smallest
    // subnormals of each sign, and ordinary finite values across a
    // wide range of magnitudes.
    fn float_edge_values() -> Vec<f64> {
        vec![
            0.0,
            -0.0,
            1.0,
            -1.0,
            2.5,
            -2.5,
            f64::MIN,
            f64::MAX,
            f64::MIN_POSITIVE,
            -f64::MIN_POSITIVE,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            -f64::NAN,
            f64::from_bits(0x7ff8_0000_0000_0001),
            f64::from_bits(0xfff8_0000_0000_0001),
            f64::from_bits(1),
            f64::from_bits(0x8000_0000_0000_0001),
            1e300,
            -1e300,
            1e-300,
            -1e-300,
        ]
    }

    #[test]
    fn fneg_impl_matches_native_fneg_on_edge_cases() {
        for v in float_edge_values() {
            assert_eq!(
                fneg_impl(v).to_bits(),
                (-v).to_bits(),
                "fneg_impl({v:?}) != -({v:?}) bit-for-bit [variant: {HANDLER_FNEG_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn fneg_impl_matches_native_fneg_on_random_bit_patterns() {
        // Random raw `u64` bit patterns, not `rng.gen::<f64>()` (which
        // only ever produces ordinary finite values in `[0, 1)`) --
        // this is exactly what caught the real signed-zero bug in the
        // comparison trick below, so the same style is used for every
        // float handler's random coverage in this phase.
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13ce_5eed_u64);
        for _ in 0..10_000 {
            let bits: u64 = rng.gen();
            let v = f64::from_bits(bits);
            assert_eq!(
                fneg_impl(v).to_bits(),
                (-v).to_bits(),
                "fneg_impl({v:?}) != -({v:?}) bit-for-bit [variant: {HANDLER_FNEG_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fneg_end_to_end_matches_native_fneg() {
        let mut bld = ChunkBuilder::new(1);
        bld.load_local(0).op(OP_FNEG).op(OP_RET);
        let chunk = bld.finish();
        for v in float_edge_values() {
            let result = run(&chunk, &[Value::F64(v)]);
            assert_eq!(
                result.as_f64().to_bits(),
                (-v).to_bits(),
                "OP_FNEG({v:?}) != -({v:?}) bit-for-bit [dispatch: {VMG_DISPATCH_NAME}, fneg variant: {HANDLER_FNEG_VARIANT_NAME}]"
            );
        }
    }

    // `fsub_impl`'s "bitwise" body computes `a + (-b)` rather than a
    // single native subtract, and a real, empirically-confirmed (not
    // assumed) finding surfaced while writing this very test: when
    // `b` is NaN-shaped, `a - b` and `a + (-b)` can come out as *two
    // different NaN bit patterns* (differing only in the otherwise-
    // meaningless sign bit of the NaN) under an unoptimized build --
    // reproduced with a standalone scratchpad program, present under
    // plain `rustc` with no `-O`, gone once `-O` is added. This is not
    // a correctness bug: IEEE 754 explicitly does not assign any
    // meaning to a NaN's sign bit or exact payload through arithmetic
    // -- the only invariant either form is obligated to preserve is
    // "NaN stays NaN," which both always do. Treating a mismatched-
    // but-still-NaN result as a failure would be holding `fsub_impl`
    // to a stronger guarantee than IEEE 754 itself makes, so these
    // tests check NaN-ness match when either side is NaN, and the
    // full bit-for-bit match everywhere else -- the same kind of
    // "verify the real guarantee, not an accidentally-stronger one"
    // correction `rem_impl`'s `i64::MIN % -1` edge case and `neg_impl`'s
    // debug/release gap each already needed in this phase's integer
    // half.
    fn fsub_results_equivalent(native: f64, alt: f64) -> bool {
        if native.is_nan() || alt.is_nan() {
            native.is_nan() && alt.is_nan()
        } else {
            native.to_bits() == alt.to_bits()
        }
    }

    #[test]
    fn fsub_impl_matches_native_fsub_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                let native = a - b;
                let alt = fsub_impl(a, b);
                assert!(
                    fsub_results_equivalent(native, alt),
                    "fsub_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} - {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FSUB_VARIANT_NAME}]",
                    alt.to_bits(), native.to_bits()
                );
            }
        }
    }

    #[test]
    fn fsub_impl_matches_native_fsub_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13cf_5eed_u64);
        for _ in 0..10_000 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = f64::from_bits(rng.gen::<u64>());
            let native = a - b;
            let alt = fsub_impl(a, b);
            assert!(
                fsub_results_equivalent(native, alt),
                "fsub_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} - {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FSUB_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn op_fsub_end_to_end_matches_native_fsub() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FSUB).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (5.0, 3.0),
            (-1.0, -1.0),
            (0.0, -0.0),
            (f64::INFINITY, f64::INFINITY),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            let native = a - b;
            let alt = result.as_f64();
            assert!(
                fsub_results_equivalent(native, alt),
                "OP_FSUB({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} - {b:?}) = {native:?} ({:#018x}) [dispatch: {VMG_DISPATCH_NAME}, fsub variant: {HANDLER_FSUB_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // Phase 13l: `FCMP_EQ`/`FCMP_NE`/`FCMP_LT`/`FCMP_LE`/`FCMP_GT`/
    // `FCMP_GE`. Unlike `fsub_impl`, none of these six return an `f64`,
    // so there's no NaN-bit-pattern ambiguity to account for in the
    // tests -- a `bool` result either matches native or it doesn't,
    // and a correct `is_nan()` short-circuit means it always does, by
    // construction, for every input including the ones that found
    // real bugs elsewhere in this phase (signed zero, every NaN shape
    // in `float_edge_values()`). The all-pairs edge-case tests below
    // exercise exactly those pairings -- 0.0 against -0.0, every NaN
    // bit pattern against every other value including itself -- as
    // first-class cases, not afterthoughts, since that pairing is
    // exactly what caught the real signed-zero bug during this
    // phase's own design investigation (see the big comment above
    // `feq_impl`).
    #[test]
    fn feq_impl_matches_native_eq_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    feq_impl(a, b),
                    a == b,
                    "feq_impl({a:?}, {b:?}) != ({a:?} == {b:?}) [variant: {HANDLER_FEQ_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn feq_impl_matches_native_eq_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d0_5eed_u64);
        for i in 0..10_000u64 {
            let a = f64::from_bits(rng.gen::<u64>());
            // Bias every 4th pair to feed the same bits twice, the same
            // way 13i's `eq_impl`/`ne_impl` coverage biased toward real
            // equal pairs rather than relying on chance collisions
            // among random values.
            let b = if i % 4 == 0 { a } else { f64::from_bits(rng.gen::<u64>()) };
            assert_eq!(
                feq_impl(a, b),
                a == b,
                "feq_impl({a:?}, {b:?}) != ({a:?} == {b:?}) [variant: {HANDLER_FEQ_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fcmp_eq_end_to_end_matches_native_eq() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FCMP_EQ).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (5.0, 5.0),
            (5.0, 3.0),
            (0.0, -0.0),
            (f64::INFINITY, f64::INFINITY),
            (f64::NAN, f64::NAN),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            assert_eq!(
                result.as_bool(),
                a == b,
                "OP_FCMP_EQ({a:?}, {b:?}) != ({a:?} == {b:?}) [dispatch: {VMG_DISPATCH_NAME}, feq variant: {HANDLER_FEQ_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn fne_impl_matches_native_ne_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    fne_impl(a, b),
                    a != b,
                    "fne_impl({a:?}, {b:?}) != ({a:?} != {b:?}) [variant: {HANDLER_FNE_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn fne_impl_matches_native_ne_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d1_5eed_u64);
        for i in 0..10_000u64 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = if i % 4 == 0 { a } else { f64::from_bits(rng.gen::<u64>()) };
            assert_eq!(
                fne_impl(a, b),
                a != b,
                "fne_impl({a:?}, {b:?}) != ({a:?} != {b:?}) [variant: {HANDLER_FNE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fcmp_ne_end_to_end_matches_native_ne() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FCMP_NE).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (5.0, 5.0),
            (5.0, 3.0),
            (0.0, -0.0),
            (f64::INFINITY, f64::INFINITY),
            (f64::NAN, f64::NAN),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            assert_eq!(
                result.as_bool(),
                a != b,
                "OP_FCMP_NE({a:?}, {b:?}) != ({a:?} != {b:?}) [dispatch: {VMG_DISPATCH_NAME}, fne variant: {HANDLER_FNE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn flt_impl_matches_native_lt_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    flt_impl(a, b),
                    a < b,
                    "flt_impl({a:?}, {b:?}) != ({a:?} < {b:?}) [variant: {HANDLER_FLT_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn flt_impl_matches_native_lt_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d2_5eed_u64);
        for i in 0..10_000u64 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = if i % 4 == 0 { a } else { f64::from_bits(rng.gen::<u64>()) };
            assert_eq!(
                flt_impl(a, b),
                a < b,
                "flt_impl({a:?}, {b:?}) != ({a:?} < {b:?}) [variant: {HANDLER_FLT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fcmp_lt_end_to_end_matches_native_lt() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FCMP_LT).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (3.0, 5.0),
            (5.0, 3.0),
            (-0.0, 0.0),
            (f64::NEG_INFINITY, f64::INFINITY),
            (f64::NAN, f64::NAN),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            assert_eq!(
                result.as_bool(),
                a < b,
                "OP_FCMP_LT({a:?}, {b:?}) != ({a:?} < {b:?}) [dispatch: {VMG_DISPATCH_NAME}, flt variant: {HANDLER_FLT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn fle_impl_matches_native_le_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    fle_impl(a, b),
                    a <= b,
                    "fle_impl({a:?}, {b:?}) != ({a:?} <= {b:?}) [variant: {HANDLER_FLE_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn fle_impl_matches_native_le_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d3_5eed_u64);
        for i in 0..10_000u64 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = if i % 4 == 0 { a } else { f64::from_bits(rng.gen::<u64>()) };
            assert_eq!(
                fle_impl(a, b),
                a <= b,
                "fle_impl({a:?}, {b:?}) != ({a:?} <= {b:?}) [variant: {HANDLER_FLE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fcmp_le_end_to_end_matches_native_le() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FCMP_LE).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (3.0, 5.0),
            (5.0, 3.0),
            (0.0, -0.0),
            (f64::NEG_INFINITY, f64::INFINITY),
            (f64::NAN, f64::NAN),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            assert_eq!(
                result.as_bool(),
                a <= b,
                "OP_FCMP_LE({a:?}, {b:?}) != ({a:?} <= {b:?}) [dispatch: {VMG_DISPATCH_NAME}, fle variant: {HANDLER_FLE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn fgt_impl_matches_native_gt_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    fgt_impl(a, b),
                    a > b,
                    "fgt_impl({a:?}, {b:?}) != ({a:?} > {b:?}) [variant: {HANDLER_FGT_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn fgt_impl_matches_native_gt_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d4_5eed_u64);
        for i in 0..10_000u64 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = if i % 4 == 0 { a } else { f64::from_bits(rng.gen::<u64>()) };
            assert_eq!(
                fgt_impl(a, b),
                a > b,
                "fgt_impl({a:?}, {b:?}) != ({a:?} > {b:?}) [variant: {HANDLER_FGT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fcmp_gt_end_to_end_matches_native_gt() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FCMP_GT).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (5.0, 3.0),
            (3.0, 5.0),
            (0.0, -0.0),
            (f64::INFINITY, f64::NEG_INFINITY),
            (f64::NAN, f64::NAN),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            assert_eq!(
                result.as_bool(),
                a > b,
                "OP_FCMP_GT({a:?}, {b:?}) != ({a:?} > {b:?}) [dispatch: {VMG_DISPATCH_NAME}, fgt variant: {HANDLER_FGT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn fge_impl_matches_native_ge_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    fge_impl(a, b),
                    a >= b,
                    "fge_impl({a:?}, {b:?}) != ({a:?} >= {b:?}) [variant: {HANDLER_FGE_VARIANT_NAME}]"
                );
            }
        }
    }

    #[test]
    fn fge_impl_matches_native_ge_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d5_5eed_u64);
        for i in 0..10_000u64 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = if i % 4 == 0 { a } else { f64::from_bits(rng.gen::<u64>()) };
            assert_eq!(
                fge_impl(a, b),
                a >= b,
                "fge_impl({a:?}, {b:?}) != ({a:?} >= {b:?}) [variant: {HANDLER_FGE_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_fcmp_ge_end_to_end_matches_native_ge() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FCMP_GE).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (5.0, 3.0),
            (3.0, 5.0),
            (0.0, -0.0),
            (f64::INFINITY, f64::NEG_INFINITY),
            (f64::NAN, f64::NAN),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            assert_eq!(
                result.as_bool(),
                a >= b,
                "OP_FCMP_GE({a:?}, {b:?}) != ({a:?} >= {b:?}) [dispatch: {VMG_DISPATCH_NAME}, fge variant: {HANDLER_FGE_VARIANT_NAME}]"
            );
        }
    }

    // Phase 13m: `BITNOT`/`NOT`. `BITNOT` has no `i64::MIN`-style
    // overflow case the way `NEG`/`DIV`/`REM` do -- bitwise complement
    // is total and has no signed-overflow concept at all -- so there's
    // no special-case list beyond the usual signed-magnitude extremes.
    #[test]
    fn bitnot_impl_matches_native_bitnot_on_edge_cases() {
        let cases: &[i64] = &[0, 1, -1, 2, -2, i64::MAX, i64::MIN, i64::MIN + 1];
        for &v in cases {
            assert_eq!(
                bitnot_impl(v),
                !v,
                "bitnot_impl({v}) != !{v} [variant: {HANDLER_BITNOT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn bitnot_impl_matches_native_bitnot_on_random_values() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d6_5eed_u64);
        for _ in 0..10_000 {
            let v: i64 = rng.gen();
            assert_eq!(
                bitnot_impl(v),
                !v,
                "bitnot_impl({v}) != !{v} [variant: {HANDLER_BITNOT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_bitnot_end_to_end_matches_native_bitnot() {
        let cases: &[(i64, i64)] = &[
            (0, -1),
            (-1, 0),
            (5, -6),
            (i64::MAX, i64::MIN),
            (i64::MIN, i64::MAX),
        ];
        for &(v, expected) in cases {
            let mut bld = ChunkBuilder::new(1);
            bld.load_local(0).op(OP_BITNOT).op(OP_RET);
            let chunk = bld.finish();
            let result = run(&chunk, &[Value::I64(v)]);
            assert_eq!(
                result.as_i64(),
                expected,
                "OP_BITNOT({v}) != {expected} [dispatch: {VMG_DISPATCH_NAME}, bitnot variant: {HANDLER_BITNOT_VARIANT_NAME}]"
            );
        }
    }

    // `NOT` operates on `bool`, a two-value domain -- both possible
    // inputs are the entire edge-case list, so there's no separate
    // "random" pass beyond exercising both.
    #[test]
    fn not_impl_matches_native_not_on_both_values() {
        for &v in &[true, false] {
            assert_eq!(
                not_impl(v),
                !v,
                "not_impl({v}) != !{v} [variant: {HANDLER_NOT_VARIANT_NAME}]"
            );
        }
    }

    #[test]
    fn op_not_end_to_end_matches_native_not() {
        let mut bld = ChunkBuilder::new(1);
        bld.load_local(0).op(OP_NOT).op(OP_RET);
        let chunk = bld.finish();
        for &v in &[true, false] {
            let result = run(&chunk, &[Value::Bool(v)]);
            assert_eq!(
                result.as_bool(),
                !v,
                "OP_NOT({v}) != {} [dispatch: {VMG_DISPATCH_NAME}, not variant: {HANDLER_NOT_VARIANT_NAME}]",
                !v
            );
        }
    }

    // Phase 13n: `FREM`. Like `fsub_results_equivalent` (13k),
    // "both NaN" counts as a match regardless of exact bit pattern --
    // IEEE 754 assigns no required meaning to NaN's sign bit or
    // payload through arithmetic, so holding `frem_impl` to a bit-
    // exact NaN match would be a stronger, accidental guarantee, not
    // the real one.
    fn frem_results_equivalent(native: f64, alt: f64) -> bool {
        if native.is_nan() || alt.is_nan() {
            native.is_nan() && alt.is_nan()
        } else {
            native.to_bits() == alt.to_bits()
        }
    }

    #[test]
    fn frem_impl_matches_native_frem_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                let native = a % b;
                let alt = frem_impl(a, b);
                assert!(
                    frem_results_equivalent(native, alt),
                    "frem_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} % {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FREM_VARIANT_NAME}]",
                    alt.to_bits(), native.to_bits()
                );
            }
        }
    }

    // Targeted cases the scratchpad investigation specifically used to
    // exercise the `|a| < |b|` early return, the exact-multiple case
    // (result must be a correctly-*signed* zero, not just any zero),
    // and subnormal-result reconstruction -- first-class cases here
    // too, not left to chance in the random passes below.
    #[test]
    fn frem_impl_matches_native_frem_on_targeted_cases() {
        let cases: &[(f64, f64)] = &[
            (10.0, 5.0), (-10.0, 5.0), (10.0, -5.0), (-10.0, -5.0),
            (6.0, 3.0), (-6.0, 3.0),
            (5.0, 5.0), (-5.0, 5.0), (5.0, -5.0),
            (4.999999999999999, 5.0), (5.000000000000001, 5.0),
            (f64::MIN_POSITIVE, f64::MIN_POSITIVE * 2.0),
            (f64::MIN_POSITIVE * 3.0, f64::MIN_POSITIVE * 2.0),
            (f64::from_bits(5), f64::from_bits(3)),
            (f64::from_bits(10), f64::from_bits(4)),
            (1.5e308, 1e-308),
            (1e-308, 1.5e308),
            (f64::MAX, f64::MIN_POSITIVE),
            (123.456, 10.0), (-123.456, 10.0),
            (7.0, 2.1), (-7.0, 2.1), (7.0, -2.1),
        ];
        for &(a, b) in cases {
            let native = a % b;
            let alt = frem_impl(a, b);
            assert!(
                frem_results_equivalent(native, alt),
                "frem_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} % {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FREM_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn frem_impl_matches_native_frem_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d7_5eed_u64);
        for _ in 0..10_000 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = f64::from_bits(rng.gen::<u64>());
            let native = a % b;
            let alt = frem_impl(a, b);
            assert!(
                frem_results_equivalent(native, alt),
                "frem_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} % {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FREM_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // A second random pass using realistic, everyday-looking
    // magnitudes (a small integer exponent range) rather than raw
    // bits, so the "ordinary application code" distribution is
    // exercised too, not only extreme bit patterns -- the same
    // consideration the scratchpad investigation used before trusting
    // this algorithm.
    #[test]
    fn frem_impl_matches_native_frem_on_realistic_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13d8_5eed_u64);
        for _ in 0..10_000 {
            let a_sign: u64 = rng.gen_range(0..2);
            let a_exp: u64 = rng.gen_range(1003..1043); // roughly 2^-20 .. 2^20
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_exp: u64 = rng.gen_range(1003..1043);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a % b;
            let alt = frem_impl(a, b);
            assert!(
                frem_results_equivalent(native, alt),
                "frem_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} % {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FREM_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn op_frem_end_to_end_matches_native_frem() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FREM).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (10.0, 3.0),
            (-10.0, 3.0),
            (10.0, 5.0),
            (-10.0, 5.0),
            (0.0, -0.0),
            (7.0, 2.1),
            (f64::INFINITY, 5.0),
            (5.0, f64::INFINITY),
            (5.0, 0.0),
            (1.0, f64::NAN),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            let native = a % b;
            let alt = result.as_f64();
            assert!(
                frem_results_equivalent(native, alt),
                "OP_FREM({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} % {b:?}) = {native:?} ({:#018x}) [dispatch: {VMG_DISPATCH_NAME}, frem variant: {HANDLER_FREM_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // `FDIV`'s own equivalence helper -- same "both NaN counts as a
    // match" relaxation `frem_results_equivalent` already uses, for
    // the same reason (a NaN's exact sign/payload carries no required
    // meaning through IEEE 754 arithmetic).
    fn fdiv_results_equivalent(native: f64, alt: f64) -> bool {
        if native.is_nan() || alt.is_nan() {
            native.is_nan() && alt.is_nan()
        } else {
            native.to_bits() == alt.to_bits()
        }
    }

    #[test]
    fn fdiv_impl_matches_native_fdiv_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                let native = a / b;
                let alt = fdiv_impl(a, b);
                assert!(
                    fdiv_results_equivalent(native, alt),
                    "fdiv_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} / {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FDIV_VARIANT_NAME}]",
                    alt.to_bits(), native.to_bits()
                );
            }
        }
    }

    // Targeted cases the scratchpad investigation specifically used to
    // exercise the two leading-bit cases (`a_mant >= b_mant` vs. not),
    // the round-to-nearest-even tie-break in both directions, and the
    // subnormal-result rounding boundary (including the exact "largest
    // subnormal rounds up to the smallest normal number" edge) -- not
    // left to chance in the random passes below.
    #[test]
    fn fdiv_impl_matches_native_fdiv_on_targeted_cases() {
        let cases: &[(f64, f64)] = &[
            (10.0, 4.0), (10.0, -4.0), (-10.0, 4.0),
            (1.0, 3.0), (2.0, 3.0), (1.0, 7.0),
            (f64::MIN_POSITIVE, 2.0),
            (f64::MIN_POSITIVE, 4.0),
            (f64::MIN_POSITIVE * 3.0, 2.0),
            (f64::from_bits(3), 2.0),
            (f64::from_bits(1), f64::from_bits(2)),
            (f64::from_bits(1), 2.0),
            (f64::from_bits(1), 4.0),
            (f64::from_bits(1), 1e300),
            (f64::MAX, f64::MIN_POSITIVE),
            (f64::MAX, f64::from_bits(1)),
            (1.0, 1e308),
            (1.0, -1e308),
            (4.9e-324, 2.0),
            (4.9e-324, 1e10),
        ];
        for &(a, b) in cases {
            let native = a / b;
            let alt = fdiv_impl(a, b);
            assert!(
                fdiv_results_equivalent(native, alt),
                "fdiv_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} / {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FDIV_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn fdiv_impl_matches_native_fdiv_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13db_5eed_u64);
        for _ in 0..10_000 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = f64::from_bits(rng.gen::<u64>());
            let native = a / b;
            let alt = fdiv_impl(a, b);
            assert!(
                fdiv_results_equivalent(native, alt),
                "fdiv_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} / {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FDIV_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // A second random pass using realistic, everyday-looking
    // magnitudes, same consideration `frem_impl`'s own realistic-pair
    // test already applies.
    #[test]
    fn fdiv_impl_matches_native_fdiv_on_realistic_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13dc_5eed_u64);
        for _ in 0..10_000 {
            let a_sign: u64 = rng.gen_range(0..2);
            let a_exp: u64 = rng.gen_range(1003..1043);
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_exp: u64 = rng.gen_range(1003..1043);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a / b;
            let alt = fdiv_impl(a, b);
            assert!(
                fdiv_results_equivalent(native, alt),
                "fdiv_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} / {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FDIV_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // A third random pass deliberately constructed with a wide
    // dividend/divisor exponent gap, to force subnormal and zero
    // *results* specifically -- the boundary this handler's own
    // rounding logic is riskiest around, and the one the scratchpad
    // investigation added a dedicated sweep for.
    #[test]
    fn fdiv_impl_matches_native_fdiv_on_subnormal_forcing_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13dd_5eed_u64);
        for _ in 0..10_000 {
            let a_sign: u64 = rng.gen_range(0..2);
            let a_exp: u64 = 1 + rng.gen_range(0..100);
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_exp: u64 = 1900 + rng.gen_range(0..140);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a / b;
            let alt = fdiv_impl(a, b);
            assert!(
                fdiv_results_equivalent(native, alt),
                "fdiv_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} / {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FDIV_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn op_fdiv_end_to_end_matches_native_fdiv() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FDIV).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (10.0, 4.0),
            (-10.0, 4.0),
            (10.0, -4.0),
            (1.0, 3.0),
            (0.0, -0.0),
            (7.0, 2.1),
            (f64::INFINITY, 5.0),
            (5.0, f64::INFINITY),
            (5.0, 0.0),
            (0.0, 0.0),
            (1.0, f64::NAN),
            (f64::MIN_POSITIVE, 1e300),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            let native = a / b;
            let alt = result.as_f64();
            assert!(
                fdiv_results_equivalent(native, alt),
                "OP_FDIV({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} / {b:?}) = {native:?} ({:#018x}) [dispatch: {VMG_DISPATCH_NAME}, fdiv variant: {HANDLER_FDIV_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // `FMUL`'s own equivalence helper -- same "both NaN counts as a
    // match" relaxation `fdiv_results_equivalent` already uses.
    fn fmul_results_equivalent(native: f64, alt: f64) -> bool {
        if native.is_nan() || alt.is_nan() {
            native.is_nan() && alt.is_nan()
        } else {
            native.to_bits() == alt.to_bits()
        }
    }

    #[test]
    fn fmul_impl_matches_native_fmul_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                let native = a * b;
                let alt = fmul_impl(a, b);
                assert!(
                    fmul_results_equivalent(native, alt),
                    "fmul_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} * {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FMUL_VARIANT_NAME}]",
                    alt.to_bits(), native.to_bits()
                );
            }
        }
    }

    // Targeted cases the scratchpad investigation specifically used to
    // exercise both normalization cases (product's bit 105 set or
    // not), the round-to-nearest-even tie-break, and the subnormal/
    // overflow boundaries.
    #[test]
    fn fmul_impl_matches_native_fmul_on_targeted_cases() {
        let cases: &[(f64, f64)] = &[
            (2.0, 3.0), (-2.0, 3.0), (2.0, -3.0),
            (1.5, 1.5), (1.0000000000000002, 1.0000000000000002),
            (f64::MAX, 2.0), (f64::MAX, f64::MAX),
            (f64::MIN_POSITIVE, 0.5),
            (f64::MIN_POSITIVE, 0.4),
            (f64::MIN_POSITIVE, f64::MIN_POSITIVE),
            (f64::from_bits(1), f64::from_bits(1)),
            (f64::from_bits(1), 2.0),
            (f64::from_bits(3), 0.5),
            (f64::from_bits(1), 0.5),
            (1e200, 1e200),
            (1e-200, 1e-200),
            (f64::MAX, f64::MIN_POSITIVE),
        ];
        for &(a, b) in cases {
            let native = a * b;
            let alt = fmul_impl(a, b);
            assert!(
                fmul_results_equivalent(native, alt),
                "fmul_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} * {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FMUL_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn fmul_impl_matches_native_fmul_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13e1_5eed_u64);
        for _ in 0..10_000 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = f64::from_bits(rng.gen::<u64>());
            let native = a * b;
            let alt = fmul_impl(a, b);
            assert!(
                fmul_results_equivalent(native, alt),
                "fmul_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} * {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FMUL_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn fmul_impl_matches_native_fmul_on_realistic_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13e2_5eed_u64);
        for _ in 0..10_000 {
            let a_sign: u64 = rng.gen_range(0..2);
            let a_exp: u64 = rng.gen_range(1003..1043);
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_exp: u64 = rng.gen_range(1003..1043);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a * b;
            let alt = fmul_impl(a, b);
            assert!(
                fmul_results_equivalent(native, alt),
                "fmul_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} * {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FMUL_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // A third random pass deliberately pushing both operands' exponents
    // toward either extreme together (both small, or both large), to
    // force underflow and overflow specifically -- the boundary this
    // handler's own rounding/normalization logic is riskiest around.
    #[test]
    fn fmul_impl_matches_native_fmul_on_extreme_exponent_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13e3_5eed_u64);
        for _ in 0..10_000 {
            let push_small: bool = rng.gen_bool(0.5);
            let (a_exp, b_exp): (u64, u64) = if push_small {
                (1 + rng.gen_range(0..120), 1 + rng.gen_range(0..120))
            } else {
                (1900 + rng.gen_range(0..147), 1900 + rng.gen_range(0..147))
            };
            let a_sign: u64 = rng.gen_range(0..2);
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a * b;
            let alt = fmul_impl(a, b);
            assert!(
                fmul_results_equivalent(native, alt),
                "fmul_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} * {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FMUL_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn op_fmul_end_to_end_matches_native_fmul() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FMUL).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (2.0, 3.0),
            (-2.0, 3.0),
            (2.0, -3.0),
            (1.5, 1.5),
            (0.0, -0.0),
            (7.0, 2.1),
            (f64::INFINITY, 5.0),
            (5.0, f64::INFINITY),
            (f64::INFINITY, 0.0),
            (0.0, 0.0),
            (1.0, f64::NAN),
            (f64::MAX, f64::MAX),
            (f64::MIN_POSITIVE, f64::MIN_POSITIVE),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            let native = a * b;
            let alt = result.as_f64();
            assert!(
                fmul_results_equivalent(native, alt),
                "OP_FMUL({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} * {b:?}) = {native:?} ({:#018x}) [dispatch: {VMG_DISPATCH_NAME}, fmul variant: {HANDLER_FMUL_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // `FADD`'s own equivalence helper -- same "both NaN counts as a
    // match" relaxation `fdiv_results_equivalent`/`fmul_results_
    // equivalent` already use.
    fn fadd_results_equivalent(native: f64, alt: f64) -> bool {
        if native.is_nan() || alt.is_nan() {
            native.is_nan() && alt.is_nan()
        } else {
            native.to_bits() == alt.to_bits()
        }
    }

    #[test]
    fn fadd_impl_matches_native_fadd_on_edge_cases() {
        let values = float_edge_values();
        for &a in &values {
            for &b in &values {
                let native = a + b;
                let alt = fadd_impl(a, b);
                assert!(
                    fadd_results_equivalent(native, alt),
                    "fadd_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FADD_VARIANT_NAME}]",
                    alt.to_bits(), native.to_bits()
                );
            }
        }
    }

    // Targeted cases including the straightforward boundary/overflow
    // spots plus the near-cancellation scenarios this handler alone
    // among the four float-arithmetic opcodes has to get right: two
    // operands of opposite sign with very close magnitudes, across a
    // spread of exponent gaps, specifically exercising the borrow-
    // adjustment logic the doc comment above derives.
    #[test]
    fn fadd_impl_matches_native_fadd_on_targeted_cases() {
        let mut cases: Vec<(f64, f64)> = vec![
            (1.0, -1.0), (2.0, -2.0), (0.0, -0.0), (-0.0, 0.0), (-0.0, -0.0), (0.0, 0.0),
            (1.5, 1.5), (-1.5, -1.5),
            (f64::MAX, -f64::MAX), (f64::MIN_POSITIVE, -f64::MIN_POSITIVE),
            (1.0, f64::EPSILON), (1.0, -f64::EPSILON),
            (123456.789, -123456.788999999),
            (f64::MAX, f64::MAX), (f64::MIN_POSITIVE, f64::MIN_POSITIVE),
            (f64::from_bits(1), f64::from_bits(1)),
            (f64::from_bits(1), -f64::from_bits(1)),
        ];
        for gap in 0..=60i64 {
            let base_exp: i64 = 10;
            let a_mant: u64 = 0x1_5555_5555_5555;
            let a_bits = ((1023 + base_exp) as u64) << 52 | (a_mant & 0x000F_FFFF_FFFF_FFFF);
            let a = f64::from_bits(a_bits);
            let b_exp = base_exp - gap;
            if b_exp < -1022 {
                continue;
            }
            for &b_mant_adj in &[
                a_mant,
                a_mant.wrapping_sub(1),
                a_mant.wrapping_add(1),
                0x1_0000_0000_0000u64,
                0x1_FFFF_FFFF_FFFFu64,
            ] {
                let b_bits = ((1023 + b_exp) as u64) << 52 | (b_mant_adj & 0x000F_FFFF_FFFF_FFFF);
                let b_pos = f64::from_bits(b_bits);
                cases.push((a, -b_pos));
                cases.push((-a, b_pos));
            }
        }
        for &(a, b) in &cases {
            let native = a + b;
            let alt = fadd_impl(a, b);
            assert!(
                fadd_results_equivalent(native, alt),
                "fadd_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FADD_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn fadd_impl_matches_native_fadd_on_random_bit_patterns() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13e8_5eed_u64);
        for _ in 0..10_000 {
            let a = f64::from_bits(rng.gen::<u64>());
            let b = f64::from_bits(rng.gen::<u64>());
            let native = a + b;
            let alt = fadd_impl(a, b);
            assert!(
                fadd_results_equivalent(native, alt),
                "fadd_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FADD_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn fadd_impl_matches_native_fadd_on_realistic_random_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13e9_5eed_u64);
        for _ in 0..10_000 {
            let a_sign: u64 = rng.gen_range(0..2);
            let a_exp: u64 = rng.gen_range(1003..1043);
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_exp: u64 = rng.gen_range(1003..1043);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a + b;
            let alt = fadd_impl(a, b);
            assert!(
                fadd_results_equivalent(native, alt),
                "fadd_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FADD_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // The catastrophic-cancellation stress test: same-ish magnitude,
    // opposite signs, small random exponent deltas -- deliberately
    // hammering the renormalization-after-subtraction path, the one
    // risk this handler alone among the four float-arithmetic opcodes
    // actually faces.
    #[test]
    fn fadd_impl_matches_native_fadd_on_near_cancellation_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13ea_5eed_u64);
        for _ in 0..10_000 {
            let base_exp: u64 = 1000 + rng.gen_range(0..100);
            let exp_delta: i64 = rng.gen_range(-2..=2);
            let a_exp = base_exp;
            let b_exp = (base_exp as i64 + exp_delta).clamp(1, 2046) as u64;
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let nudge: i64 = rng.gen_range(-30000..=30000);
            let b_mant = (a_mant as i64 + nudge).clamp(0, 0x000F_FFFF_FFFF_FFFF) as u64;
            let a = f64::from_bits(a_exp << 52 | a_mant);
            let b_sign: u64 = rng.gen_range(0..2);
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a + b;
            let alt = fadd_impl(a, b);
            assert!(
                fadd_results_equivalent(native, alt),
                "fadd_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FADD_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    // A fourth random pass deliberately pushing both operands' exponents
    // toward either extreme together, to force underflow and overflow --
    // the same style `fmul_impl_matches_native_fmul_on_extreme_exponent_
    // pairs` already uses.
    #[test]
    fn fadd_impl_matches_native_fadd_on_extreme_exponent_pairs() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x13eb_5eed_u64);
        for _ in 0..10_000 {
            let push_small: bool = rng.gen_bool(0.5);
            let (a_exp, b_exp): (u64, u64) = if push_small {
                (1 + rng.gen_range(0..60), 1 + rng.gen_range(0..60))
            } else {
                (2000 + rng.gen_range(0..47), 2000 + rng.gen_range(0..47))
            };
            let a_sign: u64 = rng.gen_range(0..2);
            let a_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let a = f64::from_bits((a_sign << 63) | (a_exp << 52) | a_mant);

            let b_sign: u64 = rng.gen_range(0..2);
            let b_mant: u64 = rng.gen::<u64>() & 0x000F_FFFF_FFFF_FFFF;
            let b = f64::from_bits((b_sign << 63) | (b_exp << 52) | b_mant);

            let native = a + b;
            let alt = fadd_impl(a, b);
            assert!(
                fadd_results_equivalent(native, alt),
                "fadd_impl({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [variant: {HANDLER_FADD_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }

    #[test]
    fn op_fadd_end_to_end_matches_native_fadd() {
        let mut bld = ChunkBuilder::new(2);
        bld.load_local(0).load_local(1).op(OP_FADD).op(OP_RET);
        let chunk = bld.finish();
        let cases: &[(f64, f64)] = &[
            (2.0, 3.0),
            (-2.0, 3.0),
            (2.0, -3.0),
            (1.5, 1.5),
            (1.0, -1.0),
            (0.0, -0.0),
            (-0.0, -0.0),
            (7.0, 2.1),
            (f64::INFINITY, 5.0),
            (5.0, f64::INFINITY),
            (f64::INFINITY, f64::NEG_INFINITY),
            (f64::INFINITY, f64::INFINITY),
            (0.0, 0.0),
            (1.0, f64::NAN),
            (f64::MAX, f64::MAX),
            (f64::MAX, -f64::MAX),
            (f64::MIN_POSITIVE, f64::MIN_POSITIVE),
        ];
        for &(a, b) in cases {
            let result = run(&chunk, &[Value::F64(a), Value::F64(b)]);
            let native = a + b;
            let alt = result.as_f64();
            assert!(
                fadd_results_equivalent(native, alt),
                "OP_FADD({a:?}, {b:?}) = {alt:?} ({:#018x}) != ({a:?} + {b:?}) = {native:?} ({:#018x}) [dispatch: {VMG_DISPATCH_NAME}, fadd variant: {HANDLER_FADD_VARIANT_NAME}]",
                alt.to_bits(), native.to_bits()
            );
        }
    }
}
