# guitar-protector

A commercial-grade **x86-64 binary code protector** — the kind of tool
VMProtect and Themida are. You hand it a compiled Windows PE (`.exe`/`.dll`,
from any language), mark the functions to protect, and it rewrites the binary:
lifting native machine code into an obfuscated bytecode VM, mutating what it
does not virtualize, and wrapping the result in anti-debug / anti-dump /
anti-tamper / packing / import-protection / licensing layers.

> **Honest scope.** VMProtect/Themida are 10–15+ years of continuous
> commercial engineering. This is a serious, long-horizon effort to build a
> real competitor, phase by phase, and **every capability claim here is
> backed by an empirical test, never by assertion.** Where something is
> partial or unproven it is marked as such. See [`ROADMAP.md`](ROADMAP.md)
> for the unvarnished status and [`FEATURES.md`](FEATURES.md) (as it fills
> in) for the technique-by-technique matrix.

## This is a continuation, not a fresh start

guitar-protector grows out of **vm-guard-rs** (~22K lines, 20 phases of a
working bytecode VM). That project proved out the runtime: a stack- *and*
register-based VM, per-build opcode randomization, instruction-level
metamorphism, handler-body generation, flattening, opaque predicates,
compile-time string encryption, and multi-OS anti-debug/dump/tamper. The full
history is kept in [`ROADMAP.md`](ROADMAP.md) and
[`README-vm-guard-rs.md`](README-vm-guard-rs.md) — it is part of the story,
not legacy to be erased.

### The pivot

vm-guard-rs protects code through a `#[virtualize]` **source macro**: it only
ever sees Rust you wrote *with the macro*, and only scalar values. That is a
real result but a fundamental ceiling.

guitar-protector keeps that engine and adds the thing that makes it a true
competitor: a **binary-level** route. Two routes share one core:

| Route | Entry point | Input | Role |
|-------|-------------|-------|------|
| **A** (inherited) | `#[virtualize]` proc-macro | Rust source | fast testbed for the ISA and obfuscation passes |
| **B** (the new work) | `vmguard` CLI | any compiled PE x64 | **the real protector** |

Both share the `vm-core` runtime and every obfuscation pass. Each ISA or
metamorphism improvement benefits both.

## Target

* **Architecture:** x86-64 only. Not x86-32, not ARM. A firm decision.
* **Primary format:** Windows PE x64 (VMProtect's territory — where
  anti-debug/dump/imports all apply). The core (decoder, lifter, IR, VM,
  mutation) is built OS-agnostic so Linux ELF x64 can be added later (P42)
  without a rewrite.

## Workspace

```
vm-core          runtime VM engine (inherited; extended dramatically)
vm-macro         #[virtualize] source macro (inherited; kept as testbed)
example/launcher/license-server   inherited support crates
vmguard-pe       PE32+ parser / rewriter                      [P21 ✅]
vmguard-cli      the `vmguard` command-line tool              [P21 ✅]
vmguard-lift     x86-64 decoder + semantic lifter → IR        [P22 ✅ incr.1]
vmguard-compile  IR → VM bytecode                             [P24, planned]
vmguard-mutate   native mutation engine                       [P31, planned]
vmguard-pack     packer / compressor / encryptor              [P32, planned]
vmguard-imports  import protection                            [P33, planned]
```

## Status (current)

**P21 — `vmguard-pe`: PE32+ parser/rewriter — done and verified.**

* Bounds-checked parse of DOS/NT/optional headers, 16 data directories and
  the section table. The input binary is treated as untrusted: hostile
  fields (bad magic, `e_lfanew` past EOF, absurd section counts, non-AMD64
  machine) produce errors, never panics.
* **Round-trip is byte-for-byte identical** — verified both on an in-memory
  synthetic PE (unit tests) and on a real 249 KB mingw-compiled `.exe` with
  19 sections (`vmguard roundtrip` → `cmp` identical).
* **Section injection** (`add_section`) lays out a new `.vmp0`-style section
  at aligned virtual/file offsets, fixes `NumberOfSections`/`SizeOfImage`,
  zeroes the now-invalid checksum, and the result re-parses as a valid image.

Try it:

```bash
cargo build -p vmguard-cli
./target/debug/vmguard info       app.exe
./target/debug/vmguard roundtrip  app.exe out.exe   # byte-identical
./target/debug/vmguard addsection app.exe out.exe .vmp0 4096
```

**P22 — `vmguard-lift`: decoder + semantic lifter (increment 1) — done and
verified.** Decodes with iced-x86 and lifts `MOV`, `ADD/SUB/AND/OR/XOR`,
`CMP/TEST`, `INC/DEC/NEG/NOT`, `LEA`, `LAHF`, `RET` (widths 8/16/32/64) into an
IR with exact RFLAGS semantics. Proven **differentially against a real CPU**:
the actual bytes run natively (mmap → mprotect R-X → call) and the lifted IR is
checked to reproduce RAX and all six arithmetic flags (RFLAGS straight from the
CPU) across a 49-input corpus per op. Un-modelled instructions lift to
`Op::Unsupported` so coverage is always honest (8/8 tests pass).

**P22 increment 2 — memory load/store — done and verified.** MOV now lifts
loads (`reg ← [base+index*scale+disp]`) and stores (`[mem] ← reg/imm`) in all
widths; the interpreter gained a byte-addressable memory. Proven differentially
against the CPU over a real heap buffer: loads reproduce the CPU's value and
stores leave interpreter memory byte-identical to what the CPU wrote
(`vmguard-lift`: 12/12 tests).

**P22 increment 3 — control flow (Jcc / JMP) — done and verified.** The lifter
resolves near-branch targets to op indices and the interpreter runs a PC loop,
so conditionals and loops execute. All 16 `Jcc` conditions are validated
against the CPU over the boundary corpus, plus a `max()` (forward branch) and a
summation loop (backward branch). This **completes P22's original target**
(data + arithmetic + logic + control flow); `vmguard-lift`: 15/15 tests.

Next: **P22 (deferred)** indirect JMP/CALL + API VM-exit path, RIP-relative,
MUL/DIV/shifts/ADC/SBB/SETcc — then **P23** extends the `vm-core` ISA to
receive this IR.

## License

MIT (see [`LICENSE`](LICENSE)). This is a dual-use software-protection tool;
the repository is private pending a later decision.
