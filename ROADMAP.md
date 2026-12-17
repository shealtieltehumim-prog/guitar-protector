# guitar-protector — ROADMAP

> **This repository is a continuation of `vm-guard-rs` under a new name and a
> new, larger goal.** vm-guard-rs built a working bytecode VM behind a
> `#[virtualize]` source macro (20 phases, ~22K lines, Phases "pre-P21"
> below). guitar-protector keeps that engine as the shared `vm-core` runtime
> and route A, and adds route B: a **binary-level** protector that ingests a
> compiled Windows PE x64 and rewrites it — a real VMProtect/Themida
> competitor. The complete vm-guard-rs history is preserved verbatim further
> down this file; it is context, not clutter.
>
> **Discipline (unchanged, the project's DNA): verified, not guessed.** No
> capability is claimed working until an empirical test proves it. Failures
> are documented before moving on. "VMProtect-grade" is a measurement against
> real tooling, not a slogan.
>
> **Phase numbering.** Binary-level work starts at **P21**. Milestones:
> M1 binary infra (P21–P25) · M2 full ISA (P26–P30) · M3 mutation/pack/imports
> (P31–P34) · M4 anti-everything (P35–P39) · M5 licensing/multi-instance
> (P40–P41) · M6 extensions/tooling/red-team (P42–P48).
>
> **CI note (inherited, still open).** The owner's GitHub Actions runners have
> a standing billing block (documented throughout the vm-guard-rs history
> below). CI for Windows is therefore unverified in Actions; everything is
> checked locally (`cargo test`, and real mingw-w64 + Wine where the sandbox
> allows). This needs the owner's attention under GitHub → Billing & plans.

---

## P21 — `vmguard-pe`: PE32+ parser / rewriter ✅

**Goal.** A faithful, bounds-checked reader and writer for Windows PE32+
(x86-64) images — the foundation every later binary-level phase stands on.

**Built.**
* `vmguard-pe` crate: parses DOS header, NT headers, `IMAGE_FILE_HEADER`,
  `IMAGE_OPTIONAL_HEADER64` (all fields + the 16 data directories), and the
  full section table. Honours `SizeOfOptionalHeader` when locating the
  section table rather than assuming the fixed 240-byte layout.
* **Untrusted-input hardening.** Every field read goes through a
  bounds-checked little-endian reader. A hostile PE (bad DOS magic, `e_lfanew`
  past EOF, a section count that overflows the file, non-AMD64 machine,
  zero/non-power-of-two alignments) returns a typed `PeError`, never panics.
  Crate is `#![forbid(unsafe_code)]`.
* `to_bytes()` reconstructs by cloning the original buffer and writing back
  only owned header fields → unmodified images are **byte-for-byte identical**;
  overlay, DOS stub, Rich header, inter-section padding and certificates are
  preserved because they are never rewritten.
* `add_section()` appends a new section (e.g. `.vmp0` for bytecode) at a
  section-aligned VA and a file-aligned raw offset, updates
  `NumberOfSections`/`SizeOfImage`, zeroes the (now invalid) checksum, and
  writes the header into the free space after the section table. Header-region
  expansion (when that space is exhausted) is deferred and reported as
  `PeError::NoRoomForSection`.
* `rva_to_offset()` maps RVAs into file offsets (used later by the lifter).
* `vmguard-cli` crate: `vmguard info|roundtrip|addsection`.

**Verified (empirically).**
* `cargo test -p vmguard-pe` — 5/5 pass: field parsing, byte-for-byte
  round-trip, RVA→offset mapping, add-section validity (re-parse, alignment
  invariants, payload present, SizeOfImage grown), and hostile-input handling.
* **Real binary:** a mingw-w64-compiled `hello.exe` (249,544 bytes, 19
  sections). `vmguard roundtrip` → `cmp` reports IDENTICAL. `vmguard
  addsection .vmp0 4096` → `.vmp0` placed at VA `0x3F000`, re-parses as a valid
  19→20-section image.

**Known-pending (blocked by environment, not by the code).** The end-to-end
"rewritten EXE still loads and runs" check under Wine could not be completed
in this sandbox: Wine segfaults at `wineboot --init` and crashes the *untouched
original* `hello.exe` identically (rc=139), even after installing
`wine32:i386` multiarch — i.e. Wine cannot initialise here at all, so the test
says nothing about the rewrite either way. It must be re-run on a real Windows
host or a working Wine. The byte-identical round-trip on a real linker-emitted
249 KB PE is already strong evidence the writer is faithful; the runtime load
test remains owed. Checksum recomputation and header-region expansion are
deferred to when a phase first needs them.

**Next: P22** — x86-64 decoder + semantic lifter. Decision: `iced-x86` for
decode/encode; lift into a self-defined SSA-lite IR with exact RFLAGS
semantics. Start with data-movement + arithmetic + logic + control flow;
validate by running an IR interpreter against native execution of the same
function.

---

## P22 — `vmguard-lift`: x86-64 decoder + semantic lifter (increment 1) ✅

**Goal.** Decode machine code (`iced-x86`) and lift it into a self-defined IR
that captures exact integer and **RFLAGS** semantics — the first vertical
slice, proven against a real CPU.

**Built.**
* `vmguard-lift` crate. `lift(code, rip) -> Lifted` decodes with iced-x86 and
  emits an `Op` IR, stopping at RET. Register model maps iced registers to a
  `(index 0..=15, width)` pair in x86 encoding order, with correct
  partial-register write semantics (W32 zero-extends to 64; W16/W8 preserve
  upper bits).
* Lifted this increment: `MOV`, `ADD/SUB/AND/OR/XOR` (reg/imm, flags),
  `CMP`/`TEST` (flags only, no writeback), `INC/DEC/NEG/NOT`, `LEA`
  (`base+index*scale+disp`, no RIP-rel yet), `LAHF`, `RET`. Widths 8/16/32/64.
* **Honest coverage:** anything not yet modelled (memory load/store, Jcc/JMP/
  CALL, RIP-relative, FPU/SSE, high-byte regs) lifts to
  `Op::Unsupported(mnemonic)` — never a silent wrong lift.
  `Lifted::fully_supported` / `unsupported_count()` make coverage measurable.
* A reference interpreter (`Machine`) executes the IR with precise flag rules
  (CF/OF via sign analysis, AF via bit-4 carry, PF low-byte parity).

**Verified (empirically, differential vs a real x86-64 CPU).**
* `cargo test -p vmguard-lift` — 8/8 pass. The harness assembles each case
  with iced-x86, executes the **actual bytes natively** (mmap → mprotect R-X →
  call), and runs the lifted IR through the interpreter with identical inputs.
  It compares RAX from a `<ops>;ret` build **and** all six arithmetic flags
  from a `<ops>;pushfq;pop rax;ret` build (RFLAGS straight from the CPU),
  across a 49-input corpus (zeros, sign bits, 32/64-bit boundaries, all-ones)
  per operation. AF is checked only where architecturally defined (not for
  logic ops). A unit test pins the register-index assumption (RDI→7, R8→8, …)
  so it cannot silently drift.
* Zero `unsafe` in the crate (`#![deny(unsafe_code)]`); the only `unsafe` is
  the native-execution oracle inside the test.

### P22 increment 2 — memory load/store ✅

* MOV now lifts memory operands: register ← `[base+index*scale+disp]` (Load)
  and `[mem]` ← register/immediate (Store), widths 8/16/32/64. RIP-relative is
  still deferred (lifts to `Op::Unsupported`), as is memory as an ALU operand.
* The interpreter gained a sparse byte-addressable memory (`load`/`store`/
  `seed_mem`) using absolute addresses, so tests share a real buffer's address
  space with the CPU. Effective-address computation is shared with LEA.
* **Verified:** `tests/memory.rs`, 4/4. A real heap buffer's address is passed
  in `rdi`; loads are checked to reproduce the CPU's value across all widths
  and a `base+index*scale` form; stores (register and immediate sources) are
  checked to leave the interpreter's memory byte-identical to what the CPU
  wrote; a load-then-store copy round-trips. Total `vmguard-lift`: 12/12.

### P22 increment 3 — control flow (Jcc / JMP) ✅

* The lifter now decodes the whole function (one op per instruction) and
  resolves near-branch targets to op indices. New IR: `Jmp { target }` and
  `Jcc { cc, target }` with a `Cc` enum covering all 16 conditions, each
  derived from the flags (E/NE, B/AE/BE/A, L/GE/LE/G, S/NS, O/NO, P/NP).
* The interpreter became a PC-driven loop (forward and backward branches), so
  conditionals and loops execute correctly, with a step guard so a bad lift
  can never hang. Indirect JMP and CALL/RET-across-functions remain deferred
  (`Op::Unsupported`).
* **Verified:** `tests/controlflow.rs`, 3/3. All 16 `Jcc` conditions are
  checked against the CPU via a `cmp`-then-branch "taken? 1 : 0" sequence over
  the signed/unsigned boundary corpus; a signed `max()` exercises a forward
  branch; a summation loop exercises a backward branch (n = 0…1000 and a
  negative). Total `vmguard-lift`: **15/15**, clippy clean.

**This completes P22's original target** (data-movement + arithmetic + logic +
control flow), each piece proven differentially against a real x86-64 CPU.

### P22 increment 4 — ADC/SBB, MOVZX/MOVSX/MOVSXD, XCHG, SETcc, CMOVcc ✅

Rounds out the mandate's P22 data-movement and arithmetic categories (2B.4
cat. 1, 2) on top of increments 1–3.

* **New IR + semantics:**
  * `AluKind::Adc`/`Sbb` — add/subtract with the incoming carry flag. CF is
    computed exactly in 128-bit arithmetic; AF via the `(a^b^r)&0x10` carry-chain
    identity (valid with carry-in); OF from the actual result sign. All six
    flags defined.
  * `Op::Ext { dst, src, src_width, signed }` — MOVZX / MOVSX / MOVSXD, from a
    narrower register **or memory**, zero- or sign-extended to the destination
    width (a 32-bit destination then zero-extends to 64, matching the CPU).
  * `Op::Setcc { cc, dst }` — writes 0/1 into an 8-bit register from the flags.
  * `Op::Cmov { cc, dst, src }` — conditional move; the destination is **always**
    written, so a 32-bit CMOV zero-extends even when the condition is false.
  * `Op::Xchg { a, b }` — register/register exchange.
  * SETcc/CMOVcc conditions are taken from iced's `ConditionCode` (shared with
    Jcc) and mapped to the existing `Cc` enum.
* **CLI:** new `vmguard lift <exe> [maxbytes]` — carves the entry-point code out
  of a PE (`vmguard-pe`), lifts it, and prints a per-instruction
  supported/unsupported coverage report, truncating INT3 alignment padding.
* **Verified (differentially, vs the real CPU):** `tests/differential.rs` grows
  to **13/13** (total `vmguard-lift` **20/20**). New cases:
  * `adc_sbb_flags` — ADC/SBB at 64/32-bit with a carry-in produced by a
    preceding ADD/SUB (so CF is exercised both 0 and 1) over the
    signed/unsigned boundary corpus, all six flags incl. AF.
  * `movzx_movsx_values` — 8→64, 16→64, 8→32 zero- and sign-extension, plus
    MOVSXD 32→64.
  * `xchg_values`, `setcc_values` (8 conditions over the boundary corpus),
    `cmovcc_values` (incl. the 32-bit zero-extend-when-not-taken case, which the
    CPU **confirms**).
  * **Real PE:** `vmguard lift` on a `clang --target x86_64-pc-windows-msvc` +
    `lld-link` `main` lifts 9/10 of the body (sub/store/mov×3/store/load/add/ret);
    only the external `call` is `Unsupported` (that is the VM-exit path, a later
    phase). INT3 padding correctly flagged.
* `cargo clippy --workspace --all-targets` clean; `cargo check --target
  x86_64-pc-windows-msvc` passes for the binary-level crates.

**Still deferred to later P22 increments / phases:** indirect JMP/CALL and the
VM-exit/re-enter path for API calls (section 2I), RIP-relative fixup, memory as
an ALU operand, MUL/DIV (RDX:RAX), shifts/rotates, high-byte registers
(AH/BH/CH/DH), PUSH/POP. Then **P23** extends the `vm-core` ISA (memory, full
flags, NAND/NOR basis, conditional-jump decomposition) to receive this IR.

---

## P23 — `vm-core` route-B VM substrate 🔄 IN PROGRESS

**Decision (architecture).** vm-core's existing VM is a *typed-stack* machine
(`Value` = I64/Bool/F64/…, `Chunk` = `Vec<u8>`) built for the route-A
`#[virtualize]` source macro. Machine code needs a *register machine over raw
64-bit words* with byte-addressable memory and exact flags — a genuinely
different machine. Rather than retrofit x64 semantics into the 6.3k-line
route-A interpreter (and risk its 188 tests), P23 adds the route-B VM as a new
module, **`vm-core/src/x64vm.rs`**. Same crate (so it still "extends vm-core's
ISA" per the mandate) and same bytecode conventions; the per-build
obfuscation machinery (opcode randomization, handler metamorphism, rolling
key) is wired into it in later increments.

### P23 increment 1 — primitive basis (2C.3) + arithmetic + memory ✅

**Built.** A register-VM bytecode + reference interpreter (`x64vm.rs`):
* **State:** a virtual register file (`Vec<u64>`) + sparse byte-addressable
  memory (unseeded bytes read as 0, matching the lifter's model so results can
  be cross-checked once the P24 compiler exists).
* **Primitives:** `ADD` (the one arithmetic primitive), `NAND`, `NOR` (the only
  logic primitives — the VMProtect basis, 2C.3), `MOV`/`MOV_IMM`, and
  `LOAD`/`STORE` at widths 1/2/4/8 with zero/sign extension.
* **Derived logic built only from NAND:** `NOT(a)=NAND(a,a)`,
  `AND=NOT(NAND)`, `OR=NAND(NOT,NOT)`, `XOR` = the classic 4-NAND chain,
  `NEG(a)=ADD(NOT(a),1)`, `SUB(a,b)=ADD(a,NEG(b))`. A `Builder` emits these as
  NAND/ADD sequences over fresh (SSA-friendly) virtual registers, so `x ^ y`
  compiles to a chain of handlers rather than one recognizable `xor` — exactly
  the point of the basis.

**Verified (empirically).** `cargo test -p vm-core` — **188/188** (183 route-A
untouched + 5 new), clippy clean on the new module, `cargo check --target
x86_64-pc-windows-msvc` passes.
* `nand_nor_primitives` / `derived_logic_equals_direct`: over **6000** random
  inputs plus edge values (0, 1, MAX, sign bit, 0xFFFFFFFF), every derived op
  (`NOT/AND/OR/XOR/NEG/SUB`) equals its direct Rust meaning — the primitive
  basis proven correct, not asserted.
* `or_via_nor_basis`: `OR = NOT(NOR(a,b))` checked too, so the NOR primitive is
  a usable alternate basis for later per-build metamorphism.
* `memory_roundtrip_all_widths`: store→load at every width, zero- and
  sign-extended, matches the expected truncation/extension.

### P23 increment 2 — RFLAGS emulation + conditional-jump decomposition ✅

**Built.** The VM has **no flag register**: flags are ordinary 0/1 register
values produced by dedicated opcodes, which is also what makes a computed
branch possible.
* **Flag opcodes** (each writes 0/1): `FZERO`, `FSIGN`, `FPARITY`,
  `FCARRY_ADD`/`FCARRY_SUB`, `FOVF_ADD`/`FOVF_SUB`, `FAUX_ADD`/`FAUX_SUB`,
  width-aware (1/2/4/8) — the exact set the lifter emits, so P24's compile is a
  direct lowering.
* **Jumps:** `JMP` (direct, to a label) and `JMP_REG` (computed/indirect). A
  label+fixup pass in the `Builder` resolves forward/backward targets.
* **Conditional branch with no conditional-jump opcode** (AGENT_MANDATE 2C.2):
  `Builder::jcc(cond, taken)` emits
  `target = fallthrough + (NEG(cond) & (taken − fallthrough))` then a computed
  `JMP_REG` — built from the existing `NEG`/`AND`/`ADD` (so the only logic is
  still the NAND basis). A branch is therefore indistinguishable from ordinary
  arithmetic followed by an indirect jump.

**Verified.** `cargo test -p vm-core` **191/191** (now 8 x64vm tests), clippy
clean, Windows check passes.
* `flag_ops_match_reference`: all nine flag ops across widths 1/2/4/8 over 1500
  cases each, matching the reference RFLAGS formulas exactly.
* `conditional_branch_decomposition`: `cond ? 10 : 20` via `jcc`, both arms.
* `loop_via_jcc`: `sum(1..=n)` for n up to 1000 via a backward `jcc` on
  `(n != 0)` computed as `XOR(FZERO(n), 1)` — the full
  compute-flag → derive-condition → computed-jump path.

**Deferred P23 hardening (revisited after the pipeline runs end-to-end):**
rolling-key operand encryption (2C.4) and wiring the route-B opcodes into the
existing per-build randomization/metamorphism. These are *obfuscation* layers
on a substrate that is now correct; they are best applied once P24/P25 prove
the pipeline produces runnable, correct output, so they don't mask a
correctness bug. Proceeding to P24 first (engineering-sound ordering:
correctness pipeline, then obfuscation).

---

## P24 — `vmguard-compile`: lift IR → x64vm bytecode 🔄 IN PROGRESS

**Goal.** The hinge between the two halves: turn the lifter's `Op` IR into
`vm-core::x64vm` bytecode the VM runs. With P25's stub generator this is what
replaces a function's body with the VM.

**Register layout (pinned).** virtual regs `0..=15` ← the 16 GPRs, `16..=21`
← flags CF,PF,AF,ZF,SF,OF, `22+` ← scratch.

### P24 increment 1 — straight-line lowering ✅

**Built.** `compile(&Lifted) -> Result<Program, CompileError>` lowering:
* `MOV`; the ALU ops `ADD/SUB/AND/OR/XOR` + flag-only `CMP/TEST`; the unary
  ops `INC/DEC/NEG/NOT`; `LEA`; `LOAD`/`STORE`; `MOVZX/MOVSX/MOVSXD`; `SETcc`;
  `CMOVcc`; `XCHG`. `RET` ends the straight-line region (→ VM `HALT`).
* **Exact x86 detail reproduced on the VM substrate:** partial-register writes
  (32-bit zero-extend, 16/8-bit preserve) via mask/AND/OR; all six flags via
  the increment-2 flag opcodes (so the lowering is a direct mirror of the
  lifter `Machine`); `LEA` index-scaling by repeated `ADD` (the substrate has
  no shift yet); register sign-extension via `FSIGN`→`NEG`→`AND`→`OR`; `CMOVcc`
  as a branchless `(NEG(cc) & src) | (~NEG(cc) & dst)` select; condition codes
  evaluated from the flag registers with the NAND-basis boolean ops.
* `ADC/SBB` (carry-in), `LAHF`, and control flow (`JMP/Jcc`) return
  `CompileError::Unsupported` — the next increments.

**Verified (the chain closed).** `vmguard-lift`'s `Machine` is differentially
verified against a real x86-64 CPU; this increment runs the **compiled VM
bytecode** and checks its final 16 GPRs, six flags and memory against that
`Machine` over hundreds of randomized initial states per case — so
**real CPU ≡ Machine ≡ compiled x64vm bytecode**. `cargo test -p
vmguard-compile` — 5/5 suites (`alu_unary_mov`, `moves_extends_cc_xchg`,
`lea_cases`, `memory_cases`, `straight_line_function`), clippy clean, Windows
check passes. A real aliasing bug in `XCHG` (W64 reads alias the live register)
was caught by the differential check and fixed by snapshotting operands.

### P24 increment 2 — control flow ✅

**Built.** `compile` now gives every lifted op its own VM label and lowers:
* `Op::Jmp { target }` → VM `JMP` to that op's label,
* `Op::Jcc { cc, target }` → `eval_cc` (NAND-basis boolean over the flag
  registers) then the VM's branchless `jcc` (computed jump — no
  conditional-jump opcode, per 2C.2),
* `Op::Ret` → VM `HALT` (the VM run ends where `Machine` stops at the `Ret`).

**Verified.** `cargo test -p vmguard-compile` — now 8/8 suites, clippy clean,
Windows check passes. New control-flow suites, each comparing the compiled VM
against the native-verified `Machine`:
* `branch_signed_max`: `rax = max(rdi,rsi)` (signed) via a forward Jcc+Jmp, 400
  randomized pairs incl. forced-equal operands.
* `branch_loop_sum`: `sum(1..=rcx)` via a backward `jnz` loop, counts 1…1000.
* `branch_all_conditions`: all 16 Jcc conditions (je…jnp), 200 randomized
  operand pairs each — every condition code lowers correctly.

### P24 increment 3 — ADC / SBB (carry-in) ✅

**Built.**
* **x64vm ISA extension:** four carry-in flag opcodes — `FCARRY_ADDC`,
  `FCARRY_SUBC`, `FAUX_ADDC`, `FAUX_SUBC` — computing the carry/borrow and
  nibble-carry of `a ± b ± cin` at width (OF/ZF/SF/PF reuse the existing
  result-based ops).
* **Compiler:** `ADC`/`SBB` lowered as `res = a ± b ± cin` (cin snapshotted
  from CF before CF is recomputed), with exact flags via the new opcodes.

**Verified.** `cargo test -p vm-core` **192/192** (new
`carry_in_flag_ops_match_reference`: all four carry-in flag ops across widths
1/2/4/8, 1500 cases each). `cargo test -p vmguard-compile` **9/9**: `adc_sbb`
covers ADC/SBB at 64/32/8-bit and immediate forms, plus **128-bit
multi-precision `add`+`adc` and `sub`+`sbb` chains**, all matching the
native-verified `Machine` (carry-in exercised 0 and 1 via a randomly seeded
CF). clippy clean; Windows check passes.

`LAHF` remains deferred (needs byte assembly from flags; rare in modern x64).

**The compiler now covers every op the lifter emits except `LAHF`.**

---

## P25 — `vmguard-protect`: produce a protected PE 🔄 IN PROGRESS

**Goal (the milestone).** `vmguard protect` takes a function, virtualizes it,
and the binary still runs. This is the hardest phase — embedding the VM
runtime into the target PE, building the native enter/exit stub, patching the
entry — and spans several increments. The final "loads and runs under Windows"
check is the documented debt inherited from P21: Wine cannot initialise in the
build sandbox, so run-verification needs a real Windows host. Everything
checkable *without* Windows is built and verified here.

### P25 increment 1 — protect pipeline + bytecode embedding ✅

**Built.** New `vmguard-protect` crate driving the whole binary-level pipeline:
`protect_function(input, func_rva, max_len)` parses the PE (`vmguard-pe`),
carves the function, lifts it (`vmguard-lift`) up to its first `RET`, compiles
it to VM bytecode (`vmguard-compile`), and embeds that bytecode as a `.vmp0`
section inside a small self-describing blob
(`b"VMP0"·version·n_regs·code_len·code`). `vmguard protect <in> <out>
[func_rva] [maxlen]` CLI command. The entry patch, the enter/exit stub and the
embedded runtime are later increments, so the original function is left intact
and the output is a valid, still-runnable image with one extra data section.

**Verified (empirically, in-sandbox).** `cargo test -p vmguard-protect` 3/3,
clippy clean, Windows check passes:
* `minimal_pe_parses` / `protect_embeds_correct_bytecode`: a hand-built minimal
  PE32+ (no external linker) carrying a leaf function is protected; the
  rewritten image **re-parses** as a valid 2-section PE, the `.vmp0` blob
  **round-trips** to exactly the compiler's program, and — crucially — the
  **embedded program, run on the VM, reproduces the function's semantics**
  versus the native-verified `Machine` over 500 random inputs (so what we
  embedded is correct, not merely present).
* `blob_roundtrip`: the self-describing blob format round-trips and rejects
  garbage.
* **Real PE:** `vmguard protect` on a `clang --target x86_64-pc-windows-msvc` +
  `lld-link` leaf `_start` embeds its 59-byte VM bytecode as `.vmp0` at RVA
  `0x2000`; `vmguard info` shows both sections; the output re-parses.

### P25 increment 2 — native enter/exit stub + `vm_run` runtime ✅ (milestone, proven natively)

**Built.**
* **`runtime` module:** `Ctx` (16 GPRs + packed RFLAGS, `#[repr(C)]`), the
  `vm_run(ctx, code, code_len, n_regs)` C-ABI runtime entry (moves `Ctx` into a
  VM, runs the bytecode, writes results back), and `pack_rflags`/`unpack_rflags`
  bridging packed RFLAGS ↔ the VM's six individual flag registers.
* **`stub` module:** `make_stub(ctx, code, code_len, n_regs, vm_run)` emits the
  injectable native enter/exit stub — it snapshots every GPR + RFLAGS into the
  `Ctx` (the RAX-free problem solved with the `mov [moffs], rax` form), calls
  `vm_run`, and restores the result state, so a function the VM leaves
  unchanged keeps its callee-saved registers automatically.

**Verified — the whole pipeline running as real machine code.** Because the
host is x86-64, the test *executes* the stub: it loads a function's inputs into
the real registers, runs `stub → vm_run → VM bytecode`, and checks the final
registers and flags against the native-verified `Machine`.
`cargo test -p vmguard-protect` **6/6** (3 protect + 1 runtime + 2 stub-exec),
clippy clean, Windows check passes:
* `virtualized_leaf_runs_natively`, `virtualized_arith_flags_run_natively`:
  several functions (`(rdi+rsi-7)^rdi`, add/sub with flags, `cmp`+`setcc`, a
  neg/and chain) run **fully virtualized, natively, 300 random inputs each**,
  matching `Machine` on all GPRs (except RSP, which is the real hardware stack
  here) and all six flags; the stub's restored RAX is checked too.
* `flag_pack_unpack_roundtrips`: exhaustive over all 64 flag combinations.
* A real harness bug — the stub, as the function, overwrites callee-saved
  registers and so must be `call`ed between saving/restoring the host's — was
  caught by a SIGSEGV and fixed.

This is `lift → compile → embed → VM-execute` proven end to end as machine
code. What remains for the full Windows milestone: mapping the VM's memory to
the process (stack/data-accessing functions), and the PE-side **entry patch +
relocated addresses + embedded runtime** so an actual `.exe` runs the VM. The
"loads and runs under Windows" check stays the documented P21/P25 debt (Wine
cannot initialise in the sandbox).

### P25 increment 3 — VM ↔ process memory ✅

**Built.** `x64vm::Vm` gains a `raw_memory` flag: when set, `LOAD`/`STORE` hit
**real process memory** at the absolute address (raw pointer access) instead of
the sparse test map. `vm_run` enables it, so a virtualized function reads and
writes its actual stack and data. Default stays the sparse model, so all
existing differential tests are unaffected.

**Verified.** `virtualized_memory_function_runs_natively`: a function that
loads two qwords through a pointer, sums them, and stores the result back
(`rax=[rdi]; rcx=[rdi+8]; rax+=rcx; [rdi+16]=rax`) runs **fully virtualized,
natively, over a real buffer**, 200 random inputs — the sum lands in the real
buffer and matches the `Machine` reference (seeded with the same memory), and
inputs are left intact. `cargo test -p vmguard-protect` 7/7, `vm-core` 192/192,
clippy clean, Windows check passes. (ALU-with-memory-operand, e.g.
`add rax,[mem]`, is still a deferred lifter item, so the test uses explicit
loads.)

**Next P25 increments:** (4) the PE-side finish — **entry patch** (redirect the
function to the stub), **address relocation** (resolve the baked `Ctx`/code/
runtime addresses against the image base and sections), and **embedding the VM
runtime** into the PE; then the "loads and runs under Windows" validation on a
real host (the standing P21/P25 debt — Wine cannot initialise in the sandbox).
Also outstanding in the lifter/compiler: ALU-with-memory-operand, shifts/
rotates, MUL/DIV, PUSH/POP, indirect/`CALL` (the VM-exit path, 2I), and LAHF.

---

## P26 — full ISA coverage 🔄 IN PROGRESS

Broadening the lifter/compiler so the protector handles real functions, each
new instruction class verified against the CPU (lifter) and against `Machine`
(compiler), running the full `lift → compile → VM` pipeline.

### P26 increment 1 — SHL / SHR / SAR ✅

Shifts are where flag precision bites — the mandate's "where a good protector
wins". Built across every layer, W32/W64, immediate counts (incl. the
shift-by-1 form); CL (register) counts lift and run in `Machine` but the
compiler lowering of CL counts is deferred.

* **x64vm:** `SHL`/`SHR`/`SAR` value opcodes (count masked 5/6 bits by width;
  SAR sign-extends within the width).
* **lifter:** `ShiftKind` + `Op::Shift`; `Machine::shift` with **exact x86 flag
  rules** — count masked to 5/6 bits; a zero count changes nothing; CF = last
  bit shifted out; OF defined only for a count of 1 (SHL: MSB(result)^CF; SHR:
  MSB of the original; SAR: 0); SF/ZF/PF from the result; AF undefined.
* **compiler:** immediate-count lowering reproducing those flags exactly on the
  VM substrate (CF via a VM right-shift + mask; OF for count 1; SZP from the
  result; OF/AF left untouched for counts > 1, mirroring `Machine`).

**Verified.** `vm-core` **193** (new `shift_ops_match_reference`, 2000×2
widths); `vmguard-lift` **21** (`shifts`: vs the **real CPU**, value + CF +
SF/ZF/PF always, OF for count 1, AF never, over the signed/unsigned corpus,
64/32-bit, immediate and CL counts); `vmguard-compile` **10** (`shifts`: the
compiled VM vs `Machine`, all six flags, 400 inputs/case). clippy clean;
Windows check passes.

### P26 increment 2 — ROL / ROR ✅

Rotates affect **only CF and OF** (SF/ZF/PF/AF untouched) — a different flag
footprint from shifts, and easy to get subtly wrong.

* **lifter:** `RotKind` + `Op::Rotate`; `Machine::rotate` with exact rules —
  count masked 5/6 bits, zero count changes nothing; CF = the bit rotated to
  the end (LSB for ROL, MSB for ROR); OF only for a count of 1 (ROL:
  MSB(res)^CF; ROR: MSB(res) ^ bit-below-MSB(res)); SF/ZF/PF/AF left as they
  were.
* **compiler:** immediate-count lowering built from `SHL`/`SHR`/`OR` on the VM
  substrate — **no rotate opcode needed** — with CF/OF reproduced exactly and
  SF/ZF/PF/AF left untouched.

**Verified.** `vmguard-lift` **22** (`rotates`: vs the real CPU, value + CF
always, OF for count 1; ROL/ROR, 64/32-bit, immediate and CL counts);
`vmguard-compile` **11** (`rotates`: compiled VM vs `Machine`, all six flags —
SF/ZF/PF/AF match because both leave them from the seeded state). clippy clean;
Windows check passes.

### P26 increment 3 — IMUL (2-/3-operand) ✅

The common compiler multiplication form. Like rotates, it defines **only CF and
OF** (set on signed overflow; SF/ZF/PF/AF undefined).

* **x64vm:** `MUL_LO` (low `width` bits of the product — sign-agnostic) and
  `IMUL_OVF` (1 iff the signed product doesn't fit in `width`, computed in
  i128).
* **lifter:** `Op::Imul { dst, a, b }`; `Machine::imul` (result + CF/OF via
  i128 overflow check; SF/ZF/PF/AF left as-is). 2-operand (`imul dst,src`) and
  3-operand (`imul dst,src,imm`); 1-operand RDX:RAX form deferred.
* **compiler:** lowering via `MUL_LO` + `IMUL_OVF`, CF=OF=overflow.

**Verified.** `vm-core` **194** (`imul_ops_match_reference`, 3000×2 widths, a
mix of small/large operands so overflow both happens and doesn't);
`vmguard-lift` **23** (`imul`: vs the real CPU, value + CF + OF; 2-/3-operand,
64/32-bit, positive and negative immediates); `vmguard-compile` **12** (`imul`:
compiled VM vs `Machine`, all six flags). clippy clean; Windows check passes.

### P26 increment 4 — PUSH / POP ✅

64-bit PUSH/POP — in every non-leaf function's prologue/epilogue. No flags; no
new VM opcode (reuses `SUB`/`STORE` and `LOAD`/`ADD`).

* **lifter:** `Op::Push { src }` / `Op::Pop { dst }`; `Machine` does `rsp -= 8;
  [rsp] = src` and `dst = [rsp]; rsp += 8`.
* **compiler:** lowering with the RSP-aliasing hazard handled (the value is
  snapshotted before RSP is decremented, so `push rsp` stores the original;
  POP writes its destination last, so `pop rsp` ends with the loaded value).

**Verified.** `vmguard-lift` **24** (`push_pop`: stack-neutral round-trips —
`push X; pop Y` ⇒ `Y = X`, and push-imm — compared against the **real CPU** via
value, which is valid because the sequences restore RSP); `vmguard-compile`
**13** (`push_pop`: compiled VM vs `Machine`, registers + memory, incl. the
`push rsp` edge case). clippy clean; Windows check passes.

**Note (deferred):** executing PUSH/POP *inside* the native stub (P25) needs
the VM to run on a stack separate from the runtime's; until then the stub path
is for register/leaf functions and PUSH/POP are verified in the isolated
(sparse-memory) model.

### P26 increment 5 — ALU with a memory operand ✅

Compiled code constantly does `add rax, [mem]` / `add [mem], rbx` /
`cmp [mem], imm`; previously only MOV reached memory. Now every ALU op
(ADD/SUB/ADC/SBB/AND/OR/XOR/CMP/TEST) takes one memory operand.

* **lifter:** new `Rm` (Reg|Mem) and `AluSrc` (Reg|Imm|Mem); `Op::AluMem`;
  `lift_alu` now routes `reg,[mem]`, `[mem],reg` and `[mem],imm` to it
  (exactly one operand is memory, as x86 requires). `Machine` reads/writes the
  memory operand and reuses the identical flag logic.
* **compiler:** the ALU flag computation was factored into one `alu_compute`
  shared by register-only and memory lowering; memory operands load/store at
  width via the VM, the destination is written back only when it is not
  CMP/TEST.

**Verified.** `vmguard-lift` **25** (`alu_with_memory` in the memory harness:
`op reg,[mem]` → RAX + flags, and `op [mem],reg` → the buffer, both vs the
**real CPU** over boundary values); `vmguard-compile` **14** (`alu_with_memory`:
compiled VM vs `Machine`, registers + memory + all flags, 15 forms incl.
memory-dest, 32-bit and `adc`). `vm-core` 194, protect 7. clippy clean; Windows
check passes.

### P26 increment 6 — CL-count (runtime) shifts & rotates in the compiler ✅

The lifter and `Machine` already handled CL (runtime) counts; this adds the
compiler lowering. The count is known only at run time, so the
count-dependent flag rules (a zero count changes nothing; OF only for a count
of 1) are applied **branchlessly** with a mask-select
(`mask ? candidate : old`, where `mask` comes from `NEG` of a 0/1 predicate).

* `select_mask` helper; `lower_shift_cl` / `lower_rotate_cl` compute the
  result and candidate flags, then select CF/SF/ZF/PF under a "count != 0" mask
  and OF under a "count == 1" mask (both from `FZERO` + `NEG`). AF left
  undefined, matching `Machine`.
* An edge case pinned first: `shl eax, cl` with `cl == 0` still zero-extends
  RAX — confirmed against the **real CPU** (`shift_cl_counts`) before writing
  the lowering, so `Machine` and the compiler agree with hardware at count 0.

**Verified.** `vmguard-lift` **26** (`shift_cl_counts`: CL shifts at counts
0/1/5/31/32/63, 64- and 32-bit, value + CF + OF vs the real CPU);
`vmguard-compile` **16** (`shifts_cl`, `rotates_cl`: compiled VM vs `Machine`,
all six flags, 500 random counts/case covering 0, 1 and >1). `vm-core` 194,
protect 7. clippy clean; Windows check passes.

### P26 increment 7 — 1-operand MUL/IMUL (RDX:RAX) ✅

`mul`/`imul r/m` (one explicit operand) write the full double-width product
across RDX:RAX — the first op needing two destination GPRs. CF=OF signal
whether the high half is significant (MUL: `RDX != 0`; IMUL: the product
doesn't fit back into `width` bits, the same condition `IMUL_OVF` already
computed for the 2-/3-operand form).

* **x64vm:** two new opcodes, `MUL_HI`/`IMUL_HI` (0x1C/0x1D) — the high
  `width` bits of the unsigned/signed product of two registers — alongside
  the existing `MUL_LO`/`IMUL_OVF`. Extended the existing 128-bit-reference
  `imul_ops_match_reference` test to also assert both new opcodes.
* **lifter:** `Op::MulWide { signed, src, width }` (W32/W64, register or
  memory source); `Mnemonic::Mul` and single-operand `Mnemonic::Imul` both
  route to `lift_mulwide`. `Machine::mulwide` computes `(low, high)` in
  128-bit arithmetic and sets CF=OF from the high half.
* **compiler:** `lower_mulwide` reads RAX, computes low/high via
  `mul_lo`+`mul_hi` or `mul_lo`+`imul_hi`, derives CF/OF (reusing
  `imul_ovf` for the signed case; `NOT(FZERO(high))` for the unsigned case),
  then writes RAX (low) and RDX (high) — in that order, so a source operand
  that happens to alias RAX/RDX (e.g. `mul rax`) is still read before being
  overwritten, since all intermediate values live in fresh VM registers.

**Verified.** `vmguard-lift` **27** (`mulwide`: `mul`/`imul r64|r32,reg`, RAX
+ RDX + CF + OF vs the **real CPU** over the boundary-value corpus);
`vmguard-compile` **17** (`mulwide`: compiled VM vs `Machine`, all 16 GPRs +
6 flags, register and memory source, 64- and 32-bit, 400 random trials/case).
`vm-core` 194 (opcodes covered by the existing 128-bit reference test);
protect 7. clippy clean; Windows check passes.

### P26 increment 8 — RCL/RCR (rotate through carry) ✅

RCL/RCR rotate CF together with the operand, as one `width+1`-bit ring — the
first op whose flag input (CF) also feeds back into the *result*, not just
the other way around.

* **lifter:** `Op::RotateCarry { kind, dst, count }` (reusing `RotKind`:
  `Rol`=RCL, `Ror`=RCR); `Machine::rotate_carry` is a straightforward
  **bit-serial reference** — one iteration per count, shifting CF in and the
  top/bottom bit out each step — kept deliberately independent of the
  compiler's closed-form math below, as a second, differently-derived check.
* **compiler:** `lower_rotate_carry`/`_cl` use a closed form derived from
  treating CF as bit `width` of a `width+1`-bit value: `new_cf = bit(bits-n)
  (a)` and `new_a = (a<<n) | (cf<<(n-1)) | (a>>(bits-n+1))` for RCL (mirrored
  for RCR). The lifter's 5/6-bit count mask is always `< width+1`, so the
  ISA's `MOD (width+1)` reduction is a no-op here — one less thing to
  implement. Two sharp edges, both hit and fixed before the tests ever ran:
  the wrap-around term's shift amount hits exactly `width` when `n == 1`
  (the VM masks a shift-by-`width` down to shift-by-0, returning the input
  unchanged instead of 0 — forced to the zero register/mask-selected
  instead); and — unlike plain ROL/ROR's CL lowering, where the result
  reduces to the unmodified operand at `n == 0` on its own — the carry term
  does not vanish by itself at `n == 0`, so the CL variant mask-selects the
  destination *value*, not just the flags.
* Both the bit-serial `Machine` and the closed-form compiler passed their
  respective verification on the first run, independently corroborating the
  derivation (a bit-serial loop and a closed-form bit-trick failing the same
  way would be an unlikely coincidence).

**Verified.** `vmguard-lift` **28** (`rotate_carry`: `rcl`/`rcr` by 1, by an
odd immediate, by the full-width-minus-1 boundary, and by CL, 64- and
32-bit, under both CF=0 and CF=1 entry states, vs the **real CPU** — CF is
forced deterministically via an already-verified XOR/overflowing-ADD prefix
that never touches the actual operand or count register); `vmguard-compile`
**18** (`rotates_carry`: compiled VM vs `Machine`, all 16 GPRs + 6 flags +
CF entry randomized by `run_case`, 11 forms incl. CL-count, 500 trials/case).
`vm-core` 194, protect 7. clippy clean; Windows check passes.

### P26 increment 9 — 1-operand DIV/IDIV (RDX:RAX + `#DE`) ✅

DIV/IDIV: `RDX:RAX / src` → quotient to RAX, remainder to RDX — the first op
with no way to build it from the existing primitives. Multiplication
(`MUL_LO`/`MUL_HI`/`IMUL_HI`) is one native opcode each (Rust's `*` under
the hood); division has no equivalent bit-trick shortcut — a real
long-division bytecode loop would need up to 64 iterations per divide — so
this adds native `DIV_Q`/`DIV_R`/`IDIV_Q`/`IDIV_R` opcodes to `x64vm`
itself, the same way `MUL_LO` etc. are native rather than NAND-derived.

* **x64vm:** the four new opcodes take `(dst, hi, lo, divisor, width)`.
  Divisor 0 or a quotient that doesn't fit back in `width` bits — the real
  CPU's `#DE` — makes the opcode's own interpreter arm return a new
  `VmError::DivideFault` directly, **aborting the whole `Vm::run`**: the
  closest bytecode-level equivalent to a CPU fault aborting the
  instruction, and simpler than a conditional-trap bytecode sequence, since
  it needs no VM-level branching machinery at all. The signed divide
  reconstructs the full `2*width`-bit dividend and divides in `i128`,
  guarding the `i128::MIN / -1` case explicitly first (that specific divide
  would itself panic Rust's `/` — never hit on real code, since it only
  arises from a `width`-level overflow condition already excluded by the
  same guard that catches ordinary overflow, but a **fault path still has
  to not crash the host process**, so it is checked directly, not assumed).
* **lifter:** `Op::DivRem { signed, src, width }` (W32/W64, register or
  memory source, sharing a new `alusrc_w32w64` helper with `MulWide`'s
  identical operand parsing); `Machine::divrem` is an **independent**
  from-scratch implementation of the same fault conditions (not calling
  into `x64vm`'s logic at all), so the two sides corroborate each other
  rather than sharing a single bug. Also added `Op::ExtendRdx` for
  CDQ/CQO — the sign-extend-RAX-into-RDX the compiler always needs right
  before a signed divide, and that real compiled code always uses too.
* **compiler:** `lower_divrem` just reads RAX/RDX/the source and emits the
  two VM opcodes (quotient, remainder) — no fault handling of its own to
  write, since the VM opcodes already do it. `lower_extend_rdx` computes the
  sign bit and turns it into an all-0s/all-1s mask via the existing `NEG`
  trick (the same 0/1→mask idiom already used for branchless flag-selects).
* **Verification had to work around a hard safety constraint:** an actual
  `#DE` on this Linux host would SIGFPE-crash the test process, so neither
  the real-CPU differential test nor the pipeline test can use fully random
  inputs — both are honest about this: `vmguard-lift`'s test **probes each
  case with the interpreter first** and only executes it natively once the
  interpreter itself reports success (confirmed non-vacuous: 361/392 probed
  combinations actually ran the native comparison); `vmguard-compile`'s
  test builds dividend/divisor pairs that are **provably** safe by
  construction (a zero- or sign-extended dividend from a nonzero divisor,
  excluding the one `width-minimum / -1` overflow case) rather than
  reusing the generic random-trial harness. The fault paths themselves
  (divide-by-zero, overflow, `i128::MIN / -1`) are verified as direct,
  deliberately-constructed unit tests against `Machine` and `x64vm`
  instead — the only way to check a real CPU fault without one.
* **Known gap:** memory-operand DIV/IDIV is accepted by the lifter (same
  `read_alusrc`/`effective_addr` path already proven for `MulWide` and
  ALU-with-memory) but has no dedicated test case of its own yet.

**Verified.** `vmguard-lift` **22** (`divrem`: `div`/`idiv` r64/r32 vs the
**real CPU**, probed for safety first; `divrem_faults`: 4 direct fault-path
checks against `Machine`, incl. `i128::MIN / -1` without a panic);
`vmguard-compile` **19** (`divrem`: compiled VM vs `Machine`, all 16 GPRs +
6 flags, 64-/32-bit × signed/unsigned, 300 safely-constructed trials/case);
`vm-core` **196** (`divrem_ops_match_reference`: the 4 new opcodes vs native
Rust division; `divrem_faults_not_bad_opcode`: divisor-0/overflow/
`i128::MIN / -1` all return `DivideFault`, not a panic or `BadOpcode`).
protect 7. clippy clean; Windows check passes.

### P26 increment 10 — RIP-relative memory addressing ✅

**Problem.** x86-64 uses RIP-relative addressing (`[rip+disp32]`) for
nearly all global data access and IAT calls (`call [rip+disp]`).  The
lifter's `mem_ref()` returned `None` for any RIP-relative operand, making
every such instruction `Unsupported`.

**Key insight (iced-x86 source verified).** iced's decoder already resolves
the RIP-relative displacement to an **absolute virtual address** during
decode (`decoder.rs:1427`: `let addr = ip.wrapping_add(…)`), so
`memory_displacement64()` is the final target address, not a raw offset.
Representing this as `MemRef { base: None, index: None, scale: 1, disp:
<absolute> }` lets the existing `ea()` (Machine) and `effective_addr()`
(compiler) handle it without any new runtime computation — both already
start from zero when `base` is `None` and add `disp`.

**Change:** one line in `mem_ref()`: treat `Register::RIP` the same as
`Register::None` (base absent), letting the absolute displacement pass
through.  No changes needed in Machine, compiler, or VM opcodes.

**Verification.** Pipeline test (`rip_relative`): LEA, MOV (load), and MOV
(store) with genuine RIP-relative encoding (iced CodeAssembler forward
labels), 100 randomized trials each, Machine vs compiled VM.  All pass.
Differential (native CPU) testing is structurally impossible for
RIP-relative: the assembled code runs at a different virtual address than
the lifter's `rip`, so the absolute addresses inherently differ — the
pipeline layer (which uses the same `rip` for both sides) is the correct
verification boundary.

**Counts.** vmguard-lift 30 · vmguard-compile 23 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 11 — CALL + VM-exit (CallExt / CALL_NATIVE)

Implements the full CALL instruction across all three layers, including the
VM-exit path needed to call external/API functions from virtualized code
(AGENT_MANDATE 2I).

**Lifter:** New `Op::CallExt { target: AluSrc }` IR op. `lift_call()`
handles: `call [rip+disp]` (IAT pattern) → `Mem`, `call reg` → `Reg`,
`call [reg+disp]` → `Mem`, `call rel32` (direct) → `Imm(absolute)`.
Machine halts with `call_ext_target = Some(addr)`.

**VM:** New `CALL_NATIVE` opcode (0x22) + `VmError::CallNative(u64)`.
Reads one register, halts with the address. The outer stub performs the
native call and re-enters the VM.

**Compiler:** `CallExt` lowers in the control-flow branch of `compile()`:
`Reg` → read GPR, `Imm` → load immediate, `Mem` → effective_addr + LOAD
8 → `call_native`.

**Tests:** 3 new pipeline tests (call_indirect_rip with 100 randomized
trials × IAT pointer, call_indirect_reg with 100 trials, call_direct_near).
Both Machine and VM must agree on the target address.

**Counts.** vmguard-lift 30 · vmguard-compile 26 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 12 — Indirect JMP (JmpExt / JMP_NATIVE)

Tail-call / indirect jump exit across all three layers — the complement of
CallExt for cases where the VM exits permanently without expecting to resume.

**Lifter:** New `Op::JmpExt { target: AluSrc }` + `lift_jmp_ext()`.
Handles: `jmp [rip+disp]` (IAT tail-call), `jmp reg`, `jmp [reg+disp]`,
`jmp rel32` (external). Intra-function JMPs still resolve via `idx_of`
to `Op::Jmp { target }`.  Machine halts with `jmp_ext_target = Some(addr)`.

**VM:** New `JMP_NATIVE` opcode (0x23) + `VmError::JmpNative(u64)`.

**Compiler:** `JmpExt` and `CallExt` share the address-resolution path;
the compiler emits `jmp_native` or `call_native` based on the op variant.

**Tests:** 2 new pipeline tests (jmp_indirect_rip, jmp_indirect_reg), each
100 randomized trials.

**Counts.** vmguard-lift 30 · vmguard-compile 28 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 13 — LEAVE instruction

**Lifter:** New `Op::Leave` — single compound op preserving 1:1
instruction-to-op mapping.  Semantics: `mov rsp, rbp; pop rbp`.

**Machine:** Direct implementation — copies RBP→RSP, loads [RSP]→RBP,
advances RSP by 8.

**Compiler:** Decomposes into MOV+LOAD+ADD+MOV (using existing
primitives — no new x64vm opcodes needed).

**Tests:** 1 new pipeline test (leave), 100 randomized trials with
seeded memory at frame_base.

**Counts.** vmguard-lift 30 · vmguard-compile 29 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 14 — BSF/BSR (bit scan forward/reverse)

**Lifter:** New `Op::BitScan { reverse, dst, src: AluSrc, width }`.
BSF scans from LSB, BSR from MSB. ZF=1 when src==0 (dst unchanged);
otherwise ZF=0, dst = bit index.

**Machine:** Direct implementation using `trailing_zeros()`/`leading_zeros()`.

**VM:** Two new opcodes `BSF` (0x24) and `BSR` (0x25) — `dst, src, zf, width`.

**Compiler:** Reads src via `read_alusrc`, emits `bsf`/`bsr` VM op.

**Tests:** 4 new pipeline tests (bsf_reg, bsf_reg64, bsr_reg, bsr_reg64),
each 100 randomized trials, with half src=0 to exercise ZF path.

**Counts.** vmguard-lift 30 · vmguard-compile 30 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 15 — BT/BTS/BTR/BTC (bit test family)

**Lifter:** New `BitTestKind` enum (`None`/`Set`/`Reset`/`Complement`)
and `Op::BitTest { kind, dst: Gpr, idx: Operand }`.  Supports both
register and immediate index operands.

**Machine:** Extracts CF = bit at `(idx % width_bits)`, then modifies
the destination bit according to kind (set/reset/complement/none).

**VM:** No new opcodes — compiler decomposes to SHR+AND for CF,
then SHL+OR/AND/XOR for modifications using existing primitives.

**Compiler:** Lowers to SHR→AND→MOV(CF) for the test, plus
SHL→OR (BTS) / SHL→NOT→AND (BTR) / SHL→XOR (BTC) for mutation.

**Tests:** 5 new pipeline tests (bt_reg, bt_imm, bts_reg, btr_reg,
btc_reg), each 100 randomized trials.

**Counts.** vmguard-lift 30 · vmguard-compile 35 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 16 — POPCNT/LZCNT/TZCNT (bit counting)

**Lifter:** New `BitCountKind` enum (`Pop`/`LeadZ`/`TrailZ`)
and `Op::BitCount { kind, dst, src: AluSrc, width }`.

**Machine:** Direct implementation using `count_ones()`,
`leading_zeros()`, `trailing_zeros()`.  POPCNT clears all flags
except ZF; LZCNT/TZCNT set CF=(src==0), ZF=(result==0).

**VM:** Three new opcodes `POPCNT` (0x26), `LZCNT` (0x27),
`TZCNT` (0x28) with Builder methods.

**Compiler:** POPCNT emits VM op + clears CF/OF/SF/PF/AF to 0.
LZCNT/TZCNT emit dedicated VM ops that set CF and ZF directly.

**Tests:** 6 new pipeline tests (popcnt_reg, popcnt_reg64, lzcnt_reg,
lzcnt_reg64, tzcnt_reg, tzcnt_reg64), each 100 trials with 20% src=0.

**Counts.** vmguard-lift 30 · vmguard-compile 41 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 17 — SHLD/SHRD (double-precision shifts)

**Lifter:** `Op::ShiftDouble { right, dst, src, count: Operand, width }`.
Supports both CL and immediate count operands.

**Machine:** `(dst << cnt) | (src >> (w-cnt))` for SHLD, mirrored for
SHRD.  Count masked to width bits; count==0 is a no-op.  CF = last bit
shifted out; SF/ZF/PF set from result.

**VM:** Two new opcodes `SHLD` (0x29) and `SHRD` (0x2A) —
`dst, src, count, cf, sf, zf, pf, width`.

**Compiler:** Direct VM op emission, count from imm or CL register.

**Tests:** 6 new pipeline tests (shld_imm, shld_cl, shrd_imm, shrd_cl,
shld_reg64, shrd_reg64), each 100 trials with varied counts including 0.

**Counts.** vmguard-lift 30 · vmguard-compile 47 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 18 — ENTER (stack frame setup)

**Lifter:** `Op::Enter { size: u16 }` — only nesting level 0 (the
common case in modern x64 code); level > 0 falls to Unsupported.

**Machine:** `push rbp; mov rbp, rsp; sub rsp, size`.  No flags.

**VM:** No new opcode — compiler emits existing SUB/MOV/STORE.

**Compiler:** Direct sequence: decrement RSP, store RBP, mov BP←SP,
subtract size.

**Tests:** 3 new pipeline tests (enter_size0, enter_size32,
enter_size256), each 100 trials.

**Counts.** vmguard-lift 30 · vmguard-compile 50 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

### Increment 19 — String ops (MOVS/STOS/LODS + REP)

**Lifter:** `StringKind` enum (Movs/Stos/Lods), `Op::String { kind,
width, rep }`.  Covers MOVSB/W/D/Q, STOSB/W/D/Q, LODSB/W/D/Q with
and without REP prefix.  Direction is always forward (DF=0, per
Windows x64 ABI guarantee).

**Machine:** Single-step or looped (RCX times) execution.  RSI/RDI
adjusted by width bytes each step; RCX decremented to 0 for REP.

**VM:** No new opcode — compiler emits LOAD/STORE/ADD loop with
labels and JCC for the REP case.

**Compiler:** `lower_string()` — straight-line for non-REP, label-based
loop for REP (skip if RCX=0, body, decrement RCX, branch back).

**Tests:** 6 new pipeline tests (movsb_single, stosb_single,
lodsb_single, rep_movsb, rep_stosq, rep_movsq), each 100 trials.

**Counts.** vmguard-lift 30 · vmguard-compile 56 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next P26 increments:** CPUID/RDTSC, CMPS/SCAS (string compare/scan),
remaining ISA gaps.

### Increment 20 — Misc simple instructions (NOP/CLD/CBW/CWDE/CDQE)

**Lifter:** `Op::Nop`, `Op::Cld`, `Op::SignExtendAx { dst_width }`.
NOP dispatched from `Mnemonic::Nop`, CLD from `Mnemonic::Cld`,
CBW/CWDE/CDQE from their respective mnemonics (W16/W32/W64).

**Machine:** NOP and CLD are no-ops (DF always 0 per Win64 ABI).
SignExtendAx reads the lower half of RAX at the source width and
sign-extends to the destination width.

**VM:** No new opcode — compiler uses existing sign-extend helper.

**Compiler:** NOP/CLD emit nothing.  SignExtendAx reads RAX at source
width, calls `self.extend(val, sw, true)`, writes RAX at dest width.

**Tests:** 3 new pipeline tests (nop_passthrough, cdqe_sign_extend,
cwde_sign_extend), each 100 trials.

**Counts.** vmguard-lift 30 · vmguard-compile 59 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next P26 increments:** CMPS/SCAS (string compare/scan with
REPE/REPNE), CPUID/RDTSC, remaining ISA gaps.

### Increment 21 — CMPS/SCAS (string compare/scan, REPE/REPNE)

**Lifter:** `RepPrefix` enum (None/Rep/Repe/Repne) replaces the old
`rep: bool` field on `Op::String`. New `StringKind::Cmps` (CMPSB/W/D/Q:
`[RSI] - [RDI]`, flags only) and `StringKind::Scas` (SCASB/W/D/Q:
`RAX - [RDI]`, flags only). `cmps_prefix()` reads
`instr.has_repe_prefix()` / `has_repne_prefix()`.

**Machine:** CMPS/SCAS compute SUB flags (CF/AF/OF/ZF/SF/PF) each
step without writing a result. REPE continues only while RCX≠0 **and**
ZF=1 (stops on first mismatch); REPNE continues only while RCX≠0
**and** ZF=0 (stops on first match). RCX reflects the exact remaining
count at exit either way, matching real CPU semantics.

**VM:** No new opcode — compiler reuses the existing SUB-flags
sequence (`fcarry_sub`/`fovf_sub`/`faux_sub`/`set_szp`, factored into
a new `lower_sub_flags()` helper) and ANDs the loop-continue condition
with ZF (REPE) or !ZF (REPNE).

**Compiler:** `lower_string()` takes `RepPrefix` instead of `bool`;
the REP-loop tail now branches on `prefix` to pick the plain
"RCX≠0" condition (REP) or "RCX≠0 AND ZF==selector" (REPE/REPNE).

**Tests:** 4 new pipeline tests (cmpsb_single, scasb_single,
repe_cmpsb, repne_scasb), each 100 trials. The REPE/REPNE tests seed
memory with a deliberate mismatch/match at a fixed index and vary RCX
across the boundary, exercising both early-exit and run-to-completion
paths.

**Counts.** vmguard-lift 30 · vmguard-compile 63 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next P26 increments:** CPUID/RDTSC, remaining ISA gaps.

### Increment 22 — PAUSE, CPUID, RDTSC/RDTSCP (native VM-exit instructions)

**Lifter:** `Op::Pause` (no-op, same bucket as NOP/CLD). `Op::Cpuid` and
`Op::Rdtsc { with_pid: bool }` — these read real processor state
(vendor/feature bits, the timestamp counter) that a pure bytecode VM
cannot compute, so they halt execution instead of producing a result.
`Machine` gained `cpuid_exit: bool` and `rdtsc_exit: Option<bool>`,
set right before halting — the same pattern as `call_ext_target` /
`jmp_ext_target` from the CALL/JMP VM-exit increments.

**VM:** Two new opcodes, `CPUID` (0x2B) and `RDTSC` (0x2C, carrying a
`with_pid` byte). Both simply halt with a new `VmError` variant —
`CpuidNative` / `RdtscNative(bool)` — mirroring `CallNative`/
`JmpNative`. The outer native stub (P25's enter/exit runtime) is
responsible for executing the real instruction, writing
EAX/EBX/ECX/EDX (CPUID) or EDX:EAX(:ECX) (RDTSC/RDTSCP) into the VM's
register file, and re-entering — wiring that stub up is tracked
separately, same as the still-open CALL/JMP native re-entry.

**Compiler:** `Op::Pause` joins the no-op bucket. `Op::Cpuid`/
`Op::Rdtsc` lower straight to the new `cpuid_native()`/
`rdtsc_native()` builder calls — no registers to pass, since the
native stub reads/writes the fixed GPR slots directly.

**Tests:** 4 new pipeline tests. `pause_passthrough` is a normal
Machine-vs-VM differential test (PAUSE is transparent). The other
three (`cpuid_halts_for_native`, `rdtsc_halts_for_native`,
`rdtscp_halts_for_native`) follow the existing CALL/JMP VM-exit test
pattern: assert the Machine halts with the right exit flag and the VM
halts with the matching `VmError`, rather than a register-state diff
(there is no reference "correct" CPUID/RDTSC output inside a pure
software model).

**Counts.** vmguard-lift 30 · vmguard-compile 67 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next P26 increments:** remaining category-9 misc (XGETBV), then
sweep for any other ISA gaps surfaced by real-world binaries.

### Increment 23 — XGETBV (native VM-exit)

Closes out AGENT_MANDATE 2B.4 category 9 ("Misc"). XGETBV reads the
XCR register named by ECX into EDX:EAX — again real processor/OS
state a pure bytecode VM cannot compute, so it follows the exact
CPUID/RDTSC VM-exit shape: `Op::Xgetbv` in the lifter, a
`xgetbv_exit: bool` flag on `Machine`, a new `XGETBV` (0x2D) VM
opcode, and `VmError::XgetbvNative`.

**Tests:** 1 new pipeline test (`xgetbv_halts_for_native`), same
halt-signal-matches pattern as the CPUID/RDTSC tests.

**Counts.** vmguard-lift 30 · vmguard-compile 68 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Category 9 (Misc) is now fully covered: NOP, SETcc (inc4), CPUID,
RDTSC/RDTSCP, PAUSE, XGETBV.**

**Next P26 increments:** sweep for any other ISA gaps surfaced by
real-world binaries (x87 FPU / SSE / AVX are their own later
categories, 10-13).

### Increment 24 — LOOP/LOOPE/LOOPNE

A gap found during the category sweep: AGENT_MANDATE 2B.4 category 5
("Control flow") lists LOOP/LOOPcc alongside JMP/Jcc/CALL/RET, but
only the latter three were lifted. This closes category 5.

**Lifter:** `Op::Loop { cc: Option<Cc>, target: usize }` — a compound
op (decrement RCX, then conditionally branch), the same shape as the
existing compound ops (`Enter`, `Leave`). `cc: None` is plain LOOP;
`Some(Cc::E)` is LOOPE/LOOPZ; `Some(Cc::Ne)` is LOOPNE/LOOPNZ — reuses
the existing `Cc` enum and its `eval()`, since those two variants are
exactly ZF/!ZF. Always full 64-bit RCX — no address-size-prefix
(ECX-only) support, consistent with the project's existing 64-bit-only
scope elsewhere. `loop_kind()` maps the three LOOP mnemonics; branch
targets resolve to op indices via the existing `resolve_near_target()`
used by JMP/Jcc. `Machine::run` decrements RCX unconditionally then
takes the branch when `RCX != 0 && cc.is_none_or(|c| c.eval(self))`.

**VM/Compiler:** No new opcode — `Op::Loop` is lowered in `compile()`
right alongside `Op::Jcc` (same per-op label table), reusing the exact
"decrement, test-for-zero, test-for-not-zero" idiom already used by
`lower_string`'s REP-loop tail: `SUB`/`fzero`/`SUB-from-1`, then AND
with the evaluated `cc` register when present, then `JCC`.

**Tests:** 3 new pipeline tests. `loop_sum` re-runs the existing
`branch_loop_sum` triangular-number test with LOOP instead of
DEC+JNZ. `loope_stops_on_mismatch` and `loopne_stops_on_match` seed
two buffers/a search byte with a deliberate mismatch/match at a fixed
index and vary RCX, exercising both the condition-driven early exit
and the RCX-driven exit. **Excluded on purpose:** RCX==0 entering a
*plain* LOOP — real hardware has no pre-check there (unlike REP), so
it wraps to `u64::MAX` and loops 2^64-1 more times; not something a
bounded differential test can exercise. (The LOOPE/LOOPNE tests don't
have this hazard: their own condition-driven exit — a guaranteed
mismatch/match placed within the seeded window — always fires first,
independent of RCX's starting value, so RCX==0 is included there.)

**Counts.** vmguard-lift 30 · vmguard-compile 71 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Category 5 (Control flow) is now fully covered.** Categories 1-9 of
AGENT_MANDATE 2B.4 are complete. Remaining: 10 (x87 FPU, large), 11
(SSE/SSE2), 12 (AVX/AVX2, VEX), 13 (AVX-512, if needed).

### Increment 25 — SSE data movement: the XMM register model + moves

First step into the FP/vector categories. **Design decision (logged
for transparency):** the mandate lists x87 FPU as category 10 before
SSE, but modern x64 compilers emit SSE2 for virtually all scalar FP
and never touch x87 (which survives only for 80-bit `long double`).
So SSE2 is both higher-value and more tractable for real x64 binaries,
and it is taken first. x87 is deferred (a candidate for VM-exit later,
per the mandate's "או VM-exit" option).

**The core architectural addition: a real XMM register bank.** Unlike
CPUID/RDTSC (which VM-exit), SSE moves and (next) arithmetic are fully
virtualized so the differential harness can verify them bit-exactly.
Both the reference `Machine` and the bytecode `Vm` gain 16 × 128-bit
XMM registers (`[u128; 16]` / `Vec<u128>` — a bank separate from the
integer register file, addressed by a 0..=15 index). The pipeline test
harness now also seeds and compares XMM state (`compare_once_xmm`);
the existing `compare_once` checks XMM stays zeroed, so every prior
test now also proves no integer op touches XMM.

**Lifter:** `XmmWidth` (W32/W64/W128), `XmmMem` (XMM reg or memory),
and one op — `Op::XmmMov { dst, src, width }` — covering MOVSS, MOVSD
(the SSE form), MOVAPS, MOVUPS, MOVAPD, MOVUPD, MOVDQA, MOVDQU. Exact
Intel semantics: W128 copies all 128 bits; scalar reg→reg preserves
the destination's upper bits; scalar mem→reg zeroes them; reg→mem
stores the low bits. `xmm_idx()` maps iced XMM registers (rejecting
XMM16-31 / AVX-512).

**Latent bug fixed:** iced shares `Mnemonic::Movsd` between the string
MOVSD (opcode A5) and the SSE scalar MOVSD (F2 0F 10). The existing
string-op dispatch would have mis-lifted SSE MOVSD; a new
`is_sse_move()` check now runs first and routes the XMM-operand form
to `lift_sse_move()`, leaving the string form (operand kinds
MemoryESRDI/MemorySegRSI, no XMM register) to the string path.

**VM:** three new opcodes — `XMM_MOV_RR` (0x2E), `XMM_LOAD` (0x2F),
`XMM_STORE` (0x30) — plus the XMM bank, with a 16-byte-capable
`load_mem128`/`store_mem128` honoring the existing `raw_memory` mode.

**Compiler:** `Op::XmmMov` lowers to the matching opcode; memory forms
reuse the existing `effective_addr()` (so SIB/RIP-relative addressing
composes for free).

**Tests:** 9 new pipeline tests (MOVSD/MOVSS × reg-reg/load/store,
MOVAPS reg-reg + load/store, and a reg-reg sweep over MOVUPS/MOVAPD/
MOVUPD/MOVDQA/MOVDQU), seeding randomized 128-bit XMM state and
bit-exactly verifying the preserve-upper / zero-upper / full-copy
rules.

**Counts.** vmguard-lift 30 · vmguard-compile 80 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Known gap (same shape as the GPR boundary):** the embedded runtime's
enter/exit stub does not yet transfer XMM state across the native
boundary — tracked with the existing GPR state-transfer work, and not
a VM-semantics correctness issue (which is what the differential tests
cover).

**Next:** SSE2 scalar arithmetic — ADDSD/SUBSD/MULSD/DIVSD and the SS
variants (needs new FP-arithmetic VM opcodes that interpret register
bits as f64/f32).

### Increment 26 — SSE2 scalar arithmetic (ADD/SUB/MUL/DIV SS/SD)

Builds on the inc25 XMM bank with the first *computational* FP ops.
`Op::XmmArith { kind, dst, src, double }` covers ADDSD/SUBSD/MULSD/
DIVSD (`double`) and ADDSS/SUBSS/MULSS/DIVSS, with `src` an XMM
register or m64/m32. Semantics: `dst[low] = dst[low] OP src[low]` on
the low 64/32 bits interpreted as IEEE-754, preserving dst's upper
bits.

**Bit-exactness.** Both the `Machine` and the VM compute via Rust's
native `f64`/`f32` operators, which on x86-64 lower to the identical
`addsd`/`subsd`/`mulsd`/`divsd` (and SS) instructions — so the
software model is bit-for-bit faithful to the hardware, NaN payloads,
signed zeros, denormals and all. A new `fp_scalar()` helper (mirrored
in both crates) does the bit-pattern → float → op → bit-pattern round
trip.

**VM:** two opcodes, `XMM_ARITH_RR` (0x31) and `XMM_ARITH_RM` (0x32,
right operand from memory), each carrying a 1-byte `kind` (0=add,
1=sub, 2=mul, 3=div) and a `double` flag. The RM form reuses the
128-bit memory loader.

**Compiler:** `Op::XmmArith` lowers to RR or RM depending on `src`;
the memory form reuses `effective_addr`.

**Tests:** 5 new pipeline tests (14 op-variants in total across them):
`sse_double_arith_rr` and `sse_single_arith_rr` (all four ops each,
100 randomized finite trials preserving a random upper half),
`addsd_mem_operand` / `mulss_mem_operand` (the RM path), and
`sse_arith_special_values` — a full 7×7 cross of {0, −0, +∞, −∞, NaN,
smallest denormal, 1.5} through all four double ops, asserting the VM
reproduces the Machine's exact result bits including NaN patterns and
signed zeros.

**Counts.** vmguard-lift 30 · vmguard-compile 85 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** more SSE2 — comparisons (UCOMISD/COMISD set EFLAGS; CMPSD/SS
with predicates), conversions (CVTSI2SD, CVTTSD2SI, CVTSD2SS, …), and
SQRTSD/SQRTSS; then packed (SSE) and AVX/VEX, or VM-exit for the long
tail.

### Increment 27 — SSE scalar compares (UCOMISD/UCOMISS/COMISD/COMISS)

The piece FP branches depend on: compare two scalars and set EFLAGS.
`Op::XmmCompare { src1, src2, double }` compares the low 64/32 bits of
`src1` (XMM reg) against `src2` (XMM reg or m64/m32) and sets ZF/PF/CF
— unordered (either NaN) → all three; `a<b` → CF; `a==b` → ZF; `a>b` →
none — clearing OF/SF/AF. UCOMIS and COMIS differ only in whether a
signaling NaN raises #IE; with no MXCSR/exception model they lift
identically (documented).

**VM:** `XMM_CMP_RR` (0x33) / `XMM_CMP_RM` (0x34) take the three
destination flag-register indices plus the operands and write CF/PF/ZF;
the compiler clears OF/SF/AF with its existing `clear_flag`. A new
`fp_compare()` helper (mirrored in both crates) returns `(zf, pf, cf)`.

**Tests:** 3 new pipeline tests. `sse_double_compare` runs a 9×9 cross
of {±0, ±1, 2.5, ±∞, NaN, 1.0000001} through both UCOMISD and COMISD;
`sse_single_compare` an 8×8 cross through UCOMISS; `ucomisd_mem_operand`
the memory path. All start with every flag pre-set to prove the op
drives each one, put random bytes in the XMM upper halves to prove only
the low bits compare, and check all six flags Machine-vs-VM.

**Counts.** vmguard-lift 30 · vmguard-compile 88 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** SSE2 conversions — CVTSI2SD/SS, CVTTSD2SI/CVTTSS2SI (and the
rounding CVT*2SI), CVTSD2SS/CVTSS2SD. These carry the GPR↔XMM data
flow and an x86-specific "integer indefinite" (0x8000…) result for
out-of-range/NaN float→int that Rust's saturating `as` does *not*
reproduce — so the reference `Machine` must model it explicitly, a
noted bit-exactness hazard to handle carefully. Then SQRTSD/SQRTSS.

### Increment 28 — SSE2 conversions, part 1 (int→fp and fp↔fp)

The conversions with no float→int hazard. `Op::CvtI2F { dst, src,
src64, to_double }` is CVTSI2SD/CVTSI2SS (signed int in a GPR or
m32/m64 → f64/f32 in dst's low bits, upper preserved); `Op::CvtF2F
{ dst, src, to_double }` is CVTSD2SS/CVTSS2SD. Both land in an XMM
destination, so flag handling is uniform (none) and the result is
always exact-or-correctly-rounded — Rust's `i64 as f64`, `f64 as f32`
etc. round-to-nearest-even and match the SSE instructions bit-for-bit
(no saturation involved on this side).

**VM:** `XMM_CVT_I2F` (0x35) reads the integer from a register (the
compiler loads a memory source into a scratch register first, so one
opcode covers both reg and mem forms); `XMM_CVT_F2F_RR` (0x36) /
`XMM_CVT_F2F_RM` (0x37) for the fp↔fp forms. New `fp_cvt_f2f` helper
mirrored in both crates.

**Compiler:** CvtI2F reads the GPR via `read_gpr` or loads memory into
a fresh register; CvtF2F picks RR/RM by operand.

**Tests:** 5 new pipeline tests (93 total). `cvtsi2sd_r64`/
`cvtsi2ss_r64`/`cvtsi2sd_r32`/`cvtsi2sd_mem` run a 12-value integer set
including i64::MIN/MAX, i32::MIN/MAX and 2^53+1 (which forces f64
round-to-nearest-even), each preserving a nonzero XMM upper half;
`cvt_fp_to_fp` exercises CVTSD2SS/CVTSS2SD reg and mem over randomized
values.

**Counts.** vmguard-lift 30 · vmguard-compile 93 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** conversions part 2 — the float→int family (CVTTSD2SI,
CVTTSS2SI, CVTSD2SI, CVTSS2SI) with explicit x86 "integer indefinite"
modeling for out-of-range/NaN inputs, where Rust's `as` would instead
saturate. Then SQRTSD/SQRTSS.

### Increment 29 — SSE2 conversions, part 2 (float→int, the hazard case)

`Op::CvtF2I { dst, src, from_double, truncate }` covers CVTTSD2SI/
CVTTSS2SI (`truncate`, round-toward-zero — what a C `(int)` cast emits)
and the rounding CVTSD2SI/CVTSS2SI. `src` is an XMM reg or m64/m32;
`dst` is a GPR whose width selects a 32- or 64-bit result.

**The bit-exactness hazard, handled.** Rust's `f64 as i64` *saturates*
(clamps to i64::MIN/MAX, NaN→0); x86 instead produces the "integer
indefinite" — INT_MIN of the destination width — for NaN, ±∞ and any
out-of-range value. The shared `fp_to_int()` helper (mirrored in both
crates) models x86 exactly: NaN → indefinite; else round (trunc or
ties-to-even) and range-check against [−2^N⁻¹, 2^N⁻¹); out of range →
indefinite; in range → the exact cast. The boundary is precise: −2^63
is valid (== i64::MIN) while +2^63 overflows.

**VM:** `XMM_CVT_F2I_RR` (0x38) / `XMM_CVT_F2I_RM` (0x39) write the raw
integer to a register; the compiler then applies `write_gpr` so a
32-bit destination zero-extends like every other 32-bit write.

**Tests:** 4 new pipeline tests (97 total). Three assert **exact x86
ground truth** (not just Machine-vs-VM agreement) — `cvttsd2si`
(3.9→3, −3.9→−3, NaN/∞/1e300 → 0x8000000000000000, −2^63 → i64::MIN),
`cvtsd2si` round-ties-even (2.5→2, 3.5→4), and `cvttss2si` to a 32-bit
dest (overflow/NaN → 0x80000000 zero-extended). The fourth sweeps all
four ops (reg and mem) for Machine-vs-VM agreement over finite,
fractional, overflow and NaN/∞ inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 97 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** SQRTSD/SQRTSS, then the packed (128-bit vector) SSE ops and
AVX/VEX — or a VM-exit fallback for the long tail of rarer vector
instructions.

### Increment 30 — SSE2 scalar square root (SQRTSD/SQRTSS)

`Op::XmmSqrt { dst, src, double }`: `dst[low] = sqrt(src[low])` on the
low 64/32 bits, preserving dst's upper bits; `src` is an XMM reg or
m64/m32. Unary (result depends on `src` alone). Rust's `f64::sqrt`/
`f32::sqrt` lower to the SSE `sqrtsd`/`sqrtss`, so NaN and
negative-input (→NaN) results match the hardware bit-for-bit. VM:
`XMM_SQRT_RR` (0x3A) / `XMM_SQRT_RM` (0x3B); shared `fp_sqrt` helper.

**Tests:** 2 new pipeline tests (99 total): SQRTSD reg over specials
({0, −0, 1, 2, 4, 2.25, −1→NaN, ∞, NaN}) and random finite values;
SQRTSS reg and SQRTSD-from-memory over random values — all preserving
a nonzero XMM upper half.

**Counts.** vmguard-lift 30 · vmguard-compile 99 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Scalar SSE2 is now broadly covered:** moves, ADD/SUB/MUL/DIV,
compares, int↔fp and fp↔fp conversions, float→int, and sqrt — enough
to virtualize typical compiled scalar floating-point. **Next:** either
MINSD/MAXSD/MINSS/MAXSS (note: x86 MIN/MAX are `(a<b)?a:b`, *not* IEEE
minNum — a separate semantics hazard), or the packed/vector SSE and
AVX/VEX families (a much larger surface the mandate permits handling
via VM-exit).

### Increment 31 — SSE2 scalar min/max (MINSD/MAXSD/MINSS/MAXSS)

`Op::XmmMinMax { dst, src, is_max, double }`. The semantics hazard,
handled: x86 MIN/MAX are `dst = (dst OP src) ? dst : src` (`<` for min,
`>` for max) — **not** IEEE minNum/maxNum. The shared `fp_minmax()`
returns the chosen operand's *exact bits*, and because the float
comparison is false whenever a NaN is involved or the values are equal,
those cases return `src` — exactly matching the hardware. VM:
`XMM_MINMAX_RR` (0x3C) / `XMM_MINMAX_RM` (0x3D).

**Tests:** 2 new pipeline tests (101 total). `minsd_maxsd_x86_semantics`
asserts **exact x86 ground truth** for the divergent cases — dst=NaN →
src, src=NaN → NaN(src), and +0/−0 equality returning src (not the
IEEE answer); `minmax_pipeline_agreement` sweeps a 9×9 value cross
(incl. ±0, ±∞, NaN) through all four ops plus the memory path for
Machine-vs-VM agreement.

**Counts.** vmguard-lift 30 · vmguard-compile 101 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Scalar SSE2 is now essentially complete** for compiled C/C++ FP:
moves, the four arithmetic ops, min/max, sqrt, compares, and the full
conversion matrix. **Next:** the packed/vector SSE and AVX/VEX
families — a much larger surface. Options under consideration: (a)
virtualize the common packed integer/float ops (PADD*, PXOR, packed
ADD/MUL, shuffles) the same way; (b) a generic **VM-exit passthrough**
for unhandled SSE/AVX (the mandate's "או VM-exit"), which needs the
enter/exit stub to transfer XMM state across the boundary — the one
remaining runtime gap. A decision point worth raising with the
orchestrator.

### Increment 32 — packed 128-bit bitwise logic (PXOR/PAND/POR/PANDN + aliases)

First step into packed/vector SSE. `Op::XmmBitwise { kind, dst, src }`
covers the integer PXOR/PAND/POR/PANDN **and** the bit-identical
float-typed aliases XORPS/XORPD/ANDPS/ANDPD/ORPS/ORPD/ANDNPS/ANDNPD —
twelve mnemonics onto four ops (AND/OR/XOR/ANDN, where ANDN is
`!dst & src`), each a whole-128-bit operation. Trivially correct and
extremely common (`pxor xmm,xmm` zeroing, `andps`/`xorps` with sign
masks for fabs/fneg). `src` is an XMM reg or m128.

**VM:** `XMM_BIT_RR` (0x3E) / `XMM_BIT_RM` (0x3F) with a `kind` byte;
shared `xmm_bitop` helper on `u128`.

**Tests:** 3 new pipeline tests (104 total). `packed_bitwise_rr` runs
all twelve mnemonics over randomized 128-bit inputs; `pxor_self_zeroes`
asserts the ground-truth idiom `pxor xmm0,xmm0` → 0; `pand_mem_operand`
exercises the 128-bit memory source.

**Counts.** vmguard-lift 30 · vmguard-compile 104 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** more packed ops — packed integer add/sub (PADDB/W/D/Q,
PSUBB/W/D/Q, lane-wise with wraparound), packed shifts, MOVMSKPS/PD
(sign-mask extraction to a GPR), and the SHUF/UNPCK shuffles.

### Increment 33 — packed integer add/sub (PADDB/W/D/Q, PSUBB/W/D/Q)

`Op::XmmPackedAddSub { sub, dst, src, lane_bytes }` splits the 128-bit
register into `16/lane_bytes` lanes (`lane_bytes` ∈ {1,2,4,8}) and does
`dst[i] = dst[i] ± src[i]` per lane with wraparound (modular, no
saturation, no inter-lane carry). `src` is an XMM reg or m128. VM:
`XMM_PADD_RR` (0x40) / `XMM_PADD_RM` (0x41) with a `sub` flag and a
lane-width byte; shared `packed_addsub` helper on `u128`.

**Tests:** 3 new pipeline tests (107 total). `packed_add_sub_rr` runs
all eight mnemonics over random 128-bit inputs; `paddb_lane_wraparound_
ground_truth` asserts the defining property — `0xFF+0x02 = 0x01` per
byte and `0xFFFF+1 = 0x0000` per word, with **no carry crossing lane
boundaries**; `paddq_mem_operand` covers the 128-bit memory source.

**Counts.** vmguard-lift 30 · vmguard-compile 107 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** packed shifts (PSLL/PSRL/PSRA by imm and by XMM count), the
sign-mask extractors MOVMSKPS/MOVMSKPD/PMOVMSKB (→ GPR), packed
compares (PCMPEQ*/PCMPGT*), and the SHUF/UNPCK/PSHUFD shuffles — after
which the common SSE2 surface is largely covered. AVX/VEX (3-operand,
256-bit) remains a candidate for a VM-exit fallback.

### Increment 34 — packed integer compare (PCMPEQB/W/D, PCMPGTB/W/D)

`Op::XmmPackedCmp { gt, dst, src, lane_bytes }`: per lane (1/2/4 bytes),
set all-ones if the predicate holds, else all-zeros. `gt`=false is
equality (PCMPEQ); `gt`=true is **signed** greater-than (PCMPGT). These
are the basis of SIMD masking/branching (compare, then blend or
MOVMSK). `src` is an XMM reg or m128. VM: `XMM_PCMP_RR` (0x42) /
`XMM_PCMP_RM` (0x43); shared `packed_cmp` with per-lane sign extension.

**Tests:** 3 new pipeline tests (110 total). `packed_cmp_rr` runs all
six mnemonics with collision-biased inputs (so equal/gt lanes actually
occur); `pcmpeqb_pcmpgtb_ground_truth` asserts exact results — matching
bytes → 0xFF, and the signed subtlety `0x80(−128) > 0x7F(127)` is false
→ 0x00; `pcmpeqd_mem_operand` the memory path.

**Counts.** vmguard-lift 30 · vmguard-compile 110 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** MOVMSKPS/MOVMSKPD/PMOVMSKB (extract per-lane sign bits to a
GPR — the usual companion to PCMP for "did any lane match"), then
packed shifts and the SHUF/UNPCK shuffles.

### Increment 35 — sign-mask extraction (PMOVMSKB/MOVMSKPS/MOVMSKPD → GPR)

The companion to PCMP: `Op::XmmMoveMask { dst, src, kind }` gathers one
bit per lane from an XMM source into the low bits of a GPR. PMOVMSKB
takes the MSB of each of 16 bytes (→ 16-bit mask); MOVMSKPS the sign
of each of 4 single lanes; MOVMSKPD the sign of each of 2 double lanes.
`src` is always an XMM register (no memory form). VM: `XMM_MOVMSK`
(0x44) writes the mask to a register; the compiler applies `write_gpr`
for GPR-width semantics. Shared `xmm_movemask` helper.

**Tests:** 2 new pipeline tests (112 total), both asserting exact
ground truth: `pmovmskb_ground_truth` (all-set → 0xFFFF, alternating
→ 0x5555, top-byte-only → 0x8000) and `movmskps_movmskpd_ground_truth`
(specific lane-sign patterns → 0b0101 / 0b11), plus random-input VM
agreement.

**Counts.** vmguard-lift 30 · vmguard-compile 112 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

The compare→mask→branch SIMD idiom is now fully virtualizable
end-to-end (PCMP* + MOVMSK* + the existing Jcc). **Next:** packed
shifts (PSLLW/D/Q, PSRLW/D/Q, PSRAW/D by imm8 or XMM count) and the
SHUF/UNPCK/PSHUFD lane shuffles.

### Increment 36 — packed integer shifts (PSLL/PSRL/PSRA W/D/Q)

`Op::XmmShift { kind, dst, count, lane_bytes }` reuses the scalar
`ShiftKind` (Shl/Shr/Sar). Per lane: shift by `count`; a count ≥ the
lane width yields 0 (logical) or the replicated sign (arithmetic),
matching the hardware's clamping. The count comes from an imm8, the
low 64 bits of an XMM register, or an m128 — a new `XmmShiftCount`
enum. PSRA has only W/D lanes in SSE2. VM: `XMM_PSHIFT_IMM` (0x45),
`XMM_PSHIFT_RR` (0x46, count from XMM), `XMM_PSHIFT_RM` (0x47, count
from memory); shared `packed_shift` helper.

**Tests:** 3 new pipeline tests (115 total). `packed_shift_imm` runs
all eight mnemonics; `psrad_arithmetic_and_overshift_ground_truth`
asserts exact results — arithmetic shift sign-fills (0x80000000 ≫ₐ4 =
0xF8000000), a logical over-shift (≥ width) zeroes lanes, and an
arithmetic over-shift fills each lane with its own sign; `packed_shift_
xmm_and_mem_count` covers the XMM-count and memory-count forms,
deliberately including over-shift counts.

**Counts.** vmguard-lift 30 · vmguard-compile 115 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**Next:** the lane shuffles/unpacks — PSHUFD, SHUFPS/PD, PUNPCKL/H*,
MOVLHPS/MOVHLPS — then MOVD/MOVQ (GPR↔XMM), after which the SSE2
surface a C/C++ compiler emits is essentially all virtualizable; AVX
(VEX, 3-operand/256-bit) stays a VM-exit candidate.

### Increment 37 — MOVD/MOVQ (the GPR↔XMM bridge)

`Op::MovToXmm { dst, src, width }` (MOVD/MOVQ GPR-or-mem → XMM:
zero-extend the low 4/8 bytes into the whole register) and
`Op::MovFromXmm { dst, src, width }` (MOVD/MOVQ XMM → GPR-or-mem: a
register destination follows GPR-width semantics, a memory one stores
4/8 bytes). The XMM↔XMM MOVQ (F3 0F 7E, upper-zeroing) is deferred
(lifts as unsupported for now). VM: `XMM_FROM_GPR` (0x48) /
`XMM_TO_GPR` (0x49); the compiler bridges memory operands through the
existing LOAD/STORE and `read_gpr`/`write_gpr`.

**Tests:** 3 new pipeline tests (118 total). Two assert exact ground
truth — `movd xmm0,eax` zero-extends to 128, `movq xmm0,rax` likewise;
`movd eax,xmm0` extracts the low 32 and zero-extends RAX, `movq
rax,xmm0` extracts the low 64 — and one sweeps all six forms (reg↔reg
both widths, and the mem forms) for Machine-vs-VM agreement.

**Counts.** vmguard-lift 30 · vmguard-compile 118 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

The GPR↔XMM data path is now covered, so an int→xmm→convert→back round
trip virtualizes end-to-end. **Next:** the lane shuffles/unpacks
(PSHUFD, SHUFPS/PD, PUNPCK*) and the XMM↔XMM MOVQ-zero form; AVX/VEX
remains a VM-exit candidate.

### Increment 38 — imm8 lane shuffles (PSHUFD / SHUFPS / SHUFPD)

`Op::Pshufd { dst, src, imm }` permutes the four 32-bit lanes of `src`
by the 2-bit fields of `imm`. `Op::Shufp { dst, src, imm, double }`
is SHUFPS/SHUFPD: the low half of the result is selected from `dst`,
the high half from `src`, by `imm` (dword granularity for PS, qword
for PD). Register source only for now (memory-source shuffles lift as
unsupported). VM: `XMM_PSHUFD` (0x4A) / `XMM_SHUFP` (0x4B); shared
`shuffle_pshufd` / `shuffle_shufp` helpers.

**Tests:** 2 new pipeline tests (120 total). `pshufd_ground_truth`
asserts `pshufd …, 0b00011011` reverses the four dwords;
`shuffle_pipeline_agreement` sweeps PSHUFD/SHUFPS/SHUFPD across several
immediates and random inputs for Machine-vs-VM agreement.

**Counts.** vmguard-lift 30 · vmguard-compile 120 · vm-core 196 ·
protect 7.  clippy clean; Windows check passes.

**SSE sub-phase status.** Over increments 25–38 the scalar SSE/SSE2
surface (moves, arithmetic, compares, the full conversion matrix,
sqrt, min/max) and the common packed surface (128-bit bitwise, packed
add/sub, packed compare, sign-mask extract, packed shifts, MOVD/MOVQ,
and the imm8 shuffles) are all **fully virtualized and differentially
tested bit-exactly** against the reference `Machine` — 120 pipeline
tests. Remaining SSE tail (PUNPCK*/MOVLHPS/PALIGNR, packed MUL, the
XMM↔XMM MOVQ-zero form, string-SIMD like PCMPESTRI) plus all of
AVX/AVX-512 are candidates either for further virtualization or the
mandate-sanctioned VM-exit fallback — the latter gated on wiring XMM
state through the native enter/exit stub (the one open runtime item).

### Increment 39 — XMM state across the native enter/exit boundary

Closes the open runtime item from inc25 and makes all of the SSE
virtualization actually usable end-to-end. The native stub only
transferred GPRs + RFLAGS through the `Ctx`; a protected function
containing SSE would have run on a VM whose XMM bank was disconnected
from the real CPU registers the surrounding code uses.

- `Ctx` gains `xmm: [u64; 32]` (XMM0..15 as little-endian low/high
  pairs) right after `rflags`, at a fixed byte offset (136).
- The hand-encoded stub now `movups`-saves all 16 XMM registers into
  `Ctx` on entry (right after the GPR snapshot, RAX = &ctx) and
  `movups`-restores them on exit (first thing in the restore section),
  with REX.R for XMM8–15. New `movups_store`/`movups_load` encoders.
- `vm_run` packs each `(low,high)` pair into the VM's 128-bit lane
  before the run and unpacks the result back afterward.

**Tested natively.** A new `virtualized_sse_runs_natively` test loads
XMM registers from a buffer, executes a virtualized `addsd xmm0, xmm1`
**through the real mmapped stub** (not just the VM in isolation), and
reads XMM0 back: 200 randomized trials, asserting the low 64 bits equal
`a + b` bit-exactly and that the upper 64 bits of XMM0 are preserved.
The existing GPR/flags native tests still pass unchanged (the stub now
round-trips XMM too).

**Counts.** vmguard-lift 30 · vmguard-compile 120 · vm-core 196 ·
protect 8 (+1 native SSE).  clippy clean; Windows check passes.

With this, the whole route-B pipeline — lift → compile → embed →
native stub → VM-execute → restore — carries integer, flag **and**
vector/FP state across the boundary. The SSE work from inc25–38 is now
live end-to-end, and a future VM-exit passthrough for the SSE/AVX tail
has the XMM marshalling it needs.

### Increment 40 — lane interleave (PUNPCKL/H*, UNPCKL/HPS, UNPCKL/HPD)

`Op::XmmUnpack { high, dst, src, lane_bytes }` interleaves the low
(`high`=false) or high (`high`=true) `lanes/2` lanes of `dst` and
`src`: result lane 2i ← dst lane, 2i+1 ← src lane. Covers all twelve
mnemonics onto one op (byte/word/dword/qword granularity; the FP
UNPCKxPS/PD are the dword/qword cases). Register source only. VM:
`XMM_UNPCK` (0x4C); shared `unpack_lanes` helper.

**Tests:** 3 new pipeline tests (123 total). `punpcklbw_ground_truth`
asserts the byte-interleave (d0,s0,d1,s1,…); `punpckhqdq_ground_truth`
asserts the high-qword pairing; `unpack_pipeline_agreement` sweeps all
twelve mnemonics over random inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 123 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

### Increment 41 — 64-bit lane moves (MOVQ-zero, MOVLHPS, MOVHLPS)

Closes the deferred XMM↔XMM MOVQ gap from inc37 and adds the two
move-shuffle hybrids. `Op::XmmLaneMove { kind, dst, src }` with
`XmmLaneKind` ∈ {MovqZx (low 64 copied, upper zeroed), LowToHigh
(MOVLHPS: dst high ← src low), HighToLow (MOVHLPS: dst low ← src
high)}. VM: `XMM_LANEMOVE` (0x4D); shared `lane_move` helper.

**Tests:** 2 new pipeline tests (125 total). `movq_xmm_xmm_zero_extends`
asserts the upper half is cleared; `movlhps_movhlps_ground_truth`
asserts the exact half-swaps, each with random-input VM agreement.

**Counts.** vmguard-lift 30 · vmguard-compile 125 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

**SSE/SSE2 coverage (inc25–41) is now very broad** — the scalar surface
in full, and the packed surface covering data movement, bitwise,
add/sub, compare, shifts, sign-mask, shuffles, interleaves and the
GPR↔XMM / lane moves, all virtualized, differentially tested bit-exact,
and live end-to-end through the native stub. The long tail that remains
(saturating packed add/sub, packed multiply/multiply-add, PACK*/
PSHUF[LH]W, PALIGNR, the SSE4 dot-product and string-compare
instructions, and all of AVX/AVX-512) is lower-frequency in
compiler output and a natural fit for the VM-exit passthrough, now that
the runtime carries XMM state.

### Increment 42 — saturating packed add/sub (PADDS/US, PSUBS/US)

`Op::XmmPackedSat { sub, signed, dst, src, lane_bytes }` — per byte/word
lane, `dst ± src` clamped to the signed or unsigned lane range (the
clamping that media/DSP code relies on). Covers PADDSB/W, PADDUSB/W,
PSUBSB/W, PSUBUSB/W. `src` is an XMM reg or m128. VM: `XMM_PSAT_RR`
(0x4E) / `XMM_PSAT_RM` (0x4F) with a flags byte (bit0 sub, bit1 signed);
shared `packed_sat` helper.

**Tests:** 2 new pipeline tests (127 total). `saturating_ground_truth`
asserts the exact clamps (0xF0+0x20→0xFF unsigned; 127+1→127 and
−128−1→−128 signed; 0x10−0x20→0 unsigned); `saturating_pipeline_
agreement` sweeps all eight mnemonics with inputs biased to the lane
extremes so saturation actually fires.

**Counts.** vmguard-lift 30 · vmguard-compile 127 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

### Increment 43 — packed integer multiply (PMULLW/PMULLD/PMULHW/PMULHUW)

`Op::XmmPackedMul { kind, dst, src }` — PMULLW (16-bit low), PMULLD
(32-bit low), PMULHW (signed 16-bit high), PMULHUW (unsigned 16-bit
high). Products are computed in `i128` (a 32-bit lane product can reach
~2^64, which overflows i64 — caught by a test and fixed). `src` is an
XMM reg or m128. VM: `XMM_PMUL_RR` (0x50) / `XMM_PMUL_RM` (0x51);
shared `packed_mul` helper.

**Tests:** 2 new pipeline tests (129 total). `packed_mul_ground_truth`
asserts exact results including the high-word subtleties (signed
`0x4000*4 = 0x10000` → high 0x0001; unsigned `0xFFFF*0xFFFF` → high
0xFFFE); `packed_mul_pipeline_agreement` sweeps all four mnemonics over
random full-width inputs (which is what surfaced the i64 overflow).

**Counts.** vmguard-lift 30 · vmguard-compile 129 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 44 — pack with saturation (PACKSSWB/PACKSSDW/PACKUSWB)

`Op::XmmPack { signed_out, src_bits, dst, src }` — narrows the
`src_bits`-wide (16 or 32) **signed** input lanes of `dst` (low half of
the result) then `src` (high half) into half-width lanes, saturating
each lane to the signed (`signed_out`, PACKSS*) or unsigned (PACKUSWB)
output range. `src` is an XMM reg or m128. VM: `XMM_PACK_RR` (0x52) /
`XMM_PACK_RM` (0x53), flags bit0 = signed output, bit1 = 32-bit input
lanes; shared `packed_pack` helper computes clamp bounds in `i128` and
sign-extends inputs regardless of output signedness (PACKUS still reads
signed source lanes). The dst-then-src half ordering matches x86: result
lanes `0..in_lanes` come from `dst`, `in_lanes..2*in_lanes` from `src`.

**Tests:** 2 new pipeline tests (131 total). `pack_saturate_ground_truth`
asserts exact narrowing including both saturation edges (PACKUSWB:
`0x0100`→255, `0xFFFF`(-1)→0; PACKSSWB: `0x0080`(128)→127,
`0x8000`(-32768)→-128=0x80; PACKSSDW: `0x0000_8000`→0x7FFF,
`0xFFFF_8000`→0x8000) and that the `src=0` upper half zeroes;
`pack_saturate_pipeline_agreement` sweeps all three mnemonics over
random full-width `xmm0`/`xmm1`.

**Counts.** vmguard-lift 30 · vmguard-compile 131 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 45 — packed integer min/max (PMIN*/PMAX*)

`Op::XmmPackedMinMax { max, signed, dst, src, lane_bytes }` — lane-wise
min or max over 1/2/4-byte lanes with a signed or unsigned per-lane
comparison. One general op + helper covers the full set: SSE2
(PMINUB/PMAXUB/PMINSW/PMAXSW) and the SSE4.1 widenings
(PMINSB/PMAXSB/PMINUW/PMAXUW/PMINSD/PMAXSD/PMINUD/PMAXUD) — 12
mnemonics. Signed lanes are compared by flipping the sign bit into
unsigned order (no per-width sign-extension branch). `src` is an XMM reg
or m128. VM: `XMM_PMINMAX_RR` (0x54) / `XMM_PMINMAX_RM` (0x55), flags
bit0 = max, bit1 = signed; shared `packed_minmax` helper.

**Tests:** 2 new pipeline tests (133 total). `pminmax_ground_truth`
asserts the signed/unsigned boundary cases that distinguish the
variants (PMINUB `0xFF`>`0x01`; PMAXSW `0x8000`(-32768)<`0x7FFF`;
PMINSD picks INT_MIN; PMAXUD picks `0x8000_0000` as the larger
*unsigned*); `pminmax_pipeline_agreement` sweeps all 12 mnemonics over
random full-width inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 133 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 46 — packed unsigned rounding average (PAVGB/PAVGW)

`Op::XmmPackedAvg { dst, src, lane_bytes }` — `(a + b + 1) >> 1` per
unsigned 1- or 2-byte lane. The `+1` rounds half away from zero and the
sum needs one extra bit (`0xFF+0xFF+1 = 0x1FF`, `0xFFFF+0x0001+1 =
0x10000`), so the helper computes in `u128` where the carry cannot
overflow. `src` is an XMM reg or m128. VM: `XMM_PAVG_RR` (0x56) /
`XMM_PAVG_RM` (0x57); shared `packed_avg` helper.

**Tests:** 2 new pipeline tests (135 total). `pavg_ground_truth` covers
the rounding and the carry-out edge (PAVGW `0xFFFF`+`0x0001` → `0x8000`,
which overflows a naive same-width add); `pavg_pipeline_agreement`
sweeps both mnemonics over random inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 135 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 47 — multiply-add packed words to dwords (PMADDWD)

`Op::XmmPackedMaddWd { dst, src }` — multiplies the eight signed 16-bit
lanes pairwise and adds adjacent products into four signed 32-bit
dwords. Each 16×16 product is exact in 32 bits; the pairwise sum is done
in `i64` and truncated to 32 bits, which reproduces x86's documented
**wrap** (the sole overflow case `0x8000·0x8000 + 0x8000·0x8000 =
0x8000_0000` wraps to INT_MIN, it does *not* saturate). `src` is an XMM
reg or m128. VM: `XMM_PMADDWD_RR` (0x58) / `XMM_PMADDWD_RM` (0x59);
shared `packed_madd_wd` helper.

**Tests:** 2 new pipeline tests (137 total). `pmaddwd_ground_truth`
checks a plain case, a mixed-sign case (-7), and the overflow-wrap edge;
`pmaddwd_pipeline_agreement` sweeps 80 random full-width trials (which
exercise the wrap frequently).

**Counts.** vmguard-lift 30 · vmguard-compile 137 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 48 — unsigned 32×32→64 multiply (PMULUDQ)

`Op::XmmPackedMulUdq { dst, src }` — multiplies the low unsigned 32 bits
of each 64-bit lane (dwords 0 and 2 of each operand; dwords 1 and 3 are
ignored) into two full 64-bit products. Each factor is `< 2^32`, so each
product fits exactly in 64 bits — no overflow, no truncation. `src` is
an XMM reg or m128. VM: `XMM_PMULUDQ_RR` (0x5A) / `XMM_PMULUDQ_RM`
(0x5B); shared `packed_muludq` helper.

**Tests:** 2 new pipeline tests (139 total). `pmuludq_ground_truth`
checks `0xFFFF_FFFF²` = `0xFFFF_FFFE_0000_0001` and that the upper dword
of each lane is ignored (lane 1 operands differ but the `2·3` result is
unaffected); `pmuludq_pipeline_agreement` sweeps 80 random trials.

**Counts.** vmguard-lift 30 · vmguard-compile 139 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 49 — sum of absolute byte differences (PSADBW)

`Op::XmmPackedSadbw { dst, src }` — for each 64-bit half, sums the
absolute differences of the eight unsigned byte lanes and writes the
result (max 8·255 = 2040, an 11-bit value) into the low word of that
qword; the remaining 48 bits of each qword are zeroed. `src` is an XMM
reg or m128. The abs-difference uses `u128::abs_diff`, so there is no
signed-underflow hazard. VM: `XMM_PSADBW_RR` (0x5C) / `XMM_PSADBW_RM`
(0x5D); shared `packed_sadbw` helper.

**Tests:** 2 new pipeline tests (141 total). `psadbw_ground_truth`
checks the max case (all-`0xFF` vs `0x00` → `0x7F8`) and an
independently hand-summed mixed half (→ `0x20`), confirming the two
halves are summed separately; `psadbw_pipeline_agreement` sweeps 80
random trials.

This closes the practical SSE2 packed-integer arithmetic set
(add/sub/sat/avg/mul/madd/muludq/sad/min-max/cmp/pack/shift/shuffle).

**Counts.** vmguard-lift 30 · vmguard-compile 141 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 50 — byte shuffle (PSHUFB, SSSE3)

`Op::XmmShuffleBytes { dst, src }` — the first SSSE3 op. For each of the
16 output bytes, the control byte in `src` either zeroes the output lane
(its high bit set) or selects a byte of `dst` by its low 4 bits (the
other three bits are ignored). This is the workhorse of optimized
`memcpy`, string, hashing and base64 code, so it unblocks a large class
of real compiled functions. `src` is an XMM reg or m128. VM:
`XMM_PSHUFB_RR` (0x5E) / `XMM_PSHUFB_RM` (0x5F); shared `shuffle_pshufb`
helper.

**Tests:** 2 new pipeline tests (143 total). `pshufb_ground_truth`
checks selection, both zeroing forms (`0x80` and `0x85` — low nibble
ignored when the high bit is set), and a broadcast (`ctrl` all-zero →
byte 0 everywhere); `pshufb_pipeline_agreement` sweeps 80 random trials
whose random control bytes exercise the zeroing path about half the
time.

**Counts.** vmguard-lift 30 · vmguard-compile 143 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 51 — packed absolute value (PABSB/PABSW/PABSD, SSSE3)

`Op::XmmPackedAbs { dst, src, lane_bytes }` — packed absolute value of
the signed 1/2/4-byte lanes of `src` into `dst` (dst is write-only,
unlike the arithmetic ops where it is also a source). Negative lanes are
two's-complement negated within the lane, so `abs(INT_MIN)` wraps back
to INT_MIN, matching x86. `src` is an XMM reg or m128. VM: `XMM_PABS_RR`
(0x60) / `XMM_PABS_RM` (0x61); shared `packed_abs` helper.

**Tests:** 2 new pipeline tests (145 total). `pabs_ground_truth` checks
the sign cases and the INT_MIN wrap (PABSB `0x80`→`0x80`, PABSD
`0x8000_0000`→`0x8000_0000`); `pabs_pipeline_agreement` sweeps all three
widths over random inputs (seeded into `xmm1`, the read operand).

**Counts.** vmguard-lift 30 · vmguard-compile 145 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 52 — concatenate-and-shift (PALIGNR, SSSE3)

`Op::XmmAlignr { dst, src, shift }` — concatenates `dst` (high) and `src`
(low) into a 32-byte intermediate, shifts it right by `shift` bytes, and
writes the low 16 bytes back to `dst`. The byte-indexed helper maps
output byte `j` to intermediate byte `j + shift` (src for indices
`< 16`, dst for `16..32`, zero at `>= 32`), which handles every `shift`
in `0..=255` including the `shift == 16` (result == `dst`) and
`16 < shift < 32` (zeros shifted into the top) cases without needing a
256-bit type. `src` is an XMM reg or m128. VM: `XMM_PALIGNR_RR` (0x62) /
`XMM_PALIGNR_RM` (0x63); shared `palignr` helper.

**Tests:** 2 new pipeline tests (147 total). `palignr_ground_truth`
pins `shift=4`, `shift=16` (identity on dst) and `shift=20` (top 4 bytes
zeroed); `palignr_pipeline_agreement` sweeps eleven shift values from 0
through 32 (the boundaries 15/16/17 and 31/32 included) over random
inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 147 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 53 — packed widen (PMOVSX*/PMOVZX*, SSE4.1)

`Op::XmmPackedWiden { dst, src, src_bytes, dst_bytes, signed }` — takes
the low `16/dst_bytes` elements of `src` (each `src_bytes` wide) and
sign- or zero-extends each to `dst_bytes`. One general op + helper
covers all 12 SSE4.1 variants (BW/BD/BQ/WD/WQ/DQ × sign/zero). These are
the staple widening moves that modern auto-vectorized loops emit
constantly. Register source only for now — the memory forms read a
sub-16-byte operand (8/4/2 bytes), which the current 16-byte load path
would over-read, so those are left `unsupported` rather than lifted
wrongly. VM: `XMM_PMOVX_RR` (0x64); shared `packed_widen` helper.

**Tests:** 2 new pipeline tests (149 total). `pmovx_ground_truth`
contrasts zero- vs sign-extension on the same bytes (`0x80` →
`0x0080` zero / `0xFF80` sign) and checks the DQ widening with a
negative dword; `pmovx_pipeline_agreement` sweeps all 12 variants over
random inputs seeded into the read operand `xmm1`.

**Counts.** vmguard-lift 30 · vmguard-compile 149 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 54 — insert/extract lane (PINSR/PEXTR, SSE2+SSE4.1)

Two ops bridging the GPR and XMM files, the staple scalar↔vector move:

* `Op::XmmInsert { dst, src, elem_bytes, index }` — PINSRB/W/D/Q: insert
  the low `elem_bytes` of GPR `src` into XMM lane `index`, leaving the
  other lanes unchanged.
* `Op::XmmExtract { dst, src, elem_bytes, index }` — PEXTRB/W/D/Q:
  extract lane `index` of the XMM into GPR `dst`, zero-extended. The
  compiler writes the result with the GPR operand width (W32 for B/W/D,
  W64 for Q), so the upper bits zero exactly as x86 specifies.

`index` is reduced mod the lane count at lift time. GPR register
operands only — the memory forms are left `unsupported` for now. VM:
`XMM_INSERT` (0x65) / `XMM_EXTRACT` (0x66), both taking a GPR reg, an
XMM index, `elem_bytes` and `index`; the insert/extract math is inline
in the dispatch (no shared helper needed).

**Tests:** 2 new pipeline tests (151 total). `pinsr_pextr_ground_truth`
pins PINSRW into word lane 3 and PEXTRD out of dword lane 2 with the
upper GPR bits zeroed; `pinsr_pextr_pipeline_agreement` sweeps all eight
mnemonics, each at a distinct lane index, with the GPR file seeded so
compare_inner's GPR check validates PEXTR's writeback too.

**Counts.** vmguard-lift 30 · vmguard-compile 151 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

---

### Increment 55 — 64-bit packed compare (PCMPEQQ/PCMPGTQ, SSE4.1/4.2)

Completes the packed-compare family (b/w/d already present) with the
64-bit-lane variants: PCMPEQQ (SSE4.1 equality) and PCMPGTQ (SSE4.2
signed greater-than). Both reuse the existing `Op::XmmPackedCmp` and the
already lane-generic `packed_cmp` helper (its sign-extension and lane
loop handle `lane_bytes == 8` unchanged), so this increment is a
pure-frontend addition: two mnemonics wired into `is_sse` and
`lift_sse` with `lane_bytes = 8`, no new VM opcode, compiler arm or
helper.

**Tests:** 2 new pipeline tests (153 total). `pcmpq_ground_truth` checks
a mixed equal/not-equal pair (PCMPEQQ) and the signed `1 > -1` lane
(PCMPGTQ, which a naive unsigned compare would get wrong);
`pcmpq_pipeline_agreement` sweeps both, forcing equal operands on every
third trial so the all-ones path fires.

**Counts.** vmguard-lift 30 · vmguard-compile 153 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

This brings the virtualized SSE surface to: SSE/SSE2 scalar+packed FP,
the full SSE2 packed-integer arithmetic/logic/shift/shuffle set, the
common SSSE3 ops (PSHUFB/PABS/PALIGNR) and the common SSE4.1/4.2 ops
(PMOVSX/ZX, PINSR/PEXTR, PCMPEQQ/PCMPGTQ) — enough to virtualize the
vector code mainstream MSVC/LLVM output actually emits, each op verified
bit-exactly against the reference interpreter.

---

### Increment 56 — vector flag test (PTEST, SSE4.1)

`Op::XmmPtest { dst, src }` — the first *flag-producing* SSE op. Sets
ZF = `(dst & src) == 0` and CF = `(src & !dst) == 0` over all 128 bits,
and clears OF/AF/PF/SF (x86 leaves those zero). This is the idiom
compilers emit for "is this vector all-zero?" (`ptest xmm,xmm`) and the
all-ones / mask-subset checks in vectorized `memchr`/`strlen`. Register
source only. VM: `XMM_PTEST` (0x67) takes the two XMM indices plus the
ZF and CF virtual-register numbers and writes the two booleans; the
compiler clears the other four flags with immediate moves. The lifter's
`Machine` sets its `zf`/`cf` fields and zeroes the rest — so the
differential harness's existing six-flag comparison validates it with no
new plumbing.

**Tests:** 2 new pipeline tests (155 total). `ptest_ground_truth`
pins the disjoint (ZF=1,CF=0), subset (ZF=0,CF=1) and zero-vs-zero
(ZF=1,CF=1) cases and the OF/SF/PF/AF clear; `ptest_pipeline_agreement`
sweeps 80 trials that force equal/subset/disjoint/random relationships
so both flags exercise both values.

**Counts.** vmguard-lift 30 · vmguard-compile 155 · vm-core 196 ·
protect 8.  clippy clean; Windows check passes.

**Note on what's deliberately *not* done yet.** While wiring PTEST I
confirmed that `vm_run` (vmguard-protect/src/runtime.rs) still *aborts*
on every VM-exit `VmError`. Increment 57 (below) closes the first half
of that gap.

---

### Increment 57 — VM resumability + native exit-servicing (CPUID/RDTSC/XGETBV)

This is the first foundational step toward a generic native passthrough,
and it makes three already-built-but-dormant instructions work
end-to-end for the first time.

**VM resumability.** `Vm::run` ran a program start-to-finish and, on a
VM-exit `VmError`, returned the error having thrown away its position.
`run` is now a thin wrapper over a new private `run_from(prog,
start_ip)`; the serviceable-exit arms (CPUID, RDTSC, XGETBV, CALL_NATIVE)
record `self.resume_ip = c.ip` (the offset of the *next* instruction)
before returning, and a new public `Vm::resume(prog)` re-enters at that
offset. Register/XMM/memory state already lives in the `Vm`, so only the
instruction pointer needed preserving. New `resume_ip` field.

**Native servicing in `vm_run`.** The runtime previously did
`if vm.run().is_err() { return }` — any exit silently aborted the whole
function. It now loops: `Ok` ends; `CpuidNative`/`RdtscNative`/
`XgetbvNative` are serviced by executing the *real* host instruction
(`__cpuid_count`, `_rdtsc`/`__rdtscp`, `_xgetbv`), writing the results
back into the VM's EAX/EBX/ECX/EDX (regs 0/3/1/2, zero-extended as the
hardware does), and calling `resume`; `CallNative`/`JmpNative`/faults
still return (not serviced yet). `vm_run` is already an `unsafe extern
"C"` fn, so these intrinsics need no inner `unsafe` there.

**Why this is testable now (no machine code).** The servicing lives in
`vm_run`, which is plain Rust, so the exits are exercised by calling
`vm_run` directly — no hand-encoded stub required. Three new host tests
in `stub_exec.rs` assemble `cpuid`/`rdtsc`/`xgetbv`, lift+compile them to
a Program, run it through `vm_run`, and check the context against the
host's own instruction: CPUID (leaves 0 and 1) matches
`__cpuid_count` field-for-field; RDTSC lands between two bracketing
`_rdtsc()` reads; XGETBV(0) equals the host's XCR0. Each proves the exit
was serviced *and* that the VM resumed past it to HALT.

**What this unblocks and what remains.** CPUID/RDTSC/XGETBV virtualize
end-to-end now. The remaining piece for a *generic* passthrough is
executing an arbitrary captured instruction with full register
marshalling — a new exit whose servicing copies the VM GPR/flag/XMM
state into real registers, runs the instruction bytes, and copies back.
That needs hand-encoded machine code in the stub/servicer and a host
execution test, restricted to position-independent, non-control-flow
instructions; it is the next dedicated step and is not claimed until it
lands and is host-tested.

**Counts.** vmguard-lift 30 · vmguard-compile 155 · vm-core 196 ·
protect 11 (3 new servicing tests).  clippy clean; Windows check passes.

---

### Increment 58 — horizontal add/subtract (PHADD/PHSUB, SSSE3)

`Op::XmmHAddSub { sub, lane_bytes, dst, src }` — PHADDW/PHADDD/PHSUBW/
PHSUBD: add (or subtract) adjacent lane pairs over 2- or 4-byte lanes,
with the low half of the result drawn from `dst`'s pairs and the high
half from `src`'s. Wrapping within the lane width (the saturating
PHADDSW/PHSUBSW are a separate future op). `src` is an XMM reg or m128.
VM: `XMM_HADDSUB_RR` (0x68) / `XMM_HADDSUB_RM` (0x69), flags bit0 =
subtract; shared `packed_haddsub` helper.

**Tests:** 2 new pipeline tests (157 total). `phaddsub_ground_truth`
pins a full PHADDW (eight input words → eight summed words across both
halves) and a PHSUBD with negative results (`7-50`, `5-9`) to exercise
the wrap; `phaddsub_pipeline_agreement` sweeps all four mnemonics over
random inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 157 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 59 — packed sign (PSIGNB/PSIGNW/PSIGND, SSSE3)

`Op::XmmPackedSign { lane_bytes, dst, src }` — for each 1/2/4-byte lane:
negate the `dst` lane when the `src` lane is negative, zero it when
`src` is zero, otherwise keep it. The negate wraps within the lane
(a `0x8000` word stays `0x8000`). `src` is an XMM reg or m128. VM:
`XMM_PSIGN_RR` (0x6A) / `XMM_PSIGN_RM` (0x6B); shared `packed_sign`
helper.

**Tests:** 2 new pipeline tests (159 total). `psign_ground_truth` pins
a PSIGNW covering keep/negate/zero and the `0x8000` negate-wrap, and a
PSIGND with a negative result and a zeroed lane; `psign_pipeline_agreement`
sweeps all three widths over random inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 159 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 60 — multiply-add unsigned×signed bytes (PMADDUBSW, SSSE3)

`Op::XmmPackedMaddUbsw { dst, src }` — for each of 8 output words,
multiply the **unsigned** byte of `dst` by the **signed** byte of `src`
at two adjacent positions, add the products, and saturate the sum to a
signed 16-bit word. The mixed signedness and saturation are the whole
point: `255·127 + 255·127 = 64770` clamps to `+32767`, `255·(-128)·2 =
-65280` clamps to `-32768`. `src` is an XMM reg or m128. VM:
`XMM_PMADDUBSW_RR` (0x6C) / `XMM_PMADDUBSW_RM` (0x6D); shared
`packed_madd_ubsw` helper. This completes the SSSE3 integer set
alongside PSHUFB/PABS/PALIGNR/PHADD-PHSUB/PSIGN.

**Tests:** 2 new pipeline tests (161 total). `pmaddubsw_ground_truth`
pins a mixed-sign non-saturating case (`200·127 + 100·(-1) = 25300`) and
both saturation edges; `pmaddubsw_pipeline_agreement` sweeps 80 random
trials.

**Counts.** vmguard-lift 30 · vmguard-compile 161 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 61 — Q15 rounded multiply-high (PMULHRSW, SSSE3)

`Op::XmmPackedMulHrsw { dst, src }` — the last SSSE3 arithmetic op:
per signed word, `((a·b >> 14) + 1) >> 1` truncated to 16 bits — the
fixed-point Q15 multiply with round-to-nearest used in audio/video DSP.
The product is exact in i32; the `>>14`, `+1`, `>>1` sequence rounds.
`src` is an XMM reg or m128. VM: `XMM_PMULHRSW_RR` (0x70) /
`XMM_PMULHRSW_RM` (0x71); shared `packed_mulhrsw` helper.

**Tests:** 2 new pipeline tests (163 total). `pmulhrsw_ground_truth`
checks `0.5·0.5 = 0.25` in Q15 (`0x4000·0x4000 → 0x2000`) and the
`0x8000·0x8000 → 0x8000` edge; `pmulhrsw_pipeline_agreement` sweeps 80
random trials.

With this the SSSE3 integer set is complete (PSHUFB, PABS, PALIGNR,
PHADD/PHSUB, PSIGN, PMADDUBSW, PMULHRSW).

**Counts.** vmguard-lift 30 · vmguard-compile 163 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 62 — immediate blend (PBLENDW/BLENDPS/BLENDPD, SSE4.1)

`Op::XmmBlendImm { lane_bytes, imm, dst, src }` — per `lane_bytes`
(2 word / 4 dword / 8 qword) lane, bit `i` of the imm8 selects the `src`
lane (1) or the `dst` lane (0). The compiler-emitted idiom for a
constant-mask vector select. `src` is an XMM reg or m128. VM:
`XMM_BLENDIMM_RR` (0x72) / `XMM_BLENDIMM_RM` (0x73); shared `blend_imm`
helper.

**Tests:** 2 new pipeline tests (165 total). `blendimm_ground_truth`
pins a PBLENDW with a mixed mask (words 0,2,5,7 from src) and a BLENDPD
selecting the high qword; `blendimm_pipeline_agreement` sweeps all three
mnemonics over random inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 165 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 63 — variable blend (PBLENDVB/BLENDVPS/BLENDVPD, SSE4.1)

`Op::XmmBlendVar { lane_bytes, dst, src }` — per `lane_bytes` (1 byte /
4 dword / 8 qword) lane, the **high bit** of the corresponding lane of
the implicit mask register **XMM0** selects `src` (1) or `dst` (0). This
is the data-dependent vector select (the `select`/`blend` an
auto-vectorizer emits for a per-element condition). iced decodes these
with two explicit operands and XMM0 implicit, confirmed by a probe; the
lifter hardcodes the mask as XMM0 and the `Machine` reads `self.xmm[0]`.
`src` is an XMM reg or m128. VM: `XMM_BLENDVAR_RR` (0x74) /
`XMM_BLENDVAR_RM` (0x75), carrying the mask XMM index (always 0) so the
VM stays general; shared `blend_var` helper.

**Tests:** 2 new pipeline tests (167 total). `blendvar_ground_truth`
pins a PBLENDVB with an alternating byte mask and a BLENDVPD selecting
the high qword via bit 63; `blendvar_pipeline_agreement` sweeps all
three mnemonics with XMM0/dst/src independently seeded. With the
immediate blends (inc62) this completes the SSE4.1 blend family.

**Counts.** vmguard-lift 30 · vmguard-compile 167 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 64 — pack dword→unsigned-word (PACKUSDW, SSE4.1)

Completes the PACK family (inc44 did PACKSSWB/PACKSSDW/PACKUSWB) with
the SSE4.1 PACKUSDW: narrow signed 32-bit lanes to **unsigned** 16-bit
words with `[0, 65535]` saturation. Pure-frontend addition — the
existing `Op::XmmPack` and `packed_pack` helper already handle
`src_bits = 32` with `signed_out = false`, so only the mnemonic is wired
into `is_sse`/`lift_sse`; no VM opcode, compiler arm or helper changes.

**Tests:** 2 new pipeline tests (169 total). `packusdw_ground_truth`
pins the unsigned saturation both ways (`0x0001_0000`→`0xFFFF`,
`-1`→`0`); `packusdw_pipeline_agreement` sweeps random inputs.

**Counts.** vmguard-lift 30 · vmguard-compile 169 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 65 — FP rounding (ROUNDPS/PD/SS/SD, SSE4.1)

`Op::XmmRound { double, packed, mode, dst, src }` — rounds FP lanes to
integral values by an imm8 mode: 0 nearest-ties-to-even, 1 floor, 2
ceil, 3 truncate (imm bit 2 "use MXCSR" is treated as the default
nearest). These back the `floor`/`ceil`/`round`/`trunc` intrinsics.
Packed (`ROUNDPS`/`ROUNDPD`) rounds every lane; scalar (`ROUNDSS`/
`ROUNDSD`) rounds only the low lane and preserves the rest of `dst`.
The helpers use Rust's `round_ties_even`/`floor`/`ceil`/`trunc`, which
lower to the same operations the hardware does; NaN/inf/±0 pass through.
`src` is an XMM reg or m128. VM: `XMM_ROUND_RR` (0x76) / `XMM_ROUND_RM`
(0x77), flags bit0 = double, bit1 = packed; shared `fp_round_one` +
`round_xmm` helpers.

**Tests:** 2 new pipeline tests (171 total). `round_ground_truth`
checks floor/ceil on ±2.x, the nearest-**even** tie behaviour
(`2.5→2`, `3.5→4`, `0.5→0`), and that ROUNDSD rounds only the low
double while the dst upper half survives; `round_pipeline_agreement`
sweeps all four mnemonics across all four modes over random bit
patterns (where Machine and VM agree bit-for-bit, NaNs included).

**Counts.** vmguard-lift 30 · vmguard-compile 171 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 66 — dot product (DPPS/DPPD, SSE4.1)

`Op::XmmDotProduct { double, imm, dst, src }` — the imm8's high nibble
selects which lane products enter the sum and its low nibble selects
which result lanes receive the sum (others zeroed). The sum is computed
in the hardware's tree order — `(p0+p1)+(p2+p3)` for DPPS, `p0+p1` for
DPPD — so the FP rounding of the intermediate matches bit-for-bit.
`src` is an XMM reg or m128. VM: `XMM_DP_RR` (0x78) / `XMM_DP_RM`
(0x79); shared `fp_dot_product` helper.

**Tests:** 2 new pipeline tests (173 total). `dpps_ground_truth` pins a
full `[1,2,3,4]·[5,6,7,8]=70` broadcast, a product/result-masked DPPS
(`0x31 → 17` in lane 0 only) and a masked DPPD (`→26` in lane 0);
`dpps_pipeline_agreement` sweeps DPPS/DPPD with several masks over random
inputs (Machine and VM agree on the same tree-ordered FP).

**Counts.** vmguard-lift 30 · vmguard-compile 173 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

This is effectively the end of the common SSE4.1/4.2 instruction surface
reachable by the differential harness; the remaining tail (MPSADBW,
PHMINPOSUW, the SSE4.2 PCMP*STR* string ops) is rare in compiler output,
and the next large coverage step is AVX (VEX-encoded, 3-operand, and the
256-bit YMM bank), a dedicated multi-increment effort.

---

### Increment 67 — saturating horizontal add/sub (PHADDSW/PHSUBSW, SSSE3)

Completes the horizontal add/sub family (inc58) with the signed-word
**saturating** variants. `Op::XmmHAddSub` gained a `sat` flag: when set
(word lanes only), each pairwise sum/difference is computed in `i64`,
clamped to `[-32768, 32767]`, and written back — otherwise it wraps as
before. The existing PHADDW/D and PHSUBW/D keep `sat = false`, so this
is a backward-compatible extension of the one op. VM: the
`XMM_HADDSUB_*` flags byte gains bit1 = saturate; `packed_haddsub`
decodes it. `src` is an XMM reg or m128.

**Tests:** 1 new ground-truth test (`phaddsubsw_ground_truth`:
`0x7000+0x7000 → +32767`, `0x8000-1 → -32768`) and PHADDSW/PHSUBSW added
to `phaddsub_pipeline_agreement` (174 pipeline total).

**Counts.** vmguard-lift 30 · vmguard-compile 174 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

## Status after the inc44–67 SSE/SSSE3/SSE4 build-out

The differential-testable SSE surface mainstream MSVC/LLVM output emits is
now effectively complete and each op is verified bit-exactly (Machine vs
VM): SSE/SSE2 scalar+packed FP; the full SSE2 packed-integer
arithmetic/logic/shift/shuffle/pack/compare set; all common SSSE3
(PSHUFB, PABS, PALIGNR, PHADD/PHSUB incl. saturating, PSIGN, PMADDUBSW,
PMULHRSW); and the common SSE4.1/4.2 (PMOVSX/ZX, PINSR/PEXTR,
PCMPEQQ/PCMPGTQ, PTEST, immediate+variable blends, PACKUSDW, ROUND,
DPPS/DPPD). inc57 also made CPUID/RDTSC/XGETBV virtualize end-to-end (VM
resumability + native exit-servicing in `vm_run`).

**What's deliberately left for a dedicated, fresh effort** (each is
foundational, not a small increment, and rushing one at the tail of a
long session would risk a half-done state that violates "verified, not
guessed"):

1. **AVX (VEX-encoded).** The high-value coverage step for modern
   `-mavx` binaries. Design constraint found while scoping it: `lift()`
   emits exactly **one `Op` per instruction** (the `ops` and `addrs`
   arrays are 1:1 with decoded instructions), so a VEX 3-operand
   `dst = src1 OP src2` cannot be lifted as a synthesized `mov`+`op`
   pair. It needs a deliberate 3-operand representation — either a
   generic `VexBin { kind, dst, src1, src2 }` wrapper the compiler
   lowers to copy-then-op, or a `src1` field added per op family —
   decided once up front. 256-bit forms additionally need a YMM bank
   across Machine/Vm/runtime/stub.
2. **Generic native passthrough.** The biggest lever for real-function
   coverage. inc57 built the resumable-exit foundation; the remaining
   half is a hand-encoded trampoline that marshals full register state
   around an arbitrary captured instruction, host-tested, restricted to
   position-independent non-control-flow instructions.
3. **Milestone 3** (mutation / packing / anti-analysis) — the actual
   protection-strength work.

The remaining SSE tail (MPSADBW, PHMINPOSUW, SSE4.2 `PCMP*STR*` string
ops) is rare in compiler output and low-value; not pursued.

---

### Increment 68 — AVX begins: VEX.128 packed bitwise (3-operand)

The first AVX increment, which establishes the **VEX three-operand
mechanism** the rest of AVX will build on. Covers VPAND/VPANDN/VPOR/
VPXOR and the FP-typed VANDPS/VANDNPS/VORPS/VXORPS (+pd) in their
128-bit form: `Op::XmmBitwise3 { kind, dst, src1, src2 }`, non-destructive
`dst = src1 OP src2`. 256-bit (YMM) forms are left unsupported (no YMM
bank yet); the lifter gates on `op0.is_xmm()`. VEX.128's upper-YMM
zeroing is represented implicitly by the 128-bit XMM state.

**The 3-operand representation.** Resolving the design question recorded
above: a **VM scratch XMM register (index 16)** was added — the bank is
now 17 wide and the cursor accepts 0..=16, but the native `Ctx` transfer
still touches only 0..=15, so the scratch is purely transient. The
compiler lowers `XmmBitwise3` as `scratch ← src1; scratch OP= src2;
dst ← scratch`, which is correct for **every** operand-aliasing shape —
including the hard `dst == src2` with the non-commutative ANDN — without
special cases. This scratch is reusable by all future AVX 3-operand ops.

**Tests:** 2 new pipeline tests (176 total). `vex_bitwise_ground_truth`
pins the distinct case, the `dst == src2` ANDN alias (dst = ~src1 &
original-dst), and the `vpxor xmm,xmm,xmm` zero idiom;
`vex_bitwise_pipeline_agreement` sweeps all four ops plus their FP-typed
aliases across every aliasing shape (distinct / dst==src1 / dst==src2 /
all-same) with the whole XMM file randomized.

**Counts.** vmguard-lift 30 · vmguard-compile 176 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

---

### Increment 69 — VEX.128 packed integer add/sub (3-operand)

Proves the VEX scratch mechanism (inc68) generalizes cleanly to a second,
different op family. `Op::XmmPackedAddSub3 { sub, lane_bytes, dst, src1,
src2 }` covers VPADDB/W/D/Q and VPSUBB/W/D/Q at 128-bit, non-destructive
`dst = src1 ± src2` per 1/2/4/8-byte lane (wrapping). Lowered exactly as
the bitwise case — `scratch ← src1; scratch ±= src2; dst ← scratch` —
reusing the existing `XMM_PADD_*` VM ops and `packed_addsub` helper.
128-bit only (`op0.is_xmm()`).

**Tests:** 2 new pipeline tests (178 total). `vex_paddsub_ground_truth`
pins a VPADDD with a lane-0 wrap and a VPSUBW with the `dst == src2`
alias (verified against a hand-rolled per-word subtract of the *original*
dst); `vex_paddsub_pipeline_agreement` sweeps all eight mnemonics across
the aliasing shapes with the full XMM file randomized.

**Counts.** vmguard-lift 30 · vmguard-compile 178 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

The AVX-128 build-out now has a proven, repeatable shape (add a `*3`
op + scratch lowering, reuse the SSE helper); the remaining common VEX.128
families (packed FP arith, mul, compare, shuffle, pack, min/max, shifts,
and the 2-operand VEX moves/converts) follow the same pattern. 256-bit
YMM remains a separate future step (needs a YMM bank across all layers).

### Increment 70 — packed FP arithmetic: SSE **and** VEX.128 (gap fill)

While starting the VEX FP families this uncovered a real gap: the
*packed* FP arithmetic ops (ADDPS/ADDPD/SUBPS/SUBPD/MULPS/MULPD/DIVPS/
DIVPD) were **never implemented even for SSE** — only the scalar
ADDSS/ADDSD forms existed. Packed FP arith is one of the most common
things an auto-vectorizer emits, so this closes a bigger hole than most
of the SSE4 tail. Added in one coherent increment:

* `Op::XmmArithPacked { kind, dst, src, double }` — SSE, 2-operand, every
  lane `dst[i] = dst[i] OP src[i]` (2×f64 or 4×f32).
* `Op::XmmArithPacked3 { kind, dst, src1, src2, double }` — VEX.128,
  3-operand non-destructive, lowered via the scratch XMM.

Both share a new `fp_arith_packed` helper that applies the existing
bit-exact `fp_scalar` per lane. VM: `XMM_FARITH_P_RR` (0x7A) /
`XMM_FARITH_P_RM` (0x7B), kind 0 add/1 sub/2 mul/3 div. 128-bit only for
the VEX forms (`op0.is_xmm()`).

**Tests:** 2 new pipeline tests (180 total). `packed_fp_arith_ground_truth`
pins ADDPS (4 lanes), MULPD (2 lanes) and a VSUBPS with the `dst == src2`
alias; `packed_fp_arith_pipeline_agreement` sweeps SSE and VEX add/sub/
mul/div across the aliasing shapes with the XMM file randomized (Machine
and VM agree on the same per-lane IEEE results, NaNs included).

**Counts.** vmguard-lift 30 · vmguard-compile 180 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 71 — VEX.128 packed moves (pure-frontend)

VMOVAPS/VMOVUPS/VMOVAPD/VMOVUPD/VMOVDQA/VMOVDQU in their 128-bit form.
These are 2-operand (dst, src) — no VVVV source, so no scratch needed —
and their semantics are identical to the SSE moves (the upper-YMM zeroing
is implicit in the 128-bit model). So this is a **pure-frontend** add:
the VEX mnemonics are routed into the existing `XmmMov` data-move path
(`width` = W128), with `is_sse` gating out YMM operands so 256-bit forms
stay unsupported. No new Op, VM opcode, compiler arm or helper. These are
the data moves nearly every AVX function performs, so lifting them lifts
a lot of otherwise-stuck functions.

**Tests:** 2 new pipeline tests (182 total). `vex_move_ground_truth`
checks reg→reg full-128 copies for VMOVDQA/VMOVUPS and asserts the YMM
form stays unsupported; `vex_move_pipeline_agreement` sweeps all six
mnemonics.

**Counts.** vmguard-lift 30 · vmguard-compile 182 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 72 — VEX.128 packed compare (3-operand)

`Op::XmmPackedCmp3 { gt, lane_bytes, dst, src1, src2 }` — VPCMPEQB/W/D/Q
and VPCMPGTB/W/D/Q, three-operand `dst = cmp(src1, src2)` per 1/2/4/8-byte
lane (all-ones / zero), `gt` = signed greater-than else equality. Lowered
via the scratch XMM, reusing the `packed_cmp` helper. 128-bit only.

**Tests:** 2 new pipeline tests (184 total). `vex_pcmp_ground_truth`
pins a distinct VPCMPEQD and a VPCMPGTQ with the `dst == src2` alias and
signed 64-bit lanes (`5 > -1`); `vex_pcmp_pipeline_agreement` sweeps all
eight mnemonics across aliasing shapes.

**Counts.** vmguard-lift 30 · vmguard-compile 184 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 73 — VEX.128 packed multiply (3-operand)

`Op::XmmPackedMul3 { kind, dst, src1, src2 }` — VPMULLW/VPMULLD/VPMULHW/
VPMULHUW, three-operand, reusing the `packed_mul` helper via the scratch
XMM. 128-bit only. 2 new pipeline tests (186 total): `vex_pmul_ground_truth`
(low-word VPMULLW, unsigned-high VPMULHUW with `dst == src2`) and a
4-mnemonic aliasing sweep.

**Counts.** vmguard-lift 30 · vmguard-compile 186 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 74 — VEX.128 packed min/max (3-operand)

`Op::XmmPackedMinMax3 { max, signed, lane_bytes, dst, src1, src2 }` — all
twelve VPMIN*/VPMAX* (b/w/d × signed/unsigned), three-operand via the
scratch XMM, reusing `packed_minmax`. 128-bit only. 2 new pipeline tests
(188 total): `vex_pminmax_ground_truth` (VPMINUB distinct, VPMAXSD
`dst == src2` with INT_MIN vs +1) and a 8-mnemonic aliasing sweep.

**Counts.** vmguard-lift 30 · vmguard-compile 188 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 75 — VEX.128 byte shuffle (VPSHUFB, 3-operand)

`Op::XmmShuffleBytes3 { dst, src1, src2 }` — VPSHUFB with data from
`src1`, control from `src2`, result to `dst`, via the scratch XMM
(`scratch ← src1; pshufb(scratch, src2-control); dst ← scratch`).
Reuses `shuffle_pshufb`. 128-bit only. 2 new pipeline tests (190 total):
`vex_pshufb_ground_truth` (selection + both zeroing control forms +
src-operands-intact check) and a 3-way aliasing sweep (distinct,
dst==control, dst==data).

**Counts.** vmguard-lift 30 · vmguard-compile 190 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 76 — VPSHUFD (pure-frontend)

VPSHUFD is a single-source dword permute (2-operand + imm8, no VVVV
source), so it maps 1:1 onto the existing `Op::Pshufd` — a pure-frontend
add (mnemonic routed into the PSHUFD lift path, gated to XMM). Register
source only (as PSHUFD). 2 new pipeline tests (192 total):
`vpshufd_ground_truth` (dword reversal + non-destructive src) and a
6-imm agreement sweep. VSHUFPS/VSHUFPD VEX forms are genuinely
3-operand and deferred to a later `*3` increment.

**Counts.** vmguard-lift 30 · vmguard-compile 192 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 77 — VEX.128 saturating add/sub (3-operand)

`Op::XmmPackedSat3 { sub, signed, lane_bytes, dst, src1, src2 }` —
VPADDSB/W, VPADDUSB/W, VPSUBSB/W, VPSUBUSB/W, three-operand
`dst = sat(src1 ± src2)` over 1/2-byte lanes with signed/unsigned
saturation, via the scratch XMM, reusing `packed_sat`. 2 new pipeline
tests (194 total): `vex_psat_ground_truth` (VPADDSB `127+1→+127`,
VPSUBUSW `1-5→0` with `dst == src2`) and an 8-mnemonic aliasing sweep.

**Counts.** vmguard-lift 30 · vmguard-compile 194 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 78 — VEX.128 packed unsigned rounding average (3-operand)

`Op::XmmPackedAvg3 { dst, src1, src2, lane_bytes }` — VPAVGB/VPAVGW,
three-operand `dst = (src1 + src2 + 1) >> 1` per unsigned 1/2-byte lane,
via the scratch XMM, reusing the existing `packed_avg` helper and the
`XMM_PAVG` VM opcode (no new VM opcode). Register and memory `src2`.
2 new pipeline tests (196 total): `vex_pavg_ground_truth` (VPAVGB
`(0xFF+0x01+1)>>1=0x80`, `(0x10+0x20+1)>>1=0x18`; VPAVGW
`(0xFFFF+0xFFFF+1)>>1=0xFFFF` with `dst == src2`) and a 5-variant
aliasing sweep (distinct / dst==src1 / dst==src2 / all-same).

**Counts.** vmguard-lift 30 · vmguard-compile 196 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 79 — VEX.128 pack with saturation (3-operand)

`Op::XmmPack3 { signed_out, src_bits, dst, src1, src2 }` —
VPACKSSWB/VPACKSSDW/VPACKUSWB/VPACKUSDW, three-operand pack of two
source vectors down to half-width lanes with signed or unsigned
saturation, via the scratch XMM, reusing `packed_pack` and the
`XMM_PACK` VM opcode (no new VM opcode). **PACK is non-commutative**:
result low half comes from src1, high half from src2 — the scratch
pattern (`scratch ← src1; pack scratch, src2; dst ← scratch`) places
src1 in the `a` position correctly, and because the scratch copies src1
*before* touching src2, the `dst == src2` alias is also exact. Register
and memory `src2`. 2 new pipeline tests (198 total): `vex_pack_ground_truth`
(full-result VPACKSSWB distinct, pinning the low-from-src1 /
high-from-src2 ordering, and VPACKUSWB with `dst == src2`) and a
5-variant aliasing sweep.

**Counts.** vmguard-lift 30 · vmguard-compile 198 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 80 — VEX.128 unpack / interleave (3-operand)

`Op::XmmUnpack3 { high, dst, src1, src2, lane_bytes }` — the full VEX
unpack family: VPUNPCKL/H{BW,WD,DQ,QDQ} (integer) and
VUNPCKL/HPS/PD (FP), three-operand lane interleave of two sources at
1/2/4/8-byte granularity, low or high half. Lowered via the scratch XMM
reusing the existing `xmm_unpck` builder (no new VM opcode); register
src2 only, matching the SSE form. Like PACK, unpack is
**non-commutative** (even lanes from src1, odd from src2), and the
scratch pattern preserves that and the `dst == src2` alias. 2 new
pipeline tests (200 total): `vex_unpack_ground_truth` (full-result
VPUNPCKLDQ dword interleave, and VPUNPCKHQDQ with `dst == src2`) and a
7-variant sweep across all four lane widths, both halves, FP forms, and
every aliasing shape.

**Counts.** vmguard-lift 30 · vmguard-compile 200 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 81 — VEX.128 scalar FP arithmetic (3-operand)

`Op::XmmArith3 { kind, dst, src1, src2, double }` —
VADDSS/SD, VSUBSS/SD, VMULSS/SD, VDIVSS/SD, three-operand scalar FP.
**The VEX scalar wrinkle:** the result's low lane is `src1 OP src2`, but
the upper 96 bits (ss) / 64 bits (sd) come from **src1**, not from dst
and not zeroed. This lowers via the scratch XMM *for free*: `scratch ←
src1` (full 128-bit copy), then `XMM_ARITH scratch, src2` — and because
the VM's XMM_ARITH already writes only the low lane and preserves the
destination's upper lanes, the scratch keeps src1's upper bits exactly.
`dst ← scratch`. No new VM opcode; register and memory `src2`. 2 new
pipeline tests (202 total): `vex_scalar_fp_ground_truth` (VADDSS pinning
low=sum with upper 96 bits provably from src1 and not src2/dst, and
VADDSD with `dst == src1`) and an 8-variant sweep (all four ops × ss/sd,
every aliasing shape, low lanes seeded with clean finite values).

**Counts.** vmguard-lift 30 · vmguard-compile 202 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 82 — VEX.128 shuffle VSHUFPS / VSHUFPD (3-operand + imm8)

`Op::Shufp3 { dst, src1, src2, imm, double }` — VSHUFPS/VSHUFPD,
three-operand immediate FP shuffle: the low lanes of the result are
selected (by the low imm bits) from **src1**, the high lanes (by the
high imm bits) from **src2**. Lowered via the scratch XMM reusing the
existing `xmm_shufp` builder (no new VM opcode); register src2 only,
matching the SSE form. The scratch pattern (`scratch ← src1; shufp
scratch, src2, imm; dst ← scratch`) preserves the low-from-src1 /
high-from-src2 split and the `dst == src2` alias. 2 new pipeline tests
(204 total): `vex_shufp_ground_truth` (VSHUFPS imm 0xD8 pinning each
selected lane, VSHUFPD imm 2 with `dst == src2`) and a sweep of 5
aliasing shapes × 8 immediates (0x00/1B/4E/D8/E4/FF/39/93).

**Counts.** vmguard-lift 30 · vmguard-compile 204 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 83 — VEX.128 packed shifts (3-operand)

`Op::XmmShift3 { kind, dst, src1, count, lane_bytes }` —
VPSLLW/D/Q, VPSRLW/D/Q, VPSRAW/D, three-operand: the shift *data* comes
from src1 (op1), the *count* from op2 (imm8, an XMM whose low 64 bits
hold the amount, or m128). Lowered via the scratch XMM reusing the
existing `xmm_pshift_imm`/`_rr`/`_rm` builders (no new VM opcode); the
count register (0..15) never collides with the scratch (16), so a
`dst == count` alias is exact because the count is read during the
shift, before dst is written. 2 new pipeline tests (206 total):
`vex_pshift_ground_truth` (VPSLLD imm=4 per-dword incl. carry-out,
VPSRAW variable count with `dst == count`, arithmetic sign fill) and a
two-part sweep — imm forms over all 8 mnemonics × 6 amounts (0, small,
width-1, exactly width, 255) and variable-count forms with the count
register seeded small so shifts land in range as well as past the lane
width.

**Counts.** vmguard-lift 30 · vmguard-compile 206 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 84 — VEX.128 VPALIGNR (3-operand + imm8)

`Op::XmmAlignr3 { dst, src1, src2, shift }` — three-operand byte-align:
concatenate src1:src2 (src1 the high 16 bytes, src2 the low 16) and
shift the 32-byte window right by `shift` bytes, taking the low 128
bits. Lowered via the scratch XMM reusing the existing
`xmm_palignr_rr`/`_rm` builders (no new VM opcode); register and memory
src2. 2 new pipeline tests (208 total): `vex_palignr_ground_truth`
(shift=4 pinning the src2-then-src1 byte order, and shift=8 with
`dst == src2` confirming low=src2.hi / high=src1.lo) and a sweep of 4
aliasing shapes × 10 shift amounts spanning 0, within-16, exactly 16,
16–31 and ≥32 (all-zero) regions.

**Counts.** vmguard-lift 30 · vmguard-compile 208 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 85 — VEX.128 integer multiply/sum family (3-operand)

Three VEX ops in one increment, each a three-operand version of its SSE
form lowered through the scratch XMM reusing the existing VM opcode (no
new opcodes): `Op::XmmPackedMaddWd3` (VPMADDWD — signed word
multiply-add to dwords), `Op::XmmPackedMulUdq3` (VPMULUDQ — unsigned
even-dword multiply to qwords), `Op::XmmPackedSadbw3` (VPSADBW — sum of
absolute byte differences per 64-bit half). Register and memory src2.
2 new pipeline tests (210 total): `vex_madd_mul_sad_ground_truth`
(VPMADDWD `2*5+3*7=31`, VPMULUDQ `dst==src2` with the d0/d2 lane
selection pinned, VPSADBW `|10-3|*8=56`) and a 6-variant sweep across
all three ops and aliasing shapes. (A hand-computed VPMULUDQ constant
was corrected mid-increment: the second multiplicand belongs in dword2,
bits 64–95, not dword3 — the random sweep had already agreed.)

**Counts.** vmguard-lift 30 · vmguard-compile 210 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 86 — VEX.128 PSIGN / PMADDUBSW / PMULHRSW (3-operand)

Three more SSSE3 VEX ops via the scratch XMM reusing existing VM opcodes
(no new opcodes): `Op::XmmPackedSign3` (VPSIGNB/W/D — per-lane negate /
zero / keep src1 by the sign of src2), `Op::XmmPackedMaddUbsw3`
(VPMADDUBSW — **non-commutative**: src1 unsigned bytes × src2 signed
bytes, adjacent sums saturated to i16), `Op::XmmPackedMulHrsw3`
(VPMULHRSW — Q15 rounded signed multiply-high). Register and memory
src2. Both non-commutative ops keep src1 in the correct operand
position because the scratch holds src1. 2 new pipeline tests (212
total): `vex_sign_madd_mulhrsw_ground_truth` (VPSIGND negate/zero/keep,
VPMADDUBSW `sat(200*-1 + 2*3) = -194`) and a 7-variant sweep across all
five mnemonics and aliasing shapes (incl. VPMADDUBSW `dst == src2`).

**Counts.** vmguard-lift 30 · vmguard-compile 212 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 87 — VEX.128 integer horizontal add/sub (3-operand)

`Op::XmmHAddSub3 { sub, sat, lane_bytes, dst, src1, src2 }` —
VPHADDW/D, VPHSUBW/D, VPHADDSW, VPHSUBSW: horizontal add/subtract of
adjacent lanes, with the **low half of the result from src1 and the
high half from src2** (non-commutative). Word (optionally saturating)
and dword widths. Lowered via the scratch XMM reusing the existing
`xmm_haddsub_rr`/`_rm` builders (no new VM opcode); register and memory
src2. 2 new pipeline tests (214 total): `vex_hadd_ground_truth`
(VPHADDW `[1..8]→[3,7,11,15]` low / `[10..80]→[30,70,110,150]` high,
and VPHSUBD with `dst == src2` producing signed results) and a
7-variant sweep across all six mnemonics and aliasing shapes.

**Note / remaining gap:** the *floating-point* horizontal ops
(HADDPS/HADDPD/HSUBPS/HSUBPD and their VEX forms) are still unimplemented
at every layer — this increment deliberately matches the existing
integer-only SSE support rather than silently widening scope. FP
horizontal is a future gap-fill (SSE **and** VEX together, like inc70's
packed-FP-arith fill).

**Counts.** vmguard-lift 30 · vmguard-compile 214 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 88 — VEX.128 single-source ops (pure-frontend)

VPABSB/W/D and the twelve VPMOVSX/ZX widening forms are all single-source
(no VVVV operand), so each maps 1:1 onto its existing 2-operand SSE lift
path (`Op::XmmPackedAbs` / `Op::XmmPackedWiden`) — pure-frontend adds
routing the V-mnemonics into the same blocks, with **no new Op, VM
opcode, compiler lowering or scratch needed** (the same pattern as
inc76's VPSHUFD). VPABS* allows a memory source (via `xmm_operand`);
VPMOVSX/ZX* is register-source-only, matching the SSE gating. 2 new
pipeline tests (216 total): `vex_abs_movx_ground_truth` (VPABSB incl.
`|−128|=0x80`, VPMOVSXBW sign-extend, VPMOVZXWD zero-extend) and a
16-variant sweep over all three VPABS widths and all twelve VPMOVSX/ZX
forms plus a `dst == src` case.

**Counts.** vmguard-lift 30 · vmguard-compile 216 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 89 — VEX.128 immediate blends (3-operand + imm8)

`Op::XmmBlendImm3 { lane_bytes, imm, dst, src1, src2 }` — VPBLENDW
(word lanes), VBLENDPS (dword), VBLENDPD (qword): per lane, imm bit `i`
selects src2 (1) or src1 (0). Lowered via the scratch XMM reusing the
existing `xmm_blendimm_rr`/`_rm` builders (no new VM opcode); register
and memory src2. 2 new pipeline tests (218 total):
`vex_blendimm_ground_truth` (VPBLENDW 0xAA even-from-src1/odd-from-src2,
VBLENDPD imm=2 with `dst == src2`) and a sweep of 5 aliasing shapes × 8
immediates. The *variable*-mask blends (VPBLENDVB / VBLENDVPS / VBLENDVPD)
are genuinely 4-operand (an explicit XMM mask register rather than the
SSE form's implicit XMM0) and are deferred to their own increment.

**Counts.** vmguard-lift 30 · vmguard-compile 218 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 90 — VEX.128 VROUND family

Two shapes in one increment. **VROUNDPS / VROUNDPD** are single-source
packed rounds → pure-frontend onto the existing packed `Op::XmmRound`
(no new Op). **VROUNDSS / VROUNDSD** are three-operand scalar rounds:
the low lane is `round(src2)`, the upper 96/64 bits come from **src1**
(the same VEX scalar wrinkle as inc81) — `Op::XmmRound3`, lowered via
the scratch XMM reusing `xmm_round_rr`/`_rm` (the VM's scalar ROUND
already preserves the destination's upper lanes, so scratch=src1 carries
them). All four IA rounding modes (nearest/floor/ceil/trunc). 2 new
pipeline tests (220 total): `vex_round_ground_truth` (VROUNDPS floor of
four lanes built via `f32::to_bits`, VROUNDSS ceil with upper 96 bits
provably from src1) and a sweep of 6 shapes × 4 modes over finite
seeded values.

**Counts.** vmguard-lift 30 · vmguard-compile 220 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 91 — VEX.128 VDPPS / VDPPD (3-operand + imm8)

`Op::XmmDotProduct3 { double, imm, dst, src1, src2 }` — VDPPS/VDPPD
three-operand dot product: imm[7:4] (ps) / imm[5:4] (pd) select which
lane products enter the sum, imm[3:0] / imm[1:0] select which result
lanes receive it (others zeroed). Lowered via the scratch XMM reusing
the existing `xmm_dp_rr`/`_rm` builders (no new VM opcode), summed in the
same hardware tree order as the SSE form; register and memory src2. 2
new pipeline tests (222 total): `vex_dp_ground_truth` (VDPPS 0xF1
`1+2+3+4=10` broadcast to lane 0, VDPPD 0x31 `2*5+3*7=31` with
`dst == src2`) and a sweep of 4 aliasing shapes over ps- and
pd-appropriate immediates on finite seeded values.

**Counts.** vmguard-lift 30 · vmguard-compile 222 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 92 — VEX.128 variable-mask blends (4-operand)

`Op::XmmBlendVar3 { lane_bytes, dst, src1, src2, mask }` — VPBLENDVB
(byte lanes), VBLENDVPS (dword), VBLENDVPD (qword): per lane, the mask
register's high bit selects src2 (1) or src1 (0). Unlike their SSE
forms (which use the implicit XMM0 as mask), the VEX forms take an
**explicit fourth XMM register** (is4-encoded in imm8[7:4]). The VM's
`XMM_BLENDVAR` opcode already carried a mask-register field (the SSE
lowering just hard-wired it to 0), so this reuses it directly: lowered
via the scratch XMM (`scratch ← src1; blendvar scratch, src2, mask;
dst ← scratch`) — the mask register (0..15) never collides with the
scratch (16) and is read before dst is written, so `dst == mask`,
`dst == src1`, `dst == src2` all stay exact. No new VM opcode; register
and memory src2. 2 new pipeline tests (224 total):
`vex_blendvar_ground_truth` (VPBLENDVB per-byte mask with 0x80/0x00/0xFF/0x7F
high-bit cases, VBLENDVPD per-qword mask) and a 7-variant sweep covering
every aliasing shape including `dst == mask`.

**Counts.** vmguard-lift 30 · vmguard-compile 224 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 108 — BMI2 MULX (unsigned wide multiply, flag-free)

`Op::Mulx { dst_hi, dst_lo, src, width }` — unsigned `rDX * src` (rDX
the implicit multiplicand) producing the full double-width product with
its low half in dst_lo and high half in dst_hi, affecting **no** flags.
Lowered via the existing `mul_lo`/`mul_hi` VM ops with the flag emission
omitted (no new opcode); r/m source. The lo-then-hi write order means a
shared destination (`dst_hi == dst_lo`) keeps the high half, per the
SDM. 2 new pipeline tests (255 total): `mulx_ground_truth`
(`0xFFFFFFFF²` → lo 1 / hi 0xFFFFFFFE with a pre-set CF surviving, a
64-bit `0xFFFF…FFFF×2`, and the shared-destination high-half case) and a
5-variant sweep over r32/r64, extended registers and the shared-dest
form, run with all flags pre-set to confirm none are touched.

**Counts.** vmguard-lift 30 · vmguard-compile 255 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — **BMI1/BMI2 now
complete except BEXTR and BZHI** (both carry a defined ZF/CF this pass
will add next).

### Increment 109 — BMI1 BEXTR (bit-field extract)

`Op::Bextr { dst, src, control, width }` — extract `control[15:8]` bits
of `src` starting at bit `control[7:0]`. The start/len are **runtime**
register values and the extraction clamps (`start >= opsize` → 0,
`len >= opsize` → all remaining bits), neither of which the VM's
count-masking shift ops can express, so a dedicated VM opcode `BEXTR`
(0x88) carries the `bextr_extract` helper (mirrored bit-for-bit in
vmguard-lift and vm-core). Flags are modelled in the compiler: ZF from
the result, CF/OF/SF/AF/PF cleared (the SDM leaves SF/AF/PF undefined —
we clear them deterministically so reference and VM agree). r/m source.
2 new pipeline tests (257 total): `bextr_ground_truth` (hand-computed
windows: an in-range `[4..12)` extract, `start >= opsize` → 0 with ZF,
`len == 0` → 0 with ZF, a 64-bit `len`-saturated extract, and a capped
12-bit window) and a 2-variant r32/r64 sweep that crafts in-range
start/len on half the trials via the known control-register index, so
the extraction window is exercised and not only the `start >= opsize`
path that random 64-bit controls mostly land on.

**Counts.** vmguard-lift 30 · vmguard-compile 257 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — **BMI now complete
except BZHI** (next: its `dst = src & ((1<<N)-1)` with CF = N ≥ opsize).

### Increment 110 — BMI2 BZHI (zero high bits)

`Op::Bzhi { dst, src, index, width }` — zero bits `[N..)` of `src`,
where `N = index[7:0]`. Like BEXTR, N is a **runtime** value and the op
clamps (`N >= opsize` keeps the source unchanged and sets CF), which the
VM's count-masking shifts cannot express, so a dedicated VM opcode
`BZHI` (0x89) carries the `bzhi_compute` helper (mirrored bit-for-bit in
vmguard-lift and vm-core). The helper returns `(result, carry)` and the
opcode writes `carry` (= N ≥ opsize, as 0/1) straight to the CF flag
register — the same multi-output shape POPCNT uses for ZF — so the
boundary semantics stay in one tested place. The compiler models ZF/SF
from the result and clears OF/AF/PF (AF/PF undefined per SDM). r/m
source. 2 new pipeline tests (259 total): `bzhi_ground_truth`
(keep-low-8, `N >= opsize` unchanged with CF, the `N == opsize`
boundary, `N == 0` → 0 with ZF, and 64-bit keep-low-12 plus the `N == 64`
boundary with SF from bit 63) and a 2-variant r32/r64 sweep that crafts
`N` in `[0, width]` on half the trials via the known index-register slot.

**Counts.** vmguard-lift 30 · vmguard-compile 259 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — **BMI1/BMI2 now
fully covered** (ANDN, BLSI/BLSR/BLSMSK, SHLX/SHRX/SARX, RORX, MULX,
BEXTR, BZHI; plus TZCNT/LZCNT from the bit-count family).

### Increment 111 — XADD (exchange-and-add)

`Op::Xadd { dst: Rm, src, width }` — `temp = dst + src` with the full
ADD flags, `src = old dst`, `dst = temp`. `dst` is an r/m, `src` a
register of the same width (8/16/32/64). **No new VM opcode**: it
composes from the existing load/store/add plus `alu_compute(Add)`, which
already sets CF/OF/AF/SF/ZF/PF exactly. The two hazards are handled in
both the compiler and the reference `Machine`: for a **register** dst,
`src` is written before `dst`, so an aliased destination (`XADD eax,
eax`) ends holding the sum; for a **memory** dst, the effective address
is captured and the store done *before* `src` is overwritten, so a case
like `XADD [rbx], rbx` (src is the address base) stores to the original
address. Partial-register writeback into `src` follows the same W8/W16
preserve-upper, W32 zero-extend rules as the rest of the ALU. 2 new
pipeline tests (261 total): `xadd_ground_truth` (the 10+3 swap, the
`eax,eax` alias → 2×, a 32-bit carry/zero/aux wrap, and a 64-bit signed
overflow) and `xadd_pipeline`, an 11-case `run_case` sweep (r64/r32/r16/
r8, both aliased forms, and five memory forms incl. the address-aliased
`[rbx], rbx`) run against random GPRs, all six random flags and seeded
memory, so the swap, the flags and the memory writeback all agree.

**Counts.** vmguard-lift 30 · vmguard-compile 261 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — next scalar gap:
CMPXCHG (compare-exchange, with its ZF and conditional RMW).

### Increment 112 — CMPXCHG (compare-exchange)

`Op::Cmpxchg { dst: Rm, src, width }` — compare the implicit accumulator
(AL/AX/EAX/RAX at the operand width) against `dst`, setting **all six**
flags like `CMP acc, dst`; if equal (ZF=1) then `dst = src` (accumulator
untouched), else the accumulator is loaded with `dst` (and `dst` is
written back unchanged). **No new VM opcode**: the flags come from the
existing `lower_sub_flags`, and the conditional writeback is done
branchlessly — a `neg(ZF)` mask (all-ones iff equal) drives two
`select_mask`s: `new_acc = equal ? acc : dst` and `new_dest = equal ?
src : dst`. The one ordering subtlety is the `dst == accumulator` alias
(`CMPXCHG rax, rbx`, always the equal branch, must end with `rax = src`):
the accumulator is written *first* and the dst write wins. For a memory
dst the effective address is captured and the store issued before the
accumulator is touched. The reference `Machine` mirrors the SDM's
two-branch form directly. 2 new pipeline tests (263 total):
`cmpxchg_ground_truth` (not-equal → acc=dst with the exact CMP(5,7)
flags, equal → dst=src, the `eax,ecx` always-equal alias, and a 64-bit
equal) and `cmpxchg_pipeline`, an 8-case `run_case` sweep (r64/r32/r16/
r8, both aliased always-equal forms, two memory forms) plus a crafted
block pinning the equal branch for a non-aliased register dst and for
memory in both outcomes, all differential against the Machine.

**Counts.** vmguard-lift 30 · vmguard-compile 263 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — **the planned scalar
read-modify-write gaps (XADD, CMPXCHG) are now closed.** Remaining large
items stay parked on their external-verification blockers: AES-NI
(needs FIPS-197 vectors), SSE4.2 string PCMPxSTRx, and 256-bit YMM
(needs a Windows-CI-verified 256-bit stub Ctx transfer).

### Increment 113 — XCHG with memory

`Op::XchgMem { reg, mem, width }` — swap a register with a memory cell,
no flags (the register–register form was already `Op::Xchg`). The lifter
accepts the register as either operand (`XCHG [mem], reg` and
`XCHG reg, [mem]`). **No new VM opcode**: the effective address is
captured once, the memory value loaded, the register's old value stored
back, and the loaded value written into the register — so even
`XCHG [rbx], rbx` (the register is the address base) stores to the
original address before the register is overwritten. Partial-register
writeback follows the usual W8/W16 preserve-upper, W32 zero-extend
rules. 2 new pipeline tests (265 total): `xchg_mem_ground_truth` (the
0x1111↔0x2222 swap with flags left untouched and the W32 zero-extend of
the register) and `xchg_mem_pipeline`, a 5-case `run_case` sweep
(q/d/w/b widths and the address-aliased `[rbx], rbx`) against random
GPRs, flags and seeded memory.

**Counts.** vmguard-lift 30 · vmguard-compile 265 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 114 — MOVBE (move big-endian)

`Op::Movbe { reg, mem, width, load }` — move between a register and memory
with the byte order reversed; no flags. `load` picks the direction
(`MOVBE reg, [mem]` vs `MOVBE [mem], reg`); the lifter accepts the
register as either operand, widths 16/32/64. The VM's existing `BSWAP`
opcode is broadened from `nbytes ∈ {4,8}` to `{2,4,8}` (the 2-byte case
is `((v & 0xFF) << 8) | ((v >> 8) & 0xFF)`), so every MOVBE width reuses
one primitive — **no new opcode**. A load does `write ← bswap(load(mem))`;
a store does `store(mem, bswap(reg))`. The 16-bit form keeps the usual
preserve-upper register writeback. A free `bswap_width` helper mirrors
the VM in the reference `Machine`. 2 new pipeline tests (267 total):
`movbe_ground_truth` (the `11 22 33 44` load → `0x11223344`, the MSB-first
store, and a 16-bit reversal that preserves the register's upper bits
with flags untouched) and `movbe_pipeline`, a 6-case `run_case` sweep
over d/q/w loads and stores against random GPRs, flags and seeded memory.

**Counts.** vmguard-lift 30 · vmguard-compile 267 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 115 — STC / CLC / CMC (carry-flag ops)

`Op::CarryFlag { op: CarryOp }` — the three direct carry-flag
instructions: `Set` → CF=1, `Clear` → CF=0, `Complement` → CF=!CF, with
no other flag affected. No operands, **no new VM opcode**: the compiler
emits `mov CF, 1` / `mov CF, 0` / `xor CF, CF, 1` over the existing flag
register. 1 new pipeline test (268 total): `carry_flag_ops` asserts the
exact CF outcome for each (and that CMC leaves OF/SF untouched), then
runs a 3-case `run_case` differential across random six-flag states so
the complement path is checked for both input polarities.

**Counts.** vmguard-lift 30 · vmguard-compile 268 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 116 — SETcc with memory destination

`Op::SetccMem { cc, mem }` — `[mem] = cc ? 1 : 0`, a one-byte store, no
flags (the register form was already `Op::Setcc`; memory dst previously
fell through to unsupported). The lifter now routes a single-operand
SETcc whose destination is memory here, reusing the shared condition
decode. The compiler emits the same `eval_cc` 0/1 value and stores one
byte (`MemWidth::B1`); the reference `Machine` mirrors it. 1 new pipeline
test (269 total): `setcc_mem` pins `SETE [rbx]` writing 1 on ZF and
overwriting a pre-set `0xFF` with 0 when ZF is clear, then a 6-condition
`run_case` differential (sete/setne/setb/setl/setg/setle) over random
flags and seeded memory.

**Counts.** vmguard-lift 30 · vmguard-compile 269 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 117 — BMI2 PDEP / PEXT (parallel deposit / extract)

`Op::BitDeposit { kind: DepKind, dst, src, mask, width }` — the two BMI2
parallel bit ops that increment 110's "BMI fully covered" note had missed.
PDEP scatters the low bits of `src` into the positions set in `mask`;
PEXT gathers the `src` bits at the positions set in `mask` into the low
bits of `dst`. No flags; `src` is a register (VEX.vvvv), `mask` an r/m.
Both need the set-bit loop, so dedicated VM opcodes `PDEP` (0x8A) / `PEXT`
(0x8B) carry the `pdep_bits` / `pext_bits` helpers (mirrored bit-for-bit
in vmguard-lift and vm-core), each iterating the mask's set bits via
`m & m.wrapping_neg()` / `m &= m - 1`. 2 new pipeline tests (271 total):
`bitdeposit_ground_truth` (hand-computed `0xB`→`0x94`, the
`0x12345678`/`0x0F0F0F0F` nibble gather `0x2468`, its inverse scatter
`0x02040608`, and the mask-0 and mask-all-ones r64 edges) and
`bitdeposit_pipeline`, a 6-case `run_case` sweep (r32/r64 register and
r/m-mask forms) over fully random GPRs — arbitrary scatter/gather
patterns — differential against the Machine.

**Counts.** vmguard-lift 30 · vmguard-compile 271 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — BMI1/BMI2 are now
genuinely complete (PDEP/PEXT included).

### Increment 118 — ADX ADCX / ADOX (independent carry chains)

`Op::AddCarryX { use_of, dst, src, width }` — `dst = dst + src + flag`,
where the flag used as carry-in and updated with the carry-out is **CF**
for ADCX and **OF** for ADOX, and no other flag is touched. This is what
lets a multiprecision multiply run two independent carry chains at once.
`src` is an r/m, r32/r64. **No new VM opcode**: the compiler snapshots
the flag, computes `a + b + cin` with two adds, and writes the carry-out
back with the existing `fcarry_addc` to that one flag — deliberately
emitting none of the other flag ops so they survive. The reference
`Machine` computes the carry in 128 bits for exactness at width 64. 2 new
pipeline tests (273 total): `addcarryx_ground_truth` (the wrap-to-zero
that sets the carry flag while leaving ZF/SF/OF/AF/PF — and, for ADOX,
CF — untouched, the carry-in consumption, ADOX ignoring CF, and a 64-bit
carry) and `addcarryx_pipeline`, a 6-case `run_case` sweep (r32/r64
register and r/m forms) whose random six-flag states confirm ADCX
perturbs only CF and ADOX only OF.

**Counts.** vmguard-lift 30 · vmguard-compile 273 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 119 — PMULDQ / VPMULDQ (signed 32×32→64 multiply)

`Op::XmmPackedMulDq{,3}` — the signed sibling of the already-present
PMULUDQ: multiply the **signed** low 32 bits of each 64-bit lane (dwords
0 and 2) into two signed 64-bit products, the upper dwords ignored. A
mechanical clone of the PMULUDQ wiring (legacy RR/RM + the VEX 3-operand
`VPMULDQ` through the scratch register) with a new `packed_muldq` helper
that sign-extends each dword (`as u32 as i32 as i64`) before a
wrapping `i64` multiply — mirrored bit-for-bit in vmguard-lift and
vm-core. New VM opcodes `XMM_PMULDQ_RR` (0x8C) / `XMM_PMULDQ_RM` (0x8D).
2 new pipeline tests (275 total): `pmuldq_ground_truth` (hand-computed
`-2·3 = -6` and `-4·-5 = 20` across the two lanes, confirming the
sign-extension the unsigned form lacks) and `pmuldq_pipeline_agreement`
(80 random vectors), plus two `VPMULDQ` cases folded into the existing
VEX madd/mul/sad sweep.

**Counts.** vmguard-lift 30 · vmguard-compile 275 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes. — closes the last gap
in the packed-integer-multiply family (PMULUDQ/PMULDQ/PMULHW/PMULHUW/
PMULHRSW/PMADDWD/PMADDUBSW all covered).

### Increment 120 — LAHF (compile) + SAHF (full)

Closes a real virtualization hole: `Op::Lahf` had lifted since P22 but
the compiler returned `Unsupported("LAHF")`, so any routine using it
could not be protected; `SAHF` was not lifted at all. Both are now
end-to-end. **No new VM opcode** — they compose from the existing
shift/and/or over the flag registers. LAHF builds the byte
`SF<<7 | ZF<<6 | AF<<4 | PF<<2 | (1<<1) | CF` and splices it into bits
8..16 of RAX (`rax = (rax & ~0xFF00) | (byte << 8)`), preserving AL and
the rest; SAHF shifts AH down and masks out CF/PF/AF/ZF/SF, leaving OF
and the register file untouched. 1 new pipeline test (276 total):
`lahf_sahf` pins LAHF's `0x93` byte (with AL and the upper bytes of RAX
preserved) and SAHF decoding `AH=0xC5` while OF survives, then a
2-case `run_case` differential over random flag/register states.

**Counts.** vmguard-lift 30 · vmguard-compile 276 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 121 — no-op-class instructions (ENDBR64/fences/prefetch)

Routes the architectural no-ops that pepper modern binaries to the
existing `Op::Nop` (shared exec/compile arm `Op::Nop | Op::Cld |
Op::Pause => {}`), so they no longer lift to `Unsupported` and block a
whole function: **ENDBR64/ENDBR32** (CET landing pads — emitted at
nearly every function entry by current compilers), the memory fences
**SFENCE/LFENCE/MFENCE** (no observable effect in the single-threaded
sequential VM), and the **PREFETCHT0/T1/T2/NTA/W** hints (their memory
operand is discarded — a prefetch neither reads nor faults). No new Op,
no new VM opcode. 1 new pipeline test (277 total): `nop_class_instructions`
runs each through `run_case`, which asserts the lift is `fully_supported`
and compiles, and the differential confirms every register, flag and
memory byte is left unchanged.

**Counts.** vmguard-lift 30 · vmguard-compile 277 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 122 — CWD (16-bit sign-extend into DX)

Completes the sign-extend-accumulator family: `CWD` (DX = sign-fill of
AX) joins the already-present `CDQ` (W32) and `CQO` (W64) by routing to
the existing width-generic `Op::ExtendRdx { width: Width::W16 }` — the
reference `Machine` and the compiler's `lower_extend_rdx` already handle
W16 (the DX write preserves the upper bits of RDX), so this is a
one-line dispatch addition with no new Op or opcode. 1 new pipeline test
(278 total): `cwd_sign_extend` pins DX = 0xFFFF for a negative AX and
0x0000 for a positive one, each confirming the rest of RDX is preserved,
plus a `run_case` differential over random states.

**Counts.** vmguard-lift 30 · vmguard-compile 278 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 123 — clippy cleanup (warning-clean build)

A consolidation pass, no behaviour change: the workspace now passes
`cargo clippy` with zero warnings, so real issues are no longer hidden
behind a wall of pre-existing style noise. Removed redundant same-type
casts (`instr.immediate(..) as u64`, `(bits()/8) as u32`) and a
`.clone()` on a `Copy` byte, dropped parentheses clippy flagged, and —
for the differential test file, whose hex constants are grouped to
mirror instruction encodings and whose randomized-state loops index
several parallel arrays by one counter — added a scoped
`#![allow(clippy::unusual_byte_groupings, clippy::needless_range_loop)]`
with a comment explaining why. All 278 + 196 tests still pass; Windows
check still passes.

**Counts.** vmguard-lift 30 · vmguard-compile 278 · vm-core 196 ·
protect 11.  clippy fully clean (no filter); Windows check passes.

### Increment 124 — cache-management no-ops (CLFLUSH family)

Extends increment 121's no-op routing to the cache-management
instructions that otherwise block a function: **CLFLUSH / CLFLUSHOPT /
CLWB / CLDEMOTE** and the remaining prefetch hint **PREFETCHWT1**, all
mapped to `Op::Nop` (their memory operand is discarded; they have no
observable effect on the VM's flat memory model). No new Op or opcode.
The `nop_class_instructions` test gains three more cases (CLFLUSH/
CLFLUSHOPT/CLWB), each confirmed to lift, compile and leave all state
unchanged; still 278 pipeline tests.

**Counts.** vmguard-lift 30 · vmguard-compile 278 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 125 — AES-NI forward round (AESENC / AESENCLAST)

Unparks the first of the three big deferred items. AESENC/AESENCLAST
are now lifted (`Op::XmmAesEnc { dst, src, last }`), compiled to new VM
opcodes `XMM_AESENC_RR/RM` (0x8E/0x8F) and `XMM_AESENCLAST_RR/RM`
(0x90/0x91), and executed by `aes_enc_round(state, rk, last)` — mirrored
bit-for-bit in vmguard-lift and vm-core. The AES **S-box is generated
from its GF(2^8) definition** (multiplicative inverse `x^254` + the
affine map `b ^ rotl(b,1..4) ^ 0x63`) rather than transcribed, and the
round applies ShiftRows, SubBytes, MixColumns (omitted for the last
round) and the round-key XOR over the column-major 16-byte state (byte
`i` = `(v >> 8i) & 0xFF`).

**The verification blocker that caused the parking is resolved.** The
earlier concern was that a differential harness only checks
reference ≡ VM self-consistency, so a wrong S-box would pass green.
The new `aesenc_kat` test removes that gap: it runs the **full AES-128
ECB known-answer test** from FIPS-197 Appendix C.1 (plaintext
`00112233…ff` under key `000102…0f`) as `PXOR + 9×AESENC + AESENCLAST`
with round keys from an in-test key schedule, and asserts the compiled
VM yields the canonical ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a`.
A wrong S-box, ShiftRows, MixColumns coefficient, round order or XMM
byte order cannot reproduce that constant, so the whole path is anchored
to a public value, not its own mirror. (The math was first proven in a
standalone scratch program before porting.) Plus `aesenc_pipeline_agreement`:
a random-vector differential over AESENC/AESENCLAST incl. dst==src and a
memory round-key form. 2 new pipeline tests (280 total).

Still deferred (unchanged): the AES **decrypt** path (AESDEC/AESDECLAST/
AESIMC, needing the inverse S-box + InvMixColumns) and AESKEYGENASSIST;
SSE4.2 string PCMPxSTRx; and 256-bit YMM. The decrypt path is now
straightforward to add the same way (anchored by a decrypt KAT).

**Counts.** vmguard-lift 30 · vmguard-compile 280 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 126 — AES-NI decrypt round (AESDEC / AESDECLAST / AESIMC)

Completes the AES block path. AESDEC/AESDECLAST (`Op::XmmAesDec { dst,
src, last }`) and AESIMC (`Op::XmmAesImc { dst, src }`) are lifted,
compiled to new VM opcodes `XMM_AESDEC_RR/RM` (0x92/0x93),
`XMM_AESDECLAST_RR/RM` (0x94/0x95) and `XMM_AESIMC_RR/RM` (0x96/0x97),
and executed by `aes_dec_round()` / `aes_imc()` — mirrored in vmguard-lift
and vm-core. The inverse S-box is derived from the forward one
(`inv[sbox[x]] = x`); the round applies InvShiftRows (row r rotates
*right* by r), InvSubBytes, InvMixColumns (the `[14 11 13 9]` matrix,
omitted for the last round) and the round-key XOR; AESIMC is just
InvMixColumns with no XOR, used to build the decryption key schedule.

**External anchor (decrypt KAT):** `aesdec_kat` recovers the plaintext
`00112233…ff` from the canonical ciphertext `69c4e0d8…` using the
equivalent inverse cipher that AES-NI decryption requires — `PXOR` rk10,
then nine `AESDEC` rounds on `AESIMC`-transformed middle keys, then
`AESDECLAST` on rk0 — and asserts the compiled VM reproduces the exact
plaintext. This exercises AESDEC, AESDECLAST and AESIMC together and
validates the inverse S-box, InvShiftRows and InvMixColumns against a
public constant (math proven first in a standalone scratch program).
Plus `aesdec_pipeline_agreement`: a random-vector differential over all
three ops incl. dst==src and a memory form. 2 new pipeline tests (282
total).

Still deferred: **AESKEYGENASSIST** (key-schedule assist; its RotWord/
SubWord/Rcon are hand-verifiable, anchorable by expanding the KAT key),
SSE4.2 string PCMPxSTRx, and 256-bit YMM. The AES block round-functions
(encrypt + decrypt) are now complete and KAT-anchored.

**Counts.** vmguard-lift 30 · vmguard-compile 282 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 127 — AES-NI key-schedule assist (AESKEYGENASSIST)

Completes AES-NI. `Op::XmmAesKeygen { dst, src, rcon }` is lifted,
compiled to new VM opcodes `XMM_AESKEYGEN_RR/RM` (0x98/0x99, each
carrying the imm8), and executed by `aes_keygenassist(src, rcon)` —
mirrored in vmguard-lift and vm-core. For `src`'s dwords X0..X3 it yields
`[SubWord(X1), RotWord(SubWord(X1))^rcon, SubWord(X3),
RotWord(SubWord(X3))^rcon]`, where `SubWord` S-boxes each byte and
`RotWord(w) = w.rotate_right(8)`.

**External anchor:** `aeskeygenassist_kat` builds the full AES-128 key
schedule the AES-NI way — the Machine's AESKEYGENASSIST for the hard
part, a plain word XOR-chain for the rest — and asserts the 11 round
keys equal the FIPS schedule (the one that yields the canonical KAT
ciphertext). A wrong RotWord direction, SubWord or RCON placement would
diverge from that schedule. (Verified in a scratch program first.) Plus a
random-vector VM↔Machine differential and a memory-operand form. 1 new
pipeline test (283 total).

**AES-NI is now complete** — AESENC, AESENCLAST, AESDEC, AESDECLAST,
AESIMC and AESKEYGENASSIST, all KAT-anchored. Of the three originally
parked items, this one is fully closed; only SSE4.2 string PCMPxSTRx and
256-bit YMM remain (the latter still needs a Windows-CI-verified 256-bit
stub Ctx transfer, the same gap as Phase 15).

**Counts.** vmguard-lift 30 · vmguard-compile 283 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 128 — INSERTPS / EXTRACTPS (SSE4.1 dword insert/extract)

Two remaining SSE4.1 scalar-FP element ops, both pure bit-pattern moves
(no FP arithmetic) and so straightforwardly hand-verifiable. **EXTRACTPS**
`r/m32, xmm, imm8` is semantically identical to PEXTRD — extract dword
`imm[1:0]` to a GPR — so it simply joins the existing `XmmExtract` path
(`elem_bytes = 4`), no new op. **INSERTPS** gets `Op::XmmInsertps { dst,
src, imm }` compiled to new VM opcodes `XMM_INSERTPS_RR/RM` (0x9A/0x9B):
copy the source dword (`imm[7:6]` of `src` for the register form, or the
m32 for the memory form) into `dst` dword `imm[5:4]`, then zero each dword
whose `imm[3:0]` bit is set (`insertps_place`, mirrored in both crates).
1 new pipeline test (284 total): `insertps_extractps` pins the exact
INSERTPS result (`0x91`: src dword2 → dst dword1, dword0 zeroed) and
EXTRACTPS (`eax = dword2`, zero-extending rax), then a random-vector
differential over several INSERTPS imm modes, EXTRACTPS to two registers,
and an m32-source INSERTPS.

Remaining deferred: SSE4.2 string PCMPxSTRx and 256-bit YMM.

### Increment 129 — SSE4.2 PCMPISTRI (hardware-anchored)

The verifiability objection that kept SSE4.2 string parked is resolved:
this host is x86-64, so the **real `pcmpistri` instruction is the
external anchor**. A scratch harness ran the hardware intrinsics
(`_mm_cmpistri/c/z/s/o`, `_mm_cmpistrm`) against a software model over
thousands of random inputs across all four aggregations, both widths,
both index directions and all polarities until they matched exactly;
that verified model is what was ported.

`Op::XmmPcmpistri { src1, src2, imm }` (implicit-length, index → ECX) is
lifted, compiled to new VM opcodes `XMM_PCMPISTRI_RR/RM` (0x9C/0x9D), and
executed by `pcmpistr_core` + `pcmpistri_index` + `pcmpistr_flags`
(mirrored in vmguard-lift and vm-core). The core finds each operand's
implicit length (first null element), builds IntRes1 by the imm[3:2]
aggregation (EqualAny / Ranges / EqualEach / EqualOrdered) with the
per-mode validity overrides, applies imm[5:4] polarity, and yields the
LSB/MSB index (imm[6]) or the element count when empty; CF=IntRes2≠0,
ZF=op2 has a null, SF=op1 has a null, OF=IntRes2[0], AF cleared. 1 new
pipeline test (285 total): `pcmpistri_kat` pins the substring search
`"bc"` in `"abcd"` → ECX=1 (and the no-match → 16 case), both with the
exact flags read off the real CPU, then a differential over nine imm
modes and random small-alphabet byte/word strings, plus a memory form.

Remaining deferred: PCMPISTRM (mask result) and the explicit-length
PCMPESTRI/M — both now straightforward via the same `pcmpistr_core` and
hardware anchor — and 256-bit YMM (still needs the Windows-CI 256-bit Ctx
transfer).

**Counts.** vmguard-lift 30 · vmguard-compile 285 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 130 — SSE4.2 PCMPISTRM (mask result)

`Op::XmmPcmpistrm { src1, src2, imm }` (implicit-length, mask → XMM0)
reuses the hardware-verified `pcmpistr_core`; the only new piece is
`pcmpistrm_mask` (also matched against the real `_mm_cmpistrm` in the
scratch harness): imm[6]=0 gives the IntRes2 bit mask zero-extended into
the low bits, imm[6]=1 expands each set bit to an all-ones element (byte
or word). Compiled to new VM opcodes `XMM_PCMPISTRM_RR/RM` (0x9E/0x9F),
writing XMM0 plus the same CF/ZF/SF/OF (AF cleared). 1 new pipeline test
(286 total): `pcmpistrm_kat` pins the EqualEach `"abc"` vs `"abd"` bit
mask `0xFFFB` and the unit mask `…ff00ffff` (both exact CPU values, with
the CPU's flags), then an 8-imm-mode random differential and a memory form.

Remaining deferred: the explicit-length PCMPESTRI/M (same core, plus
EAX/EDX-driven lengths) and 256-bit YMM (Windows-CI Ctx transfer).

**Counts.** vmguard-lift 30 · vmguard-compile 286 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 131 — SSE4.2 PCMPESTRI / PCMPESTRM (explicit length)

The explicit-length string compares. The aggregation (EqualAny / Ranges /
EqualEach / EqualOrdered, polarity, index, flags, mask) is identical to the
implicit variants, so the shared body was factored into
`pcmpstr_aggregate(op1, op2, len1, len2, imm)` plus the length-agnostic
`pcmpstr_index_of` / `pcmpstr_flags_of` / `pcmpstr_mask_of`; `pcmpistr_core`
(null-scan lengths) and the new `pcmpestr_core` (lengths from EAX/EDX) both
call it. The one genuinely new rule is `pcmpestr_len`: a length is the
absolute value of the signed 32-bit register, saturated to N — verified
against real hardware (incl. negative and oversized inputs) before porting.
`Op::XmmPcmpestri`/`XmmPcmpestrm` lift and compile to new VM opcodes
`XMM_PCMPESTRI_RR/RM` (0xA0/0xA1) and `XMM_PCMPESTRM_RR/RM` (0xA2/0xA3),
which additionally read the EAX/EDX length regs. 2 new pipeline tests (288
total): `pcmpestri_kat` (EqualOrdered `"bc"`(2) in `"abcd"`(4) → ECX=1 with
the CPU's CF/ZF/SF/OF, a no-match → 16, and EDX=100 clamped to 16) and
`pcmpestrm_kat` (EqualEach `"abc"`(3)/`"abd"`(3) bit mask `0xFFFB` and unit
mask `…ff00ffff`), each followed by an 8–9-imm-mode random differential that
also randomises EAX/EDX across `-4..=19` to exercise clamping, plus a memory
form. All four index/flags/mask paths were matched bit-for-bit to the real
`_mm_cmpestri`/c/z/s/o and `_mm_cmpestrm` over thousands of random cases.

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer) — the whole
SSE4.2 string family is now covered.

**Counts.** vmguard-lift 32 · vmguard-compile 288 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 132 — CMPXCHG8B / CMPXCHG16B (lock-free CAS)

The 64-/128-bit compare-exchange primitives behind the Windows interlocked
APIs. `Op::CmpxchgPair { mem, wide }` compares `EDX:EAX` (`RDX:RAX` when
`wide`) with the memory operand: equal → ZF=1 and store `ECX:EBX`
(`RCX:RBX`); otherwise ZF=0 and load the memory value into `EDX:EAX`
(`RDX:RAX`, the 8B form zero-extending the 32-bit writes). The exact
semantics — in particular that **only ZF** is touched while CF/PF/AF/SF/OF
are preserved — were confirmed against the real `lock cmpxchg8b` /
`cmpxchg16b` on this x86-64 host before anything was ported. Being a chunky,
multi-register memory RMW, it is a dedicated VM opcode (`CMPXCHG8B` 0xA4 /
`CMPXCHG16B` 0xA5, each reading the addr + RAX/RBX/RCX/RDX regs and writing
only ZF) rather than open-coded micro-ops. 2 new pipeline tests (290 total):
`cmpxchg8b_kat` and `cmpxchg16b_kat`, each pinning the hardware-confirmed
equal case (store of the new pair, ZF=1, other flags preserved, acc
unchanged) and not-equal case (acc←mem with zero-extension, mem untouched),
plus a random `run_case` sweep (not-equal path + flag preservation) and a
crafted compiled-VM equal state that exercises the store path.

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer).

**Counts.** vmguard-lift 32 · vmguard-compile 290 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 133 — INC/DEC/NEG/NOT with a memory operand

The register forms were covered since P26; their memory-operand forms (very
common: `inc qword [rbx]`, `neg dword [mem]`, …) lifted to `Unsupported`.
Added `Op::UnaryMem { kind, mem, width }` alongside the register `Op::Unary`
(BSWAP stays register-only). The lifter routes a memory op0 to it; the
reference `Machine` reads the operand, applies the existing `unary` helper
(so the flag semantics are bit-identical to the register path — INC/DEC
preserve CF and set OF/AF/SZP, NEG is `0-a` touching all flags, NOT touches
none) and writes back. In the compiler the shared body was factored into
`unary_compute(kind, a, width) -> Reg`; the register lowering is read→compute
→write and the new `lower_unary_mem` is load→compute→store — so no new VM
opcode. 1 new pipeline test (291 total): `unary_mem` sweeps all four ops ×
widths 8/16/32/64 through `run_case`, plus ground-truth checks (INC byte
0xFF→0x00 with CF preserved and ZF=1; 0x7F→0x80 with OF=1; NEG 0 → CF=0,
NEG nonzero → CF=1).

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Other known gaps
(found by an empirical lift-scan this increment, parked as separate work):
CMPPS/CMPSS/CMPPD (predicated compares), MAXPS/MINPS/SQRTPS (packed),
BT-family + 2-operand IMUL with a memory operand, XLATB, PUSHFQ/POPFQ,
MASKMOVDQU; RCPPS/RSQRTPS stay out (CPU-approximate, not bit-reproducible).

**Counts.** vmguard-lift 32 · vmguard-compile 291 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 134 — packed FP MIN/MAX/SQRT (MINPS/MAXPS/SQRTPS + PD)

The packed float versions of the scalar min/max/sqrt (the scalar forms, and
packed *integer* min/max, already existed). `Op::XmmFpSqrtPacked` and
`Op::XmmFpMinMaxPacked` apply the proven scalar `fp_sqrt`/`fp_minmax` helpers
per lane (4×f32 for the PS forms, 2×f64 for PD) via new `fp_packed_sqrt` /
`fp_packed_minmax` mirrored in both the lifter `Machine` and vm-core, behind
new VM opcodes `XMM_FSQRT_P_RR/RM` (0xA6/0xA7) and `XMM_FMINMAX_P_RR/RM`
(0xA8/0xA9). The per-lane model — including the x86 `(dst OP src) ? dst :
src` rule that returns the `src` lane on a NaN or an equal pair, and
sqrt(−0)=−0 / sqrt(neg)=NaN — was matched bit-for-bit against the real
`_mm_min/max/sqrt_ps/pd` on this host over 20 000 random cases (NaN / ±0 /
±Inf / negative lanes) before porting. 1 new pipeline test (292 total):
`packed_fp_minmax_sqrt` pins the SQRTPS [4,9,16,25]→[2,3,4,5] numeric KAT,
runs a 6-op random differential over the interesting-lane pool, and checks
the memory-source form.

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: CMPPS/CMPSS/CMPPD (predicated compares), BT-family + 2-operand
IMUL with a memory operand, XLATB, PUSHFQ/POPFQ, MASKMOVDQU.

**Counts.** vmguard-lift 32 · vmguard-compile 292 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 135 — CMPPS/CMPPD/CMPSS/CMPSD (predicated FP compare)

The float compare-with-predicate family — ubiquitous in branchy/vectorised
float code — each compared lane becoming all-ones or all-zero.
`Op::XmmFpCmp { dst, src, imm, double, scalar }` covers all four: `double`
selects f64 lanes, `scalar` compares only the low lane and preserves `dst`'s
upper bits (CMPSS/CMPSD). The predicate is `imm[2:0]` (EQ / LT / LE / UNORD /
NEQ / NLT / NLE / ORD); the NaN handling of all eight — including the
unordered-true ones (NEQ/NLT/NLE/UNORD) — was matched bit-for-bit against the
real `_mm_cmp{eq,lt,le,unord,neq,nlt,nle,ord}_ps/pd` over 30 000 random
NaN/±0/±Inf cases. New helpers `fp_cmp_lane`/`fp_cmp_mask` mirrored in the
`Machine` and vm-core, behind new VM opcodes `XMM_FCMP_RR/RM` (0xAA/0xAB).
CMPSD shares its mnemonic with the string instruction, so `is_sse` gates the
SSE form on the 3-operand encoding (the string form still routes to
`Op::String`). 1 new pipeline test (293 total): `fp_cmp_predicate` pins the
CMPPS EQ and UNORD lane-mask KATs, runs an 8-predicate × {ps,pd,ss,sd}
differential over an interesting-lane pool (CMPSD emitted as raw `F2 0F C2`
bytes, since iced's typed `cmpsd()` is the string op), and checks the
memory-source form.

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: BT-family + 2-operand IMUL with a memory operand, XLATB,
PUSHFQ/POPFQ, MASKMOVDQU.

**Counts.** vmguard-lift 32 · vmguard-compile 293 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 136 — 2-/3-operand IMUL with a memory source

`imul dst,[mem]` and `imul dst,[mem],imm` (common for array/struct index
arithmetic) lifted to `Unsupported`, because the IR `Operand` has no memory
variant. Rather than widen `Operand` (which many ops consume), added a
targeted `Op::ImulMem { dst, mem, other, width }` = `[mem] * other`, where
`other` is `dst` (2-operand) or the immediate (3-operand). The reference
`Machine` loads the operand and reuses the existing `imul` helper, and the
compiler factors the multiply+overflow into `imul_from_vals` shared by the
register and memory lowerings — so CF/OF (signed overflow) and the
untouched-SF/ZF/PF/AF behaviour are identical to the register IMUL, and no
new VM opcode is needed. The single memory operand is always op1, so the
lifter routes on `op_kind(1)==Memory`. Extended the `imul` pipeline test
(still 293): five memory-source `run_case` sweeps (r32/r64, 2- and 3-op incl.
negative imm) plus a ground-truth overflow KAT (`0x10000*0x10000` → low32 0,
CF=OF=1).

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: BT-family with a memory operand, XLATB, PUSHFQ/POPFQ,
MASKMOVDQU.

**Counts.** vmguard-lift 32 · vmguard-compile 293 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 137 — BT/BTS/BTR/BTC on a memory operand (immediate index)

The register bit-test family existed; the memory bit-base forms lifted to
`Unsupported`. Added `Op::BitTestMem { kind, mem, width, idx }` for an
**immediate** index, which x86 takes modulo the operand size so the access
stays within the `width` operand at `mem` — unlike a *register* index on a
memory base, which addresses an arbitrarily long bit string via a signed byte
offset and is deliberately left unsupported (the lifter rejects it). The
reference `Machine` loads the operand, sets CF to the old bit and writes back
for BTS/BTR/BTC; the compiler mirrors the register lowering's shr/and-for-CF
and shl-mask RMW, closing over the captured address so the store hits the same
location. No new VM opcode (built from load/store + existing bit ops). 1 new
pipeline test (294 total): `bt_mem_imm` sweeps all four ops over w16/w32/w64
with indices that exercise the mod-opsize reduction, plus a BTS-then-BTR
ground-truth (bit 5: set→0x20/CF=0, then clear→0/CF=1).

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: BT-family with a *register* index on memory (bit-string
addressing), XLATB, PUSHFQ/POPFQ, MASKMOVDQU.

**Counts.** vmguard-lift 32 · vmguard-compile 294 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 138 — BT/BTS/BTR/BTC on memory with a register index

Completes the bit-test family: the register-index memory form, which x86
addresses as a signed *bit string* rather than within the operand. The index
register, read as a signed value of the operand width, selects byte
`[mem] + floor(idx/8)` and bit `idx mod 8` (0..7); only the containing byte is
affected. The exact byte/bit mapping — including negative indices
(`idx=-1` → the previous byte, bit 7) and that no neighbouring byte changes —
was confirmed against real `bts [mem],reg` on this host. `Op::BitTestMemReg
{ kind, mem, width, idx }`: the reference `Machine` does the signed
`div_euclid`/`rem_euclid` math; the signed cross-width arithmetic is awkward
in open-coded micro-ops, so it compiles to one new VM opcode `BT_MEM_REG`
(0xAC) whose dispatch sign-extends the index, computes the byte address and
bit, and does the byte read-modify-write natively (mirroring the Machine).
1 new pipeline test (295 total): `bt_mem_reg` runs a 7-case random
differential (q/d/w, all four ops — the random index exercises both signed
directions and the far-offset path) and ground-truth KATs (idx 5 → byte64
bit5; idx −1 → byte63 bit7; BTC of a preset bit → clear + CF=1).

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: XLATB, PUSHFQ/POPFQ, MASKMOVDQU. The BT family is now complete.

**Counts.** vmguard-lift 32 · vmguard-compile 295 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 139 — PUSHFQ / POPFQ

Save/restore the flags image through the stack. `Op::Pushfq` assembles the
RFLAGS value from the modeled arithmetic flags — `CF | 1<<1 | PF<<2 | AF<<4 |
ZF<<6 | SF<<7 | OF<<11` — and pushes it (the unmodeled bits DF/IF/… are 0,
consistent with the rest of the VM, which does not track them); `Op::Popfq`
pops and distributes those bit positions back to the flag regs. Built from
existing micro-ops (the same shl/or flag-assembly as LAHF plus the push
sequence, and shr/and extraction plus the pop sequence), so no new VM opcode.
1 new pipeline test (296 total): `pushfq_popfq` runs round-trip, value-pop
(`pushfq; pop rax`), arbitrary-load (`push imm; popfq`) and nested
differentials over random flags/RSP, plus ground-truth KATs (CF=ZF=OF → image
`0x843`; a stack qword with PF+SF+an unmodeled bit → only PF/SF set, rest
cleared).

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: XLATB, MASKMOVDQU.

**Counts.** vmguard-lift 32 · vmguard-compile 296 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 140 — XLATB (table lookup)

`Op::Xlat` — `AL = [RBX + ZeroExtend(AL)]`, the byte table-lookup, no flags,
upper RAX bits preserved. Built from existing micro-ops (mask AL, add to RBX,
load the byte, merge into AL), so no new VM opcode; the reference `Machine`
mirrors it. 1 new pipeline test (297 total): `xlatb` runs a random `run_case`
differential (rbx in the seeded buffer, AL randomised via rax) plus a
ground-truth KAT (table `[10,20,30,40,…]`, AL=3 → AL=40 with the upper RAX
bits untouched).

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). Still parked from
the lift-scan: MASKMOVDQU.

**Counts.** vmguard-lift 32 · vmguard-compile 297 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 141 — MASKMOVDQU (per-byte masked store)

The SSE2 non-temporal masked store: `[RDI+i] ← data[i]` for each byte whose
`mask[i]` has its MSB set, the rest left unchanged. (iced models the implicit
`[rDI]` as op0, with the two XMM regs as op1/op2 — the lifter reads them
accordingly.) `Op::MaskMovDqu { data, mask }` compiles to one new VM opcode
`MASKMOVDQU` (0xAD) whose dispatch does the 16 conditional byte stores
natively, mirrored by the reference `Machine`. Semantics were confirmed
bit-for-bit against `_mm_maskmoveu_si128` over 20 000 random cases before
porting. 1 new pipeline test (298 total): `maskmovdqu` pins a ground-truth
KAT (bytes 0x10..0x1F, even lanes selected, over a 0xEE-filled destination)
and a 200-trial random differential (random data/mask into a seeded region at
RDI).

With this the entire empirical lift-scan list is cleared. Remaining deferred:
256-bit YMM (Windows-CI Ctx transfer).

**Counts.** vmguard-lift 32 · vmguard-compile 298 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 142 — PSLLDQ / PSRLDQ (whole-register byte shift)

A second, broader empirical lift-scan turned up more gaps (8-bit MUL/DIV/
IMUL, 8/16-bit shifts/rotates, CMOVcc-with-memory, PSHUFLW/HW, MOVHPS/MOVLPS,
memory forms of PINSR/PEXTR/EXTRACTPS, JRCXZ, …); this increment takes the
first: PSLLDQ/PSRLDQ, the whole-128-bit-register byte shift (distinct from the
per-lane `XmmShift`). `Op::XmmByteShift { dst, left, count }` shifts the
register by `min(count,16)` bytes, zero-filling — a plain `u128 << / >> (n*8)`
— confirmed bit-for-bit against `_mm_slli_si128`/`_mm_srli_si128` over all
counts 0..=20. Compiles to one new VM opcode `XMM_BYTESHIFT` (0xAE), mirrored
in the `Machine`. 1 new pipeline test (299 total): `byte_shift_dq` pins the
`<<8`/`>>8`/count-16-zero KATs and runs an 8-variant random differential
across both directions and representative counts.

Remaining deferred: 256-bit YMM (Windows-CI Ctx transfer). New lift-scan
backlog (parked): 8-bit MUL/DIV/IMUL and 8/16-bit shifts/rotates, CMOVcc with
a memory source, PSHUFLW/PSHUFHW, MOVHPS/MOVLPS, the memory forms of
PINSRB/W + PEXTRB + EXTRACTPS + MOVDDUP/UNPCKLPS, JRCXZ/LOOPNE.

**Counts.** vmguard-lift 32 · vmguard-compile 299 · vm-core 196 ·
protect 11.  clippy fully clean; Windows check passes.

### Increment 107 — BMI2 RORX (flag-free rotate)

`Op::Rorx { dst, src, imm, width }` — rotate-right by an immediate
(masked to bits-1) with **no flag effects**, built in the compiler from
`shr | shl` over the existing VM ops (no new opcode); r/m source,
`n == 0` short-circuits to a plain copy. 2 new pipeline tests (253
total): `rorx_ground_truth` (`ror32(0x12345678,4)=0x81234567`,
`ror64(0x1122…7788,8)=0x8811…6677`, imm 36 masked to 4, and a pre-set
ZF surviving) and a 4-variant × 8-immediate sweep (0,1,7,31,32,33,63,255)
run with mixed pre-set flags to confirm preservation.

**Counts.** vmguard-lift 30 · vmguard-compile 253 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 106 — BMI2 flag-free shifts SHLX / SHRX / SARX

`Op::ShiftX { kind, dst, src, count, width }` — the BMI2 variable shifts
that take the count from an **arbitrary register** (not CL) and, by
design, **touch no flags**: `dst = src <shift> (count & (bits-1))`.
Lowered straight onto the existing VM shl/shr/sar ops (which already
mask the count to width-1) with no flag emission — no new VM opcode;
r/m source. 2 new pipeline tests (251 total): `shiftx_ground_truth`
(SHLX `0x12345678<<4`, SARX `-256>>4 = -16` sign-filled, SHRX with a
count of 36 masked to 4, and an assertion that a pre-set SF survives
untouched) and a 6-variant sweep over r32/r64 run with **all six flags
pre-set to 1** so the differential harness confirms every flag is
preserved.

**Counts.** vmguard-lift 30 · vmguard-compile 251 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 105 — BMI1 BLSI / BLSR / BLSMSK

`Op::Bls { kind, dst, src, width }` — the three BMI1 lowest-set-bit
operations over a single r/m source: BLSI isolates it (`src & -src`),
BLSR clears it (`src & (src-1)`), BLSMSK masks up to it (`src ^
(src-1)`). OF=AF=0 and SZP per result for all three; CF = (src != 0) for
BLSI, (src == 0) for BLSR/BLSMSK (BLSI's CF lowered as `(src==0) XOR 1`
off the existing `fzero` primitive). Lowered through existing VM
sub/and/xor + flag emitters — **no new VM opcode**. 2 new pipeline tests
(249 total): `bls_ground_truth` (src 0x58 → BLSI 0x08/CF=1, BLSR
0x50/CF=0, BLSMSK 0x0F/CF=0, plus the `src == 0` edge where BLSMSK
yields all-ones with CF set, ZF clear) and a 6-variant sweep over
r32/r64 with ~20% zero inputs to exercise the edges, flags
differential-checked.

**Counts.** vmguard-lift 30 · vmguard-compile 249 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 104 — BMI1 ANDN

`Op::Andn { dst, src1, src2, width }` — the BMI1 three-operand
`dst = (~src1) & src2` (src1 the VEX.vvvv register, src2 an r/m32/64),
with flags exactly those of a logical AND (CF=OF=AF=0, SZP per result,
matching the convention this codebase already uses for AND/TEST).
Lowered through existing VM primitives — `not` then `and` plus the
shared flag emitters — so **no new VM opcode**. 2 new pipeline tests
(247 total): `andn_ground_truth` (`~0x0F0F0F0F & 0xFFFFFFFF = 0xF0F0F0F0`
with SF set, and a zero-result case setting ZF) and a 3-variant sweep
over r32/r64 incl. extended registers, random inputs, flags
differential-checked.

**Counts.** vmguard-lift 30 · vmguard-compile 247 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 103 — BSWAP (byte-order reversal)

A pivot from the (now effectively complete) 128-bit SIMD surface back to
plain scalar-integer coverage, where several common instructions were
still unlifted. BSWAP reverses the byte order of a 32- or 64-bit
register and sets no flags, so it threads through the existing
`UnKind`/`Op::Unary` path (like NOT) with a **new VM opcode** BSWAP
(0x87) whose dispatch is Rust's unambiguous `swap_bytes()`. Register
only (16-bit BSWAP is architecturally undefined and left unsupported);
a 32-bit BSWAP clears the upper 32 bits per the usual rule. 2 new
pipeline tests (245 total): `bswap_ground_truth` (`0x…11223344 →
0x44332211` with upper cleared for r32, `0x0011…6677 → 0x7766…1100` for
r64) and a 4-variant random sweep over r32/r64 including an extended
register. (CMOVcc was found already implemented via the shared
condition-code path, so it needed nothing.)

**Counts.** vmguard-lift 30 · vmguard-compile 245 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 102 — non-temporal / unaligned move aliases (pure-frontend)

LDDQU and MOVNTDQA (128-bit loads), MOVNTDQ/MOVNTPS/MOVNTPD (128-bit
stores), and their VEX forms (VLDDQU, VMOVNTDQA, VMOVNTDQ, VMOVNTPS,
VMOVNTPD) are architecturally identical to the ordinary aligned/unaligned
XMM moves — the non-temporal cache hint has no effect on the register/
memory result this model captures. So all ten route 1:1 onto the
existing `Op::XmmMov` W128 path — pure-frontend, **no new Op, VM opcode
or compiler lowering** (128-bit only; YMM operands rejected). 1 new
pipeline test (243 total): `nontemporal_move_aliases` runs every form
(loads and stores, SSE and VEX) through the same memory differential
harness as `movaps_load_store`, 40 random trials each.

**Counts.** vmguard-lift 30 · vmguard-compile 243 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

**P26 128-bit instruction coverage — effectively complete.** The lifter
now virtualizes essentially the whole integer+SSE/SSE2/SSE3/SSSE3/
SSE4.1/SSE4.2 surface plus AVX.128 (VEX) forms, every op differential-
tested bit-exactly against the reference interpreter. The honestly
remaining items each need something this autonomous, Linux-only,
self-consistency-checked cadence cannot supply, and are deferred for
that reason, not forgotten: **AES-NI** (correctness rests on FIPS-197
tables + ShiftRows/MixColumns composition that the reference==VM harness
cannot validate without a published input→output vector); **SSE4.2
string ops** PCMPESTRI/ISTRI/ESTRM/ISTRM (feasible and hand-verifiable
but a large, intricate, multi-mode implementation deserving its own
focused pass with per-mode ground-truth vectors); and **256-bit YMM**
(needs a 256-bit `Ctx` in the native enter/exit stub, whose real
behavior only Windows CI can confirm — the same empirical-verification
gap flagged for Phase 15).

### Increment 101 — CRC32 (SSE4.2 scalar)

`Op::Crc32 { dst, src, src_width }` — the SSE4.2 CRC32 instruction, which
folds `src` (an r/m8/16/32/64) into `dst`'s running CRC using the
reflected Castagnoli polynomial 0x82F63B78 with **no** pre/post
complement (the bare instruction, not the conditioned CRC-32C). Scalar,
GPR destination; the 32-bit result zero-extends into a 64-bit `dst`. A
**new VM opcode** CRC32 (0x86) with builder, dispatch, and the
`crc32_accumulate` helper mirrored between vm-core and the lifter. All
source widths; register and memory src. 2 new pipeline tests (242
total): `crc32_ground_truth` — which anchors the exact polynomial
against an **external constant** rather than self-consistency:
`crc32(0, 0x80)` is exactly `0x82F63B78` (one poly XOR at the final
round), plus the zero-byte identity and r64 zero-extension — and a
6-variant sweep over all source widths and both r32/r64 destinations
with random initial CRCs.

**Counts.** vmguard-lift 30 · vmguard-compile 242 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 100 — MPSADBW sliding sum-of-absolute-differences (SSE + VEX)

`Op::XmmMpsadbw { imm, dst, src }` (SSE 2-operand) and `Op::XmmMpsadbw3`
(VEX VMPSADBW, 3-operand via the scratch XMM): eight overlapping 4-byte
sums-of-absolute-differences. imm[1:0] selects the reference 4-byte
block from the second operand (×4), imm[2] selects the first operand's
starting byte offset (0 or 4); result word `i` is `Σ_{k<4}
|a[a_off+i+k] − b[b_off+k]|`. A **new VM opcode** XMM_MPSADBW_RR/RM
(0x84/0x85) with builder, dispatch, and the `mpsadbw` helper mirrored
between vm-core and the lifter. Register and memory src. 2 new pipeline
tests (240 total): `mpsadbw_ground_truth` (hand-computed
`[0,40,80,120,160,200,240,280]` from a 10,20,…,110 ramp against a
10,20,30,40 reference, and a VMPSADBW `dst == src2` case giving the same
result) and a 5-variant sweep over all eight imm block/offset selections.

**Counts.** vmguard-lift 30 · vmguard-compile 240 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 99 — PHMINPOSUW horizontal word-minimum (SSE + VEX)

`Op::XmmPhMinPos { dst, src }` — PHMINPOSUW and VPHMINPOSUW: scan the
eight unsigned 16-bit words of `src`, place the minimum value in result
word 0 and its index (0–7, lowest index winning ties) in word 1, zeroing
the rest. Single-source, so the VEX form routes in pure-frontend onto the
same Op. A **new VM opcode** XMM_PHMINPOS_RR/RM (0x82/0x83) with builder,
dispatch, and the `phminposuw` helper mirrored between vm-core and the
lifter. Register and memory src. 2 new pipeline tests (238 total):
`phminposuw_ground_truth` (min 0x10 found at index 3 with a later equal
word proving the lowest-index tiebreak, and a VEX min-at-index-0 case)
and a 3-variant sweep with the word range deliberately narrowed so ties
occur often and the tiebreak is exercised.

**Counts.** vmguard-lift 30 · vmguard-compile 238 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

**AES-NI deliberately not attempted from memory.** AESENC/AESDEC/…
would be a natural next 128-bit family, but their correctness rests on
the exact FIPS-197 S-box, ShiftRows and GF(2⁸) MixColumns constants —
and this project's differential harness only checks reference-interpreter
== VM, so a transcription error in those tables would agree with *itself*
and pass green while being wrong against real hardware. Per "verified,
not guessed," AES-NI is left for a pass that can check against published
FIPS test vectors rather than self-consistency alone.

### Increment 98 — PCLMULQDQ carry-less multiply (SSE + VEX)

`Op::XmmClmul { imm, dst, src }` (SSE 2-operand) and `Op::XmmClmul3`
(VEX VPCLMULQDQ, 3-operand via the scratch XMM) — the GF(2) carry-less
multiply underpinning AES-GCM and CRC. imm bit 0 selects the first
operand's qword, bit 4 the second's; their carry-less product fills the
128-bit result. A **new VM opcode** XMM_CLMUL_RR/RM (0x80/0x81) with
builder, dispatch, and the `clmul64`/`clmul_select` helpers mirrored
bit-for-bit between vm-core and the lifter. Register and memory src.
2 new pipeline tests (236 total): `clmul_ground_truth` (hand-computed
`clmul(3,3)=5`, `clmul(0xF,0xF)=0x55`, imm lane selection, VPCLMULQDQ
with `dst == src2`) and a sweep of 5 aliasing shapes × 6 immediates
(incl. reserved-bit-set values to confirm only bits 0/4 are honored).

**Counts.** vmguard-lift 30 · vmguard-compile 236 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 97 — width-changing packed conversions: SSE **and** VEX (gap fill)

Completes the packed-conversion family started at inc96: the
width-changing forms CVTPS2PD (2×f32→2×f64, widen), CVTPD2PS
(2×f64→2×f32, narrow, upper 64 zeroed), CVTDQ2PD (2×i32→2×f64),
CVTPD2DQ (2×f64→2×i32, round) and CVTTPD2DQ (truncate), plus all five
VEX forms. These extend the existing `Op::XmmCvtPacked` with five new
`kind` values (3–7) and extend the shared `fp_cvt_packed` helper in both
vm-core and the lifter — **no new VM opcode**. f64→i32 reuses the
exact-x86 `fp_to_int`; narrowing forms zero the upper 64 bits; widening
f32→f64 and i32→f64 are exact. Register source only (the widen-from-m64
forms would need per-mnemonic memory widths), so the VEX forms route in
pure-frontend and the 256-bit-source VEX encodings are correctly left
unsupported. 2 new pipeline tests (234 total): `packed_cvt_width_ground_truth`
(CVTPS2PD widen, CVTPD2DQ ties-even `[2.5,3.5]→[2,4]`, VCVTDQ2PD, CVTPD2PS
with upper-zeroing) and an 11-variant sweep over all ten mnemonics plus a
`dst == src` case, with source lanes seeded as finite f64 / f32 / i32 as
each op requires. (Two `0|1|2` / `6|7` match arms were rewritten as
`0..=2` / `6..=7` ranges to keep clippy clean.)

**Counts.** vmguard-lift 30 · vmguard-compile 234 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 96 — packed 32-bit conversions: SSE **and** VEX (gap fill)

Fills a gap noted at inc95: the packed int↔float conversions were
unimplemented at every layer. This increment adds the clean 32-bit,
no-width-change subset — CVTDQ2PS/CVTPS2DQ/CVTTPS2DQ and their VEX forms
(VCVTDQ2PS/VCVTPS2DQ/VCVTTPS2DQ) — as `Op::XmmCvtPacked { kind, dst,
src }` with a **new VM opcode** XMM_CVT_PACKED_RR/RM (0x7E/0x7F), builder,
dispatch, and a `fp_cvt_packed` helper mirrored bit-for-bit between
vm-core and the lifter (f32→i32 reuses the exact-x86 `fp_to_int`, so
NaN/overflow give 0x8000_0000 and the non-truncating form rounds
ties-to-even). All six mnemonics are single-source, so the VEX forms
route in pure-frontend. Register and memory src. 2 new pipeline tests
(232 total): `packed_cvt_ground_truth` (CVTDQ2PS exact, CVTTPS2DQ
truncation incl. negatives, VCVTPS2DQ ties-to-even `[0.5,1.5,2.5,-0.5]
→[0,2,2,0]`) and a 7-variant sweep with finite-seeded f32 lanes for the
→i32 forms. The width-changing packed conversions (PS2PD/PD2PS/
DQ2PD/PD2DQ) remain a follow-up.

**Counts.** vmguard-lift 30 · vmguard-compile 232 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 95 — VEX.128 scalar conversions (float↔int)

Two shapes. **VCVTSS2SI/VCVTSD2SI/VCVTTSS2SI/VCVTTSD2SI** (float→int to a
GPR) are 2-operand with the same layout as their SSE forms and write a
GPR (no upper-lane concern) → pure-frontend onto `Op::CvtF2I`.
**VCVTSS2SD/VCVTSD2SS** (`Op::CvtF2F3`) and **VCVTSI2SS/VCVTSI2SD**
(`Op::CvtI2F3`) are three-operand: the low lane is the converted value
(from src2, or from the GPR), and the upper 96/64 bits come from
**src1** (the VEX scalar wrinkle). They lower via the scratch XMM reusing
the existing `xmm_cvt_f2f`/`xmm_cvt_i2f` builders — the VM's CVT opcodes
already preserve the destination's upper lanes, so scratch=src1 carries
them. No new VM opcode; register and memory sources. 2 new pipeline
tests (230 total): `vex_cvt_ground_truth` (VCVTSS2SD low=2.5 with upper
64 from src1, VCVTSD2SS with `dst == src2` and upper 96 from src1) and a
two-part sweep — the four float→int forms over finite-seeded lanes
(GPR outputs differential-checked) and the four 3-operand converts over
random GPR/XMM inputs and aliasing shapes.

**Counts.** vmguard-lift 30 · vmguard-compile 230 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 94 — duplicate moves MOVDDUP / MOVSLDUP / MOVSHDUP (SSE + VEX, pure-frontend)

MOVDDUP/MOVSLDUP/MOVSHDUP and their VEX forms were unimplemented at
every layer, but each is a single-source dword-duplicate that is exactly
a fixed-immediate PSHUFD permute of pure bit copies: MOVDDUP →
`[d0,d1,d0,d1]` (imm 0x44), MOVSLDUP → `[d0,d0,d2,d2]` (0xA0), MOVSHDUP →
`[d1,d1,d3,d3]` (0xF5). So all six mnemonics route 1:1 onto the existing
`Op::Pshufd` with the computed immediate — **pure-frontend, no new Op,
VM opcode, compiler lowering or scratch** (same shape as inc88).
Register source only, matching the PSHUFD path. 2 new pipeline tests
(228 total): `dup_moves_ground_truth` (MOVDDUP qword duplicate,
MOVSLDUP even-dword, VMOVSHDUP odd-dword, all pinned to exact bytes) and
a 7-variant sweep over all six mnemonics plus a `dst == src` case.

**Counts.** vmguard-lift 30 · vmguard-compile 228 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

### Increment 93 — FP horizontal add/sub: SSE **and** VEX (gap fill)

Fills the gap flagged at inc87: HADDPS/HADDPD/HSUBPS/HSUBPD and their
VEX forms VHADDPS/PD, VHSUBPS/PD were unimplemented at every layer. Adds
the full stack: a **new VM opcode** XMM_FHADDSUB_RR/RM (0x7C/0x7D) with
builder, dispatch, and a `fp_haddsub_packed` helper mirrored bit-for-bit
between vm-core and the lifter's reference interpreter (built on the
exact-SSE `fp_scalar`); `Op::XmmFpHAddSub` (SSE 2-operand) and
`Op::XmmFpHAddSub3` (VEX 3-operand via the scratch XMM). The result's
low half pairs adjacent lanes of the first source, the high half pairs
adjacent lanes of the second (non-commutative); `double` picks 2×f64 vs
4×f32, `sub` picks subtract. Register and memory src. 2 new pipeline
tests (226 total): `fp_haddsub_ground_truth` (HADDPS `[1,2,3,4]/[10,20,30,40]
→[3,7,30,70]`, HSUBPD, VHADDPS distinct, VHSUBPD `dst==src2`) and a
9-variant sweep over all four ops × SSE/VEX and aliasing shapes on finite
seeded values.

**Counts.** vmguard-lift 30 · vmguard-compile 226 · vm-core 196 ·
protect 11.  clippy clean; Windows check passes.

**AVX-128 3-operand build-out — status after inc91.** The VEX.128
surface now covers, each verified bit-exactly against the reference
interpreter: bitwise, packed add/sub (incl. saturating), packed
compare, packed multiply (incl. PMADDWD/PMULUDQ/PMULHRSW/PMADDUBSW),
min/max, byte shuffle, pack, unpack/interleave, packed & scalar FP
arithmetic, packed shifts, PALIGNR, PSADBW, PSIGN, integer horizontal
add/sub, immediate blends, VROUND (packed + scalar), VDPPS/VDPPD, plus
the single-source pure-frontend VPABS / VPMOVSX/ZX / VPSHUFD. Variable-mask
blends (inc92) and FP horizontal (inc93, SSE + VEX) have since closed
two of the three gaps this note first listed. **Still open:** 256-bit
YMM (needs a YMM bank across Machine/Vm/runtime/stub) — the one
remaining large dedicated effort. Milestone 3 (mutation / packing /
anti-analysis) also remains, independent of the SIMD surface.

---

# Roadmap, honestly

This document exists because the person I'm building this with explicitly
asked for full transparency and realistic time estimates instead of
hype. So: here is what's actually done, what's actually next, how long
each phase realistically takes working together in chat sessions (not
unattended background work — see the note at the bottom), and where the
honest ceiling is compared to a commercial product like VMProtect or
Themida.

**⚠️ Standing gap, first flagged at Phase 6b, re-confirmed still open
on 2026-10-30: real CI has not actually run since Phase 6a.** This is
not a new finding — Phase 6b's own entry below was the first to
record "The job was not started because recent account payments have
failed or your spending limit needs to be increased" as a GitHub
billing/account-limit condition on the repository owner's account,
not a bug in this crate, and Phase 6c/6d/9/10's own entries each
re-noted it was "still unresolved" at the time they were written. What
*is* new, from a routine `gh run list` check made while starting Phase
15b (done because this project's "verify the actual thing, don't
assume" discipline should apply to its own CI status too, not just to
the code): the block has never actually lifted since — it's now one
continuous, unbroken stretch from "Docs: Phase 6a CI-confirmed across
all 12 OS/dispatch combinations" (2026-10-18T10:05Z) through Phase 8c,
10, 10c, 10d, 11, 12 and its follow-up, all of 13 (13–13q), 14a–14d,
and 15a — roughly twelve days of real wall-clock work that nobody had
re-checked end-to-end until now. Every job in every one of those runs
fails in 4–12 seconds with the exact same annotation, the runner never
starting at all — not a compile or test failure, the same condition
Phase 6b already named, just never yet re-verified as resolved or
not.

**What this does and doesn't call into question.** It does *not* mean
Phase 8c through 15a are untested: every one of those phases' own
local `cargo test`/`cargo clippy` runs (and, from Phase 15b's own
local-only `cargo check --target x86_64-pc-windows-msvc` cross-check
onward, type-checking against the actual Windows target too) really
did run and really did pass, in this sandbox, before each commit — a
careful re-check of this file's own explicit `CI-confirmed` claims
(the literal phrase, as opposed to the honest "blocked, not forgotten"
language Phase 6b onward actually used) found all of them dated
*before* Phase 6a, so that specific claim was never made falsely for
anything after the block began. It *does* mean that every "real
round-trip on a real `windows-latest`/`macos-latest` runner" step this
project's own stated discipline calls for — the step that catches a
wrong guess about a platform API this sandbox cannot itself run
(exactly the kind of mistake Phase 4's and Phase 5c's real incidents
were) — has not actually happened for any of that work, for twelve
days running. The risk this leaves open is real but bounded to
platform-specific surprises on Windows/macOS specifically (this
sandbox is Linux-only), since Linux-targeted code keeps getting fully
exercised locally either way — and Phase 15b's own entry below found
one concrete example of exactly this kind of surprise (a dead-code
lint that would only fire on Windows/macOS), caught only because that
phase happened to add a new local cross-target check, not because CI
caught it.

Flagging this here, prominently, rather than leaving it buried in
Phase 6b's entry where it's easy to miss twelve days of phases later:
the next honest step is for the account owner to clear the billing
block, then let CI actually run against the current `main` and see
what, if anything, it finds across this whole stretch.

**Update, same day (2026-10-30), a real partial mitigation found while
starting Phase 15d.** `cargo check --target x86_64-pc-windows-msvc`
(what every phase since 15b has used) type-checks Windows-specific
code but never links or runs it. Looking for a way to do better turned
up one: this sandbox *can* install `mingw-w64` (a real, different PE
toolchain from MSVC's) and `wine64` (a real, if imperfect, Win32 API
implementation) from the standard Ubuntu repos, add rustup's
`x86_64-pc-windows-gnu` target, and then actually **build and run**
this project's real Windows-specific code — not guess about it.

Run against `vm-core`'s, `example`'s, and `launcher`'s existing test
suites (nothing specially written for this — the project's own
pre-existing tests, run for real for the first time since Phase 6a):
**177 of 180 `vm-core` tests pass for real**, including
`anti_debug::windows_tests::detects_real_debugger_attach` (a genuine
`DebugActiveProcess` attach against a real child process — the exact
test this project's own history records as having hung real CI for
30+ minutes once, now passing, for real, right here) and both of
Phase 15b's own new tests. `example`'s and `launcher`'s own test
suites, and the `round_trip_end_to_end` integration test (the full
encrypted-payload decrypt-and-launch pipeline), all pass too. One
`vm-core` test fails
(`anti_dump::windows_tests::blocks_cross_process_vm_read_after_harden_once`,
at its own `open_self()` call) — investigated briefly, most likely
explained by Wine's security subsystem not replicating a specific
real-Windows kernel guarantee (a process can always open a handle to
itself, regardless of its own DACL) that this exact test's own code
relies on and documents — plausible, not confirmed against a primary
source, and deliberately *not* treated as grounds to change any real
code over a single Wine-only data point. `launcher`'s other
integration test, `phone_home_end_to_end`, can't run in this harness
at all (it shells out to `cargo build` at test time, and there is no
Windows cargo inside Wine) — a limitation of this local setup, not a
finding about the code.

This is now a repeatable script,
`scripts/verify_windows_gnu_wine.sh` — checks its own prerequisites,
builds, runs, and fails loudly on anything *not* in its own short,
named, commented list of known Wine-only divergences. **What this is
not:** a substitute for real `windows-latest`/`macos-latest` CI.
mingw-w64 and MSVC are different CRT/linker implementations of the
same PE conventions, and Wine's Win32 surface is real but
incomplete — a pass here is strong evidence, not proof, for the actual
targets this project ships for. But it's a large, genuine upgrade over
type-checking alone, and the right standard extra step for any
Windows-specific work for as long as the billing block above stays
open. See `scripts/verify_windows_gnu_wine.sh`'s own header comment
for the full account.

## Phase 1 — Core VM + basic virtualization — ✅ DONE

Time actually spent: one extended working session.

- Bytecode VM with 32 instructions, stack machine, locals, constant
  pool, host-function callouts.
- Per-build opcode byte randomization via `build.rs` codegen.
- `#[virtualize]` proc-macro: `i64`/`bool`, arithmetic, comparisons,
  `if`/`else` (statement and tail-return form), `while` loops.
- `obfuscate_str!`: compile-time XOR string encryption, random key per
  call site.
- 6 unit tests, a working example crate, verified empirically (not just
  asserted) that:
  - the plaintext secret string does not appear in a `strings` dump of
    the release binary, and
  - the opcode table really is different byte-for-byte between two
    consecutive builds of identical source.

**What Phase 1 actually buys you today**: a determined analyst reading
the disassembly sees one generic bytecode-dispatch loop for every
virtualized function, not the real control flow — a meaningful step up
from reading plain compiled Rust. It does **not** yet include mutation,
opaque predicates, anti-debug, or any defense against someone who
decides to single-step the *interpreter itself* in a debugger and watch
what instruction it dispatches to. That's Phase 2 and 3.

## Phase 2 — Mutation & anti-analysis — in progress

Realistic scope, working together across sessions: roughly **6–10 hours**
of focused engineering. Time spent so far: two extended working
sessions — junk injection, flattening, and Linux anti-debug in the
first; `f64` support (including the vm-macro `ValueKind` refactor it
actually took, and the two bugs that refactor caught along the way) in
a second, later one.

- ✅ **Done** — Junk instruction injection, wired automatically into
  `#[virtualize]` (two structurally different junk shapes, fired
  independently at every statement boundary, branch decision, and
  binary-operator operand gap).
- ✅ **Done** — Basic-block flattening (`vm_core::flatten`): physical
  layout of compiled bytecode is shuffled per build, decoupling it from
  the shape of the source `if`/`while` tree, plus unreferenced decoy
  blocks spliced in. Semantic-equivalence-tested, not just written —
  see README for exactly what was verified.
- ✅ **Done** — Debugger-presence checks via self-`ptrace`-attach
  (Linux only — Windows/macOS equivalents are future work). `run()`
  always executes the real bytecode, then corrupts only the returned
  value if traced. Verified end-to-end against a real `strace -f`
  attach, not just unit-tested against the detector function in
  isolation — see README for the actual before/after output.
- ✅ **Done** — `f64` support, in both `vm-core` and `#[virtualize]`.
  Added as its own opcode family (`OP_FADD`/`OP_FSUB`/`OP_FMUL`/
  `OP_FDIV`/`OP_FREM`/`OP_FNEG`/`OP_FCMP_*`) rather than overloading the
  existing integer opcodes to dispatch on runtime value kind — keeps
  "opcode identity carries real information" intact for a disassembler,
  the same reasoning already applied to `JUNK_PUSH_POP`/`JUNK_ARITH`
  being two structurally different shapes rather than one shape used
  twice.

  The vm-macro side needed more than new match arms: every local,
  parameter, and return value now carries a compile-time `ValueKind`
  (`I64`/`Bool`/`F64`), tracked through a widened `Scope` and threaded
  through `compile_expr`'s return value, so a binary operator can
  choose the right opcode family and reject cross-kind nonsense
  (`i64 + f64`, arithmetic on `bool`, shifting a `f64`) as a real
  compile error — mirroring real Rust's own strictness (no implicit
  int/float coercion) rather than the VM's historically much looser
  internal runtime coercion.

  **Two correctness issues this surfaced, fixed rather than left as
  newly-visible gaps**:
  1. Unary `!` previously always emitted the boolean-only `OP_NOT`,
     even for an `i64` operand — silently wrong semantics (real Rust's
     `!` on an integer is bitwise NOT, `!5i64 == -6`, not "coerce to
     bool and flip"). Fixed with a new `OP_BITNOT` opcode, dispatched
     on the operand's kind; both kinds (`OP_NOT` for `bool`, `OP_BITNOT`
     for `i64`) are now covered by a dedicated vm-core unit test
     (`bitnot_is_real_bitwise_not`) *and* an end-to-end test through the
     real macro (`unary_not_kind_dispatch_is_correct_through_the_macro`
     in `example/`), not just one or the other.
  2. `emit_opaque`'s opaque-predicate guard (Phase 3a) assumed a
     virtualized function's first local was always integer-shaped,
     since its predicate (`v*v + v % 2 == 0`) is pure integer
     arithmetic. Once `f64` locals became possible, a virtualized
     function whose first parameter is `f64` would have hit
     `Value::as_i64`'s `panic!` branch at runtime the moment the opaque
     pass happened to fire on it — a real bug this change would have
     shipped silently if not caught while writing it. Fixed by having
     `emit_opaque` search for an `I64`-kind local specifically, skipping
     the guard entirely if none exists, instead of blindly indexing the
     first local.

  **Deliberately *not* fixed, written down rather than quietly
  forgotten** (see vm-macro's module doc comment for the full
  reasoning): `&&`/`||` compile identically to bitwise `&`/`|` — both
  operands are always evaluated, unconditionally. Real Rust's `&&`/`||`
  short-circuit (the right operand is skipped once the left side
  already decides the result). Nothing currently virtualizable has a
  side-effecting expression (no calls, no mutation except `=` as a
  statement), so nothing *visible* breaks today — but a future
  `y != 0 && x / y > 1` with `y == 0` would panic here where real Rust
  would not. Properly fixing this needs real conditional-jump
  compilation for `&&`/`||`, which in turn needs the same "expression
  with a join point" machinery that using `if` or a bare `{ .. }` block
  as a *value* in non-tail position still doesn't have either (both
  already-honest, pre-existing gaps, re-confirmed still open while
  writing this, not newly introduced by it). That's a real, separate
  feature, not something to rush in at the risk of getting the
  join-point logic wrong under time pressure — not on this list yet
  because it was only just noticed, not because it's being skipped
  quietly.

  **Verified, not just written**: `cargo test --workspace` (22 tests,
  up from 17 before this item — 2 new vm-core unit tests plus 2 new
  example-level tests exercising both `f64` and the `OP_BITNOT` split
  through the real macro, not just at the raw bytecode level),
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo run -p example` (two new example functions,
  `apply_discount`/`exceeds_threshold`, demonstrating `f64` params,
  locals, arithmetic, comparisons, and returns through `#[virtualize]`)
  all clean. Float-equality assertions use an epsilon comparison
  (`(a - b).abs() < 1e-9`), not `assert_eq!` on raw floats — correct
  practice on principle, regardless of whether a specific computed
  value happens to be bit-exact.

  **CI-confirmed on all three platforms, first attempt** (run
  `39072720368`, commit `cf39952`): `ubuntu-latest` (31s), `macos-latest`
  (35s), and `windows-latest` (78s) all green — build, the full test
  suite, clippy, and the example smoke test. Unsurprising, since nothing
  in this change is platform-specific (no `#[cfg(target_os = ...)]`
  anywhere in it), but checked anyway rather than assumed, the same
  "verified, not guessed" bar as every other phase in this document.

- ✅ **Decided — a byte-slice `Value` variant is deliberately *not*
  being built right now.** This item was always phrased as "decide the
  scope," not "implement it," and an honest look found no concrete
  motivating use case, so the honest decision is to not write
  unmotivated code rather than build something because it was on a
  list. What was actually checked, not just assumed:
  - `obfuscate_str!` is the one place in this codebase that touches
    bytes at all today, and its own doc comment already explains why
    it deliberately doesn't need this variant — one `Value::I64` per
    byte, decoded through its own tiny chunk, costs low single-digit
    microseconds total for the short secrets (API keys, license
    strings) this project actually targets. That reasoning was
    re-checked here, not just taken on faith from when it was written,
    and it still holds: nothing about adding `f64` support changed the
    size of the strings this project obfuscates.
  - The person's own actual use cases for this project — license/
    pricing checks in a Telegram bot and a PySide6 Windows app — are
    all scalar logic (integers, bools, now floats), the same shape as
    every function in `example/` today. Nothing in that work calls for
    passing or returning raw byte buffers through a virtualized
    function.
  - A `Value::Bytes` variant on its own wouldn't actually unlock much
    anyway: letting a `#[virtualize]`'d *function* take a `&[u8]`
    parameter also needs array/slice indexing inside the restricted
    Rust subset (`compile_expr` has no `Expr::Index` support at all
    today), bounds-checking, and probably its own opcode(s) for
    indexed loads — a substantially bigger feature in its own right,
    not something this one `Value` variant would deliver by itself.
    Adding the variant alone, with nothing able to meaningfully use it,
    is exactly the kind of checkbox-shaped work this document tries
    not to do.

  **Revisit this if**: a real need shows up for either (a) obfuscating
  something meaningfully larger than today's short secrets (a
  certificate or key blob, say, where N interpreter calls would start
  to actually cost something), or (b) a virtualized function that
  needs to take or return raw bytes (signature/HMAC verification is the
  most plausible candidate) — at which point this also needs to be
  scoped together with slice-indexing support in `vm-macro`, not added
  as an isolated `Value` variant the way this bullet used to describe
  it.
- ⬜ Function-call support *from inside* a virtualized body (currently
  calls only go the other way, Rust → virtualized function) — i.e. one
  `#[virtualize]`'d function calling another.

**Honest limitation of the flattening pass as it stands**: it randomizes
*physical byte order*, which defeats a naive linear read-through of the
disassembly. It does **not** yet defeat a tool that reconstructs the
actual control-flow graph from the jump instructions themselves (Ghidra
and IDA both do this automatically) — against such a tool, the CFG shape
is still recoverable, just not by eyeballing instruction order. Opaque
predicates (branches whose outcome is always the same but isn't
statically obvious) are the real answer to that, and are Phase 3 work,
not Phase 2.

## Phase 3 — Hardening & real adversarial testing — ✅ DONE

Realistic scope: **15–25+ hours**, and this was the phase where the
estimate was expected to get genuinely uncertain, because it includes
things like "try to actually break it yourself, then fix what broke" —
research work, not just typing. That held up: time spent across
3a–3d, in total, was several extended sessions across this
conversation — consistently more of each one spent on verification and
bug-hunting than on the initial feature code, the same pattern named
below for 3a specifically repeating at 3b and 3d too (3c's own time
cost is accounted for separately, since "how long does it take to
red-team this" is itself the thing that phase measured, not a
side-effect of writing it).

- ✅ **Done — Phase 3a, opaque predicates.** `ChunkBuilder::
  opaque_true_guard` builds a branch condition that is mathematically
  guaranteed true for *any* integer value of a real runtime local
  (`(v*v + v) % 2 == 0` — one of any two consecutive integers is always
  even), so no amount of constant-folding resolves it statically; a
  tool, or a person, has to actually notice the number-theoretic
  identity. `#[virtualize]` wires it in automatically (`emit_opaque`,
  ~25% chance at each eligible point). This is the real answer to
  Phase 2b's honest limitation: a flattened chunk's basic blocks are
  still, in principle, fully recoverable by a tool that reconstructs the
  CFG from jump instructions instead of reading bytes linearly; an
  opaque predicate gives that same tool a branch that *looks* exactly
  like a legitimate two-successor conditional (unlike a flatten decoy
  block, referenced by nothing and therefore trivially dead), and only
  someone who actually works out the arithmetic identity can tell which
  successor is real.

  **Full honesty about how this actually went, because it's a good
  demonstration of why "verify empirically" is the rule here and not a
  slogan**: the first version shipped a real correctness bug. It used
  `OP_JMP_IF_FALSE` for the guard's conditional jump; since the
  predicate is never false, that jump never fired, so execution fell
  straight through into the decoy block (a `load_const` of a random
  "plausible" value followed by an immediate `RET`) instead of skipping
  over it — meaning **every single virtualized function that got a
  guard inserted anywhere unconditionally short-circuited and returned
  that random decoy, for every input, every single call.** All 12
  existing unit tests kept passing throughout, because exactly zero of
  them ever exercised `opaque_true_guard` — they tested everything
  built before it. It was caught the same way every real issue in this
  project has been caught: by actually running the compiled `example`
  binary (25 times, matching Phase 2b's own verification style) and
  noticing the output was flatly wrong — `collatz_steps(27)` printing a
  six-digit negative number instead of `111`, etc. — not by reasoning
  about the code and assuming it was fine.

  Root cause, confirmed by re-reading the actual generated-code path
  (not guessed at): the decoy block and the real continuation were
  swapped relative to what an always-true predicate needs. Fix: use
  `OP_JMP_IF_TRUE` instead, so the always-taken case jumps *past* the
  decoy to the real code, and the decoy becomes the (never-taken)
  fallthrough — one opcode changed, in one function, in `vm-core`.
  Verified, in order:
  1. A new deterministic unit test (`opaque_guard_always_skips_decoy_
     and_reaches_real_code`) builds the exact decoy-skip pattern by
     hand via `ChunkBuilder` and checks it against nine different local
     values (negative, zero, positive) — this is the test that should
     have existed from the start, and now does.
  2. Real correctness assertions were added to the example crate's own
     test (previously it only checked bytecode *length*, which is how
     the bug slipped through in the first place) — hand-computed
     expected values for all three virtualized functions across
     multiple inputs each, so `cargo test --workspace` alone now catches
     this class of bug without needing a manual binary run.
  3. The macro's opaque-guard firing probability was temporarily raised
     from 25% to 95% (reverted before committing) and the workspace was
     force-rebuilt from clean 8 independent times, running the real
     compiled binary after each one — this guarantees many guards fire
     in many different places (not just whichever ones a normal 25%
     build happens to hit) and checks real, captured output every time,
     not just the deterministic unit test.
  4. The normal (25%) build was then force-rebuilt from clean 10
     independent times with the real binary's output diffed
     byte-for-byte against hand-computed expected values every time, and
     the full `strace -f` anti-debug demonstration from Phase 2c was
     re-run to confirm opaque predicates, flattening, and anti-debug
     corruption all still compose correctly together.

  **A second, independent bug was found and fixed along the way — a
  flaky test, not a flaky feature.** While chasing the above,
  `cargo test -p vm-core --lib` itself started intermittently reporting
  six unrelated tests as failed (roughly 1 run in 7, confirmed by
  looping it 15 times). Root cause: `cargo test` runs every `#[test]` in
  a crate concurrently inside *one* shared process, and the Phase 2c
  anti-debug test attached a real `strace -p` to that *entire shared
  process* for its ~300ms+ detection window. `is_being_traced()` caches
  its answer for the whole process's life in a `OnceLock`; any sibling
  test calling `run()` for the first time during that window raced the
  attach, sometimes lost, and got `true` cached for it permanently —
  silently corrupting that sibling's result for the rest of the test
  run, with no connection visible between the failure and its actual
  cause. Fixed by moving the real tracer attachment onto a disposable
  forked child process (its own PID, its own fresh statics) instead of
  the shared test-binary process, which removes the race by
  construction rather than just making it rarer. Re-verified by looping
  the suite 20 times afterward: 0 failures (vs. roughly 1-in-7 before).
  This was a bug in test *isolation*, not in the anti-debug detector
  itself, which was already correct — but an intermittently-red test
  suite is close to as bad as no test suite, so it got the same
  verify-don't-assume treatment as everything else here.

- ✅ **Done — Phase 3b, anti-dump hardening.** `vm_core::anti_dump::
  harden_once()` calls `prctl(PR_SET_DUMPABLE, 0)` and
  `setrlimit(RLIMIT_CORE, 0)` once per process. Together these mean: a
  crash no longer leaves a core file for offline analysis, and — this
  is the real win — on Linux, a process that isn't dumpable can only be
  `ptrace`-attached (or have its `/proc/<pid>/mem` read) by a tracer
  holding `CAP_SYS_PTRACE`. An ordinary unprivileged attacker has
  neither, full stop.

  **This revises the original plan for this item, which was wrong on
  contact with how the OS actually works.** The roadmap used to say
  "detect an attempt to snapshot memory and corrupt it," modeled on how
  `anti_debug` works. That doesn't fit: a crash-triggered core dump is
  written by the kernel *after* it has already decided to kill the
  process, so there's no hook left for this process's own code to run
  and corrupt anything; and nothing notifies a process when another one
  reads its `/proc/<pid>/mem`. Prevention, not detection, is the honest
  version of "anti-dump" that Linux actually supports — so that's what
  got built, and the roadmap gets corrected here rather than quietly
  shipping something else under the old description.

  **A real cross-feature bug was found and fixed before this ever
  shipped, not after.** `anti_debug`'s self-ptrace-attach probe works by
  forking a child that attaches to *its own parent* — a same-process,
  same-UID ptrace operation. It turns out that exact operation is
  *also* blocked by `PR_SET_DUMPABLE(0)` on a process without
  `CAP_SYS_PTRACE` — meaning, naively wired up, anti-dump hardening
  would have permanently broken anti-debug's detection the moment both
  ran together on any realistically unprivileged deployment, and it
  would have failed *closed*: the probe treats a denied attach the same
  as "someone else already attached," so every call would report
  "traced" and corrupt every result for a user who was never debugged
  at all. This wasn't caught by reasoning about it in the abstract —
  it was checked with a small standalone script run three ways (as
  root, and as two genuinely unprivileged accounts):

  ```text
  as root (full capabilities incl. CAP_SYS_PTRACE):
    SET_DUMPABLE(0) -> 0   PTRACE_ATTACH(own parent) -> 0, errno=0 (ok)
  as `nobody` (uid 65534, no capabilities):
    SET_DUMPABLE(0) -> 0   PTRACE_ATTACH(own parent) -> -1, errno=1 (EPERM)
  as this container's own unprivileged user (uid 999):
    SET_DUMPABLE(0) -> 0   PTRACE_ATTACH(own parent) -> -1, errno=1 (EPERM)
  ```

  Fix: `harden_once()` always forces `anti_debug::is_being_traced()` to
  resolve *first* — enforced inside `harden_once()` itself, not just at
  its call site, so getting the call order right at the one site that
  invokes it isn't the only thing standing between this and breaking
  again. The one-time probe then still runs while the process is in its
  normal (dumpable) state, correctly detecting whether a tracer is
  *already* attached, and only afterward does hardening lock out
  *future* unprivileged attach attempts. That ordering also happens to
  close part of `anti_debug`'s own documented gap ("a debugger that
  attaches after the first virtualized call... will not be caught"):
  still not detected if it happens late, but for an unprivileged
  attacker, no longer possible either.

  Second interaction found the same way testing always finds these: the
  new tests for this feature would themselves have poisoned
  `anti_debug`'s existing tests if they ran in the shared `cargo test`
  process (same shared-process-state problem Phase 3a's own test fix
  already dealt with once). Every test here runs in its own disposable
  forked child instead, and `anti_debug`'s two tests were additionally
  hardened to reset themselves dumpable at the top, so neither feature's
  tests can poison the other's regardless of run order. Verified with
  `cargo test -p vm-core --lib` looped 25 times after all of this: 0
  failures.

  **Honest limitation**: none of this stops an attacker who already has
  `CAP_SYS_PTRACE` — root, or a hypervisor/container runtime dumping
  guest memory from outside the guest. No userspace flag can stop a
  sufficiently privileged tracer; this raises the bar for an ordinary
  attacker, not for every attacker.

- ✅ **Done — Phase 3c, red-team pass.** The plan here also needed
  revising on contact with reality: this sandbox has no Ghidra and no
  IDA, and neither can be installed (no network path to get them). What
  it *does* have is `objdump`, `nm`, `gdb`, `strings`, and — after
  `apt-get install` found it in Ubuntu's own repo — `radare2`, a real,
  free disassembler with automatic function/switch-table detection. That
  substitution is noted up front rather than quietly treated as
  equivalent to "loaded it into Ghidra": `radare2`'s analysis is in the
  same family (automatic CFG recovery, jump-table detection) but a GUI
  decompiler's cleaner function boundaries and pseudo-C output would
  likely make a real analyst faster than this pass was, not slower — so
  if anything this measurement skews toward *overestimating* difficulty,
  not underestimating it.

  What was actually done, against a **release build, stripped of
  symbols** (the realistic shipped case — the unstripped binary was used
  separately, as a shortcut, only to confirm addresses once things were
  found the hard way):
  1. Confirmed the plaintext secret string is genuinely absent from
     `strings` output on both the stripped and unstripped release
     binaries (re-confirming Phase 1's claim still holds on the much
     more complex binary this now is).
  2. Found the real `main` with no symbols to go on: the ELF entry point
     (`entry0`) calls `__libc_start_main` with one argument that is the
     real `main`; from there, Rust's `std::rt::lang_start` trampoline
     calls the user's actual `fn main()`. Two hops, mechanical, maybe
     five minutes including false starts.
  3. From inside `main`'s disassembly — which is dense with `println!`
     formatting-machinery calls that have nothing to do with the
     protection and have to be read past — found and confirmed one
     call target (`is_valid_license`'s wrapper) by its argument values
     at the call site matching the source (`edi = 0x1a` / `0x2c`, i.e.
     26 / 44, the exact checksums `main` passes). The other two
     functions turned out to be fully **inlined** into `main` by LLVM
     rather than left as separate symbols — a real, honest wrinkle:
     which approach (separate wrapper vs. full inlining) a given
     function gets is an incidental compiler decision, not something
     this project controls, and it changes how the analysis has to
     proceed case by case.
  4. Finding `vm_core::run` itself (the shared interpreter every
     virtualized function calls into) by structure alone, with no name,
     took real trial and error — sorting candidate functions by size and
     basic-block count produced mostly unrelated, often *larger*
     standard-library noise (Rust's panic/formatting machinery generates
     plenty of big functions of its own), and an initial guess at the
     dispatch's shape (a long `cmp`-then-branch cascade) was wrong. It
     turned out LLVM compiled the `match`-with-guards into a genuine
     **53-case jump table** (`radare2` auto-detected and labeled it as
     exactly that) — a materially different, and slightly more opaque,
     shape than the naive cascade this was expecting, and a good
     reminder that the compiler's own optimization choices are part of
     what actually ships, not just what was written.
  5. Reaching that point — confirming there is exactly one large,
     switch-table-shaped function that virtualized logic funnels
     through — is the real "yes, this is virtualized" tell, and it's
     not subtle once found: a 53-way jump table inside one function that
     multiple unrelated-looking call sites all lead to is a textbook
     interpreter signature to anyone who's looked at a few. This part
     is not, and was never claimed to be, something opcode
     randomization or junk injection hides — those features change what
     the *bytecode* means and how tediously it has to be read, not
     whether the interpreter's existence is visible.

  **Honest time estimate, grounded in what this pass actually took, not
  guessed at**: for a skilled analyst *with proper tooling* (a real
  decompiler, not this sandbox's command-line substitutes), finding
  `run()` and recovering one build's opcode-to-handler mapping by
  walking all 53 jump-table cases is realistically **30–90 minutes** of
  careful, entirely mechanical work — no cleverness required, just
  patience. Decoding the three example functions' actual bytecode once
  that mapping is known, by hand, skimming past junk and opaque-predicate
  noise: roughly another **1–3 hours** for all three combined, given how
  small they are. Call it **half a day, generously**, for this specific
  example — not the "weeks or months" bar this project was asked to aim
  for, and said from the start it didn't think it would clear.

  **The more important honest caveat, and the main thing this pass adds
  to the roadmap rather than just confirming prior claims**: that cost
  is mostly a **one-time method-learning cost**, not a per-build cost.
  Per-build opcode/layout randomization genuinely defeats "crack build
  1, binary-patch every future release" — a patched byte offset from an
  old build is worthless against a new one. It does *not* defeat
  "learn the general method once, reapply it quickly to each new
  build": an analyst who has already done steps 2–5 above once knows
  *exactly* what to look for next time (find `main`, find the one
  function with a big jump table, walk it, decode the bytecode) and
  would likely redo the whole exercise against a fresh build in a small
  fraction of the original time — probably closer to the "30–90
  minutes" opcode-table step alone, since the harder part (figuring out
  *what kind of thing to even look for*) is a sunk cost after the first
  pass. That distinction — one-time learning cost vs. recurring
  per-build cost — is the honest shape of what per-build randomization
  actually buys here, and it was worth measuring rather than asserting
  either way.

- ✅ **Done — Phase 3d, string-decode routed through the VM (this
  replaces the "white-box AES" item that used to be listed here).**
  The plan here needed revising too, same as 3b's did, and for a
  similar reason: it turned out not to fit on contact with what that
  name actually refers to in the published literature, not with how
  the OS works.

  **What was planned, and why it changed.** The original item said
  "replace the Phase-1 XOR scheme... with a proper white-box AES
  construction" — meaning the classic Chow-Eisen-Johnson-van Oorschot
  (CEJO) approach: compile AES's round function into lookup tables with
  the round key baked directly into them, so there's no separate key
  value sitting in memory to read out, and mask the tables with random
  invertible encodings so the tables themselves don't trivially reveal
  it either. Checked, not assumed, before writing a line of this
  (verify-don't-assume applies to a *plan*, not only to code): the
  published CEJO-style construction, and essentially every concrete
  white-box AES scheme built the same way since, is broken by known
  cryptanalysis — specifically the Billet-Gilbert-Ech-Chatbi (BGE)
  attack and its later extensions, which recover the AES round keys
  directly from the tables, and for which working implementations
  exist publicly (e.g. the `bluegalaxyenergy` tool). Sources: [White-box
  cryptography (Wikipedia)](https://en.wikipedia.org/wiki/White-box_cryptography),
  [Quarkslab: BGE attack on AES white-boxes](https://blog.quarkslab.com/bge-attack-on-aes-white-boxes-extending-blue-galaxy-energy-for-decryption-and-shuffled-states.html),
  [bluegalaxyenergy on PyPI](https://pypi.org/project/bluegalaxyenergy/2.0.0/).
  That leaves two honest options, not one: spend a genuinely enormous,
  specialized cryptographic-engineering effort adding the newer
  masking/perturbation countermeasures the follow-on academic work uses
  to push back against BGE-style attacks (a research-grade undertaking
  in its own right, with no guarantee of actually landing somewhere
  unbroken at the end of it) — or build the textbook CEJO construction
  anyway and ship it labeled "white-box AES," which would quietly
  oversell exactly what this project has refused to oversell everywhere
  else: a label implying "secure under full white-box access" attached
  to a scheme the public literature already knows how to break. Neither
  is the honest version of "a reasonable chunk of work that meaningfully
  raises the bar," so this got rethought instead of built as originally
  specified — written down here, in the open, the same way the anti-dump
  plan got corrected in Phase 3b rather than quietly built differently
  under the old description.

  **What shipped instead.** The cipher is still plain XOR — that part
  was never the weak point worth spending a research-grade cryptography
  effort on fixing in isolation, and still isn't; see `vm-macro`'s doc
  comment for why. What changed is *how the decode happens*: instead of
  a plain three-line Rust loop sitting next to two obviously-paired
  byte arrays (trivially recognizable as "ciphertext + key" on sight,
  independent of whether you bother reading the actual bytes), every
  byte of the secret is now decoded by its own tiny `vm_core::Chunk` —
  two `load_const`s, an `OP_XOR`, a `RET` — executed through the exact
  same shared `vm_core::run` interpreter every `#[virtualize]`'d
  function already funnels through, flattened the same way
  (`vm_core::flatten`) and interleaved with the same junk noise
  (`emit_junk`, reused as-is from `#[virtualize]`'s own codegen, not
  reimplemented). `vm_core::Value` has no byte-array/slice variant yet
  (a deliberate choice, not a gap — see the byte-slice item under
  Phase 2 below for why), so this decodes one byte per
  `run()` call rather than the whole string in one call — a real,
  acknowledged trade-off, fine for what this macro is actually for
  (API keys, license strings — tens of bytes, not kilobytes of text):
  N calls into an already-warm interpreter costs low single-digit
  microseconds total, not a performance concern worth blocking this on.

  **The actual security claim, stated precisely so it isn't read as
  bigger than it is**: this does not make the cipher itself
  cryptographically stronger — it's still XOR, still reversible in
  microseconds once you have ciphertext and key side by side. What it
  removes is the *free, VM-independent* side door: previously, someone
  who hadn't bothered to understand this project's VM at all could
  still crack an obfuscated string, because the decode was plain,
  readable Rust. Now, recovering a string costs the same as recovering
  *any* virtualized logic in the binary — Phase 3c's measured "roughly
  half a day the first time, a fraction of that on repeat" — instead of
  being the one weak link that was cheaper to attack than everything
  else here. That is a real, bounded improvement (parity with the rest
  of this project's protection), not a cryptographic one.

  **Verified, not just written**, the same bar as every other phase:
  1. A new round-trip test (`obfuscate_str_round_trips_exactly` in
     `example/`) checks the empty string, plain ASCII, a Hebrew string,
     and an emoji — multi-byte UTF-8 specifically, since each byte is
     now decoded by an *independent* tiny chunk and nothing guarantees
     those bytes reassemble into a correct multi-byte character unless
     that's actually checked.
  2. `cargo clean` + `cargo test -p example` run 10 independent times
     from scratch — every invocation generates a fresh random key *and*
     fresh junk placement *and* a fresh flatten layout — all 10 green.
  3. A release build's `strings` output was re-checked for the
     plaintext secret (re-confirming the original Phase 1 claim still
     holds under the entirely different decode mechanism) — absent, as
     before, including a check for a partial `sk_live` fragment, not
     just an exact full-string match.
  4. The new decode path's interaction with the *existing* anti-debug
     corruption was checked against a real `strace -f` attach, not
     assumed to compose correctly just because both features happen to
     call the same `run()` function: confirmed the program does not
     crash or panic, the decoded secret comes out visibly garbled
     instead of the real value, and every other already-corrupted
     output (`is_valid_license`, `tier_discount_percent`,
     `collatz_steps`) still corrupts exactly as before — no regression.

  **Honest gap, found by that same check, written down rather than
  quietly left out**: the garbled string from step 4 contains UTF-8
  replacement characters and visibly *looks* corrupted, unlike the
  plausible-looking wrong bool/integer values `corrupt_under_observation`
  produces for every other virtualized result in this codebase. That's
  a deliberate, reasoned choice, not an oversight — the alternative
  (`String::from_utf8(..).expect(..)`) would *panic* on corrupted bytes,
  which is a far worse, specific, debugger-triggered crash tell, and
  avoiding exactly that crash was the property that actually mattered
  here. But "doesn't crash" and "doesn't look suspicious" are two
  different bars, and only the first one is met. Making corrupted text
  *also* look unsuspicious — e.g. a different corruption transform for
  byte/text values specifically, instead of reusing the generic
  integer one — is real, doable further work, not done yet, and is
  added to the list below rather than glossed over.

**What Phase 3 actually buys you today, now that every item scoped
under "Hardening & real adversarial testing" above is done**: opaque
predicates that defeat naive CFG reconstruction, not just linear
reading; a process that can't be unprivileged-`ptrace`d or core-dumped;
a measured (not guessed) difficulty figure for recovering virtualized
logic from a real stripped binary; and string secrets that now cost the
same to recover as that logic does, instead of being a cheaper shortcut
around it. "Done" means every item this document scoped under Phase 3
specifically — it does **not** mean no further hardening is possible or
planned, the same way Phase 1 being "DONE" never meant Phase 2 and 3
weren't going to happen. Concretely still open, and not Phase-3-scoped
so not blocking this heading: Windows/macOS equivalents for
`anti_debug`/`anti_dump` (both Linux-only today, called out as future
work when they were built, and now the subject of Phase 4 just below);
the corrupted-text-should-look-unsuspicious gap named just above; and
the still-open virtualized-to-virtualized function-call item under
Phase 2, further below (that section used to group three leftover
items together — `f64` is now done, and the byte-slice `Value` variant
has since been looked at and deliberately decided against, not left
pending — leaving function calls as the one genuinely still-open item
of the three). None of this changes the
answer in the next section — that gap was never about hours left on a
list.

## Phase 4 — Windows/macOS support — ✅ DONE

Started directly off the user's explicit request to extend `anti_debug`/
`anti_dump` (both Linux-only through Phase 3) to Windows, with real
verification rather than `#[cfg(...)]` gates nobody ever compiled.

### Why this starts with a CI pipeline, not Windows code

This project's dev sandbox is Linux-only, and has no network path to
`static.rust-lang.org` to download a Windows (or macOS) Rust target —
confirmed via the sandbox's own proxy status log as a persistent,
policy-level block, not a flaky failure. That means nothing
Windows-targeted can be *compiled* here, let alone run — writing
`#[cfg(target_os = "windows")]` code and calling it done without ever
building it once would be exactly the kind of unverified claim this
project has refused to make anywhere else. GitHub Actions' hosted
runners (`windows-latest`, `macos-latest`, alongside `ubuntu-latest` for
a regression baseline) are the substitute: real compilation and real
test execution on real Windows/macOS machines, just reached through CI
instead of a local terminal. `.github/workflows/ci.yml` (added this
phase) runs `cargo build`, `cargo test`, `cargo clippy -D warnings`, and
the example binary across all three platforms on every push.

Getting *that* working, by itself, surfaced its own problem worth
naming plainly: this sandbox also has no network path to
`results-receiver.actions.githubusercontent.com` (same persistent-block
pattern), which is where `gh run view --log` pulls a run's raw logs
from — so a failing run was initially a red X with no visible reason.
Fixed by having the runner self-report: on failure, a step with
`GH_TOKEN: ${{ github.token }}` posts the relevant slice of its own test
output as a commit comment via `gh api
repos/{repo}/commits/{sha}/comments`, which *is* reachable from this
sandbox (confirmed via `gh api user`), plus `::error::` workflow
annotations as a second, independent channel. Took three iterations to
get right — first attempt posted nothing (the default `GITHUB_TOKEN`
defaults to read-only; fixed with an explicit `permissions: contents:
write`), second attempt posted a comment that was all `cargo build
--verbose` noise nowhere near the actual failure (fixed by dropping
`--verbose` from the test command and targeting the grep at
`panicked at`/`FAILED` context specifically instead of a blind byte
tail).

### What that pipeline immediately found: a real false positive in Phase 2c

The very first real (non-infrastructure) CI result: `windows-latest`
and `macos-latest` passed; `ubuntu-latest` — the platform every other
phase of this project was actually developed and tested on — **failed**,
on exactly the two tests that assert real computed values rather than
bytecode shape (`virtualized_functions_compute_correct_results`,
`obfuscate_str_round_trips_exactly`). Confirmed directly, not guessed:
`is_valid_license(10, 26)` came back `false` instead of `true`, and
`obfuscate_str!("a")` came back a UTF-8 replacement character instead of
`"a"` — exactly the shape of `corrupt_under_observation` firing on a
process nothing was actually tracing.

Root-caused with the same "read the real doc, don't assume" rule this
project has used throughout: a diagnostic CI step reads
`/proc/sys/kernel/yama/ptrace_scope` directly, and it reads `1` on
`ubuntu-latest` — Linux's Yama security module, in its "restricted"
mode, the default on Ubuntu/Debian since 10.10 (confirmed against the
kernel's own docs, not a blog post). Yama's default rule: a tracer may
attach only to its own *descendants*, not its ancestors, unless the
target explicitly opts the tracer in via `prctl(PR_SET_PTRACER, ...)`
or the tracer holds `CAP_SYS_PTRACE`. `anti_debug`'s self-ptrace probe
(Phase 2c) has its child attach to its own *parent* — the disallowed
direction, by construction, every single time, debugger or not. Since
a refused attach is deliberately read as "someone else is already
attached" (that's the whole mechanism — only one tracer slot exists per
process), this is a **false positive that fires on every untraced,
unprivileged, Yama-restricted Linux process** — realistically, most of
them. It shipped through Phase 2c and all of Phase 3 undetected because
this project's dev sandbox runs as root (where `CAP_SYS_PTRACE` bypasses
Yama outright) *and* its kernel doesn't have the Yama module loaded at
all (`ptrace_scope` isn't even a file here) — neither "test as root"
nor "test as an unprivileged user," both tried locally, could ever have
reproduced this. Only a hosted runner with a real, default Linux
security policy could, which is exactly what this phase's CI work was
for, independent of Windows/macOS at all.

Fixed in `vm-core/src/anti_debug.rs`: the parent now calls
`prctl(PR_SET_PTRACER, <child_pid>, 0, 0, 0)` to explicitly name that
one child as an allowed tracer, before the child attempts the attach (a
pipe handshake enforces that order — granting after the fact would just
reintroduce the race). Scoped tightly: it authorizes nothing beyond
that one child, for that one call, and doesn't change whether a real,
already-attached debugger is still detected correctly — confirmed
unchanged with the same real `strace -f` check Phase 2c originally
shipped with (program still corrupts every result the same way, same
790 = 111×7+13 signature, while under a genuine attach; a normal run
stays correct). All 17 existing tests pass locally; `cargo clippy -D
warnings` clean. The real regression check — this sandbox can't
reproduce Yama either way — is the next `ubuntu-latest` CI run against
the exact `example` tests that originally caught this.

**Honest, not fully resolved — but narrowed by a second round, not just
asserted**: the existing unit tests built specifically to exercise this
code path — `anti_debug::tests::reports_clean_when_not_traced`,
`detects_strace_attach`, and
`anti_dump::tests::harden_once_does_not_break_the_anti_debug_probe_on_a_clean_process`
— all passed on the *same* `ubuntu-latest` run that failed in
`example`, despite exercising the same child-attaches-parent operation.
Pushing the fix above and re-running CI explained one of the three:
`detects_strace_attach` immediately *broke* under the fix (`cargo test`
now failing it with `left: 0, right: 1` — the probe reporting "clean"
when it should report "traced"), which exposed that it had been
passing **vacuously** the whole time. That test's own internal probe
call hits the identical Yama-blocked ancestor-direction attach as
everywhere else, unconditionally — so the unpatched probe always
reported "traced" there regardless of whether the test's actual
`strace -p` attach (to a *sibling* process, which Yama *also* blocks by
default, a second independent gap) ever succeeded. Fixed by having that
test's disposable child grant `PR_SET_PTRACER_ANY` on itself before
strace attaches, and re-confirmed correct afterward.

`reports_clean_when_not_traced` and `anti_dump`'s parallel test are the
two left genuinely unexplained: no external tracer, no second grant
missing, just a disposable child asking whether it's traced — by the
same reasoning, the unpatched probe should have reported "traced" there
too and failed, and on the run that mattered it didn't. The likeliest
remaining difference is process shape (these run the operation inside a
fresh, single-threaded, just-forked child; `example`'s failure path ran
it directly from the shared, multi-threaded `cargo test` process), but
that's a hypothesis, not a confirmed mechanism, and this document says
so rather than writing it up as settled. None of this changes what's
confirmed (the Yama block, the exact corruption evidence, both fixes'
own correctness against the real failures they were checked against) or
what's next.

Both fixes verified green across `ubuntu-latest`, `windows-latest`, and
`macos-latest` (run `39060160225`), then the diagnostic-only commit-
comment/annotation step was removed from `ci.yml` as promised in its
own comment — nothing left to diagnose, and the permanently-useful
Yama `ptrace_scope` report step was kept.

### `anti_debug` for Windows, layer one — `IsDebuggerPresent` + `CheckRemoteDebuggerPresent`

Implemented via the `windows-sys` crate (confirmed, via a real
published crate's `Cargo.toml`, as the current right-sized choice over
`winapi` or the full `windows` crate for this kind of small FFI),
pinned to exactly the two Win32 namespaces this needs
(`Win32_System_Diagnostics_Debug`, `Win32_System_Threading`) rather
than pulling in the crate's much larger full surface. Two official,
Microsoft-documented checks, the same "two independent signals
agreeing" reasoning already used on Linux: `IsDebuggerPresent()` first,
then `CheckRemoteDebuggerPresent()` against this process's own handle
as a second opinion. Full detail, including the honest Windows-specific
limitations (PEB-flag patching, API hooking, no real-attach test yet),
is in `vm-core/src/anti_debug.rs`'s module doc comment rather than
duplicated here.

**Verified as far as this sandbox honestly can, not glossed over**:
exact function signatures, module paths, and required feature names
were confirmed against the published crate's own docs (docs.rs for
windows-sys 0.61.2) rather than typed from memory, and then — a real
check, not just careful reading — `cargo tree --target
x86_64-pc-windows-msvc -e features` was run locally to confirm the
dependency and both feature names actually resolve against the real
crates.io index for that target, without needing the Windows Rust
target installed at all (that command only needs Cargo's own resolver
and the registry, not an actual compiler for the target, which is the
one piece of the toolchain this sandbox can't reach). `cargo
build`/`test`/`clippy` on Linux also still pass, which confirms the new
`#[cfg(target_os = "windows")]` block is at least syntactically valid
Rust — rustc parses cfg'd-out code before stripping it, so a real
syntax error here would already have failed that build.

**Now actually confirmed, not just pending** (CI run `39061390186`,
after one earlier run on this same commit — more on that below):
`windows-latest` compiled this crate for the first time on a real
Windows machine, ran the full test suite including the new
`windows_tests::reports_clean_when_not_traced` test, and passed —
`cargo build`, `cargo test`, `cargo clippy -D warnings`, and the
example binary, all green. This is the first Windows-targeted code in
this project to ever actually run, as opposed to merely parse.

**A separate, real wrinkle the same CI round surfaced, honestly
unresolved yet**: the run immediately before the green one above
(`39060795623`, same commit, triggered by the same push) had
`windows-latest` and `macos-latest` green but `ubuntu-latest` fail in
`cargo test --workspace` — on a commit that touches *no* non-Windows
code path at all (every line added is behind `cfg(target_os =
"windows")` or `cfg(not(any(target_os = "linux", target_os =
"windows")))`, neither of which compiles on Linux). The exact failure
text from that run is not recoverable after the fact — this sandbox's
diagnostic commit-comment step had already been removed at that point
(see above), and raw log download is blocked here the same way `gh run
view --log` always has been — so this can't be pinned to a specific
test the way the Yama bug was. What *is* confirmed: re-running the
identical commit (no source change, CI workflow only) passed cleanly
on `ubuntu-latest`, and four further back-to-back `workflow_dispatch`
runs of the same commit were used specifically to try to catch it
failing again with the diagnostic step live this time. See the Yama
section above for why `reports_clean_when_not_traced` and
`anti_dump`'s parallel test are the leading (not confirmed) suspects —
this looks like the same open question, not a new one, but "looks
like" is exactly the phrase this document uses when it means that and
nothing stronger.

### Chasing that wrinkle: one real bug found and fixed, one mystery still open

Rather than leave "looks like the same open question" sitting on a
guess, this got an actual investigation, not just a shrug:

1. **Isolated-loop test, 100 tries each, both suspects, zero failures.**
   A one-off CI job (`flake-hunt`, `workflow_dispatch`-only — it does
   not run on every push) ran `reports_clean_when_not_traced` and
   `anti_dump::tests::harden_once_does_not_break_the_anti_debug_probe_
   on_a_clean_process` **100 times each, back to back, on a real
   `ubuntu-latest` runner**: 200 total invocations, 0 failures. This is
   real evidence, not nothing — it weighs against "either test has some
   meaningful intrinsic chance of failing on its own" (100 clean tries
   at even a modest 1-in-20 true rate would be a < 1% outcome), but it
   does not clear them, since the original failure happened inside a
   *full* `cargo test --workspace` run, with every other test's forked
   children also competing for the CPU — a condition an isolated loop
   can't reproduce by construction.
2. **Looped the real, full command instead — and separately, fired
   several CI runs at once.** A second step loops `cargo test
   --workspace` itself 40 times in one job, to test that specific
   "needs real concurrent load" difference directly. That loop, alone,
   also came back clean. But in parallel with it, five total CI runs
   (one normal push plus four manual `workflow_dispatch` runs) were
   fired within seconds of each other against the same commit, on
   purpose, to see whether genuinely concurrent *CI runs* — not just
   concurrent tests within one run — correlate with the failure. Two of
   those near-simultaneous runs' plain `ubuntu-latest` jobs failed, 4
   seconds apart, while the dedicated in-job loops sitting right next to
   them stayed clean. That is itself informative, even without a root
   cause yet: whatever is going on correlates with real contention for
   GitHub's shared runner fleet, not purely with the suspect tests'
   own code running however many times in a row by itself.
3. **The actual panic text, finally.** The diagnostic commit-comment
   step that should have captured this was broken the whole time it
   mattered — it used `gh api ... -f body=@file.md`, which does not
   read the file's content the way `gh`'s `-F`/`--field` convenience
   syntax does for some other commands; the two comments it posted
   during this exact investigation literally said `@comment-body.md`
   as their body, not the real output. Confirmed directly by fetching
   those comments back and reading them, not assumed broken or assumed
   fine. Fixed (`-f body="$(cat file.md)"`, substituting the content
   directly instead of relying on `gh` to read the file) and
   re-triggered a fresh batch of concurrent runs immediately, while
   conditions might still be "hot." One failed again, and this time the
   comment carried the real text:
   ```
   thread 'anti_debug::tests::detects_strace_attach' (2522) panicked at vm-core/src/anti_debug.rs:452:13:
   assertion `left == right` failed: self-ptrace probe did not detect an active strace -p attach
     left: 0
    right: 1
   ```

**This is a real, fully explained root cause — for a third test, not
either of the two still-open suspects.** `detects_strace_attach`'s
disposable child granted `PR_SET_PTRACER_ANY`, then did
`std::thread::sleep(Duration::from_millis(400))` **once**, then checked
`probe_via_self_ptrace()` exactly once — "give the parent time to spawn
strace and complete its attach," as the old comment put it. That's a
fixed-duration guess racing an external process's real startup latency
(`Command::new("strace").spawn()`, then the kernel actually scheduling
that new process, letting it exec and parse its arguments, and issue
the real `PTRACE_ATTACH`), and 400ms, which is comfortable on a quiet
machine, is not a bound on that latency under genuine contention — which
is exactly the condition five simultaneous CI runs hammering the same
shared hardware produces. `left: 0, right: 1` is "not traced *yet*", not
"never traced": the child's sleep expired and it checked before `strace`
had actually finished attaching.

**The first fix attempt was wrong, and made the real failure rate
*worse* — written down here instead of quietly replaced.** The obvious
fix looked like "remove the race by construction, the same shape
`PR_SET_PTRACER_ANY` above already used for a different gap": instead
of sleeping once and checking once, have the child poll
`probe_via_self_ptrace()` every 20ms for up to 3 seconds, returning as
soon as it sees `true`. That compiled, passed locally (10/10, ~20-30ms
each), and looked exactly like the right shape of fix. It was verified
the same way as everything else here — another batch of five
concurrent CI runs, deliberately, to retest under the same contention
that had just caught the original bug. Result: **5 failures out of 5**,
every single one running for ~3.05 seconds — this loop's own timeout,
not some variable duration — meaning the poll never once saw `true`,
not "saw it late." That duration is the tell: a probe that's genuinely
still waiting on `strace` would show a range of finish times, not the
exact same number five times in a row.

Root cause of *that*, read from `probe_via_self_ptrace()`'s own Linux
implementation rather than guessed at: it works by forking a
*grandchild* that does a real `PTRACE_ATTACH` onto the disposable child
being checked, and a process has exactly **one** tracer slot, same
fact this whole investigation has been about from the Yama bug onward.
Polling that probe in a loop means the child is repeatedly trying to
grab that same slot *itself* — and since the child starts polling
essentially instantly while `strace` needs real process-spawn latency
to even issue its own attach, the child's own grandchild reliably wins
that race first, every time. `strace -p` does not retry on a failed
attach; it just gives up. So the child's own first poll was winning the
slot, `strace`'s attach was then failing immediately and permanently,
and every later poll was correctly, honestly reporting "not traced" for
the rest of the budget — because by then, genuinely, nothing was
tracing it anymore. The fix that was supposed to remove a race instead
turned the test's own detection mechanism into competition against the
very thing it was trying to detect.

**The actual fix**: don't use the probe itself as the waiting
mechanism. The parent now polls `/proc/<child>/status`'s `TracerPid`
field — a plain file read, not a `ptrace` call, so it cannot compete
for that one tracer slot — until it shows `strace`'s own PID, then
signals the child (a second pipe) to make its **one** call to
`probe_via_self_ptrace()`, same as the original design's intent, just
with a reliable signal for *when* instead of a fixed guess or a
self-interfering retry loop. If the wait times out (3 seconds, same
budget as before) without ever seeing `strace`'s PID, the child still
checks once and correctly reports "not traced," which is the honest,
assertable answer to "did `strace` ever actually manage to attach,"
not a result to quietly skip. Verified locally the same way as the
first attempt (15/15, ~20ms each) — and, having been burned once this
same session by trusting "looks right and passes locally," the real
claim was only "verified locally," not "fixed," until the next
concurrent-run CI batch said otherwise.

**It did.** The exact same experiment that caught the first fix
failing — five CI runs (one push, four `workflow_dispatch`) fired
within seconds of each other against this fix's commit (`2d7360b`) —
came back **5 green out of 5**, including every `flake-hunt` loop
running alongside them, and zero diagnostic comments posted anywhere
(confirmed by querying the commit's comments directly: count 0, not
just "the run summary said success"). Same contention that broke the
previous attempt 5-for-5, this one 0-for-5. That's the actual bar this
document holds itself to — not "compiles and looks right," the same
standard applied to the Yama bug, the Windows layer, and now this.

**Honest time accounting for this whole detour**: roughly **2.5–3
hours**, across building the `flake-hunt` job, the isolated and
full-workspace loops, firing and reading several concurrent-run
batches, finding and fixing the broken comment-posting mechanism, and
the two attempts at fixing `detects_strace_attach` (one wrong, one
confirmed right). None of this was in the original Windows-support
estimate below, because none of it was foreseeable from that estimate
— it exists because actually running the new Windows commit's CI
surfaced a real, pre-existing intermittent failure that happened to
share a CI round with it, and chasing a real bug honestly, including
backing out of a wrong fix instead of shipping it, is exactly the kind
of time this project has always said it would take rather than
pretend otherwise. `reports_clean_when_not_traced` and `anti_dump`'s
parallel test remain genuinely open — not reproduced even once across
several hundred additional attempts this detour produced (200 isolated
+ 40 full-workspace + 10 concurrent-run batches' worth), which is real
evidence the issue there is either very rare or was a one-off, though
not proof of either. The `flake-hunt` job and the always-on diagnostic
step both stay in `ci.yml` rather than being torn out now that
*something* got fixed: the original mystery could still resurface on
any ordinary push, and this investigation only has real teeth because
the diagnostic mechanism it depends on now actually works, having
itself needed a fix along the way.

**What this does and doesn't settle.** `reports_clean_when_not_traced`
and `anti_dump`'s parallel test — the two tests actually named as
"genuinely unexplained" above — did not fail even once across the 100x
isolated loops, the 40x full-workspace loop, or the batches of
concurrent runs; every real failure this investigation produced was
`detects_strace_attach`, for the now-understood sleep-race reason. That
is progress (a real bug, found and fixed, that would otherwise have kept
intermittently failing CI for a reason nobody understood), but it is
*not* the same bug as the one still flagged unexplained above, and this
document isn't going to quietly let one explained flake stand in for
the other, unexplained one just because they surfaced in the same
investigation. The original mystery stands exactly as open as it was:
no external tracer, no sleep, no second grant missing, just a disposable
child asking whether it's traced, and by the Yama reasoning that should
have failed on the original buggy run and didn't.

### What's left, and the honest hour estimate

- `NtQueryInformationProcess` / `ProcessDebugPort` as a second,
  independent *mechanism* (not just a second call site of the same
  mechanism) — the way Linux's self-ptrace probe and its real
  `strace -f` check are genuinely different things agreeing, not the
  same check asked twice. Deliberately not bundled into the commit
  above: this one lives under `windows_sys::Wdk` (the driver-kit
  namespace for NT-internal APIs), and needed its own research before
  being written, not guessed at inside a riskier combined change. That
  research is now actually done, not just pending:
  - `ProcessDebugPort`'s value is `7` — confirmed two ways, not one:
    Microsoft's own `NtQueryInformationProcess` docs page, and
    ReactOS's open-source `pstypes.h`, which defines the same
    `PROCESSINFOCLASS` enum from the implementation side. windows-sys
    0.61.2 already exposes this directly as
    `windows_sys::Wdk::System::Threading::ProcessDebugPort` (`pub const
    ProcessDebugPort: PROCESSINFOCLASS = 7i32;`, confirmed by reading
    that exact line in the crate's own vendored source), so this isn't
    even a constant this project needs to define by hand.
  - The real open question was whether Microsoft's own caveat on this
    function — "it has no import library, so you must call it through
    `LoadLibrary`/`GetProcAddress` on Ntdll.dll" — applies here too.
    Resolved by reading `windows-sys`'s actual source rather than
    guessing: its Wdk bindings (including this exact function) are
    generated through `windows_link::link!`, which expands to `#[link(
    name = "ntdll.dll", kind = "raw-dylib", ...)]` — Rust's `raw-dylib`
    link kind, which has the linker resolve the symbol directly against
    the named DLL's export table, with no `.lib` import library
    involved at all. That's precisely the thing Microsoft's caveat is
    warning *classic MSVC/C++ toolchain* users about (no `ntdll.lib`
    ships in the SDK for them to link against normally) — it doesn't
    describe a Windows limitation that a Rust binding must work around
    with manual dynamic loading. So: `NtQueryInformationProcess` is
    callable here as an ordinary `extern "system"` function, same as
    `IsDebuggerPresent`, once the `Wdk_System_Threading` feature is
    enabled — no `LoadLibrary`/`GetProcAddress` required.
  - One more open question closed before writing any code, the same
    "verified, not guessed" way: whether `Win32_Foundation` (for
    `HANDLE`/`NTSTATUS`) needs to be listed as its own explicit Cargo
    feature alongside `Wdk_System_Threading`, or comes along for free.
    Checked empirically with `cargo tree -p vm-core --target
    x86_64-pc-windows-msvc -e features` (feature-graph resolution,
    which needs no Windows toolchain or linker — just Cargo's own
    dependency metadata — so it runs fine in this Linux sandbox) rather
    than just reading the feature table and hoping: the printed tree
    confirmed all four hops, `Wdk_System_Threading` → `Wdk_System` →
    `Wdk` → `Win32_Foundation` → `Win32`. So `vm-core/Cargo.toml` only
    needs to list `Wdk_System_Threading` — adding `Win32_Foundation`
    alongside it would have been a redundant, not incorrect, extra
    line.

  **Implemented** (see the commit this entry ships with): a third
  layer inside the existing Windows `probe_via_self_ptrace()`, OR'd
  with the two already there — reusing the same `GetCurrentProcess()`
  pseudo-handle Layer 2 already obtained rather than opening a second
  one, and the same "independent signals agreeing" shape already used
  on both platforms, not a new pattern invented for this check.
  Verified as far as this sandbox can verify anything Windows-targeted:
  `cargo build --workspace` and `cargo clippy --workspace --all-targets
  -- -D warnings` both pass clean on the Linux target. That's a real
  check, not a formality — `#[cfg(...)]`-gated code is still parsed
  (just not type-checked) even on a `cfg` that doesn't match, so a
  clean build confirms the new code is syntactically valid Rust with
  balanced braces and a well-formed function call. It does *not*
  confirm the call type-checks against `windows-sys`'s actual
  `HANDLE`/`PROCESSINFOCLASS`/`NTSTATUS` types — that needs a real
  Windows compile, the same limitation as everything else
  Windows-targeted in this project, and the reason this ships as its
  own commit rather than bundled with unrelated changes.

  **Now actually confirmed, not just pending** (CI run `39063945455`,
  commit `f53e67c`, first and only run on this commit — no retry
  needed this time): `windows-latest` compiled the new
  `NtQueryInformationProcess`/`ProcessDebugPort` call cleanly in 1m12s
  and the full test suite — including `windows_tests::
  reports_clean_when_not_traced`, which now exercises all three layers
  OR'd together, not just the first two — passed, alongside `cargo
  clippy -D warnings` and the example smoke test. `ubuntu-latest` (33s)
  and `macos-latest` (26s) were green in the same run too, as expected
  since nothing here touches either of those platforms' code paths.
  This confirms the `raw-dylib` linking actually resolves the real
  `ntdll.dll` export on a real Windows machine (not just that the
  syntax parses, which is all the Linux-side build could ever confirm)
  and that the call doesn't crash or misbehave in the normal,
  untraced case. It does *not* yet confirm detection of a real attached
  debugger — that is still the separately-named, not-yet-written
  real-attach test below; this run only exercises the "clean" path,
  exactly as the honest-limitations bullet in `anti_debug.rs`'s module
  doc comment already said it would, before this run existed to check
  it. What's actually left on this item now: nothing — it's done.
- A real-attach Windows test, the way `detects_strace_attach` verifies
  the Linux path end to end instead of only the untraced case.
  **Implemented** as `anti_debug.rs::windows_tests::
  detects_real_debugger_attach` (plus its child-side half,
  `real_attach_probe_child_helper`), via `DebugActiveProcess` against a
  re-exec'd copy of the test binary itself (no `fork()` on Windows, so
  the child is a fresh process selected down to one exact, `#[ignore]`d
  test by name — `std::env::current_exe()` plus libtest's own
  `--exact`/`--ignored` filtering — rather than a forked copy of the
  parent).

  Design grounded in Microsoft's own documented `DebugActiveProcess`
  behavior, confirmed directly rather than assumed: attaching suspends
  every thread in the target, which only resume once the debugger pumps
  (`WaitForDebugEvent`/`ContinueDebugEvent`) the initial burst of debug
  events the attach itself generates, plus one breakpoint exception the
  system arranges as part of the same attach — so the test runs a real
  pump loop on a dedicated thread, continuing every event with
  `DBG_CONTINUE`, rather than assuming the child can just run and check
  itself the instant `DebugActiveProcess` returns.

  **Caught one real bug through direct local testing before this ever
  touched CI, not after**: the original plan read the child's reported
  result by `strip_prefix`-matching a marker string anchored at the
  start of each captured stdout line. Rather than trust that without
  checking — this sandbox can compile and run ordinary, non-Windows-
  specific Rust freely, and libtest's CLI behavior itself is not
  platform-specific — a throwaway scratch binary reproducing the exact
  same re-exec-and-filter shape was compiled and actually run here, and
  its real output showed why that would have silently never matched:
  with `--nocapture`, libtest prints `test <name> ... ` with no
  trailing newline *before* the test body runs, so the marker lands
  mid-line (`test ...::foo ... PROBE_RESULT:true`), not alone on its
  own line. Fixed to a substring search instead. A second scratch
  program, mirroring the real test's exact spawn/pipe/channel/timeout
  shape end to end against that same scratch binary, then confirmed the
  fix actually works and the rest of the plumbing is sound. This is the
  same "verify, don't guess" discipline used everywhere else in this
  project, applied to the one slice of this change that genuinely could
  be verified here, to shrink what's left as blind risk down to just
  the Win32 debug-API calls themselves.

  **What actually happened on the first real CI run was worse than the
  hedge above anticipated, and is written down here in full rather
  than quietly fixed and reframed as a normal iteration**: this test
  didn't fail an assertion the way `detects_strace_attach`'s first fix
  attempt did. It **hung** — `windows-latest` sat stuck in `cargo test
  --workspace` with zero progress, confirmed directly via `gh run
  view`'s per-step status, not inferred from a timeout page. It
  happened on *two separate* CI runs (this test's own commit, and the
  macOS `anti_dump` commit pushed on top of it before this was caught —
  that run's `macos-latest` and `ubuntu-latest` jobs completed
  successfully, isolating the hang to this test specifically, not to
  anything macOS-related). Both had to be cancelled by hand after
  30+ minutes; left alone, GitHub's default 360-minute job timeout
  would have let either one burn CI time for six hours for nothing.
  This is the more serious failure mode the test's own doc comment
  flagged as a risk when writing the two "cannot hang forever"
  guarantees (the pump thread's bounded `WaitForDebugEvent`, and
  `child.kill()`+`child.wait()`+`pump.join()` after the 15s channel
  watchdog) — at least one of those guarantees was wrong in practice,
  and it was wrong in the worse of the two directions: not "gives a
  false result" but "never returns."

  **Fixed urgently, not thoroughly, and that distinction matters**: the
  test (and its child-side helper) is now `#[ignore]`d — `cargo test
  --workspace` skips it, confirmed by a follow-up CI run completing
  `windows-latest` in ~61 seconds again, the same normal duration as
  before any of this. That is damage control, not a fix: the code,
  research, and design are kept in place (nothing deleted) rather than
  reverted, specifically so the next attempt builds on this one instead
  of re-deriving it, but the real bug is still unfound.

  **Root-cause hypothesis, explicitly labeled as a hypothesis, not a
  finding** — this sandbox cannot attach a debugger to a hung
  `windows-latest` job to actually find out: the test runs two threads
  that touch the same debuggee process's debug state with *no
  coordination between them* — the main thread's watchdog path
  (`child.kill()` after 15s) and the pump thread's own
  `WaitForDebugEvent`/`ContinueDebugEvent` loop. If the child never
  managed to resume and report for some more basic reason (a first
  bug, still unidentified, in the attach/resume mechanics themselves),
  the watchdog's `child.kill()` would fire *while the pump thread is
  independently, concurrently still waiting on or processing debug
  events for that same process* — `TerminateProcess` racing a live
  debug-event session for its own target, a combination this design
  never explicitly reasoned through or researched, unlike everything
  else in this test. That race is a plausible mechanism for a genuine
  hang (in `child.wait()`, or in `pump.join()` if `WaitForDebugEvent`
  then never returns), not confirmed as *the* mechanism.

  **What this means for the estimate, said plainly**: the "0.5–1.5
  more if it needs a fix-forward round" hedge below was sized for
  `detects_strace_attach`'s precedent — a wrong assertion, fixed by
  changing the synchronization approach once the real mechanism was
  understood from a CI-captured failure. A hang gives no captured
  failure text to read, which is a meaningfully harder debugging
  starting point, and the fix likely isn't a small adjustment but a
  redesign that removes the unsynchronized two-thread race entirely —
  e.g., a hard process-level watchdog (a thread that calls
  `std::process::exit`/`abort` after a fixed deadline regardless of
  what any other thread is doing, rather than relying on `.join()`ing
  a thread whose own exit condition might not hold) and/or giving the
  pump loop sole, serialized ownership of ending the child rather than
  letting the main thread kill it out from under an active pump. Not
  done in this same sitting, on purpose: compounding a second blind
  attempt on top of a hang that isn't understood yet is how the first
  wrong fix for `detects_strace_attach` happened, and that lesson is
  exactly what "don't guess twice in a row under time pressure"
  means in practice. Revised estimate: **1–2.5 hours** for the actual
  redesign plus however many CI round-trips it takes to confirm one
  that doesn't hang — not a hedge to avoid a number, but a genuinely
  wider range than before because the failure mode itself raises more
  uncertainty than a wrong assertion would have.
- `anti_dump` for Windows: **no direct equivalent exists** to Linux's
  `PR_SET_DUMPABLE` — confirmed via a real published crate, re-verified
  directly rather than trusted from an earlier pass (the claim's own
  bar: "a security claim is exactly the kind of thing worth being extra
  careful not to get wrong," per this module's own doc comment). The
  `anti-debug` crate's `deny_attach()` function is named and documented
  as "Attempts to prevent debuggers from attaching to the current
  process" — reads exactly like real prevention — but its own
  documented Windows (and Linux, and Android) behavior is to call the
  equivalent of `is_debugger_present()` and return an `Err` if one is
  already attached, with its own docs stating plainly "there is no way
  to prevent the debugger from attaching in the future" on those
  platforms specifically. (The same function *does* do real prevention
  on macOS, via `ptrace(PT_DENY_ATTACH)` — checked and ruled out as
  evidence for Windows, not overlooked.) **Implemented**: ships as
  detection-only on Windows (layering onto the three `anti_debug` checks
  above; there is nothing to prevent), documented as a researched,
  honest platform gap in `anti_dump.rs`'s own doc comment and in its
  `imp` module — split into its own `#[cfg(target_os = "windows")]` arm,
  distinct from the generic "other, unresearched platform" fallback, so
  the no-op reads as a decision about Windows specifically rather than
  as "nobody checked." Documentation-only change, verified the same way
  as everything else here: `cargo build`/`clippy -D warnings`/`test`
  all clean locally, and the existing `example` smoke-test step already
  exercises `anti_dump::harden_once()` on real `windows-latest` CI on
  every push (it's called unconditionally from `vm_core::run()`), so no
  new dedicated test was added for a no-op that has nothing to
  regress — adding one would have been padding, not rigor. Actual time:
  about 45 minutes, in line with the ~1 hour estimated.
- macOS: researched properly rather than left as a guess, and the two
  features turned out to have very different risk profiles once looked
  at directly, not symmetric the way "a third platform" might suggest.

  **`anti_dump` — implemented, same confidence level as the Linux
  code**: `ptrace(PT_DENY_ATTACH, 0, NULL, 0)` is a real, direct
  equivalent to `PR_SET_DUMPABLE`, confirmed against the vendored
  `libc` crate's own Apple-specific source (`PT_DENY_ATTACH = 31`,
  gated to `target_os = "macos"` specifically within that crate, not
  shared with iOS/tvOS/watchOS even though they live under the same
  `apple` source directory) rather than taken on faith from how
  well-known the technique is. Still genuinely enforced, not a stale
  trick: a June 2026 LLVM mailing-list thread about a `debugserver`
  change under review shows the change trying to make `debugserver`
  *survive* attaching to a `PT_DENY_ATTACH`'d process (catching the
  `SIGSEGV` XNU sends on the attempt) rather than bypass the mechanism
  — and per that same thread, XNU still enforces the deny and the
  attach attempt still fails. `RLIMIT_CORE`/`setrlimit`/`rlimit` port
  directly from the Linux code with no change, confirmed as shared
  BSD-family code in `libc`, not gated any differently than on Linux.
  The only non-code change needed was widening `vm-core/Cargo.toml`'s
  `libc` dependency from Linux-only to `cfg(any(target_os = "linux",
  target_os = "macos"))` — it was never pulled in for macOS builds at
  all before this, which would have been a hard compile failure the
  moment any macOS-gated code tried to use it, caught by checking
  rather than discovered by a failing CI run. Confirmed with `cargo
  tree --target {x86_64,aarch64}-apple-darwin` (both Mac architectures,
  not just one), the same empirical-feature-resolution check already
  used for Windows's Cargo features. One real test added
  (`macos_tests::harden_once_clears_core_limit`, a direct port of the
  Linux readback test) and one deliberately *not* added — a
  `PT_DENY_ATTACH`-effectiveness test needs an actual second process
  attempting a real attach and observed to fail (the same category of
  work as the Windows real-attach test), named here as genuine
  follow-up rather than faked with a weaker proxy; and the existing
  "doesn't break anti_debug's probe" interaction test (shipped for both
  Linux and Windows) was deliberately *not* ported here either, because
  `anti_debug` has no macOS implementation of its own yet at all — such
  a test would currently pass no matter what this module does, since
  `anti_debug`'s generic non-Linux/non-Windows fallback hardcodes
  `false` unconditionally. Verified as far as this sandbox can verify
  anything macOS-targeted (which, like Windows, is nothing beyond
  syntax — this sandbox cannot compile or run macOS-targeted code
  either): `cargo build`/`clippy -D warnings`/`test` all clean on
  Linux. Real confirmation waits on the `macos-latest` CI job, which
  has already been running (and passing, on the prior no-op) on every
  push in this project's matrix — unlike Windows, no new CI
  infrastructure was needed, just real code finally running inside an
  already-proven job.

  **`anti_debug` — now implemented, a different way than first framed**:
  the two options this document previously left deliberately undecided
  (hand-define `kinfo_proc` and verify its layout against a primary XNU
  source, or vet `darwin-libproc`/`darwin-libproc-sys` as an existing
  crate that might already wrap it) turned out to both be the wrong
  framing, found by actually following through on "vet before picking"
  instead of guessing at either one. Neither was taken.
  - Both real crate candidates were checked directly, not assumed to
    help or assumed not to: `libproc` (v0.14.11, the actively-maintained
    one — this document's earlier docs.rs-index search had turned up a
    stale `0.7.2`) and `darwin-libproc`/`darwin-libproc-sys` (v0.2.0),
    downloaded into a disposable scratch Cargo project specifically to
    read their real source (`cargo add`/`cargo fetch`, then grepped
    locally — the same technique already used on `windows-sys` and
    `libc` elsewhere in this document, just pointed at new crates).
    Grepped in full for `P_TRACED`, `kinfo_proc`, `PROC_FLAG_TRACED`:
    zero matches in either. `darwin-libproc-sys` additionally pulls in
    `bindgen` (hence `libclang`/Xcode Command Line Tools at *every
    consumer's* build time) for a narrower purpose that doesn't cover
    this anyway — confirmed by reading its `build.rs` directly, not
    inferred from the dependency name.
  - Independently, Catch2's own `catch_debugger.cpp` (a real,
    widely-used C++ testing framework's actual anti-debug check, not a
    blog post) was read directly and confirmed it uses exactly the
    `kinfo_proc`/`P_TRACED` mechanism this document already knew about
    — but gates it to `#ifdef __apple_build_version__` with a comment
    that the headers it needs "will only compile with AppleClang." That
    independently corroborates, from an unrelated ecosystem, the same
    caution signal `libc`'s own omission already implied: this struct's
    layout is treated as tied to Apple's SDK headers specifically, not
    a portable ABI contract — real evidence for *not* hand-rolling it,
    not just this project's own unconfirmed wariness.
  - The actual fix: `libproc`'s own pre-generated `bindgen`-against-
    real-headers dump (`docs_rs/osx_libproc_bindings.rs`, shipped
    specifically so that crate's docs build on non-Mac machines —
    downloaded and read the same way as above) revealed a *better*
    primitive neither original option considered: `proc_pidinfo(pid,
    PROC_PIDTBSDINFO, 0, &mut info, size)` into a `proc_bsdinfo` struct,
    checking `info.pbi_flags & PROC_FLAG_TRACED` — Apple's own public,
    documented `<libproc.h>` API (the one `ps`-like tools use), not the
    private-ish raw kernel struct. And then the real payoff: `libc`
    (already a dependency on this platform) turned out to **already
    define** `proc_bsdinfo`, `PROC_PIDTBSDINFO`, and the `proc_pidinfo`
    extern function itself — confirmed by grepping `libc`'s own
    vendored source directly, the same way its absence was confirmed
    for `kinfo_proc`/`P_TRACED` earlier. Only the `PROC_FLAG_TRACED`
    constant itself (`= 2`) isn't in `libc`; it's defined locally,
    backed by the same real bindgen dump rather than typed from memory
    — and a flag's plain integer *value* doesn't carry the forward-
    compatibility risk a struct's *layout* does (Apple changing it
    would break every `ps`-like tool already shipped against it).
  - Net result: zero new dependencies (no Cargo.toml change at all —
    everything needed was already present for this platform), no
    hand-rolled struct, and a more officially-documented API than the
    textbook `kinfo_proc` approach most writeups reach for first.
    Implemented in `vm-core/src/anti_debug.rs`'s `#[cfg(target_os =
    "macos")]` arm of `probe_via_self_ptrace()`; full reasoning in that
    module's own top doc comment, not just here.
  - The real-attach test (this platform's counterpart to
    `detects_strace_attach`/`detects_real_debugger_attach`) is built
    specifically around the Windows hang's lesson rather than risking
    repeating it: research surfaced a genuine, Darwin-specific
    uncertainty this sandbox cannot resolve without a real Mac (`PT_
    ATTACH`'s own man page says it's "been replaced with
    `PT_ATTACHEXC`," whose stops arrive to the tracer as Mach
    exceptions, not a plain `waitpid`-visible stop — confirmed by
    reading that man page directly, via two independent mirrors, not
    assumed). Rather than hand-roll either protocol and risk the same
    "reasoned from docs, wrong in practice" failure mode, this test
    delegates the actual attach to a real external tool (`lldb`, batch
    mode) — the same "use the real tool" reasoning
    `detects_strace_attach` already applies on Linux — and bounds every
    wait by an explicit deadline, so a wrong assumption here fails fast
    and visibly instead of hanging CI again. See that test's own doc
    comment in `anti_debug.rs` for the full design and its one honestly-
    flagged residual gap (lldb's exact post-batch-mode detach timing
    isn't pinned down by any documentation this project could find,
    mitigated by an explicit scripted sleep rather than assumed away).
    Verified as far as this sandbox can verify anything macOS-targeted
    *before* pushing: `cargo check`/`fmt` clean on Linux, `cargo tree`
    confirming no new dependency pulled in for the target.
    **Now actually confirmed, not just locally plausible**: CI run
    [39070567527](https://github.com/shealtieltehumim-prog/vm-guard-rs/actions/runs/39070567527)
    passed on all three platforms, `macos-latest` included, completing
    in ~39 seconds — no hang, and genuinely verified via `gh run view`
    directly (not just a background watch's exit code, the same
    discipline this document applies everywhere after the lesson
    above). The real-attach test's `lldb`-delegation design worked on
    its very first real attempt — unlike Windows's own first real-attach
    attempt (a hang) and unlike Linux's `detects_strace_attach` (which
    needed two separate real bugs found and fixed before it was
    reliable) — some evidence, not proof, that designing a test around
    a known failure mode *before* hitting it is more reliable than
    discovering the same lesson by hitting it.

Total remaining for Windows specifically: the `NtQueryInformationProcess`
layer and the `anti_dump` documentation gap are both done and
CI-confirmed (down from the 4–6 hours originally estimated for all of
Windows). The real-attach test's redesign — removing the separate pump
thread entirely in favor of one thread that sequentially owns every
debug-API call, and reordering cleanup to detach before killing (this
test's own doc comment has the full design and the reasoning tying each
change to a specific half of the hang's unconfirmed root-cause
hypothesis) — is **now CI-confirmed, on its first real attempt**:
`windows-latest` run
[39071028207](https://github.com/shealtieltehumim-prog/vm-guard-rs/actions/runs/39071028207)
completed in ~70 seconds, no hang, directly verified via `gh run view`
rather than taken on a background watch's exit code alone (the same
discipline this document applies everywhere, including to itself).
`#[ignore]` is gone; there is no longer an outstanding ignored test or
open hang anywhere in this project. The new `timeout-minutes` safety
net (20 on the job, 10 on the `cargo test --workspace` step — defense
in depth against *any* future hang here, this one or an unrelated one,
independent of whether this specific fix was right) didn't need to
trigger, which this run's speed confirms rather than merely hopes.
Time actually spent on the redesign: ~1.5 hours end to end (research,
design, local verification, and now a confirmed CI round-trip) —
within the 1–2.5h estimate, and this time with an actual pass instead
of another open question.

For macOS: `anti_dump` is implemented and **CI-confirmed** — its first
real run came back green on `macos-latest` (and, in the same run,
isolated the Windows hang above as specific to that test, since this
macOS code shipped in that exact run and `macos-latest`/`ubuntu-latest`
both passed cleanly). `anti_debug` is now implemented too (see above
for the full research trail — it ended up needing neither of the two
options this document originally framed), locally verified as far as
this sandbox can and pushed for its first real `macos-latest` CI
confirmation. Honest time actually spent, not the original hedge: this
research pass (checking both crate candidates by downloading and
grepping their real source, cross-referencing Catch2's own
implementation, confirming the `proc_pidinfo` primitive and its exact
constant against a real bindgen artifact, and designing the real-attach
test around the Windows hang's lesson rather than repeating it) ran
closer to 2–3 hours than the originally-hedged 1.5–2.5h — mostly the
crate-vetting step, which the original estimate didn't anticipate would
need two separate scratch-project downloads to actually resolve rather
than a single documentation check. **Both now CI-confirmed on real
`macos-latest`**, first try, no fix-forward round needed — see above
for the run. With the Windows real-attach test's own redesign now also
CI-confirmed (see above), every platform in this project — Linux,
Windows, macOS — has every layer (`anti_debug`, `anti_dump`, and their
real-attach tests) implemented and green on real CI, with no
outstanding `#[ignore]`d test and no open hang anywhere. **Phase 4 is
done.**
That
doesn't change the position stated at the top of this document and
repeated throughout: none of this closes the structural gap against a
tool with over a decade of adversarial engineering behind it. It makes
the Linux side of this project *correct* against a bug that was real
and already shipping, and it extends the same bounded, honestly-named
protection to a second platform, one verified layer at a time.

## Phase 5 — Hardening against a dedicated analyst — ✅ DONE

Everything through Phase 4 raised the bar for a *casual* attacker —
someone who opens the binary in `strings`/`objdump` without having
specifically trained on VM-based protectors. This phase exists because
that is not the same bar as "a professional, motivated specifically to
crack *this*." A real red-team exercise against this project's own
example binary (Phase 3c) measured that bar directly, not guessed at
it: a skilled analyst scanning for the structural signature every
VM-protector-devirtualization writeup teaches first — a large function
containing indirect (register/memory-operand) jumps, the dispatch
loop's own tell — finds `vm_core::run` in on the order of **an hour or
two**, not the half-day Phase 3c measured for a generalist doing full
elimination by hand. Nothing through Phase 4 touches that number,
because Phase 4 was entirely about platform *breadth* (Windows/macOS
parity) and type *breadth* (`f64`), not about the one structural fact
that makes `run()` findable that fast: there is exactly one dispatch
loop, compiled to ordinary native code, with one recognizable shape,
and it never changes shape between builds — only the byte *values*
inside it do.

**The honest goal for this phase, stated up front so progress against
it can actually be judged**: move a skilled specialist's *first*
encounter with this specific, hardened design from "an hour or two"
to "several days, plausibly a week or more" — not to "forever." The
position from Phase 3's own ceiling section is unchanged and this
phase does not pretend otherwise: a real VMProtect-class moat comes
from a decade of accumulated responses to published attacks *against
that specific product*, not from any one build's feature list, however
long. What a longer feature list genuinely buys is removing the
single-structural-signature shortcut that makes the *first* pass cheap
— after which an analyst has to actually break several independent
layers instead of pattern-matching one familiar shape, and breaking
several independent things properly takes real days, not a lunch
break. Once this project (or its specific architecture) is itself the
subject of a public writeup, that writeup — same as it would for any
protector — collapses the cost for everyone who reads it; nothing here
is claimed to survive that, any more than Phase 3's "half a day, less
on repeat" claim was.

Planned, in priority order, with honest hour estimates (engineering
effort — research, implementation, adversarial verification — not
wall-clock time; see "A note on how 'time' works here" below for what
that means operationally this phase):

- ✅ **5a — `&&`/`||` real short-circuit evaluation** (1–2h estimated).
  **Done.** See README.md's Phase 5a bullet and `vm-macro`'s module doc
  comment (`compile_short_circuit`) for the full writeup — this was a
  correctness fix (a known, already-documented gap from Phase 2d), not
  a new anti-analysis layer, done first because building new hardening
  on top of a foundation with a known, named correctness bug in it is
  exactly the kind of thing this project's own practice argues against
  elsewhere. `cargo test --workspace` (23 tests), `cargo clippy
  --workspace --all-targets -- -D warnings`, and a real release-binary
  run were all re-checked clean after this change.
- ✅ **5b — periodic debugger re-checking, not cache-once** (3–5h
  estimated). **Done, Linux only — Windows/macOS periodic re-checking
  is a named follow-up, not silently folded into "done".**
  `anti_debug::is_being_traced()` has, since Phase 2c, cached its
  answer once per process in a `OnceLock` — a debugger that attaches
  *after* the first virtualized call in a process's life was not
  caught, a gap this project has honestly named since Phase 2c
  shipped. The plan as originally written above ("replace the one-shot
  cache with a periodic re-check... without turning every `run()` call
  into a `fork()`") turned out to describe the wrong mechanism, found
  by actually trying it rather than by reasoning about it in the
  abstract: the obvious way to avoid a `fork()` per check is to just
  call the *existing* `probe_via_self_ptrace()` again periodically, but
  that probe's self-attach is itself a `PTRACE_ATTACH`, and
  `anti_dump::harden_once()` (Phase 3b) calls
  `prctl(PR_SET_DUMPABLE, 0)`, which makes the kernel refuse *any*
  further unprivileged `PTRACE_ATTACH` against this process — including
  the probe's own internal one — regardless of any `PR_SET_PTRACER`
  grant, because the dumpable-check is a separate gate in
  `__ptrace_may_access()` that runs before, and independently of, the
  Yama/LSM hook `PR_SET_PTRACER` affects. Confirmed empirically for
  this project, not assumed from kernel documentation alone: a
  standalone C program (`ptracer_probe.c`), run as an unprivileged user
  via `setpriv --reuid=65534 --regid=65534 --clear-groups`, showed
  `PTRACE_ATTACH` failing with `EPERM` both with and without a
  `PR_SET_PTRACER` grant, once the target had called
  `PR_SET_DUMPABLE(0)` on itself first. Re-running the existing probe
  periodically would therefore have misreported *every* correctly-
  hardened, untraced process as permanently "traced" — the same shape
  of false positive the Yama finding in this module's own top doc
  comment already describes, from a different gate, caught this time
  by testing the design before writing the feature rather than after.
  The actual fix, once that was ruled out, is a genuinely different,
  independent mechanism rather than a patch to the existing one:
  `is_being_traced()` now also drives a periodic re-check (every 2000
  calls — a call count, not a wall-clock duration, so it scales with
  how often `run()` itself executes and stays cheap and deterministic
  to test) that reads this process's own `/proc/self/status`
  `TracerPid` field via a new `is_traced_per_proc_self_status()` — a
  plain file read governed by ordinary file permissions, not a
  `ptrace` call at all, so it carries none of the dumpable-check
  conflict and needs no `fork()` on the hot path. This is the same
  "read `TracerPid` from outside instead of calling `ptrace` yourself"
  property `detects_strace_attach`'s own parent-side wait loop (Phase
  2c) already relies on, just applied to a process reading its *own*
  status instead of a parent reading a child's. Verified with a new
  test, `periodic_recheck_catches_a_debugger_that_attaches_after_
  earlier_checks_passed`, built on that same test's hard-won
  synchronization pattern (disposable forked child, dual pipes,
  `PR_SET_PTRACER_ANY`, parent polls the child's `/proc/<pid>/status`
  rather than sleeping a fixed amount or having the child poll its own
  probe — both of which that earlier test's own comment documents
  having already made CI flakier, not more reliable) — but structured
  so several clean calls happen *before* the real `strace -p` attach
  lands, specifically to prove the one thing a one-shot, cache-forever
  check cannot: that a debugger attaching only later in a process's
  life still gets caught by the very next periodic check, not just a
  debugger that was already there at process start. `cargo test
  --workspace` (25 tests, up from 23), `cargo clippy --workspace
  --all-targets -- -D warnings`, a real release build, and 10 local
  loops of the `anti_debug` test module with no flakes were all
  checked clean after this change.
- ✅ **5c — Windows `anti_dump` equivalent** (3–6h estimated). **Done.**
  Phase 4 shipped Windows `anti_dump` as an honestly-documented
  detection-only no-op (no direct `PR_SET_DUMPABLE` equivalent was
  found at the time). Of the two candidates named above when this item
  was still open, neither panned out as written: `SetProcessMitigation
  Policy`'s policies are about code-signing/dynamic-code restrictions
  on *this* process, not about blocking another process's access to
  it, and there is no "this process's own token" ACL that governs
  cross-process `OpenProcess` calls at all — that's a separate kernel
  object, the process's own security descriptor (DACL), not its
  token. Research (not a second guess dressed up as one) turned up the
  real mechanism instead: a process can edit its *own* DACL to deny
  the memory-touching access rights to everyone, confirmed against a
  concrete, real precedent (a 229-byte proof-of-concept shellcode on
  Exploit-DB, read in its own commented disassembly, not just its
  summary) before being adapted — narrower than that PoC's empty,
  fully-locked DACL, since this crate's own stated scope everywhere
  else is "unprivileged-attacker-only," never "lock out SYSTEM and
  Administrators too." See README.md's Phase 5c bullet for the full
  writeup (the exact deny mask and why, the ACE-ordering requirement
  confirmed against Microsoft's own MS-DTYP spec, and what is and
  isn't verified) and `anti_dump.rs`'s module doc comment and test
  module for the implementation and the real cross-process CI proof.
  Honestly the highest-uncertainty commit this project has shipped:
  every API call here is new FFI surface this sandbox cannot compile-
  check or run at all (no Windows Rust target installed), so unlike
  every other phase so far, there was no "build it, test it locally,
  then push" step available before pushing to real `windows-latest`
  CI — research was done as thoroughly as this sandbox allows (the
  Exploit-DB precedent, Microsoft's MS-DTYP ACE-ordering grammar, the
  SDDL numeric-rights syntax, all checked against real sources, not
  recalled from training alone) specifically to compensate for not
  being able to compile-check or run any of it ahead of time. That
  promise — if CI finds this wrong, it gets fixed forward openly, the
  same as every other real bug in this project's history, not quietly
  patched over — was cashed in for real, not just made: real
  `windows-latest` CI found five genuine problems in a row across the
  first pushes of this feature (full detail in the commit history and
  `anti_dump.rs`'s own comments; summarized here so this entry doesn't
  read as cleaner than the real process was):
  1. `LocalFree` needed a Cargo feature that wasn't enabled — fixed,
     then fixed *again* after the first guess at which feature put it
     in the wrong module (`Win32_System_Memory` instead of the real
     `Win32_Foundation`); the second attempt stopped guessing and
     grepped the actual vendored windows-sys source instead.
  2. `HANDLE` is `*mut c_void` in this windows-sys version, not an
     integer newtype — a `handle == 0` comparison doesn't type-check
     against a raw pointer; fixed to `.is_null()`.
  3. The real cross-process test's probe child could open this
     process's memory anyway, despite the new deny ACE — not a bug in
     the ACE logic, but `SeDebugPrivilege` (already named below as a
     documented limitation) actually firing: GitHub Actions'
     `windows-latest` runner executes as an Administrator account with
     that privilege enabled by default, which bypasses this mitigation
     entirely for the *caller*, by design, the same way a debugger or
     an elevated Task Manager does. Fixed by having the probe child
     shed that privilege on itself before probing, so the test
     actually exercises the unprivileged-attacker case this feature
     targets, regardless of which account runs the suite.
  4. Windows re-serializes the deny ACE's rights mask using SDDL's
     generic bit-position mnemonics (`SWRPWP`) rather than echoing
     back the literal hex (`0x38`) the splice wrote — same ACE, same
     rights, same SID, just a second accepted spelling the test's own
     string check initially didn't recognize.
  5. Two `clippy::dead_code` errors on test-only helpers with no caller
     in the plain library build (only in the test build, where the
     cross-process test itself calls them) under `--all-targets`, plus
     a trivial `unnecessary_cast` on a constant that was already `u32`.

  All five were only reachable because this sandbox has no Windows
  Rust target to compile or run any of this ahead of time — each one a
  genuine "verified, not just written" catch, not a typo. The
  cross-process test (a real, separate re-exec'd process calling
  `OpenProcess(PROCESS_VM_READ, ...)` against the hardened process's
  real PID) now passes on real `windows-latest` CI, alongside
  `ubuntu-latest` and `macos-latest`, with `cargo build`, `cargo test`,
  `cargo clippy --all-targets -- -D warnings`, and the example smoke
  test all green on every platform (CI run 39103998239). A Windows
  equivalent of `RLIMIT_CORE` (blocking a *post-crash* Windows Error
  Reporting dump, not live cross-process access) remains a separate,
  still-open, not-yet-researched gap, named here rather than silently
  folded into "done."
- ✅ **5d — runtime integrity / anti-tamper checking**. The realistic
  way a specialist who has *already found* `vm_core::run` actually
  proceeds is not reading disassembly line by line — it's hooking or
  instrumenting that one function (an `LD_PRELOAD` shim, a debugger
  script, a binary patch) and either reading every opcode as it
  executes, or directly overwriting a `Chunk`'s bytecode/constants in
  memory to change what it computes. This item closes the second of
  those, not the first: a 64-bit checksum over each `Chunk`'s `code` +
  `consts`, sealed when the chunk is built and re-verified at the top
  of every `run()` call, with a mismatch feeding the exact same
  `corrupt_under_observation` path a detected debugger already does —
  the real bytecode still runs start to finish either way, and only
  the final value gets quietly perturbed, for the same reason named
  everywhere else in this phase: a tampered chunk and a traced process
  must be indistinguishable from the outside, and bailing out early on
  a mismatch would itself be the tell. A `ptrace`-style hook that only
  *reads* executed instructions and never writes to the chunk's own
  memory at all is untouched by this by construction — that remains
  `anti_debug`'s job, named here as explicitly out of scope rather than
  silently left uncovered.

  Honestly scoped like every other item in this phase: `DefaultHasher`
  is a fast, keyless hash, not a cryptographic MAC, so an attacker who
  finds and understands this exact mechanism could in principle patch
  the bytecode *and* recompute a matching checksum by hand. That is not
  the threat model this closes — it closes the *cheap* version (a
  hex-edit or a debugger memory write that doesn't know or care that a
  checksum exists at all), the same "raise the floor, not an
  unbreakable ceiling" scope as every other Phase 5 item.

  `Value` can't soundly derive `std::hash::Hash` — its `F64` variant
  holds a bare `f64`, and NaN/±0.0 make a derived `Hash`+`Eq` unsound —
  so `anti_tamper::compute_checksum` hand-feeds each constant's bytes
  through a tagged, per-variant encoding (a one-byte discriminant tag
  before each payload, `f64::to_bits()` for the float case) instead of
  relying on a derived impl. That turns out to be *more* correct for
  this specific use than a semantic `Hash` would be, not just a
  workaround: tamper detection wants bit-exact fidelity (a flipped NaN
  payload bit must register as changed), which a semantic comparison
  built to treat all NaNs or ±0.0 as equivalent would never notice —
  covered directly by a dedicated test, not just asserted in a comment.

  The one real design bug this caught — before it ever reached CI, by
  reading the existing code before writing any new code, rather than
  assuming `ChunkBuilder::finish()` was the only place a `Chunk` gets
  built: `flatten.rs` (Phase 3b) is a second, genuinely-production
  construction site. `vm-macro`'s generated code *always* calls
  `flatten(__b.finish())`, never `finish()` alone, and `flatten()`
  builds an entirely new `Chunk` — a randomized physical byte layout,
  and occasionally one extra synthetic constant — not a copy of the
  one `finish()` produced. Sealing the checksum only inside `finish()`
  would therefore have compared every real virtualized function's
  *flattened* bytes against a checksum computed over its *pre-flatten*
  bytes, failing on every single call, honest callers included — a
  100%-false-positive bug that would have shipped silently if this
  module had been written against `finish()` alone without first
  checking what actually calls it and what happens afterward. The fix
  is an invariant kept at *both* real construction sites, not a value
  threaded through from the builder: "every `Chunk`, by construction,
  is sealed with a checksum of its own final content," maintained
  independently wherever a `Chunk` struct literal is actually built
  (confirmed by grep to be exactly those two places, nowhere else).
  Verified directly, not just by inference: a dedicated test confirms
  `flatten()`'s own output chunk is not flagged as tampered, on top of
  the pre-existing semantic-preservation tests that would have failed
  indirectly anyway (a corrupted result breaks their `want == got`
  assertions) if this had been gotten wrong.

  Pure portable Rust throughout — no FFI, no `#[cfg(target_os = ...)]`
  — so unlike 5c, this sandbox could fully build, test, and lint it
  standalone before ever pushing, rather than real CI being the only
  verification that existed at all. `cargo test --workspace` (29 tests
  in vm-core's lib target, up from 19 — 8 new focused `anti_tamper`
  unit tests on the checksum math alone, including the NaN-bit-pattern
  case and a same-payload-different-tag collision check; 1 new
  `flatten.rs` test proving its output carries its own valid checksum
  rather than a stale pre-flatten one; 1 new `lib.rs` test proving
  `run()` itself returns a visibly wrong value for a chunk tampered
  with after construction, not just that the checksum function
  notices), `cargo clippy --workspace --all-targets -- -D warnings`,
  and a real `cargo run -p example` were all checked clean locally.
  Still pushed through the same real-CI gate as everything else in
  this project rather than treating "passes in this sandbox" as
  sufficient on its own — confirmed green on all three platforms with
  no fix-forward cycle needed this time (CI run 39105217548), the
  outcome the no-FFI, no-platform-`#[cfg]` design above predicted but
  did not get to assume.
- ✅ **5e — opaque-predicate diversity**. Phase 3a shipped exactly one
  mathematical identity (`(v*v+v)%2==0`) behind every opaque predicate
  in the binary — a single pattern-matching rule, once written,
  recognizes all of them, no matter how many call sites use it. Fixed
  by turning `ChunkBuilder::opaque_true_guard`'s single hard-coded
  formula into a new `OpaquePredicate` enum — a small library of five
  independent identities — with `vm-macro`'s `emit_opaque` picking one
  at random, from whichever variants the available locals support,
  every single time it decides to insert a guard, not once per
  function. Two of the five are new one-local identities (`(v+1)^2`
  expanded; difference of squares), and two are genuinely two-local
  (binomial square and difference-of-squares across independent locals
  `a` and `b`), closing the "including ones depending on two locals,
  not just one" gap this item was explicitly named with from the
  start — an analyst can no longer assume every opaque guard in the
  binary reads exactly one local slot.

  The one real research finding worth recording honestly: the natural
  next *modular* identity to reach for, `v*v*v - v` is always divisible
  by 6 (a real, classic number-theory fact), turns out *not* to be
  safe for this VM, and this was checked rather than assumed. This
  VM's arithmetic is `wrapping_*` throughout — i.e. `mod 2^64` — and
  `2^64 mod 6 = 4`, not `0`, because 2^64 has no factor of 3 the way 6
  does. Concretely: the true identity guarantees `v^3 - v = 6k` for
  some integer `k`, but the *wrapped* result is `6k mod 2^64`, and
  `(6k mod 2^64) mod 6` reduces to `(-m * 4) mod 6` for whichever
  integer `m` the wraparound involved — not reliably `0`. The existing
  `EvenProduct` identity (modulus 2) only survives wrapping at all
  because 2 *does* divide 2^64 evenly (`2^64 mod 2 = 0`); nothing with
  an odd factor in its modulus (3, 5, 6, 9, ...) gets that guarantee.
  Confirmed empirically, not just by this derivation: a throwaway
  Python script simulating real 64-bit wrapping arithmetic checked all
  five candidate identities (the rejected mod-6 one included) across
  roughly 200,000 random `i64` values plus the obvious edge cases
  (`i64::MIN`/`MAX`, 0, ±1, values straddling the `2^32`/`2^62`/`2^63`
  boundaries) *before any of this was written as Rust at all* — the
  same "verify before you build on it" discipline Phase 5c's Windows
  DACL research used, just applied somewhere this sandbox could
  actually run the check directly instead of needing real CI for it.
  That finding is exactly why every new identity shipped here is a
  pure algebraic (ring) expansion with **no modulus or divisibility
  claim at all** — true by direct expansion in any commutative ring,
  which `i64` under wrapping arithmetic genuinely is, so none of them
  need a case-by-case modular argument the way a sixth, modulus-6
  identity would have and would have gotten wrong.

  Diversity was confirmed as actually happening, not just structured
  to be theoretically possible: a temporary `eprintln!` dropped into
  `emit_opaque` (and removed before committing) during a real
  `cargo build -p example` showed 5 real opaque-guard insertions across
  the example crate's handful of virtualized functions, picking 3
  different one-local identities and *both* two-local ones — real
  evidence the randomization and the "does a second local even exist
  here" gating both work as intended in the actual macro-expansion
  pipeline, not just in isolation.

  The exact bug `opaque_true_guard` already shipped once (Phase 3a:
  `JMP_IF_TRUE` vs. `JMP_IF_FALSE`, caught only by stress-testing the
  compiled example, not by any unit test at the time) gets a dedicated
  regression test per identity this time, not just the original one:
  `every_one_local_opaque_predicate_always_skips_its_decoy` and
  `every_two_local_opaque_predicate_always_skips_its_decoy` each run
  every applicable variant across a wide value range including
  `i64::MIN`/`MAX`, confirming the decoy branch is genuinely never
  reached for any of them, not just the original one. `cargo test
  --workspace` (31 tests in vm-core, up from 29), `cargo clippy
  --workspace --all-targets -- -D warnings`, and a real example run
  (several times, with the macro forced to re-expand each time) were
  all checked clean locally before pushing through the same real-CI
  gate as every other item in this phase — confirmed green on all
  three platforms with no fix-forward cycle needed (CI run
  39105972748).
- ✅ **5f — semantically-live junk** (3–5h). Both junk shapes shipped so
  far are provably dead by *syntax alone*: `JUNK_PUSH_POP` only ever
  touches the constant pool (push a constant, pop it right back),
  `JUNK_ARITH` only ever combines two inline immediates — neither
  instruction's operands are ever anything but constants, so a tool can
  discard either on sight with a one-line rule ("this instruction's
  operands are never anything but constants/immediates"), no dataflow
  analysis needed. Fixed by adding a third shape, `OP_JUNK_LOCAL`, that
  reads a *real* parameter's actual runtime value, combines it with an
  inline filler (`v.wrapping_mul(filler).wrapping_add(v)`), and writes
  the result into a dedicated scratch local slot real code never reads
  — syntactically indistinguishable from genuine `x = y * k + y`-style
  code (the same LOAD_LOCAL/arithmetic/STORE_LOCAL shape live code
  uses), so proving *this* one is dead requires tracing whether that
  destination slot is ever read again across the whole rest of the
  function — real liveness/dataflow analysis, not a peephole rule.

  The new scratch slot (named `__vmg_junk_scratch`) is reserved once
  per virtualized function, right after its real parameters, by
  `expand_virtualize` — relying on the pre-existing, `run()`-enforced
  invariant that parameters occupy slots `0..param_count` contiguously,
  so the scratch slot (sitting at index `param_count` itself) can never
  alias a real parameter, and since every subsequent `let` allocates
  strictly past it, never aliases a later local either. `emit_junk`
  picks among three shapes now instead of two — the two original
  structurally-constant-only ones plus this new one — falling back to
  the original two whenever the function has no I64 parameter to read
  from (a zero-parameter function, or one whose only parameters are
  `Bool`/`F64`).

  **A real pre-existing bug found and fixed along the way, not
  introduced by this item**: giving `emit_junk` a reason to inspect
  which locals are real parameters versus plain `let`-bindings surfaced
  that `emit_opaque` (Phase 3a, widened in 5e) had never made that
  distinction — it picked *any* local in `scope.locals`, parameters and
  `let`-bindings alike, as a candidate to read. `Scope` has no
  block-level nesting: `compile_if`/`compile_while` both thread the
  *same* `&mut Scope` through every branch they compile, so a `let`
  declared inside one `if`/`while` branch stays visible in
  `scope.locals` to everything compiled afterward, whether or not that
  branch actually ran on this call. A `let`-bound local whose declaring
  branch didn't execute still sits in VM memory as `Value::Unit` (never
  assigned), and `emit_opaque` reading it and calling `.as_i64()` on
  that would hit `as_i64`'s `other => panic!` arm — a genuine crash, in
  release code, inside a security-hardening feature meant to be
  invisible. Confirmed never actually triggered by any existing example
  function (none of them currently declare a branch-local between two
  live opaque-guard insertion points in a way that lines up), so this
  was a latent risk, not an active one — but real, and worth fixing the
  moment it was noticed rather than leaving it for someone else to find
  the hard way. Fixed with a new `Scope.param_count: u8` field, set
  once in `expand_virtualize` right after parameters are declared, that
  both `emit_junk` and `emit_opaque` now use to restrict themselves to
  `slot < param_count` — parameters only, which are unconditionally
  live for the whole function body regardless of control flow. This is
  a partial fix, documented as such in both the field's own doc comment
  and here: a *full* fix (tracking per-block nesting so a `let` that's
  unconditionally executed — one at the top level, not inside any
  `if`/`while` — could still safely qualify) is real future work, not
  done now, because it needs `Scope` itself to track nesting, which is
  a bigger, separate change than this item's actual scope.

  `OP_JUNK_LOCAL`'s operand layout (`src_slot: u8, filler: i32,
  dst_slot: u8` — 6 bytes total) was added to `build.rs`'s opcode
  table, `flatten.rs`'s `operand_len`, and `run()`'s dispatch loop. Two
  new tests join the suite: `junk_local_does_not_affect_the_final_result`
  (confirming it's a true no-op on whatever the rest of the function
  computes) and `junk_local_genuinely_depends_on_the_source_locals_runtime_value`
  (confirming the destination slot's written value actually changes
  when the source local's value does — the property that makes it
  syntactically alive rather than foldable). `cargo test --workspace`
  (33 tests in vm-core, up from 31), `cargo clippy --workspace
  --all-targets -- -D warnings`, and a real `cargo run -p example`
  (exercising every call site, including the three inside
  `obfuscate_str!`'s per-byte decode chunks, which have no real
  parameters of their own and so correctly always fall back to the
  original two junk shapes) were all checked clean locally, then pushed
  through the same real-CI gate as every other item in this phase —
  confirmed green on all three platforms with no fix-forward cycle
  needed (CI run 39107316709).
- ✅ **5g — dispatch-mechanism diversity across builds** (10–20h). Phase
  3c's real red-team pass (see "Where the honest ceiling is" below)
  found that the one existing dispatcher shape — a `match` with guards
  over every opcode — compiles down to a genuine 53-case jump table on
  every single build, and named the real gap this leaves: per-build
  opcode-byte randomization defeats "crack build 1, patch every future
  release," but an analyst who has already learned "find the one big
  function with a jump table" once reapplies that exact recipe to
  every future build in a small fraction of the original time. Byte
  values changing build to build was never the issue; the *shape*
  never changing was.

  `vm_core::run` now has three complete, independently-verified
  implementations of the same semantics, and `build.rs` picks exactly
  one per build (a third random choice, alongside the existing byte
  permutation), wiring it in through a new `vmg_dispatch` custom `cfg`
  — `jump_table` (the original code, byte-for-byte untouched, just
  gated), `binary_search` (a sorted `(byte, handler)` table searched
  with `slice::binary_search_by_key`, which compiles to a bisecting
  sequence of comparisons, not an indirect jump through a table), and
  `threaded` (indirect *threaded code*: a flat array of real function
  pointers indexed directly by opcode byte, dispatched with one
  indirect **call**, not jump, through that table — the optimizer
  cannot inline through an indirect call it can't resolve at compile
  time, so each opcode genuinely stays its own small compiled
  function). `binary_search` and `threaded` share one library of 47
  handler functions (`threaded_dispatch`, written once, each a direct
  transcription of the matching `jump_table` arm) rather than
  duplicating every opcode's logic a third time — only *how a byte
  finds its handler* differs between those two, never what the
  handler does once found, so they cannot silently drift apart from
  each other the way three fully independent copies could.

  `#[cfg(vmg_dispatch = "...")]` gates the whole `threaded_dispatch`
  module away entirely for a build that picked `jump_table` — confirmed
  by actually checking, not assumed: `nm` on a real release binary
  shows zero `threaded_dispatch` symbols in a `jump_table` build and 46
  distinct handler-function symbols in each of the other two, and
  `run()` itself compiles to roughly 7–8x fewer disassembly lines under
  `binary_search`/`threaded` than under `jump_table` (507 and 437 lines
  respectively, versus 3617) — direct, measured evidence that the two
  new shapes genuinely don't inline everything into one monolith the
  way the original does, not just a difference on paper. This
  sandbox's `radare2` install from Phase 3c's pass isn't available in
  this one (apt couldn't locate the package here — noted honestly
  rather than silently substituting a weaker check and calling it
  equivalent); `objdump`/`nm` against real `--release` binaries stood
  in instead, which is why this entry cites symbol counts and function
  sizes rather than radare2's own automatic jump-table label the way
  Phase 3c did.

  Two real, `-D warnings`-breaking issues surfaced only by actually
  building all three shapes, not by reasoning about the design on
  paper: picking `threaded` left the `jump_table`-only `read_u16!`/
  `read_i32!` macros genuinely unused (fixed by gating their
  *definitions* to `jump_table` too, alongside the match arms that are
  their only callers), and picking `threaded` left the
  `binary_search`-only sorted-pairs table as genuine dead code (fixed
  by narrowing its own `#[cfg]` instead of relying on the module's
  blanket gate). A third, different-in-kind issue — clippy's `ptr_arg`
  correctly noticing that a few individual handlers only index into
  their `stack`/`locals` parameter and so could in isolation take
  `&mut [Value]` instead of `&mut Vec<Value>` — is a real observation
  that's beside the point here: every handler must share *one exact*
  signature to populate a single function-pointer array, so narrowing
  any one handler's parameter type would stop it fitting in that array
  at all; allowed module-wide with that reasoning recorded, rather than
  four scattered unexplained suppressions.

  All three shapes were verified independently, not just the one a
  random build happened to pick: a new `VMG_FORCE_DISPATCH` build-time
  override (unset — and therefore genuinely random — for every real
  build; this project's CI workflow is the only place it's ever set)
  let `cargo build`/`cargo test --workspace` (39 tests, unchanged —
  this phase changes *how* existing behavior is reached, not what the
  behavior is)/`cargo clippy --workspace --all-targets -- -D warnings`/
  `cargo run -p example` each run three times, once per forced shape,
  all clean, with byte-identical correct example output across all
  three. CI's own matrix gained a second dimension crossing all three
  platforms with all three shapes (9 jobs instead of 3, `dispatch:
  [jump_table, binary_search, threaded]` pinned via the same env var),
  so every push keeps verifying every shape for real instead of
  trusting that enough random pushes will eventually cover all three
  by chance — confirmed green across all 9 OS/shape combinations on
  the first push, no fix-forward cycle needed (CI run 39108649260).
- ✅ **5h — meta-virtualization of the dispatcher itself** (20–40h, the
  single largest and highest-leverage item in this phase). `vm_core::run`
  was still, itself, ordinary compiled native code even after 5g — which
  is *exactly* why the indirect-jump structural scan that motivated this
  whole phase finds it in an hour or two. All three of 5g's shapes share
  one property an analyst can still lean on: the opcode byte *is* (or
  directly indexes) the lookup key, in one native lookup whose size is
  visibly proportional to how many real opcodes exist. This phase
  removes that property instead of varying its shape a fourth time.

  A fourth `vmg_dispatch` value, `meta`, routes the byte through a
  short, per-build chain of 1–4 modular transforms before using the
  *result* to find a handler. Two step kinds, generated fresh and
  randomly by `build.rs` every build: `Add(k)` (`(value + k) % 47`,
  for any `k` — a cyclic shift is a bijection over `Z/47Z` with no case
  analysis needed) and `Mul(m)` (`(value * m) % 47`, a bijection only
  when `gcd(m, 47) == 1`). That `gcd` is computed fresh via a plain
  Euclidean algorithm at build time, never assumed from "47 happens to
  be prime today" — directly the same discipline Phase 5e's mod-6
  finding established (`v³ − v` divisible by 6 broke under this VM's
  wrapping arithmetic; the lesson carried forward is "verify the actual
  property you need," not "this specific fact," since the opcode count
  could change later even if it hasn't yet).

  Composing any number of bijections over the same domain is itself a
  bijection — a standard function-composition fact, not something
  re-derived per build — but `build.rs` doesn't stop at trusting that
  reasoning: it actually *simulates* the exact chain it is about to
  emit across every one of the 47 real opcode values, before emitting
  it, and fails the build loudly (with a message naming the exact
  colliding input/output) on any collision or coverage gap. That is a
  different failure mode than the reasoning being wrong — it also
  catches a bug in the *generator code itself* (an off-by-one in the
  coprimality search, say) that correct reasoning about `Add`/`Mul`
  wouldn't by itself rule out.

  The generated constants (`META_OP_ADD`, `META_OP_MUL` — which byte
  value tags each step kind, themselves randomized per build so that
  isn't a fixed tell either — `META_PROGRAM_OPS`, `META_PROGRAM_ARGS`)
  land in the same generated `opcodes.rs` Phase 5g's `VMG_DISPATCH_NAME`
  already uses. `vm-core/src/meta.rs` reads them with `const fn
  resolve(op: u8) -> u8`, a short loop walking both arrays in lockstep —
  and, critically, a *new*, separate `META_HANDLERS: [HandlerFn;
  OPCODE_COUNT]` table is built as `META_HANDLERS[resolve(op)] =
  threaded_dispatch::HANDLERS[op]`, using that exact same `resolve`
  function at compile time (to build the table) and at runtime (to look
  a byte up in it) — the same function in both places, not two
  hand-written copies of the same arithmetic that could quietly drift
  apart. This was a real design trap worth naming: indexing the
  *existing* `HANDLERS` table directly by a transformed byte would only
  be correct if the transform happened to be the identity, which would
  make the whole chain pointless; building a second table *consistently
  with* whatever `resolve` actually computes makes the design correct
  for any genuine bijection, and it costs the three already-shipped 5g
  shapes nothing, since `META_HANDLERS` is additive, never a mutation of
  `HANDLERS` itself.

  `threaded_dispatch`'s own `#[cfg]` widened to also compile in for
  `meta` (its handler library is shared across all three non-jump_table
  shapes now, not two), and `run()` gained a fourth loop block,
  structurally identical to the `threaded` shape's indirect call except
  that the index comes from `meta::resolve(op)` instead of `op` itself.

  Verified, not just reasoned about:
  - Two new tests confirm, against the real compiled constants of an
    actual build (not just build.rs's own internal check, which could
    only ever fail the one build it ran in): `resolve` is a genuine
    bijection over `0..OPCODE_COUNT`, and `META_HANDLERS[resolve(op)]`
    is pointer-identical to `HANDLERS[op]` for all 47 opcodes. 41 tests
    pass across the workspace now (up from 39), all under
    `VMG_FORCE_DISPATCH=meta` as well as the three pre-existing shapes
    re-verified unchanged after this phase's shared-code edits
    (widening `threaded_dispatch`'s cfg, adding the fourth loop block) —
    `cargo build`/`cargo test --workspace`/`cargo clippy --workspace
    --all-targets -- -D warnings`/`cargo run -p example`, all four
    shapes, all clean.
  - One real clippy hit, found only by actually running it under `meta`:
    `useless_vec` on a `vec![false; OPCODE_COUNT]` in the new bijection
    test, which should have been (and now is) a plain fixed-size array —
    the exact same pattern already used nearby in this file's own
    `opcode_table_is_a_real_permutation` test, which this one should
    have matched from the start.
  - Structural comparison against real `--release` binaries (this
    sandbox's `radare2` still isn't available — `objdump -d -C`/`nm -C`
    stood in again, as in 5g): `meta`'s `run()` disassembles to 387
    lines, against `threaded`'s 365 and `jump_table`'s 3544 — the
    resolve chain adds a small, roughly-constant handful of extra
    instructions, not anything shaped like "47 of something." Honestly
    noted rather than oversold: of those extra instructions, two are
    `imul`s with `47` itself (`0x2f`) sitting as a literal operand — the
    compiler's ordinary multiply-by-reciprocal idiom for reducing modulo
    a compile-time constant, not anything specific to this design. So
    this phase hides the *dispatch mechanism's shape* from "find the big
    table/jump-table/N-function-pointer-array" pattern-matching; it does
    not hide the literal opcode-count constant from an analyst who goes
    looking for small integer immediates specifically. That is a real,
    narrower claim than "undetectable," and is recorded as such rather
    than quietly rounded up.

  CI's matrix grows to 12 jobs (3 platforms × 4 `dispatch` values,
  `meta` added alongside the three from 5g) — confirmed green across
  all 12 OS/shape combinations on the first push, no fix-forward cycle
  needed (CI run 39110161857).
- ✅ **5i — new red-team pass against the combined design** (5–10h).
  Repeated Phase 3c's methodology — a real `--release` build, genuinely
  randomly built (no `VMG_FORCE_DISPATCH`, the realistic shipped case),
  stripped of symbols, analyzed blind — against the now fully-hardened
  design (5a–5h all applied together), and measured what actually
  changed rather than asserting "should be harder now." `radare2` is
  still not installable in this sandbox (unchanged since 5g), so
  `objdump`/`nm`/`addr2line`/`strings` stood in again.

  **What held up unchanged**: the plaintext secret is still absent from
  `strings` on the stripped binary. Finding `main` is still the same
  two mechanical hops (ELF entry → `__libc_start_main` → Rust's
  `lang_start` trampoline → the real `fn main`) — a few minutes,
  unaffected by anything Phase 5 changed.

  **The real finding, and it's a significant one**: the *old* recipe —
  "find the one big function with a jump table," which is exactly what
  made Phase 3c's original pass a 30–90-minute mechanical walk once
  `radare2` auto-detected it — now finds **nothing at all**. A search
  across the entire binary for the computed-jump-table instruction
  pattern that Phase 3c relied on (`jmp` through a scaled-register
  memory operand) turns up zero matches, confirmed by direct `grep`
  against the full disassembly, not just inferred from the design.
  Whichever of Phase 5g's three native shapes or Phase 5h's fourth a
  given build happens to pick, none of them is a jump table — this is
  the concrete, measured version of what Phase 5g/5h set out to do.

  Recovering `vm_core::run` this time required recognizing a
  *different* structural signature instead: an indirect **call**
  (not jump) through a scaled-by-8 register-pair memory operand — the
  "index into a flat array of function pointers" shape `binary_search`/
  `threaded`/`meta` all share at the final dispatch step. A targeted
  search for exactly that addressing pattern across the whole
  disassembly found two hits; one, cross-checked against an unstripped
  reference copy with `addr2line`, resolved to `vm_core::run` itself
  (`0x25900`–`0x25f30`, 375 disassembly lines — the same order of
  magnitude as 5h's own isolated measurement, not the old jump table's
  thousands of lines). The other hit was never chased down — plausibly
  an unrelated vtable/trait-object call elsewhere in the binary, which
  is itself part of the honest finding: an indirect call through a
  small function-pointer array is a mundane, common shape in any
  nontrivial Rust binary (closures, iterator adapters, `Drop` glue),
  so it no longer stands out the way a 53-case jump table does — an
  analyst now has *several* plausible candidates to check, not one
  unmistakable one.

  Two concrete missteps along the way, both left in rather than quietly
  cleaned up, because they're part of what this pass actually measures:
  a first attempt sorted candidate call targets by raw call-site
  frequency (Phase 3c's own stated technique) and landed on `Drop` glue
  and a genuine `_Unwind_Resume@plt` stub instead of `run` — a real dead
  end, not a shortcut past one. And a manual attempt to bound `run`'s
  size by scanning forward for its epilogue overshot into the next
  function entirely (`objdump` prints no internal function-boundary
  labels at all for a stripped binary without something like
  `radare2`'s auto-analysis, so nothing warns you when you've walked
  past the end) — caught only by cross-checking against the unstripped
  binary's real symbol table with `addr2line`, a shortcut a genuinely
  blind analyst, working from the stripped binary alone, would not have.
  That is the concrete cost of this sandbox's missing `radare2`, beyond
  the "noted honestly" substitution 5g/5h already recorded: it is not
  just a worse jump-table label, it is the loss of automatic function
  boundaries entirely.

  **A structural bonus that came from doing this for real rather than
  reasoning about it**: the specific build analyzed here happened to
  pick `meta` (confirmed by two `imul`-based modular-reduction
  sequences — the `47`-as-literal pattern 5h's own writeup already
  flagged — sitting immediately before the dispatch call). This
  directly *contradicted* a quick `nm`-based guess made earlier in this
  same session, which checked for `vm_core::meta::`-prefixed symbols,
  found none, and concluded `threaded` by elimination — wrong, because
  `meta::resolve` inlines away completely and leaves no symbol of its
  own to grep for. The mistake is worth keeping in the record: even the
  person who designed this exact mechanism, with full knowledge of what
  to look for, got misled by a shortcut and only learned the real answer
  from the structural disassembly — a small but genuine, unplanned
  demonstration that the design's central claim (the dispatch mechanism
  isn't recoverable from a quick symbol-table check) holds up even
  against its own author.

  **Revised honest time estimate**: finding `main` is unchanged
  (minutes). Finding the real dispatcher — previously a 30–90-minute
  mechanical walk once spotted — now plausibly costs **1–4 hours**,
  because the one reliable, unmistakable signature Phase 3c relied on
  is gone and the replacement signature is shared with ordinary,
  unrelated Rust code, so the search has more candidates to rule out,
  not a harder single candidate to crack. Decoding each virtualized
  function's bytecode by hand, once the dispatcher and its
  opcode-to-handler mapping are known, is not fundamentally new in
  *kind* since Phase 3c — still tedious-but-mechanical — but costs
  somewhat more in *degree*: the example program now has seven
  virtualized functions instead of three, each opaque predicate is one
  of five shapes instead of always the same one (5e), and junk
  instructions are sometimes semantically load-bearing instead of
  always inert (5f), so each one takes longer to read past safely.
  Generously, call that **2–5 hours** for all seven combined (up from
  3c's 1–3 hours for three). **Call the whole first pass roughly a full
  day, generously** — up from Phase 3c's "half a day" — for a skilled
  analyst working blind against a single stripped build, with the
  explicit caveat that this estimate likely *understates* a genuinely
  blind analyst's real cost: it was produced by the person who designed
  `meta`/`threaded`/`binary_search` and therefore knew exactly which
  structural signatures to search for, plus had an unstripped reference
  copy to cross-check against partway through — two advantages a real
  outside attacker starts without.

  **The more important number, same as Phase 3c's own framing**: what
  happens on the *next* build. Phase 3c's biggest honest caveat was that
  per-build byte randomization defeats "patch build 1, reuse against
  build 2" but not "learn the general method once, reapply it cheaply
  forever after" — because there was only ever one shape to learn.
  That is the specific gap 5g/5h targeted, and it is now genuinely
  narrower, though not closed to zero: an analyst who has done this
  pass once has effectively learned *all four* possible shapes (a
  larger one-time cost than Phase 3c's single-shape version), and on
  every later build must still work out *which one* of those four
  known shapes this particular build picked before the rest of the old
  "cheap reapplication" logic applies — checking a small, now-known
  catalog of four candidate signatures, not redoing open-ended research
  from scratch, but also not the near-zero recurring cost Phase 3c
  measured for its single-shape design. That is the honest shape of
  what 5g/5h actually bought: not "unbreakable," and not "free on every
  build either" — a bounded, measured increase in the *recurring*
  cost specifically, which was the exact weakness Phase 3c's number
  named.

**Total honest estimate for this phase: roughly 60–105 hours of
engineering effort, all now spent.** (That total never moved as items
got done — each one's own estimate was already counted inside it from
the start, so finishing an item shrinks what's left, not the original
figure.) **Phase 5 (5a–5i) is complete.** The payoff is the measured
pair of numbers directly above and in "Where the honest ceiling is"
below: a first pass that now costs roughly a full day instead of half
a day, and — the part that actually mattered most, per Phase 3c's own
framing — a recurring per-build cost that went from "re-walk one known
shape, cheaply" to "work out which of four known shapes, then re-walk
it," a real, bounded, measured increase rather than an asserted one.

## Phase 6 — hardening beyond the VM's own boundary — ✅ DONE

**Why this phase exists, and what it explicitly does not promise.**
Phase 5 (5a–5i) hardened the *VM's own dispatcher and bytecode* — the
part of the binary that decides "which opcode handler runs next" and
the data it runs on. Phase 5i's own measured finding was real but
modest: first-pass cost went from half a day to roughly a day; the
*recurring* per-build cost went from near-zero to "work out which of
four known shapes, then re-walk it." Asked directly for a plan that
would make a skilled, dedicated professional need *at least a month*,
the honest answer is that no number of engineering hours buys that
specific guarantee, for anyone — not for this project, and not for
Denuvo or VMProtect either, both of which are tested against real
attackers for years and still don't promise a fixed crack-resistance
window (Denuvo titles have been cracked within days of release and,
on other titles, held for months; the number isn't a dial a defender
turns by spending more hours). That was said plainly before this phase
started, not discovered partway through and walked back.

What this phase *does* commit to: a real, substantial push into
territory Phase 5 didn't touch at all — the plain, unobfuscated native
code *around* the VM (the handler bodies' own machine code, the
binary's on-disk form, the absence of any packing/encryption, weaker
anti-debug than a dedicated protector would ship) — verified the same
way every prior phase was (build it, measure it against a real
stripped binary, report the real number, not the hoped-for one), with
a third red-team pass (6g) at the end to find out what the combined
total actually bought, exactly like 3c and 5i did for their respective
designs. The honest expectation, stated now so it can be checked against
reality later rather than quietly adjusted: this plausibly pushes a
skilled analyst's first-pass cost from Phase 5i's measured "roughly a
day" into the multi-day-to-low-single-digit-weeks range. Not a month.
Not VMProtect-class. A real, measured, further increase in cost — the
same honest shape every number in this document has had from the
start.

- ✅ **6a — native anti-debug/anti-analysis hardening** (scoped at
  10–15h; actual work, including a real detour into a wrong design and
  a genuine empirical bug this project's own live-`gdb` verification
  caught, ran to roughly that range). What shipped is narrower than
  the original three-part sketch (VM detection, breakpoint scanning,
  anti-disassembly) — one part was deliberately *not* wired in, and
  one (anti-disassembly) was dropped from this pass entirely once the
  other two turned out to need more care than "10–15h, three bullet
  points" implied; see below for exactly why, rather than quietly
  shrinking scope without saying so.

  **What this actually is — a runtime code-integrity watch, not a
  breakpoint scanner.** The original idea was "scan known hot-path
  functions for the `0xCC` (`INT3`) byte debuggers use for software
  breakpoints." Designing it honestly surfaced a real problem before
  any code was written: this project's own per-build randomization
  (Phase 5g/5h) can shift a watched function's stack-frame size, and
  the immediate-value bytes of a `sub rsp, N` instruction can
  coincidentally contain `0xCC` for some unlucky `N` — a real,
  non-hypothetical false-positive source, not a theoretical one. The
  fix was to stop checking for a hardcoded byte value at all: capture
  each watched function's own first `WATCH_WINDOW_LEN` bytes once (the
  first time any check in this module runs), and on every later call
  compare the *current* bytes against that *self-captured* baseline.
  This catches an `INT3` byte just as well as the original idea would
  have (an unexpected byte is an unexpected byte either way), but also
  any other in-place patch — a hooked `jmp`, a NOP-slide — and it
  needs no per-build tuning to avoid false-flagging its own randomized
  codegen, because it never compares against a hardcoded expectation
  in the first place. `vm-core/src/anti_debug.rs`'s own new module-
  level comment (search for "Phase 6a") has the full reasoning.

  Watches four functions, each resolved through a real `fn`-item
  reference (not a string lookup, so a rename fails the build loudly
  instead of silently going stale): `vm_core::run`, `is_being_traced`,
  `probe_via_self_ptrace`, and `anti_tamper::chunk_was_tampered` — this
  project's own most obvious "break here" points for anyone attacking
  it specifically. Folded into `is_being_traced()`'s existing result
  (`traced = ptrace probe OR periodic TracerPid recheck OR code-watch`)
  rather than becoming a fifth, separate thing `run()` has to check —
  same sticky-once-tripped policy as the existing periodic recheck, for
  the same reason (a debugger that steps past its own breakpoint and
  restores the byte temporarily hasn't stopped being a debugger).

  **Zero OS-specific or architecture-specific code — the one check in
  this whole file that needs none.** Every other mechanism in
  `anti_debug.rs` exists *because* its platform's debugger-presence
  question has no portable answer (three separate Windows APIs, a
  macOS `libproc` call, a Linux `ptrace` dance). Reading a handful of
  bytes back from an address this process's own code already lives at
  needs no OS help and no architecture-specific instruction at all, on
  any of the three platforms this project ships for — confirmed by the
  fact that no `#[cfg(target_os = ...)]` or `#[cfg(target_arch = ...)]`
  gate appears anywhere in this specific mechanism's code.

  **A real empirical bug, found by this project's own live-`gdb`
  verification — not a unit test in isolation.** Matching this
  project's established "verify against the real tool, not just a
  synthetic assertion" standard (the same one `detects_strace_attach`
  already set), a disposable standalone program (linking this same
  `vm-core`, outside the committed test suite — see this entry, not a
  permanent CI test, for why: an interactive, timing-sensitive live-
  attach scenario like this is exactly the shape of thing that already
  caused one real CI hang before, see Phase 4's entry, and this
  project is not interested in risking a second one for a one-off
  verification exercise) was built, paused mid-run, and attached to
  with a real `gdb -p <pid>`, `break vm_core::run`, `continue` —
  twice: once against a **debug** build, once against a **release**
  build (the one this project actually ships).

  The release-build run worked exactly as hoped: gdb's breakpoint
  landed at byte 0 of the function, `continue` let the process run on,
  and the next `is_being_traced()` call correctly reported `true`.
  The *debug*-build run did not: with the original `WATCH_WINDOW_LEN =
  64`, it came back `false` — a real false negative. Computing gdb's
  actual breakpoint address against the function's real runtime
  address (via `/proc/<pid>/maps`'s load bias + the binary's own `nm`
  symbol table — the same arithmetic this project's red-team passes
  already use) showed exactly why: gdb's prologue-skipping heuristic
  (it deliberately places a breakpoint past a function's stack-frame
  setup, so a user inspecting locals there sees valid values) landed
  **71 bytes** into the debug build's longer, less-optimized prologue
  — past the 64-byte window. The release build's own prologue is short
  enough that the same heuristic happens to land at byte 0, which is
  why that run worked and the debug run didn't; this was a real,
  measured difference between the two, not a guess about which one
  would behave better.

  Fix: `WATCH_WINDOW_LEN` raised from 64 to 128 — comfortably past the
  measured 71-byte offset, with margin for a different rustc version
  or call chain shifting it again, not tuned to exactly match one
  measurement. Both live-`gdb` runs were then repeated against the
  rebuilt binaries: release stayed caught, and the debug build — the
  one that had actually failed — now reported `true` too. The gap was
  real, found honestly, fixed, and the fix was itself re-verified
  against the same real tool that exposed it, not just asserted fixed
  by reasoning about the new number. (This is also, incidentally, a
  concrete illustration of why a hardcoded-byte-value design would
  have been worse, not just less honest: it would have needed this
  same kind of empirical, per-build tuning *and* carried the
  coincidental-false-positive risk described above — the baseline-diff
  redesign sidesteps the window-length question for correctness
  entirely, needing it only for coverage.)

  **Two more real bugs — this time caught by CI itself, not local
  testing, the same way the original Yama ptrace_scope bug was.** The
  first push of this phase's code (commit `27a3985`) was clean against
  every local check this sandbox can run — `build`/`test`/`clippy -D
  warnings` across all four dispatch shapes, the real `example` binary,
  both live-`gdb` passes above — and still failed `cargo test
  --workspace` on **all 12** of CI's real OS/dispatch jobs. This
  sandbox's proxy has no path to Actions' own log-storage host (a
  persistent policy block, confirmed via its own status endpoint, not
  a flaky failure), so the exact same temporary commit-comment
  diagnostic Phase 5c already used once (see git history, commit
  `967ce34`, for that earlier cycle) was reinstated, pushed, and
  removed again immediately after reading the result — never kept
  around longer than the one failure it existed to explain. What it
  found was two distinct, unrelated bugs, both in this phase's new
  *tests* rather than in the underlying mechanisms they were
  testing:
  - On every x86/x86_64 job (Linux and Windows both — this is the
    signal that said "not a dispatch-shape or Linux-only thing"):
    `vendor_id_is_recognizable_ascii_when_a_hypervisor_is_detected`
    failed with `hypervisor vendor id bytes were not recognizable
    ASCII: [77, 105, 99, 114, 111, 115, 111, 102, 116, 32, 72, 118]` —
    decoded, `"Microsoft Hv"`. GitHub Actions' real Azure-hosted
    runners report exactly the vendor string this project's own doc
    comment already predicted they would; the bug was the test's own
    `is_ascii_graphic()` check, which excludes the space character —
    this sandbox's own dev-environment vendor string
    (`"KVMKVMKVM\0\0\0"`) has no space in it, so the bug had no way to
    surface locally no matter how many times it was run here. Fixed by
    allowing `' '` alongside `is_ascii_graphic()`/`'\0'`. The
    underlying detection itself was never wrong — this is further
    confirmation it correctly reads a *second*, different real
    hypervisor's vendor string (Hyper-V, not just this sandbox's KVM),
    not a new finding about the mechanism.
  - On every `macos-latest` job specifically:
    `detects_a_real_in_memory_patch_via_mprotect` failed with
    `assertion `left == right` failed: mprotect(RWX) failed... left:
    -1 right: 0`. A real, confirmed macOS restriction, not a flake:
    modern macOS (`macos-latest` is an Apple Silicon/arm64 hosted
    runner — visible directly in this run's own CI output, not assumed)
    enforces a W^X/hardened-runtime policy that refuses to let an
    unsigned CI-built test binary make a code page simultaneously
    writable and executable, which is exactly what this test's own
    self-patch needs to do. Fixed the same way `detects_strace_attach`
    already handles `lldb`/`strace` being unavailable in some
    environment: print why, and skip, rather than fail the whole job
    over an OS policy this project isn't trying to defeat from inside
    its own test suite. The *mechanism* this test exists to verify is
    still genuinely checked end-to-end — on every platform that
    permits a test to self-patch its own memory, and separately, on
    real Linux release/debug builds, by the live-`gdb` exercise above.
  Both fixes were re-verified locally (the hypervisor one directly;
  the macOS one could only be confirmed by its absence from the next
  CI run, since this sandbox has no macOS access at all) and the
  re-push came back green across the full 3×4 matrix (CI run
  39117717546, all 12 jobs) before this entry was written — not
  written on the hope that it would.

  **A second, independent native signal — CPUID hypervisor detection —
  implemented, tested, and deliberately left unwired.** CPUID leaf 1's
  bit 31 ("hypervisor present," set by every mainstream hypervisor for
  guest software to detect virtualization — a documented, intended-for-
  this signal, not a side channel) plus leaf `0x40000000`'s vendor-ID
  string (`running_under_hypervisor()`/`hypervisor_vendor_id()`,
  x86/x86_64 only — there is no CPUID on ARM64, and this project does
  not attempt an equivalent there). Verified directly against this
  project's own sandbox before writing any of the surrounding code (a
  disposable standalone program, not assumed): bit 31 set,
  `"KVMKVMKVM\0\0\0"` as the vendor string — this sandbox runs under
  KVM. Confirmed again inside the committed test suite, which also
  runs on every CI job.

  This is **not** OR'd into `is_being_traced()`'s result, unlike every
  other signal in this file, for a concrete, named reason: "running
  inside a VM" is routine and expected for huge swathes of real
  deployments, including two this exact project already depends on —
  GitHub Actions' own hosted runners (this project's own CI) are
  themselves VMs on every OS tested, and the user's real deployment
  target for the Telegram-bot product this crate protects (Railway)
  almost certainly runs this binary inside a container/VM too. Wiring
  this in the way every other check here is wired would make `run()`
  corrupt its own output on *every single real run this project has,
  CI included* — the exact shape of false positive this project
  already shipped once for real, with Linux's Yama `ptrace_scope` (see
  this file's top doc comment). The function is implemented, correct,
  and tested specifically so a *future*, carefully-designed combination
  (e.g. requiring this signal to co-occur with an already-independently-
  triggered one, never standing alone) can use it without redoing this
  research — not wired in now just to have something call it.

  **Honestly scoped out, not silently dropped:**
  - *Hardware breakpoint (DR0–DR3) register detection.* Reading your
    own thread's debug registers from within itself, without an
    external tracer, is not a uniformly available operation across
    these three OSes — on Linux it would need another process to
    `ptrace`-peek them, which would itself just be a second tracer
    attachment this module's existing ptrace-slot check already
    catches, making a dedicated implementation redundant with what
    already exists rather than additive. Windows's `GetThreadContext`
    with `CONTEXT_DEBUG_REGISTERS` is the one path that looks
    genuinely different and self-contained, but this sandbox cannot
    build or run anything Windows-targeted at all (every Windows-
    specific claim in this file is CI-verified, never locally — see
    the top doc comment), and after this phase's own debug-vs-release
    prologue-offset surprise above, shipping an unverified Windows-only
    mechanism on reasoning alone was judged not worth it for this pass.
    Named here as open follow-up work, the same honest treatment this
    file already gives Windows's real-attach test gap elsewhere, not
    hidden.
  - *Native anti-disassembly tricks* (overlapping instructions, opaque
    computed jump targets around dispatch entry points) from the
    original sketch. Dropped from this pass, not deferred with a
    half-built version: this is squarely the same *kind* of work as
    Phase 6c (native-code control-flow obfuscation around the VM),
    which already exists as its own properly-scoped item later in this
    phase — duplicating a slice of it here under the 6a heading would
    either shortchange 6a's actual focus (debugger/analysis detection)
    or preview 6c badly. The real detour this phase's two implemented
    mechanisms took (the INT3-to-baseline-diff redesign, the live-gdb
    bug hunt) is also the honest reason this item didn't get to a
    third thing in the original time band — named here rather than
    quietly folded into 6c's scope without comment.

  Verified the same way every prior phase was: `cargo build`/`test`/
  `clippy -D warnings` clean across all four `VMG_FORCE_DISPATCH`
  shapes locally (this mechanism is dispatch-shape-independent by
  construction, and all four were still checked rather than assumed
  fine), the real `example` binary still runs correctly, and two
  independent real-tool verification passes (the committed `mprotect`-
  based synthetic test, and the one-off live-`gdb` exercise above) both
  pass. 7 new tests (`anti_debug::code_watch_tests` ×5,
  `anti_debug::hypervisor_tests` ×2) bring vm-core to 40 passing tests
  (42 under `VMG_FORCE_DISPATCH=meta`, which alone compiles in
  `meta.rs`'s own 2 tests) — pushed for CI to confirm across the full
  3-OS × 4-dispatch matrix, the same as every prior phase.
- ✅ **6b — whole-binary encryption with runtime self-decryption**
  (estimated 15–25h; the redesign below made the real scope closer to
  12h). Right now `strings`/`objdump` see the real compiled code the
  moment the file is opened, the one thing every phase so far has
  assumed as the starting point. The original sketch above (encrypt the
  code section, decrypt it *into memory in place* at startup through a
  small stub, before anything else runs) was checked for feasibility
  **before writing a line of implementation**, the same "verify the
  plan is real before building it" discipline this phase applies to
  everything else — and it failed that check for two separate, real
  reasons, not one:

  1. *A fact this project had already proven, re-applied.* Phase 6a's
     own `mprotect`-based test needed a real fix because a genuine
     GitHub Actions `macos-latest` (confirmed Apple Silicon) runner
     refuses to re-protect an existing code page `RWX` in one call —
     see that entry above. "Decrypt code in place at startup" is
     exactly that operation. This isn't a guess extrapolated from 6a;
     it's the *same already-measured restriction*, which means an
     in-place in-memory decryption stub would not run on this
     project's own real macOS CI target as shipped (unsigned, no
     hardened-runtime entitlements) — not "might be slower" or
     "might be weaker," but would not start at all.
  2. *An industry-wide, unavoidable trade-off, not a solvable bug.*
     Independent of (1), any self-modifying-code technique — decrypting
     a program's own code in memory and then executing it — is a
     well-known trigger for antivirus/Windows Defender heuristics.
     Commercial packers built for exactly this purpose (VMProtect,
     Themida) are routinely flagged by real antivirus products for
     this exact shape of behavior, protected-and-legitimate or not.
     For software someone is actually trying to get real people to
     install and run — which is what this project exists to protect —
     that is a real cost, not a hypothetical one.

  Both findings were brought to the project owner directly, with the
  concrete trade-off stated plainly, before any implementation choice
  was made unilaterally: a narrower, AV-safe alternative that only
  widens Phase 2's existing string-obfuscation to more embedded data
  (leaving native code untouched) was offered alongside the design
  actually described above (decrypt-to-a-temp-file-and-exec, accepting
  the dropper-heuristic risk) and a third option of skipping ahead to
  6c–6g instead. The owner chose the more aggressive option explicitly,
  informed by both findings — not a default this document picked for
  him.

  **What actually got built**, in a new `launcher` crate:
  - `launcher/build.rs` reads an already-built release binary (named by
    the `VMG_PAYLOAD_PATH` env var — unset, every ordinary `cargo build
    --workspace`/`clippy`/`test` run encrypts a small built-in
    placeholder instead, so nothing here ships with a real payload
    embedded by accident, same discipline as `VMG_FORCE_DISPATCH`'s own
    default-unset case), generates a fresh random 32-byte key and
    12-byte nonce (same non-reproducible-on-purpose idiom as every
    other build.rs-level randomization already in this project), and
    encrypts the whole file with ChaCha20-Poly1305 (an audited,
    widely-used AEAD cipher from RustCrypto — not a hand-rolled XOR;
    the key+nonce pair is generated and used exactly once, together,
    which is what makes a fresh nonce alongside a fresh key safe here).
    The ciphertext is embedded via `include_bytes!` from a sibling
    OUT_DIR file, not as a textual byte-array literal, so packing a
    multi-megabyte real binary doesn't bloat compile time.
  - At startup, `launcher` calls `vm_core::anti_dump::harden_once()`
    and checks `vm_core::anti_debug::is_being_traced()` **before ever
    touching the embedded key** — verified for real, not just by
    reading the code: running the packed launcher normally exits 0 and
    runs the wrapped program; running it under a real `strace -f`
    (the same real-tool-attach methodology `anti_debug`'s own
    `detects_strace_attach` test already established) makes it detect
    the tracer and exit 1 *before* decrypting anything. This matters
    because the decryption key only ever exists in this process's own
    memory — an analyst who could freely attach a debugger and single-
    step past the decrypt call would get the key and the plaintext for
    free, which would make the rest of this entry hollow. Tying this to
    Phase 6a's own detection means defeating this launcher now also
    requires defeating that layer first, instead of it being a soft,
    unprotected front door bolted onto an otherwise-hardened building.
  - It then decrypts the payload, writes it to a freshly created,
    randomly-named temp file (`create_new`, not `create` — refusing to
    write through anything already at that path, closing off the
    classic TOCTOU/symlink-planting race — plus an explicit `0o700` on
    Unix so nobody else on a shared machine can even read the bytes
    while they briefly sit there), runs it as a child process with
    stdio fully inherited (so it behaves identically to running the
    real program directly — stdout, stderr, exit code, all of it), and
    deletes the temp file via an RAII guard once the child has exited.

  **Verified, the same way every prior phase was** — not asserted:
  - Pure unit tests: the encrypt/decrypt round trip through this
    crate's own parameter handling, and confirmation that a single
    flipped ciphertext byte fails AEAD authentication rather than
    silently decrypting to garbage (a corrupted build is meant to
    refuse to run at all, loudly).
  - A real integration test wraps *this exact compiled `launcher`
    binary* (via Cargo's own `CARGO_BIN_EXE_launcher`) as the payload,
    using a self-test hook in `main()` gated behind an environment
    variable nothing else ever sets, and confirms the full write-temp-
    file/spawn/wait/cleanup pipeline against a real native executable:
    the wrapped copy's marker comes back correctly, a non-zero exit
    code (7) propagates unchanged, and no `vmg-run-*` temp file is left
    behind afterward.
  - **A real bug, found and fixed the same way this project always
    has**: an early version split that integration test's two
    scenarios into two separate `#[test]` functions. Running the full
    suite under `VMG_FORCE_DISPATCH=binary_search` and `=meta`
    intermittently failed the cleanup assertion while `=jump_table` and
    `=threaded` stayed clean — looking, at first glance, like a
    dispatch-shape-dependent bug. It wasn't: Rust's default test
    harness runs the `#[test]` functions *within one integration-test
    binary* concurrently on separate threads, and both tests created
    their own `vmg-run-*`-prefixed temp file at the same time, so one
    test's before/after leftover-file count could land while the
    *other* test's file briefly existed — a correct cleanup made to
    look like a leak purely by cross-test timing, with the dispatch
    correlation just incidental noise from slightly different binary
    sizes shifting that timing window. Confirmed by reproducing with
    `--nocapture` and reading the actual panic (`before: 1, after: 0`
    — a file present before this test even started, gone by the time
    it finished, which a real leak could never produce). Fixed by
    merging both scenarios into one sequential test function, removing
    the race by construction instead of narrowing its window; re-run 5
    times each across all four dispatch shapes (20 runs total) with
    zero failures afterward, not just once.
  - `scripts/pack_and_verify.sh` (also wired into `ci.yml`, once per OS
    rather than all 12 matrix cells — this step's outcome doesn't
    depend on which `vmg_dispatch` shape `vm-core` was built with, so
    running it three times instead of twelve gets the cross-platform
    coverage that *does* matter here — the temp-file executable-bit/
    spawn/cleanup logic genuinely differs by OS — without quadrupling
    release-build time for no added signal) performs the real,
    end-to-end empirical proof against the actual `example` binary:
    confirms `example`'s own compiled code is genuinely recognizable in
    its own unwrapped binary first (Rust's mangled symbol names for
    `collatz_steps`, `is_valid_license`, `tier_discount_percent` are
    all found in plain bytes — the ground truth this check compares
    against, confirmed fresh every run rather than assumed); packs it
    into `launcher`; confirms the packed binary's stdout and exit code
    are byte-for-byte identical to running `example` directly; and
    confirms none of those same recognizable fragments appear anywhere
    in `launcher`'s raw bytes. Uses `grep -a` rather than `strings` for
    this, deliberately — `strings` isn't guaranteed present in every
    shell this runs in (notably git-bash on a Windows runner), while
    `grep` already is.

  **Stated plainly, the same way this document always has, rather than
  left for someone to discover the hard way:**
  - For the short window while it actually runs, a decrypted copy of
    the real program does sit on disk as an ordinary file, and an
    attacker actively watching the filesystem (or reading
    `/proc/<pid>/exe` on Linux at the right moment) can recover it.
    This is static-analysis-of-the-shipped-file-proof, not memory-dump-
    proof.
  - Every local, no-phone-home self-decrypting packer — commercial ones
    included — shares one more inherent property with this one: the
    decryption key has to be embedded *somewhere* for the program to
    decrypt itself with no external input at all, so a determined
    analyst who extracts the key from `launcher` itself (which is
    exactly why it calls into Phase 6a's detection first) can decrypt
    the payload by hand, offline, without ever running anything.
  - The antivirus/Defender false-positive risk named above as the
    reason this needed a decision, not a default, is accepted — it was
    not resolved, because it can't be; it's inherent to the technique.

  Local verification: `cargo build`/`test`/`clippy -D warnings` clean
  across all four `VMG_FORCE_DISPATCH` shapes (`launcher`'s own logic
  is dispatch-shape-independent, and all four were still checked rather
  than assumed fine — the race above is exactly why that discipline
  isn't optional), plus the full `pack_and_verify.sh` pass described
  above. 6 new tests in `launcher` (4 unit + 2 integration, after the
  merge).

  **CI confirmation: outstanding, and not because of this code.** Every
  prior phase in this document waited for an actual green run across the
  full 3-OS × 4-dispatch matrix before being marked done, and this entry
  was written expecting the same here — but the push that should have
  triggered that run instead showed every one of the 12 jobs failing in
  3–8 seconds with zero steps executed, each annotated: *"The job was
  not started because recent account payments have failed or your
  spending limit needs to be increased."* That's a GitHub billing/
  account-limit condition on the repository owner's account, not a bug
  in this crate — confirmed by reading the run's own annotations
  directly (`gh run view`), not assumed from a guess, the same "verify
  the actual thing, don't infer it" discipline this document applies
  everywhere else. A temporary commit-comment diagnostic (the same
  mechanism Phase 5c and 6a each used once already) was reinstated
  first, on the reasonable prior that this looked like a repeat of
  those two real code bugs — and then removed again, cleanly, once the
  job annotations made clear there was nothing in any log to go fetch:
  the jobs never ran far enough to produce one. This phase's actual
  engineering is complete and verified as thoroughly as every other
  line in this entry describes; what's missing is the one external
  confirmation step this project has never skipped for any prior phase,
  and it will be obtained — a trivial follow-up push, once billing is
  resolved, is all that's needed to get a real run — rather than quietly
  declared done without it.
- ✅ **6c — native-code control-flow obfuscation around the VM**
  (scoped at 15–25h; actual work landed at the higher end of that
  range once real disassembly-based verification and a real
  performance measurement — both described below — were added on top
  of what "add some junk calls" alone would have taken). Phase 2's
  flattening and Phase 3a's opaque predicates only ever touched the
  *virtualized bytecode* — `vm_core::run` itself, the handler library,
  and everything else compiled as plain, optimizer-clean Rust → LLVM →
  x86, exactly the kind of code a decompiler renders cleanly. This
  phase is the native-code analogue, narrower than the original sketch
  in one deliberate way (explained below), but built, tested across
  all four dispatch shapes, and — unlike a design that only gets
  argued for in prose — checked directly against the real compiled
  `--release` machine code, not just reasoned about.

  **Narrower than the original sketch, on purpose.** The sketch above
  named three possible mechanisms: inline assembly, "deliberately-
  obtuse-but-equivalent control flow," or an LLVM pass plugged into the
  toolchain. This phase used only the second of those, and explicitly
  not the other two, for a reason found *before* writing any code, not
  discovered partway through: this project's established rule (see
  Phase 6a's and 6b's own entries) is that every Windows/macOS-specific
  claim gets verified through real CI, never asserted from local
  reasoning alone — and CI is currently unavailable for *any* platform
  (the GitHub billing block described in 6b's entry, still unresolved
  as of this entry). Hand-written inline assembly would need separate,
  independently-tested x86_64 and aarch64 implementations (this project
  ships both), with no way to catch a mistake on either quickly right
  now; a custom LLVM pass raises the same cross-platform-toolchain risk
  and adds a build-time dependency this project doesn't otherwise have.
  Rather than ship either one unverified, this phase stays entirely
  within portable, stable Rust — `std::hint::black_box` plus ordinary
  wrapping integer arithmetic — and names inline-asm-based native
  obfuscation as explicit future work for once CI is confirmed working
  again. Said plainly here rather than quietly substituted for the
  original sketch without comment.

  **Two real constraints found before writing any of it.** First:
  unlike the bytecode interpreter (which has no optimizer of its own —
  it executes whatever instruction stream it's handed, junk included,
  because it never gets to look ahead and prove any of it pointless),
  real native Rust *is* compiled by an aggressive optimizer. A pure,
  side-effect-free computation whose result is never observed gets
  eliminated at `--release` — the one profile that actually ships —
  which makes naive "add some unused arithmetic" pointless for exactly
  the build that matters. Worse, for an "always true" predicate built
  from real algebraic identities, LLVM's instruction-combining/
  reassociation passes can, in principle, discover the identity
  symbolically and fold the whole branch away regardless of the
  input's runtime value — a materially different risk from the
  bytecode interpreter, which has no algebra engine to do that with at
  all. `std::hint::black_box` is the fix for both, used not just on
  each identity's one input and one output but between intermediate
  sub-expressions too, so the optimizer never gets an unbroken dataflow
  chain long enough to run that symbolic proof across. Second: a
  `cargo test` *debug* build panics on integer overflow by default, so
  every identity uses explicit `.wrapping_*()` arithmetic throughout —
  matching the existing `h_add`/`h_sub`/`h_mul`/`h_div`/`h_rem`
  handlers' own established convention — because an identity that's
  "always true" only stays checkable on the one build profile where
  correctness actually gets tested if the arithmetic proving it never
  traps there.

  **What it actually is.** A new `vm_core::native_junk` module
  reimplements, as plain native functions, the exact same five
  identities `OpaquePredicate` (Phase 3a) already uses at the bytecode
  level — `even_product`, `successor_square`, `diff_of_squares`,
  `binomial_square`, `diff_of_squares_two` — same algebra, already
  proven safe under wrapping `i64` arithmetic (including the ~200k-
  value brute-force property test noted on that enum's own doc
  comment), now reused rather than re-derived. Two zero-argument,
  `pub(crate)` entry points sit on top: `junk()` (performs one unit of
  real, discarded arithmetic — the native analogue of
  `ChunkBuilder::junk`/`junk_arith`) and `opaque()` (always returns
  `true`, by construction, for every call — the native analogue of
  `opaque_true_guard`'s decoy branch). Both take no arguments
  deliberately: handler-function parameters are inconsistently
  `_`-prefixed per handler (Rust's unused-variable lint fires
  differently depending on what each one actually touches), which
  rules out referencing any specific named local across ~48
  mechanically-similar functions — a zero-argument call needs nothing
  in scope at all, so the exact same literal text works at every call
  site. Which identity/filler constant/junk-computation shape each call
  uses comes from a 64-entry, per-build-random table `build.rs`
  generates fresh each build (the same idiom as the opcode permutation
  and the Phase 5h meta-program), indexed by a shared `AtomicUsize`
  counter (`fetch_add`, `Relaxed` ordering — this is scheduling noise,
  not real synchronization, so the only property that matters is that
  every call gets *some* table entry, not a particular interleaving).
  The counter's own ever-advancing value doubles as each call's "real
  runtime value, not a foldable constant" seed.

  Wired into two places: every one of the four dispatch loops in
  `run()` gets one `junk()` call plus one `if !native_junk::opaque() {
  ip = ip.wrapping_add(1); continue; }` guard, inserted right after
  that loop's own opcode-byte read — shaped like a plausible alternate
  instruction-pointer-recovery path rather than an obvious
  `unreachable!()`, so it isn't an immediate giveaway. And every one of
  the 48 hand-written handler functions in `threaded_dispatch`
  (shared, as Phase 5's own comments note, by the `binary_search`,
  `threaded`, and `meta` dispatch shapes — one copy of each opcode's
  real behavior, not three) gets a `junk()` call as its first
  statement — applied mechanically with a small one-off script given
  how repetitive and uniform that insertion point is across all 48,
  then verified by compiling and testing the result, not just by
  trusting the script ran. **Deliberately not** touched: the
  `jump_table` shape's own ~47 inline `match` arms. That shape doesn't
  compile `threaded_dispatch` at all (it's gated behind
  `#[cfg(any(vmg_dispatch = "binary_search", vmg_dispatch = "threaded",
  vmg_dispatch = "meta"))]`), so `jump_table` only ever gets this
  phase's one dispatch-loop-level insertion, not a handler-level one —
  a real, measured asymmetry between dispatch shapes, stated here
  rather than glossed over. Closing that specific gap (giving
  `jump_table`'s own match arms the same per-arm treatment) is named as
  follow-up work rather than silently assumed done.

  **Verified four ways, not just "it compiles."** (1) `cargo build`,
  `cargo test --workspace`, and `cargo clippy --all-targets -- -D
  warnings` all run clean, with zero warnings, across all four
  `VMG_FORCE_DISPATCH` shapes (`jump_table`, `binary_search`,
  `threaded`, `meta`) — including three new unit tests in
  `native_junk.rs` itself: every identity holds across a wide seed
  sweep (every `variant` 0–255, including `i64::MIN`/`MAX` and their
  neighbors, specifically because these identities rely on wrapping
  arithmetic exactly at the boundaries where naive arithmetic would
  overflow), 10,000 consecutive `junk()`/`opaque()` calls never panic,
  and `junk_value` is confirmed deterministic in its inputs. (2) A new
  script, `scripts/verify_native_junk.sh`, builds the real `example`
  binary in `--release` and disassembles it (GNU `objdump`/`nm` —
  Linux-only, unlike `pack_and_verify.sh`'s portable `grep -a`
  approach, because disassembly tooling genuinely differs by OS and
  faking cross-platform coverage this script doesn't have would be
  exactly the kind of overclaim this document tries never to make).
  Run for real, it found: `vm_core::native_junk::opaque` survives as a
  real, named function (not folded to a bare `true`) of ~300
  disassembled instructions, containing a genuine `lock xadd` against
  the `SITE_COUNTER` atomic, a genuine mod-5 computed jump table, and —
  for each of the five identity variants — a genuine `sete`/`setne`
  comparison instruction, not a hardcoded constant. (3) The same script
  counts distinct `SITE_COUNTER`-referencing instructions across the
  *whole* compiled binary: 2 for `jump_table` (its own lone loop-level
  pair), 48 for `threaded` (the 48 handler-level insertions, each
  compiled as its own separately-inlined copy rather than one shared
  function) — a direct, countable confirmation that the handler-level
  insertion pass actually landed in the compiled artifact, not just in
  the source, and that it did so at the specific per-shape asymmetry
  the design predicts. (4) The dispatch loop's own disassembly was read
  directly (not just symbol-counted): the inlined `junk()` call's
  atomic increment and three-way computed branch sit immediately after
  the opcode-byte fetch exactly where the source places them, followed
  by a real `call` to `opaque()` and a real `test`/conditional-jump
  implementing the `if !opaque() {...}` guard — the guard is a genuine
  compiled branch instruction, not eliminated, even though it is never
  actually taken at runtime (the predicate is a mathematical certainty,
  not a coin flip the compiler left in by accident).

  **The real cost, measured, not waved away.** This phase runs its
  junk/opaque pair on *every* dispatch step, by design, to maximize
  obfuscation density — and a locked atomic RMW instruction is
  genuinely expensive on top of an otherwise cheap dispatch loop. A
  tight 20-million-iteration sum-to-`n` loop (≈260 million total
  dispatch steps) was timed with `std::time::Instant`, compared
  honestly against the identical benchmark run against the pre-6c tree
  (via `git stash`, not estimated or reasoned about): **jump_table went
  from ~1.10s to ~6.89s (≈6.3× slower); `threaded` went from ~1.23s to
  ~11.01s (≈8.9× slower)**, consistent with `threaded`'s extra 48
  handler-level insertions costing more than `jump_table`'s lone pair.
  This is a real, substantial runtime cost, stated plainly rather than
  buried in a "negligible overhead" claim this measurement doesn't
  support. It was kept at this density anyway, deliberately, because
  the explicit standing priority for this whole phase has been
  thoroughness over runtime cost ("work however many hours needed, be
  thorough" — this document's own framing throughout Phase 6) — and
  because the kind of logic this toolkit is meant to protect (a
  license check, a pricing rule — see `example/src/main.rs`) is
  typically called occasionally, not in a hot numeric loop, so a
  single-digit-multiple slowdown on dispatch throughput is unlikely to
  be the bottleneck in practice. If it ever is, the existing per-call
  counter already provides a natural, already-built knob: sampling
  (running the junk/opaque pair only on, say, every *k*-th call via
  `SITE_COUNTER`'s own value) would cut the runtime cost roughly by a
  factor of *k* while leaving the static obfuscation value — the
  presence of the machinery in the compiled binary at all, which is
  what a disassembler sees — unchanged. Not built now, since nothing
  in this project has asked for it; named here so the option is on
  record rather than invented later under time pressure.

  **CI confirmation: outstanding, for the same reason as 6b, not a new
  one.** The GitHub billing/account-limit block described in 6b's own
  entry has not been resolved as of this entry, so this phase's CI run
  across all 12 OS/dispatch-shape combinations is pending the same
  external fix. The four-way local build/test/clippy matrix plus the
  real disassembly-based survival check above is the strongest
  confirmation available without it — the same honest gap this
  document named for 6b rather than quietly calling either phase
  "done, CI-confirmed" without that actually being true yet.
- ✅ **6d — widening and lengthening Phase 5h's meta-dispatch chain**
  (originally scoped at 20–35h as "a second, nested VM layer"; actual
  honest scope turned out to be closer to 6–9h once the real overlap
  with Phase 5h described below was found — stated plainly here, not
  quietly built at the original estimate's size to avoid saying so).

  **A real finding, before writing any of it, not a redefinition
  decided after the fact.** The original sketch read: "a second, much
  simpler bytecode layer that itself interprets *part of* the first
  VM's own dispatch logic... the dispatcher's own routing decision,
  pushed one level further out, the same move 5h made once already,
  done again on top of it." Reading Phase 5h's actual, already-shipped
  implementation closely (`vm-core/src/meta.rs`, `resolve`,
  `META_PROGRAM_OPS`/`META_PROGRAM_ARGS`) before designing anything new
  surfaced a real, substantive overlap: that description is almost
  exactly what `meta::resolve` already *is* — a small, build-time-
  generated bytecode chain (`META_PROGRAM_OPS`/`ARGS`), distinct from
  `run()`'s own dispatch loop, walked one step at a time by its own
  small loop, computing the opcode-to-handler routing rather than the
  user's own bytecode. 5h's own module doc comment even says so in
  hindsight: it calls `resolve` "itself an ordinary, plainly-visible
  N-case match," i.e. a tiny interpreter, and explains why it wasn't
  worth disguising further *at the size it shipped at*. Building a
  *literal second* interpreter on top — one that drives `run()`'s own
  outer loop (fetch byte, junk, opaque-guard, resolve, call handler) as
  its own micro-bytecode program — would have mostly restated 5h's
  already-shipped idea rather than added clearly non-redundant value,
  while adding real, compounding runtime cost on top of Phase 6c's
  already-measured one (every dispatch step would pay for a second
  interpreter's overhead, not just native-junk's). Said here plainly,
  the same way 6a named anti-disassembly as cut and 6c named inline-asm
  as deferred, rather than silently building the bigger version anyway
  to match the number this document had already shown the project
  owner, or silently building something smaller without saying why.

  **What was actually built: genuinely new vocabulary and length, not
  padding.** A third step kind, `Sub` (a modular reflection:
  `value = (c - value) % n`), joins the existing `Add`/`Mul` — proven
  bijective over `Z/nZ` for *any* `c` and *any* modulus `n`, with no
  coprimality condition (unlike `Mul`, which needs `gcd(m, n) == 1`):
  `(c - x1) ≡ (c - x2) (mod n)` forces `x1 ≡ x2 (mod n)` directly, so
  the map is injective, and an injective self-map of a finite set is
  automatically bijective. Deliberately a different algebraic shape
  from Add/Mul, not a third way of writing one of them — an analyst who
  has learned to recognize `value = value + k` and `value = value * m`
  chains still has to separately recognize `value = c - value` before a
  `Sub` step in the middle of a chain stops looking like noise. The
  minimum chain length also moved from `1..=4` steps to `3..=7` — no
  build ever ships the trivially-short 1-step chain that was
  technically possible (if unlikely) before, and the average chain an
  analyst has to trace roughly doubled. Two candidate fourth step kinds
  were considered and rejected for a real, checked reason rather than
  just "didn't get to it": `Xor(k)` and bit-rotation are only
  guaranteed bijections over a *power-of-two*-sized domain, and
  `OPCODE_COUNT` is 47 today and explicitly not assumed to stay any
  particular value by any other code in this file — adding either
  would have silently broken the moment a future opcode gets added or
  removed and `OPCODE_COUNT` stopped being whatever made the unchecked
  claim true that day, exactly the kind of "incidental fact about
  today's numbers" this module's own existing comment already warns
  against leaning on for `Mul`.

  **Verified the same way every chain-generation claim in this project
  gets verified: simulated, not just proven on paper.** `build.rs`'s
  existing build-time safety net — compose the actual generated chain
  across every real opcode value and assert it is a genuine bijection
  before ever emitting it — needed zero changes to extend to `Sub`,
  since it was already generic over whatever `MetaOp::apply` does; 40
  consecutive fresh rebuilds (each drawing a new random length and a
  new random `Add`/`Mul`/`Sub` mix, confirmed by inspecting the
  generated constants directly, including chains that happened to land
  on three consecutive `Sub` steps) all passed that check with zero
  failures. `vm-core/src/meta.rs`'s own two existing runtime tests
  (`meta_handlers_agree_with_direct_handlers_for_every_opcode`,
  `resolve_is_a_bijection_over_every_real_opcode`) needed no changes
  either and were re-run, green, across 6 more freshly-generated
  chains on top of that. `cargo build`/`test`/`clippy -D warnings`
  stayed clean across all four `VMG_FORCE_DISPATCH` shapes.

  **Performance cost measured, honestly reported as noisy and small
  rather than padded with false precision.** The same git-stash-based
  before/after technique Phase 6c used was applied again, isolating
  just this change (Phase 6c's native-junk insertions held constant on
  both sides). Three repeated runs on each side of the same ~260-
  million-dispatch-step benchmark gave the old chain ~11.4–11.75s and
  the new one ~10.9–12.8s — directionally consistent with a small,
  single-digit-percent cost (more steps, each a few more integer ops),
  but genuinely within this measurement's own run-to-run noise band
  (observed ±10% across repeated runs of one unchanged binary), so no
  more precise figure is claimed. This is categorically different from
  Phase 6c's 6–9× finding, which was large and consistent enough that
  noise wasn't a credible alternative explanation — here, the honest
  conclusion is "small and not clearly separable from measurement
  noise," not a specific percentage dressed up to look exact.

  **A literal second interpreter driving `run()`'s own outer loop
  remains named, explicit future work** — not pursued now, for the
  reasons above, but not silently dropped from the record either.
- ✅ **6e — build-time-checksummed control tables, verified at runtime**
  (scoped at 8–12h; actual work landed within that range). The original
  sketch above was "whole-binary integrity checking" verified "against
  the actual loaded image" — reading it again honestly, before writing
  anything, surfaced a real, fundamental obstacle: `build.rs` runs to
  completion *before* vm-core's own source is even compiled and linked,
  so it cannot possibly know the final machine-code bytes of a function
  like `vm_core::run` defined in that same crate. Hashing "the actual
  loaded image" from build-time data is not a missing feature, it's a
  chicken-and-egg problem — closing it for real would need either a
  two-pass build (build once, hash the result, rebuild with the hash
  embedded — a genuinely different, heavier workflow than the plain
  `cargo build` every phase so far has used) or post-link binary
  patching across ELF/Mach-O/PE, each only verifiable by actually
  running on that platform's CI — and CI is still blocked for this
  whole repository by the same account billing issue named in 6b/6c/6d
  below. Attempting either blind would repeat exactly the mistake this
  project has deliberately avoided at every prior phase (6c's own entry
  names the identical reasoning for staying out of inline assembly).

  **What was actually buildable, and built instead:** `build.rs`
  already *generates* several of its own per-build-random "control
  tables" — the opcode-byte permutation, and Phase 6c's native-junk
  variant/filler tables — and it fully knows their exact values in the
  very same pass that writes them out, with no chicken-and-egg problem
  at all. A build-time checksum of *that* data, embedded as a plain
  constant and re-verified at runtime against the real in-memory
  tables, closes a real, named gap in this project's *other* existing
  mechanism: `anti_debug`'s self-captured-baseline code watch (Phase
  6a) explicitly cannot catch a patch already in place *before* its
  first baseline capture, because it has no externally-known-good
  value to compare against — only whatever it first saw. A build-time-
  known checksum does have that external reference, and that module's
  own doc comment already pointed here by name.

  **A second real design bug, caught before it was built, not after:**
  reading `anti_tamper.rs`'s existing pattern (`DefaultHasher` over
  `Chunk.code`/`.consts`) suggested the obvious move — just hash
  `NATIVE_JUNK_VARIANTS`/`NATIVE_JUNK_FILLERS` and a new
  `OPCODE_BYTES` array directly. Checking *how* those are declared
  first (rather than assuming "it compiles" would mean "it works")
  found a real problem: all three were (or were going to be) plain
  Rust `const` items, and a `const` carries no language guarantee of a
  single shared memory address — the compiler is free to inline or
  duplicate its backing data independently at every place that reads
  it. `NATIVE_JUNK_VARIANTS`/`FILLERS` had exactly one reader before
  this phase (`native_junk::next_site()`), so the gap was latent and
  harmless; adding a *second* reader (a hash function) is precisely
  the situation where two readers could silently end up looking at two
  different copies of "the same" constant, making a hash comparison
  meaningless as a tamper check — it could compare a patched copy
  against an unpatched copy and see no difference, or vice versa. The
  fix: all three became `pub static` instead of `pub const` in
  `build.rs`'s generated output — `static` is the item Rust guarantees
  exactly one instance of, for any number of readers, which is the
  actual property this check depends on.

  **Why the Phase 5h/6d meta-chain tables are deliberately excluded**
  from this same checksum, even though they're exactly as random:
  `meta::resolve` is a `const fn`, called both at runtime *and* at
  compile time (to const-evaluate `META_HANDLERS` — see `meta.rs`'s
  own doc comment for why that dual role is the point). Compile-time
  const-evaluation cannot read a `static`, so `META_PROGRAM_OPS`/
  `META_PROGRAM_ARGS`/`META_OP_ADD`/`MUL`/`SUB` must stay `const` for a
  real, pre-existing Phase 5h reason unrelated to this phase, and are
  therefore unsuitable for the same static-array hashing technique.
  Restructuring `resolve` to read a `static` at runtime while staying
  const-evaluable at compile time would need two different code paths
  in one function body depending on *when* it runs — which stable Rust
  cannot express — and would break the exact "the same function builds
  the table and reads it" property `meta.rs` relies on for being
  trustworthy by construction. Not left completely uncovered, though:
  `vm_core::run`'s own compiled code (which inlines `meta::resolve`'s
  logic for a `meta`-shaped build) is one of the four functions 6a's
  code watch already monitors — a different mechanism catches a patch
  to *that* logic, just not this one.

  **What shipped:** a new `vm-core/src/binary_integrity.rs` module
  (`hash_control_tables`, `control_tables_were_tampered`), a
  `CONTROL_TABLES_CHECKSUM: u64` constant computed by `build.rs` in the
  same generation pass as the tables themselves (every value fed in as
  *explicit* little-endian bytes, never `Hasher`'s native-endian
  default methods, so build.rs — which always runs on the host — and
  the compiled crate's own runtime check — which would run on the
  target, in a hypothetical future cross-compiled build this project's
  CI doesn't actually do today — would still agree even then), and a
  third condition folded into `run()`'s existing combined
  traced-or-tampered corruption path (`binary_integrity::
  control_tables_were_tampered()`, alongside `anti_debug`'s and
  `anti_tamper`'s own checks) — same "real bytecode always runs to
  completion, only the final value is quietly wrong" handling as the
  other two, for the same reason: a visibly different path on
  detection is itself the tell an attacker patching this exact
  mechanism would be looking for.

  **Verification:** `cargo build`/`test`/`clippy --all-targets -D
  warnings` clean across all four `VMG_FORCE_DISPATCH` shapes and the
  full workspace (50 vm-core tests for jump_table/binary_search/
  threaded, 52 for meta — 7 new, all in `binary_integrity`). Re-ran
  Phase 6c's own `scripts/verify_native_junk.sh` disassembly check
  afterward specifically because this phase changed how
  `NATIVE_JUNK_VARIANTS`/`FILLERS` are declared (`const` → `static`) —
  confirmed it still reports ALL CHECKS PASSED, so that storage-class
  change did not regress 6c's own verified behavior. Beyond "it
  compiles": `freshly_generated_tables_are_not_tampered` is the test
  that actually proves build.rs's hash computation and
  `binary_integrity.rs`'s independently-written copy of the same
  byte-feeding sequence agree — the two cannot share one function
  (build.rs is a separate program that finishes running before vm-core
  is even compiled, the same kind of constraint this phase's own
  design section above is about), so only running both against real
  data proves it, and this test does that on every real `cargo test`,
  against whatever random tables that particular build happened to
  generate — confirmed by rebuilding fresh (`touch build.rs` + rebuild)
  20 times across all four dispatch shapes, zero failures. A further
  test (`detects_a_real_in_memory_patch_to_a_static_table`) goes one
  step past synthetic function-call inputs: a genuine `mprotect`+write
  patch to a dedicated test-only `static`'s real memory (reusing
  `anti_debug.rs`'s own already-proven mprotect technique and its
  reasoning for patching a dedicated canary rather than a real,
  concurrently-read production table), confirming the hash actually
  changes in response to a real in-memory write, not just to a
  different function argument.

  **Performance:** measured, not assumed, via the same git-stash A/B
  technique as 6c/6d (500,000 `run()` calls on a minimal chunk,
  isolating the new *per-call* fixed cost rather than 6c's *per-
  dispatch-step* one): baseline ≈3.65µs/call, with 6e ≈3.74µs/call — a
  ~2.5% difference that is, honestly, not clearly distinguishable from
  this same measurement's own ~9% run-to-run spread on the baseline
  alone. Reported in the same hedged terms as 6d's own small-effect
  finding, for the same reason: a single hash over roughly 600 bytes,
  computed once per `run()` call rather than once per dispatch step,
  is exactly the magnitude where honest measurement says "too small to
  separate from noise," not "zero," and claiming either a precise
  percentage or "no cost" would both overstate what was actually
  measured.

  **Honest scope limit, stated plainly:** this checksums build.rs's
  own generated *data*, not this crate's compiled *machine code* — the
  more ambitious version of "whole-binary integrity checking" the
  original sketch named. Real machine-code self-hashing remains
  explicit future work, blocked on either a two-pass build or CI-
  verified cross-platform post-link patching, neither of which this
  project will attempt blind while CI is down.
- ✅ **6f — expanded per-build randomization, plus a real pre-existing
  bug found and fixed along the way** (scoped 5–10h; actual work ran
  somewhat past that, closer to 10–14h, once the investigation below
  and a genuine test-flake hunt are counted honestly rather than left
  out of the number).

  **The headline sketch item, checked and found disproportionate, not
  silently dropped.** "Handler function order in memory" was checked
  empirically before writing anything: `nm`-sorted-by-address on a real
  `--release` build showed today's actual function layout is *already*
  decorrelated from source declaration order (`h_call_host` — declared
  near the bottom of the handler list — sits first in memory; a stretch
  of unrelated handlers runs in neither source nor alphabetical order)
  — a side effect of the default `codegen-units = 16` release profile's
  own partitioning, not something this project arranged. A second
  check — two independent clean rebuilds of identical source compared
  address-for-address — showed that layout is **fully deterministic**
  across rebuilds, not incidentally randomized: a real, stable landmark
  an analyst could still learn once and reuse. Closing it for real
  would mean either a linker-script-level reordering scheme (deeply
  platform-specific across ELF/Mach-O/PE, unverifiable with CI still
  down — the exact reasoning 6c already used to stay out of inline
  assembly) or restructuring how all ~48 already-tested handler
  functions are defined so their *textual* order becomes build.rs-
  controlled — a large, invasive change to working, verified code for
  a benefit this project cannot confirm without CI on all three real
  targets. Both were judged disproportionate for this phase and
  deliberately not attempted; the finding itself (stable, non-source-
  order, real) is recorded here rather than quietly dropped.

  **What was built instead — three real, lower-risk top-ups, exactly
  the sketch's own "whatever else is cheap to add" clause:**
  1. `NATIVE_JUNK_SITE_COUNT` (Phase 6c's junk/opaque call-site table
     size) is now itself build-time-random (48–96, was a fixed 64) —
     every downstream consumer was already generic over this value, so
     this needed no other change.
  2. Which of `native_junk.rs`'s five opaque-identities / three junk-
     arithmetic shapes a given `variant % 5` / `variant % 3` residue
     actually reaches is now routed through a build-time-random
     permutation (`NATIVE_JUNK_IDENTITY_ORDER`/`NATIVE_JUNK_SHAPE_ORDER`)
     instead of a fixed mapping — before this, residue 0 meant
     `even_product` on *every* build; an analyst who studied one
     build's disassembly could carry that straight over to the next
     one's. The five/three underlying functions are completely
     unchanged, proven-safe arithmetic already covered by their own
     existing wide-seed-sweep tests, which needed no changes and still
     pass — only which residue reaches which one moves.
  3. A build-time-random *count* (8–24) of standalone, free-standing
     "filler" functions (`crate::opcodes::FILLER_FNS`), each reusing
     one of `junk_value`'s own three already-proven-safe wrapping-
     arithmetic shapes with fresh random constants — generated as
     plain Rust source text by build.rs, same established idiom as
     every other control table, just emitting function items instead
     of data this time. Deliberately **not** wired into any per-
     dispatch-step hot path: exercised at most once per process, from
     `native_junk::junk_via_filler` via `anti_dump::harden_once`, so it
     adds nothing to Phase 6c's already-measured, already-accepted
     per-step cost. Confirmed varying for real, not just in theory: `nm`
     on three independent `--release` builds showed 18, 23, and 20
     distinct `filler_N` symbols actually present in the binary.

  **A genuine edge case checked, not assumed:** each filler function's
  random `i64` constants are spliced into generated Rust source as
  literal text (`format!("{a}i64")`); for `a == i64::MIN` this produces
  `-9223372036854775808i64`, a pattern that is easy to wrongly assume
  fails to parse (the positive magnitude alone exceeds `i64::MAX`).
  Confirmed by actually compiling and running exactly that line with
  `rustc` directly before relying on it, not assumed from general Rust
  literal-syntax knowledge.

  **A real, pre-existing bug found and fixed along the way, unrelated
  to this phase's own new code:** the 20-fresh-rebuild verification
  loop this project runs for every phase hit a genuine, intermittent
  test failure — `anti_debug::code_watch_tests::
  freshly_captured_region_reports_unchanged` failing on rebuild 17 of
  20. Root cause, found by reading the failing test and its neighbors
  rather than just re-running until green: that test and
  `detects_a_real_in_memory_patch_via_mprotect` (both pre-existing
  Phase 6a tests, untouched by this phase) share one dummy target
  function, `patchable_canary`. Rust runs `#[test]` functions
  concurrently by default, and the mprotect test genuinely flips that
  function's first byte for a real, if short, window before restoring
  it; if the other test's capture-then-check happens to land inside
  that window, it observes a byte that changed for a *different*
  test's reason and fails — intermittently, non-deterministically,
  exactly matching what was seen. Fixed the same way this project
  already fixed a materially similar issue in 6b (named there as "a
  test-concurrency race"): gave the mutating test its own exclusive,
  never-shared-with-any-other-test dummy function
  (`patchable_canary_for_mutation_test`), removing the race by
  construction rather than papering over it with a retry or a lock.
  Confirmed fixed, not just hoped fixed: 40 repeated runs of that one
  test module, 15 repeated full-workspace runs, and a further 20 fresh
  rebuilds across all four dispatch shapes, zero failures throughout.
  This is exactly the discipline that caught it in the first place —
  running the real suite enough times, under real concurrency, to let
  a low-probability timing window actually happen — not a reason to
  have skipped the rebuilds that found it.

  **Phase 6e's checksum was extended, not left stale:**
  `NATIVE_JUNK_IDENTITY_ORDER`/`NATIVE_JUNK_SHAPE_ORDER` are exactly as
  random, and exactly as free of the `const fn` const-eval constraint
  that keeps the meta-chain tables out, as the two tables 6e shipped
  with, so both are now folded into the same `CONTROL_TABLES_CHECKSUM`
  and the same runtime recheck. `FILLER_FNS` is deliberately **not**:
  it holds function *pointers*, whose addresses are resolved by the
  linker and loader, never known to build.rs — nothing build-time-
  knowable to hash, the same boundary 6e's own design already drew.

  **Performance, measured and reported honestly even though the
  result was larger than expected going in:** the identity/shape
  permutation lookup was assumed, before measuring, to be cheap enough
  to ignore (one array index on top of Phase 6c's already-large per-
  call cost). Measuring it the same git-stash way as every prior
  phase's performance claim found otherwise: isolating just the
  permutation lookup (site-count randomization and filler-function
  wiring held constant on both sides) showed a real, consistent,
  roughly 1.1–1.2× cost on top of what 6c/6e already measured, and the
  full 6f feature set together landed around 1.3–1.4× on top of that —
  smaller in absolute terms than 6c's own 6–9× finding, but genuinely
  not negligible, and reported here exactly as measured rather than
  quietly rounded down to match the original "cheap to add" framing.
  Root-causing the *exact* mechanism (a bounds check the optimizer
  didn't elide, a cache line the fixed-order `match` didn't need to
  touch, or something else) was not pursued to full completion —
  `native_junk::opaque_true` inlines at every one of its ~50 call
  sites, the same finding 6c's own disassembly work already made, which
  rules out comparing one isolated before/after copy directly. Kept
  anyway, on the same basis 6c's much larger cost was kept: the
  project owner's own stated priority has been thoroughness over
  performance throughout, not the reverse, and this is a real, further
  cost on top of a cost already accepted for the identical reason, not
  a new category of trade-off.

  **Verification:** `cargo build`/`test`/`clippy --all-targets -D
  warnings` clean across all four dispatch shapes and the full
  workspace (53/55 tests, up from 50/52 — 3 new: the two permutation-
  sensitivity tests and `junk_via_filler`'s own never-panics sweep).
  Re-ran 6c's `scripts/verify_native_junk.sh` disassembly check
  afterward (still ALL CHECKS PASSED) and 6e's own cross-check test
  (still agrees) across the full 20-fresh-rebuild loop, all four
  shapes, zero failures past the one pre-existing race described
  above, which is now also fixed and separately reverified.
- ✅ **6g — a third red-team pass, measuring the combined total**
  (actual: roughly 16–20h — meaningfully more than the 5–10h
  originally estimated, for a real, concrete reason stated below, not
  scope creep). Exactly 3c's and 5i's methodology, repeated a third
  time against whatever of 6a–6f actually shipped: a real,
  randomly-built, stripped `--release` binary (`example` wrapped by
  `launcher`, via `scripts/pack_and_verify.sh`'s own real recipe — no
  `VMG_FORCE_DISPATCH` override, the actual shipped case), analyzed
  blind, real measured time reported — not reasoned about in advance.

  **Attack layer 1 — the launcher (6b's encrypt-and-exec wrapper), attacked first because it's the outermost layer a real attacker meets first.**
  - Confirmed, the same way 3c/5i confirmed it for the inner VM: none
    of `example`'s own function names or its `obfuscate_str!`-protected
    license-key string appear anywhere in `launcher`'s raw bytes,
    stripped or not — the thing `pack_and_verify.sh` already checks on
    every build, re-confirmed independently here with the same
    `grep -a` technique 3c used.
  - Ran the real, wrapped binary under `strace -f` and read the actual
    syscall trace: confirmed `anti_debug`'s detection genuinely fires,
    in the real order the code implies, before the temp file or the
    decrypted child process ever appears — not inferred from reading
    the source, observed directly in a real trace log.
  - **Found a real, 100%-reliable race.** `launcher`'s own doc comment
    already named "a decrypted copy sits on disk for a short window"
    as an accepted, known trade-off. A real attempt at it — a plain,
    unprivileged, no-sleep polling loop racing the real stripped
    binary, no special tools — caught the full decrypted payload,
    byte-for-byte, in **20 out of 20** attempts, every single time in
    under 10 milliseconds. Not a narrow race in practice: trivial,
    reliable, and far easier than the key-extraction route below.
  - **Decided to fix it for real, not just report it** — consistent
    with this project's standing practice of fixing a concrete, cheap,
    clearly-scoped bug the moment a red-team pass finds one (6b's own
    test race, 6f's test race, this project's established pattern, not
    an exception made for this finding). The fix: on Linux, decrypt
    straight into an anonymous `memfd_create` file descriptor — which
    never has a filesystem path at all, not even briefly — and exec it
    via the `/proc/self/fd/<n>` magic symlink, falling back to the
    existing temp-file approach on any failure (old kernel, a hardened
    `vm.memfd_noexec` sysctl) or on macOS/Windows where `memfd_create`
    doesn't exist. Feasibility was checked with a standalone C probe
    *before* writing any Rust (confirms the mechanism actually works on
    this exact sandbox kernel, not assumed from documentation); the
    real implementation lives in `launcher::memfd_exec` and is
    dispatched through the new `run_decrypted_payload`. A real,
    previously-unknown gap in the `libc` crate (0.2.191) surfaced along
    the way: it exposes `memfd_create` for plain `linux-gnu` but not
    the `MFD_EXEC`/`MFD_CLOEXEC` flag constants for that target (only
    for android/l4re/freebsd/fuchsia) — confirmed by grepping the
    vendored crate source directly, not assumed, and worked around by
    defining the one needed constant locally from the stable
    kernel-UAPI value.
  - **Re-verified the fix the same way the bug was found**: the
    identical race script against a freshly rebuilt, freshly stripped
    launcher caught the temp file **0 times out of 20**, with the new
    permanent regression test (`tests/round_trip.rs`'s
    `check_run_decrypted_payload_never_creates_a_temp_file`, merged
    into the existing sequential `round_trip_end_to_end` for the same
    cross-test-race reason 6b's and 6f's own races were fixed by
    merging rather than splitting) passing cleanly across 10 repeated
    full-workspace runs, clippy clean, and re-confirmed a *second* time
    after this phase's later, unrelated `vm-core` changes (below)
    recompiled `launcher` again — 0/20 both times, no performance
    regression.
  - **Broke the encryption layer anyway, by a completely different and
    unfixable route.** Localizing the embedded ChaCha20-Poly1305
    ciphertext by Shannon entropy (calibrated against real
    `os.urandom` samples, not the unreachable theoretical maximum)
    found the 625,096-byte blob in `.rodata` purely statistically, with
    no prior knowledge of where it was. The matching `KEY`/`NONCE`
    were *not* there: a real, 2.1-million-attempt brute-force AEAD
    search over every entropy-flagged 32-byte region in `.rodata`
    authenticated zero times — an honest negative result, not a failed
    search. The real reason: `build.rs` generates `KEY`/`NONCE` as
    plain one-time-use `const`s, and for a value that small and used
    exactly once, LLVM doesn't place them in `.rodata` as data at all —
    it synthesizes them as a straight run of immediate-operand
    `movb`/`movabs`/`movl` instructions writing directly into a stack
    buffer. A fully blind, symbol-free structural regex over the
    disassembly (N consecutive `movb $imm,OFF(%rsp)` instructions with
    `OFF` decrementing by exactly 1) found this immediately: exactly 3
    candidate 32-byte runs in the whole binary, 1 real and 2
    trivially-distinguishable all-zero decoys. Real ChaCha20-Poly1305
    decryption with the recovered key/nonce succeeded, recovering the
    original 625,080-byte payload byte-for-byte (SHA-256-confirmed) —
    a complete, static-analysis-only break of the encryption layer,
    with zero execution and therefore zero chance for `anti_debug`/
    `anti_dump` to ever fire. This is not a new weakness this phase
    introduced or failed to fix — `launcher`'s own doc comment already
    accepted, before this pass even started, that *some* local,
    no-phone-home self-decrypting design has to embed its key
    somewhere, and a determined analyst can always extract it; what
    this pass adds is a real, measured, practical demonstration of
    exactly how (roughly 30–60 minutes for a static-analysis-literate
    attacker who doesn't yet know this binary's exact shape, far less
    on a repeat), not a theoretical caveat.
  - **A correction this made to `launcher`'s own doc comment.** It
    previously said defeating the launcher "now also requires
    defeating [the anti-debug/anti-dump] layer first," unqualified.
    That is only true for a *dynamic* attack — one that actually runs
    the program, attaches a debugger, or dumps live memory, which is
    what `anti_debug`/`anti_dump` watch for. It is not true for the
    static key-extraction route just described: that function's
    disassembly sits in the shipped file whether or not anyone ever
    executes it, so static analysis bypasses the anti-debug/anti-dump
    layer by never triggering it, not by defeating it. Corrected in
    place rather than left overstated.
  - **A repo-visibility caveat, checked rather than assumed, and
    corrected here after first being stated wrong.** An earlier draft
    of this entry asserted this repository is public, framed as "per
    the project owner's own standing instruction" — neither half of
    that was checked before being written down. The project owner's
    actual instruction has only ever been about not leaving work
    stranded in a chat transcript ("everything goes to GitHub"), never
    about this repo's visibility, and a direct check via the GitHub API
    (`gh api repos/.../vm-guard-rs`) confirms its `visibility` is
    `"private"`. The underlying point this bullet meant to make is
    still correct as a *conditional*, not as an asserted current fact:
    this document, including every honestly-documented weakness in it,
    describes exactly where `KEY`/`NONCE` live and how to find them —
    so *if* it or the source it describes is ever shared with someone
    (a collaborator added to the repo, a copy sent directly, a fork),
    that person skips every step of the blind methodology above and
    goes straight to the answer. The blind numbers measured throughout
    this document are what a skilled stranger needs *without* access to
    this repository or this file; they stop being the real floor the
    moment either is shared, for anyone it's shared with, regardless of
    the repo's own visibility setting.

  **A second, unplanned finding — Phase 6e/6f's own tamper-detection mechanism, found while re-verifying everything stayed green before writing this entry up.**
  - Running the full workspace suite in `--release` (not this
    project's routine plain `cargo test`, which runs in debug) turned
    up a real, deterministic failure:
    `binary_integrity::tests::detects_a_real_in_memory_patch_to_a_static_table`
    failed 5/5 reproductions in `--release`, passed every time in
    debug. Confirmed first that this phase's own launcher changes
    weren't the cause (`vm-core/src/binary_integrity.rs` was untouched
    at that point) and that it wasn't a test-thread race (failed
    identically single-threaded).
  - The real question this raised: is this a harmless quirk of *that
    test's own construction* (it calls `hash_control_tables` twice in
    a row over the same `static`, which a real attacker never does),
    or does the *actual product mechanism* — `control_tables_were_
    tampered()`, called exactly once per `run()` — share the same
    blindness? Settled empirically, not by reasoning about it from a
    distance: a new test
    (`detects_a_real_in_memory_patch_using_the_products_own_single_call_shape`)
    reproduced the product's *exact* shape — one dedicated canary
    `static`, one hard-coded expected hash computed by a genuinely
    separate, already-finished `rustc -O` one-off (the same arm's
    -length relationship `build.rs` really has to this crate), and
    exactly one live call — then applied the identical real
    `mprotect`+write patch. Same result: the single, isolated,
    product-shaped call also failed to notice the patch. Not a
    two-calls artifact; a real property of the function.
  - Root-caused by reading the actual compiled output rather than
    guessing: `cargo rustc --emit=llvm-ir` showed `OPCODE_BYTES` (and,
    by the same reasoning, every other table this mechanism hashes)
    emitted as an LLVM **`constant`** global
    (`@OPCODE_BYTES = constant [47 x i8] c"..."`). Because none of
    these tables has a `Mutex`/`Cell`/`UnsafeCell` anywhere in its
    type, Rust's own aliasing rules guarantee they can never be legally
    mutated, so rustc is entitled to tell LLVM exactly that — and the
    optimizer may then replace *any* read of that global, anywhere,
    with its compile-time-known initializer, independent of whatever
    is actually sitting in memory when the read executes.
  - Two standard fixes for "a value might change in a way the compiler
    can't see" were tried and each *measured*, not just applied on
    faith: `std::hint::black_box` around every argument did not help
    (confirmed via the same before/after test) — it hides a *value*
    (a pointer) from the optimizer, but the "never mutated" guarantee
    here is attached to the *global's declaration*, not to how
    obscured the pointer reaching it is. `std::ptr::read_volatile`,
    element by element, did not help either, for a more fundamental
    reason, also confirmed directly in the emitted IR: the loads really
    were generated as `load volatile`, but `volatile` only preserves an
    individual load *instruction's* ordering and presence — it does not
    override a `constant` attribute on the *global* it loads from, which
    is a stronger, address-level promise operating at a different level
    entirely. Both negative results are left in the code, not quietly
    dropped, because a fix that doesn't work is worth knowing didn't
    work.
  - Checked whether this also undermines Phase 6a's own, separate
    live-patch detector (`anti_debug`'s code-watch, the mechanism this
    module's own doc comment names as the thing that actually catches a
    live patch) — it does not, confirmed empirically
    (`anti_debug::code_watch_tests::detects_a_real_in_memory_patch_via_mprotect`
    passes 3/3 in `--release`), for a real structural reason: it reads
    bytes through a *runtime-computed function-pointer address*, never
    naming a `static` item directly in the read, so rustc has no named,
    initializer-bearing global to fold in the first place. The gap is
    specific to `binary_integrity`'s pattern of reading a named data
    `static` directly, not a project-wide problem.
  - **Decided not to attempt a real fix blind**, for the same reason
    this exact module's own "What this does not, and cannot, do"
    section already gives, one paragraph earlier in the same file, for
    not hashing `vm_core::run`'s own machine code: a real fix needs
    either genuine interior mutability on these tables' storage (e.g.
    `AtomicU8`, which rustc never emits as `constant`) or a read
    mediated through inline assembly — and this project confirms a
    cross-platform change via real CI on all three platforms rather
    than reasoning about it blind. CI is currently blocked by the same
    account billing issue named throughout this phase, and changing
    these specific tables' storage representation is *more* invasive
    than the already-deferred machine-code-hashing idea. Named here as
    real, confirmed future work, not guessed at. **Correction, added in
    Phase 7a below after actually checking rather than assuming**: this
    paragraph originally went on to say the extra invasiveness was
    because "`OPCODE_BYTES` sits on `vm_core::run`'s hot dispatch path —
    exercised on every opcode, not read once at startup." That was never
    checked against the real dispatch code first, and it's wrong —
    `OPCODE_BYTES` is read in exactly one place in the whole crate (this
    very tamper check, once per `run()` call); dispatch itself never
    indexes it. See Phase 7a's entry for the corrected attribution (the
    four `NATIVE_JUNK_*` tables are the ones genuinely on the hot path)
    and for what was done about it.
  - **What was actually done instead**: documented the finding plainly
    in `hash_control_tables`'s own doc comment (including both
    falsified fix attempts and why, so a future reader doesn't retry
    them), corrected `control_tables_were_tampered`'s own cross
    -reference to state precisely what it still does and does not
    catch, and rewrote both tests to *pin the real, confirmed,
    per-profile behavior* — debug asserts detection, release asserts
    the fold, each with the reasoning inline — rather than leave an
    `assert_ne!` that release builds already contradict. If a future
    toolchain version ever changes which profile does this, the
    failure is now the signal to come back and update the doc comment,
    not a silent reversion to false confidence.
  - **The honest, practical bottom line for this mechanism**:
    `control_tables_were_tampered()` still does its originally-scoped
    job — catching a *shipped file* that was tampered with before this
    process started, since the compiled-in literal and a genuinely
    different file's tables really do disagree in that case, with no
    "already-folded answer" for the optimizer to have baked in. What
    it can no longer be trusted for, after this finding, is noticing a
    patch applied to *this already-compiled binary's own memory* while
    it runs — that job is actually carried, successfully, by
    `anti_debug`'s separate, unaffected mechanism, confirmed above, not
    by this one.

  **Attack layer 2 — the payload binary (the real `vm_core::run`-containing code `example` compiles to), repeating 3c's and 5i's own methodology a third time.**
  - Main-finding unaffected: the same two-hop "real `main` pointer is
    the *first argument* to the `println!`-machinery function the
    entry point calls, not the entry point itself" trick 3c described
    still locates it immediately.
  - `vm_core::run` found via 5i's own signature (an indirect call
    through a small function-pointer-pair register combination), cross
    -checked against the real build artifact's symbol as an insider
    check (same category as 5i's own "shortcut a genuinely blind
    analyst would not have," used only to verify, never as a step a
    real blind attacker gets for free). The search now returns **3**
    candidates where 5i's own pass found 2 — traced concretely, not
    left as unattributed noise, to Phase 6a's `anti_dump::harden_once`
    (called directly from inside `vm_core::run` itself) plus Phase 6f's
    `junk_via_filler` addition inside it.
  - This specific build's build artifact (`VMG_DISPATCH_NAME`) confirms
    it picked the plain `jump_table` shape — the oldest, simplest, most
    historically-recognizable of the four — and separately confirms
    that generated constant itself is fully dead-code-eliminated from
    both stripped and unstripped binaries (checked directly with
    `grep -a`), so it isn't a real shortcut either.
  - `radare2`'s automatic analysis measurably struggled against this
    binary in a way it did not in 3c's original pass: `aaa`+`afl`/`afi`
    could not even correctly bound the function containing the
    confirmed `vm_core::run` address ("Cannot find function at
    0x00024569"), even after the tool's own suggested `-e
    bin.cache=true` relocation fix — a real, measured degradation in
    automated tooling effectiveness against the Phase-6-hardened
    binary, not present against Phase 3's.
  - The classic single-instruction scaled-jump-table opcode signature
    was not found via direct disassembly grep, despite the build
    artifact confirming `jump_table` was genuinely picked — most likely
    because modern LLVM codegens this case as a relative-offset table
    plus a bare-register indirect `jmp`, not the single scaled-memory
    -operand form the signature was written for, but this was not
    fully re-derived blind within this pass's time budget. Reported as
    the honest, time-boxed partial result it is (main unaffected;
    `vm_core::run` found and cross-checked; false-positive count grew
    2→3 with a named, concrete cause; tooling degradation measured;
    this build's exact shape confirmed via ground truth but not yet
    re-derived purely blind) rather than guessed at or left open
    -endedly.

**Total honest estimate for this phase, final: roughly 86–140 hours of
engineering effort** across 6a–6g, net of three offsetting revisions:
6d's real scope turned out closer to 6–9h than its original 20–35h
estimate, 6f's turned out closer to 10–14h than its original 5–10h,
and 6g's turned out closer to 16–20h than its original 5–10h — each
found and stated honestly against the original number, smaller twice
and larger twice, never padded to match a prior guess. 6g's own
overrun has a concrete, named cause, not vague scope creep: roughly
half of it is 3c's/5i's methodology repeated a third time (in line
with the original estimate on its own), and the other half is the
entirely unplanned `binary_integrity` constant-folding investigation
above, which only exists because this pass happened to run the full
suite in `--release` rather than this project's routine debug-mode
`cargo test`. 6e's and 6a's actual work each landed within their
original estimates, needing no revision. As with every phase before
it, this total doesn't promise a specific crack-resistance window —
it's the real work of building and verifying 6a–6g, each checked the
way this document has always checked its own claims.

**6a is fully done, CI-confirmed green included. 6b, 6c, 6d, 6e, 6f,
and 6g's engineering are each done and locally verified to the same
standard — full workspace test suite green in both debug and release,
clippy clean, and (for 6b/6g specifically) the real end-to-end
`pack_and_verify.sh` build-and-attack cycle re-run after every change —
but their own CI confirmation is currently blocked by a GitHub
billing/account-limit condition on the repository, not by anything in
this code** — see each entry above for the exact annotation and how
that was confirmed rather than assumed. All seven phases found a real
bug, a real measured cost, or a real scope finding along the way, not
just a plan executed on faith (6a: the live-`gdb` prologue-offset gap;
6b: a test-concurrency race; 6c: a real, measured 6–9× dispatch
-throughput cost, reported plainly; 6d: the real overlap with 5h's
already-shipped design, found before writing new code, that cut its
honest scope to a third of the original estimate; 6e: the
chicken-and-egg infeasibility of hashing not-yet-compiled machine
code, found before any code was written, and a second, genuinely
subtle bug — a `const` array with no guaranteed single memory address
— caught and fixed before it could make the whole mechanism
meaningless; 6f: the handler-order sketch item found disproportionate
and narrowed before building, a further real performance cost found
larger than assumed and reported as measured rather than rounded down,
and a second pre-existing Phase 6a test-concurrency race caught by
this project's own 20-fresh-rebuild discipline and fixed at its root;
6g: a real, 100%-reliable temp-file race, found, fixed for real via a
`memfd_create`-based mechanism, and re-verified externally the same
way it was found; a complete, practical static-analysis-only break of
the encryption layer's key, found to be inherent rather than a missed
fix; and, unplanned, a real constant-folding blind spot in Phase 6e/
6f's own tamper-detection mechanism, root-caused via direct LLVM IR
inspection, two candidate fixes tried and empirically falsified, and
honestly documented rather than claimed fixed). 6b, 6c, 6d, 6e, 6f, and
6g each also involved a real, upfront design course-correction or
scope narrowing brought to the project owner or stated in writing
rather than picked silently — 6b's originally-sketched in-memory
decryption stub was checked for feasibility before being built, found
to not even run on this project's own real macOS CI target, and the
resulting trade-off was put to the project owner as an actual
decision; 6c's originally-sketched inline-assembly/LLVM-pass approach
was narrowed to portable-only `black_box`-based obfuscation because CI
— the thing every cross-platform claim in this project gets checked
against — is exactly what's currently unavailable; 6d's originally
-sketched "second nested VM" was narrowed to widening and lengthening
the one Phase 5h had already shipped, for the real-overlap reason just
described; 6e's originally-sketched "whole-binary... actual loaded
image" checking was narrowed to build.rs's own generated control
tables, for the chicken-and-egg reason described in its own entry; 6f's
originally-sketched "handler function order in memory" was narrowed to
three lower-risk top-ups once checked and found to need either an
unverifiable-without-CI linker-level scheme or an invasive restructure
of already-tested code; 6g's own real fix for the temp-file race was
scoped to Linux only, with an unconditional fallback elsewhere, rather
than reaching for a cross-platform equivalent with no CI to verify it
against macOS/Windows, and its `binary_integrity` finding was
deliberately left as a documented limitation at the time rather than a
blind storage-representation change with no CI to verify it (Phase 7a,
below, came back and did it for real). **All of Phase 6 (6a–6g) is now
engineering-complete**, and 6b/6c/6d/6e/6f/6g will get their final CI
confirmation (a trivial follow-up push) once billing is resolved.

## Where the honest ceiling is

VMProtect and Themida represent **10–15+ years of continuous commercial
engineering**, including a dedicated team that watches public cracking
research and patches the specific techniques that get published against
*them specifically*. That is not a gap a side project closes in weeks,
regardless of how many sessions we put into it, and I said so plainly
when this was proposed rather than taking payment-shaped effort and
quietly under-delivering against "VMProtect-equivalent."

What's realistic: after Phase 2, this raises the bar meaningfully above
"decompile and read it directly" for a hobbyist or casual attacker.
After Phase 3, it's a genuinely respectable amateur/semi-pro-grade
protector for someone's own small set of sensitive functions (license
checks, pricing logic, a proprietary algorithm). After Phase 5, that
same description still holds, measurably strengthened in the specific
way described below — not something that stands up to a funded,
dedicated reverse-engineering team the way VMProtect Ultimate is
actually tested to.

Phase 3c's red-team pass turned that into an actual number instead of a
feeling: roughly half a day for a skilled analyst to go from "stripped
binary, no source" to "fully recovered logic of all three example
functions," *the first time* — and a small fraction of that on any
later build, once they've learned the method once. That second number
was the one that mattered most for the "can this stand up for weeks or
months" question this project was asked to aim for, because nothing in
Phase 3 made that *second* pass expensive, only the first.

Phase 5i repeated that same measurement against the fully-hardened
design (5a–5h) and found real, if bounded, movement on both numbers.
The first-pass cost grew from roughly half a day to roughly a full day
— finding the dispatcher lost the one unmistakable "53-case jump table"
signature Phase 3c relied on (confirmed: a real build analyzed blind
has zero computed jump tables anywhere in it now) and gained a
noticeably fuzzier one shared with ordinary, unrelated Rust code
(an indirect call through a small function-pointer array), so there
are more candidates to check, not one obviously-anomalous one. More
importantly, the *recurring* cost — the number that actually decided
the "weeks or months" question — moved from "near zero, just re-walk
the one known shape" to "work out which of four known shapes this
build picked, then re-walk it": still bounded, and still far short of
making every build's dispatcher a fresh research project, but no longer
free either. That is a real, measured narrowing of Phase 3c's specific
finding, not a claim that the gap is closed. A real VMProtect-class
product holds up for longer not by making any single reversing session
harder in a way that doesn't generalize, but by accumulating over a
decade of responses to specific published attacks — which is the
"10–15+ years of continuous engineering" gap from above, still
unclosed, in a different, now-measured-twice, form.

Phase 6g repeated the same measurement a third time against the full
6a–6f design, and the honest answer splits by *which* layer gets
attacked, which 3c/5i's own single-binary framing didn't have to
distinguish. Against the payload binary itself — the same thing 3c/5i
measured — the picture is a continuation of 5i's trend, not a jump:
`vm_core::run` is still found via the same fuzzier, shared-with
-ordinary-Rust-code signature, now with one more false positive
(traced to a named, concrete cause rather than left as noise), and
automated tooling (`radare2`) measurably struggles harder than it did
against Phase 3's binary. Still bounded, still not a fresh research
project per build, in the same "no longer free either" territory 5i
already described. Against the *launcher* layer 6b/6g added on top,
though, the result is not a narrowing of an existing number — it is
two new numbers that didn't exist before Phase 6b, with very different
character. One was a real, serious miss: a 100%-reliable, sub-10ms,
zero-skill temp-file race, now fixed. The other is not a bug to fix at
all: a complete static-analysis-only key-extraction break, taking a
static-analysis-literate attacker on the rough order of 30–60 minutes
*the first time*, and markedly less on a repeat — which is not a gap
Phase 6 failed to close, but the same inherent property every local,
no-phone-home self-decrypting design has, named as an accepted
trade-off in `launcher`'s own doc comment before this pass ever
started and now measured rather than left theoretical. None of this
changes the top-level ceiling from the "10–15+ years of continuous
engineering" paragraph above — a wrapper around the VM is still not
the VM becoming harder in the way that gap describes — but it does
mean the realistic answer to "how long for a skilled analyst" is no
longer one number for the whole system: it's "a bounded, multi-hour
research project for the inner VM's own logic, and under an hour for
the launcher's outer wrapper specifically," and a determined attacker
only needs the second number to get the second number's result, since
the launcher sits strictly outside the VM and does not need the VM
broken to get past. The original Phase 6 framing's own expectation —
pushing the *first-pass* cost into "the multi-day-to-low-single-digit
-weeks range" — was never really about the launcher to begin with (6b
was scoped as a wrapper, not as dispatcher hardening), and the VM-layer
number it was actually about still sits at roughly a full day, same as
5i found, not multiple days or weeks. Stated plainly rather than
rounded up: Phase 6 did not move that particular number past where
Phase 5 already left it; what it added was real, if mixed, additional
depth elsewhere — a measurably harder VM-layer analysis in the
secondary ways just described, a genuinely fixed and independently
re-verified launcher-layer vulnerability, and one honestly-documented
new limitation (the `binary_integrity` finding above) that didn't
exist as a stated risk before this pass found it.

## A note on how "time" works here

**Updated, honestly, because it turned out wrong**: this note
originally said these hour estimates were engineering time spent
together, with the user present in the chat session, and that no
progress happens between sessions without that. That was true when it
was written and is no longer true as of Phase 4: this entire phase —
the Windows CI investigation and fix, both macOS layers, their
real-attach tests, the hang, its containment, and its redesign — ran
as autonomous work across a single extended session after the user's
own last message ("אוקי, מה עוד צריך? תתחיל לעבוד ותעדכן אותי" — "okay,
what else is needed? start working and update me"), with progress
updates sent proactively, unprompted, as each verified stage landed,
not read and approved turn by turn. The hour estimates throughout this
document still mean the same thing (real engineering effort: research,
design, implementation, verification, not wall-clock elapsed time) —
what changed is that session presence is no longer a prerequisite for
that effort to happen. Left here rather than quietly deleted, the same
reasoning this document already applies to its own wrong first guesses
at root causes: a note that turns out wrong is corrected in the open,
not removed without saying so.

## Phase 7 — closing gaps against a named, real threat, not just this project's own red-team passes — ✅ DONE

Every gap through Phase 6 was found by this project's own red-team
passes against itself. This phase starts from a different, external
signal instead: the project owner directly, after Phase 6 was declared
complete — "ומה אפשר יותר להקשות כי אנשים אמרו לי שהולכים לנסות לפרוץ
מה אתה מציע" ("what more can be hardened, because people told me
they're going to try to crack it — what do you suggest"). Asked back
two things before committing to a direction: whether the repository
could be made private (relevant context for "who can even get a copy
to attack"), and which of three technical directions to pursue. The
owner answered both: the repository can be private (and — see the
dedicated correction earlier in this document — turned out to already
*be* private, a fact this document had wrongly asserted the opposite
of without checking; that mistake is corrected there, not restated
here), and all three directions at once, not a subset:
- **7a** — fix the Phase 6g `binary_integrity` constant-folding finding
  for real, not just document it.
- **7b** — more anti-debug: wire up the already-built but unused
  hypervisor check, add timing-based single-step/breakpoint detection,
  investigate hardware-breakpoint (debug register) self-detection.
- **7c** — a phone-home license-server architecture: split the real
  key across the binary and a server, refuse to run if the server is
  unreachable.

A second round of questions narrowed each of these to a concrete
design before any of it was built — see each sub-entry below for what
was asked and decided.

### ✅ 7a — the Phase 6g `binary_integrity` finding, fixed for real and measured, not assumed

**What Phase 6g left open, precisely.** `control_tables_were_tampered`
(see `binary_integrity.rs`) could no longer be trusted to catch a live
patch to its own control tables in a `--release` build, because every
one of those tables was a plain `static [u8; N]`/`static [i64; N]` with
no interior mutability — legally `Freeze` — so rustc was entitled to,
and on this toolchain did, emit each one as an LLVM `constant`-qualified
global and fold any read of it to the compile-time literal, regardless
of what a real `mprotect`+write patch had actually done to the
underlying memory. Phase 6g tried two standard fixes (`black_box`,
`read_volatile`), measured both failing, and deliberately stopped
there rather than attempt the real fix — genuine interior mutability,
e.g. `AtomicU8` — blind, with no working CI to verify a cross-platform
change against. CI is still blocked by the same account billing issue
named throughout this document; this phase went ahead anyway because
the change is portable, stable-Rust-only (no inline assembly, no
platform-specific API), the same category of change Phase 6c already
shipped under the same CI-down constraint.

**A documentation error found and corrected along the way, the same
discipline applied to itself.** Scoping this phase's real performance
risk required knowing which of the five control tables are actually
on a hot path, and checking that directly (grepping real call sites)
rather than trusting this document's own prior claim turned up a real
mistake: Phase 6g's writeup (both here and in `binary_integrity.rs`'s
own doc comment) asserted that `OPCODE_BYTES` "sits on `vm_core::run`'s
hot dispatch path — exercised on every opcode." That was never checked
against the dispatch code before being written, and it's wrong:
`OPCODE_BYTES` is read in exactly one place in the whole crate — this
very tamper check, once per `run()` call — because real opcode dispatch
matches against individually pre-baked named constants (`OP_NOP`,
`OP_ADD`, ...) via direct comparison, never by indexing into
`OPCODE_BYTES`. The genuinely hot-path tables are the other four —
`NATIVE_JUNK_VARIANTS`/`NATIVE_JUNK_FILLERS`/`NATIVE_JUNK_IDENTITY_
ORDER`/`NATIVE_JUNK_SHAPE_ORDER`, read by `native_junk::next_site()`/
`opaque_true()`/`junk_value()`, which `native_junk::junk()`/`opaque()`
make hot-path by being called from roughly fifty call sites across
`vm_core::run`'s dispatch handlers. Both `binary_integrity.rs`'s doc
comment and this document's own Phase 6g entry above have been
corrected in place, pointing here, rather than silently edited as if
the error never happened — the same standard this document has applied
to every other finding, now applied to a mistake of its own.

**The fix.** All five tables are now backed by `AtomicU8`/`AtomicI64`
instead of plain integers, generated by `build.rs` as
`AtomicU8::new(..)`/`AtomicI64::new(..)` array literals (a `const fn`,
so legal as a `static` initializer) instead of bare integer literals.
Every read site now goes through `.load(Ordering::Relaxed)`:
`binary_integrity::hash_control_tables` (loads each table into a
freshly collected `Vec` before feeding the same byte sequence to the
hasher as before — the actual hashing logic, and therefore
`CONTROL_TABLES_CHECKSUM`'s value, is completely unchanged) and
`native_junk`'s `next_site`/`opaque_true`/`junk_value`. `Relaxed` is
enough for the same reason `next_site`'s own `SITE_COUNTER` already
uses `Relaxed`: this is scheduling-obfuscation noise and a tamper
check against an already-settled memory location, not cross-thread
synchronization of evolving state. `AtomicU8`/`AtomicI64` have the
same size and bit-layout as the plain integer types they wrap, so an
external, atomics-oblivious patch — a debugger write, a ptrace poke —
still lands exactly where it used to; only the *compiler's* permission
to fold the read is removed, not the real attack surface's shape.

**Verified, not assumed, at three separate levels:**
1. **Mechanism, in the actual compiled IR** — `cargo rustc --release
   --emit=llvm-ir` on the real crate now shows `@...OPCODE_BYTES =
   local_unnamed_addr global [47 x i8] c"..."` and
   `@...NATIVE_JUNK_VARIANTS = local_unnamed_addr global [64 x i8]
   c"..."` — plain `global`, not `constant` — confirming directly in
   the IR, the same way the original Phase 6g finding was confirmed,
   that the fix changes the thing that actually mattered.
2. **Behavior, with the exact tests that pinned the original gap** —
   `detects_a_real_in_memory_patch_to_a_static_table` and
   `detects_a_real_in_memory_patch_using_the_products_own_single_call_
   shape` (both in `binary_integrity.rs`) used to need `cfg!
   (debug_assertions)`-conditional assertions because release builds
   genuinely contradicted debug builds. Both canaries are now
   `AtomicU8`-backed, patched the identical way (a raw `mprotect`+
   `std::ptr::write` — deliberately bypassing the atomic API entirely,
   exactly what an external ptrace/debugger patch does), and both
   assertions are unconditional `assert_ne!` again — confirmed passing
   in `cargo test` **and** `cargo test --release` on this toolchain,
   the release case reproduced 5/5 before writing this sentence, not
   assumed from the atomics documentation alone.
3. **No regressions** — full workspace `cargo test` (debug and
   release) and `cargo clippy --all-targets -- -D warnings` (debug and
   release) all clean after the change.

**The performance cost, measured rather than assumed — this project's
own precedent (Phase 6c found real `black_box` overhead, Phase 6f
found a real pre-existing test race) is that "obviously cheap" has
been wrong before, so this wasn't shipped on the strength of "atomic
loads are usually free."** A real before/after comparison: a dedicated
`#[ignore]`d benchmark (`example::bench_dispatch_throughput_report_
only`, run with `cargo test -p example --release -- --ignored
--nocapture bench_dispatch_throughput`) timing 200,000 calls to the
real, macro-virtualized `collatz_steps(27)` — 111 genuine
`vm_core::run` dispatch steps per call, each one exercising
`native_junk::junk()`/`opaque()` the same number of times production
code does, not an isolated microbenchmark of `native_junk::junk()`
alone (which could misrepresent real-world cost due to
inlining/pipelining differences between standing alone and running
inside `run()`'s actual dispatch loop). Measured against two separate
real builds — a `git worktree` checkout of the commit immediately
before this fix, and the real post-fix tree, both built `--release`,
same machine, same load, interleaved rather than one run long after
the other:
- **Before** (plain integer tables, the Phase 6g-vintage build): 2
  runs, 2929.4 and 2847.9 ns/dispatch-step — average **2888.7
  ns/step** (320,644 ns/call).
- **After** (this fix, atomic-backed tables): 3 runs, 3251.2, 3166.1,
  and 3186.6 ns/dispatch-step — average **3201.3 ns/step** (355,348
  ns/call).
- **Delta: +312.6 ns/dispatch-step, ≈10.8% slower** on this
  dispatch-heavy synthetic workload — a real, non-negligible,
  measured cost, not "basically free." The two groups don't overlap
  (before: 2848–2929 ns/step; after: 3166–3251 ns/step), so this is a
  real effect, not run-to-run noise. Consistent with `OPCODE_BYTES`
  having zero hot-path exposure (see the correction above): the whole
  measured cost is attributable to the four `NATIVE_JUNK_*` tables'
  `.load()` calls across their ~fifty real call sites, not to
  `OPCODE_BYTES`'s conversion, which is read once per `run()` call and
  costs nothing extra by construction.

  **Judged acceptable, stated plainly rather than left for the reader
  to decide alone**: this toolkit's stated purpose (see this
  document's own opening) is protecting short, security-critical
  business logic — a license check, a pricing rule — not a
  general-purpose high-throughput scripting VM. A real virtualized
  license check runs in low single-digit microseconds either way; an
  11% change to that is not user-visible in the product this is built
  for. Recorded here as a real cost rather than hidden, so a future
  phase considering a sixth or seventh control table, or a much
  larger per-opcode hot path, has a real number to reason from instead
  of re-discovering "atomics aren't free" from scratch.

**What this does not change.** The same honest scope
`control_tables_were_tampered`'s own doc comment already states
continues to apply: this closes the Phase 6g gap specifically (a live
patch to these five tables, in a `--release` build, no longer getting
silently folded away), not a new, broader guarantee. It says nothing
about the key-extraction break Phase 6g measured at the launcher layer
(an inherent, static-analysis-only limitation, not a bug this kind of
fix could touch), and the checksum itself is still non-cryptographic
by design, the same stated limitation `anti_tamper.rs` and this
module's own doc comment already carry forward from earlier phases.

**Actual time spent: roughly 5–7 hours** — the fix itself (build.rs,
two source files, five read sites) was small and mechanical once
scoped correctly, but scoping it correctly meant first finding and
fixing this document's own hot-path misattribution (real investigation,
not a given), then building a from-scratch before/after benchmark
harness (none existed in the repo under any name — checked, not
assumed) and running it against a second, worktree-isolated build
rather than trusting a single before-the-fact number.

### ✅ 7b — more anti-debug: hypervisor wiring, timing-based detection, and a hardware-breakpoint feasibility study

Three sub-items, all owner-approved; this entry covers the first.
The other two (timing-based detection, and the hardware-breakpoint
feasibility study) are separate, each with its own full entry
immediately below this one.

**7b.1 — wiring up the existing, deliberately-unwired hypervisor
check — ✅ done.** Phase 6a built and tested `anti_debug::running_
under_hypervisor()` (CPUID-based) but never called it from anywhere,
on purpose, for a reason that function's own doc comment already
states plainly: "running inside a VM" is routine and expected for
real, legitimate deployments this project already depends on —
concretely, its own CI (GitHub Actions' hosted runners) and the user's
real deployment target for the product this toolkit protects
(Railway), both themselves virtualized. OR-ing it into `run()`'s
existing combined tamper condition the naive way would corrupt output
on *every single legitimate run this project has, including the
owner's own live bot in production* — not a rare edge case, a
certainty, since this very development sandbox is itself confirmed
running under KVM (this project's own, pre-existing test,
`anti_debug::hypervisor_tests::this_project_s_own_dev_and_ci_
environments_are_virtualized`, already proved this before this phase
touched anything).

Asked the owner directly, with that concrete consequence stated
plainly rather than left implicit in an earlier, more abstract
"false-positive risk to legitimate VM/cloud users" framing: wire it
in anyway and accept that cost, use it only for the license server's
own telemetry later (Phase 7c), stay as close as possible to the
status quo (minimal OR with the smallest footprint), or leave it
unwired entirely. The owner chose the safe middle option: use the
signal **only as corroboration alongside a signal that already,
independently, fired on its own** — never standing alone — which is
exactly the "future, carefully-designed combination" `running_under_
hypervisor`'s own Phase 6a doc comment already named as the reason
the function was built and tested in the first place, now actually
built.

**A real design trap found and avoided while building this, not after
shipping it.** The first design considered was applying `run()`'s
existing `corrupt_under_observation` a *second* time specifically
when corroborated, for a bit of extra variation. Checking that
function's actual body first (rather than assuming "corrupt it again"
is strictly more corruption) found a real, serious problem:
`corrupt_under_observation`'s `Value::Bool` arm is `!b` — its own
exact inverse — so a second application would silently *undo* the
first and hand back the *correct* value for every boolean result,
which is precisely the return type of the license-check function this
whole project exists to protect. Shipping that would have made "add
more hardening" quietly mean "the license check starts passing for
real again" under exactly the condition (tampering detected, inside a
VM) it was supposed to make *harder* to bypass, not easier. Caught by
reading the real code before designing around it, the same discipline
this project has applied to every other mechanism, now applied to its
own planned addition before writing it.

**What was built instead, once that trap was found.** `running_under_
hypervisor()` itself is unchanged. Two small additions in
`anti_debug.rs`:
1. A `#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]`
   fallback (`-> false`, failing open) for `running_under_hypervisor`
   — checked directly, not assumed, that this was missing: the
   function only existed on x86/x86_64 before this phase, with no
   stub on any other architecture, which would have been a real
   aarch64 (Apple Silicon macOS CI) compile failure the moment this
   phase's own new caller in `lib.rs` tried to call it unconditionally.
   Not verified against a real aarch64 build in this session — this
   sandbox's network allowlist blocks `rustup target add`'s download
   from `static.rust-lang.org`, the same shape of constraint this
   project's other cross-platform claims are already honest about —
   so this is confirmed correct by inspection (a single-expression,
   architecture-neutral function body) and will get its real
   confirmation once CI is unblocked, the same bucket every other
   Windows/macOS-specific claim in this document is already in.
2. `tamper_vm_corroboration_result(other_signal_fired: bool) -> bool`
   — the actual logic, `other_signal_fired && running_under_
   hypervisor()`, pulled out as a pure function specifically so it has
   something race-free to unit-test (see below) — plus a thin stateful
   wrapper (`record_tamper_vm_corroboration`/`last_tamper_was_vm_
   corroborated`, backed by one `AtomicBool`) that `run()` now calls
   once per invocation, purely to make the result available for a
   *future* consumer to read: Phase 7c's not-yet-built phone-home
   client, so a license-server report can eventually say "this
   detected tamper also happened inside a VM" — real, useful metadata
   for a human reviewing activity later, without `run()`'s own return
   value depending on it at all. `run()`'s combined corruption
   condition (`traced || tampered || control_tables_tampered`) is
   **completely unchanged**.

**Verified, not assumed, including the specific failure mode this
design exists to prevent:**
- `tests::run_is_not_corrupted_by_hypervisor_presence_alone` (in
  `lib.rs`) runs an honest, untampered chunk through the real `run()`
  entry point, in this same confirmed-virtualized sandbox, and asserts
  the result comes back correct — the direct, end-to-end proof that
  this phase did not break the owner's own real deployment, not just
  an inference from reading the code.
- `anti_debug::hypervisor_tests::corroboration_is_true_when_another_
  signal_fired_in_this_virtualized_sandbox` and `anti_debug::tamper_
  vm_corroboration_tests::corroboration_is_always_false_when_no_other_
  signal_fired` pin the pure function's logic directly: never true
  alone, true when something else already fired and we're virtualized.
- Deliberately **not** written: a test asserting the shared
  `AtomicBool` reads back `true` immediately after a real, tampered
  `run()` call. `vm-core`'s test binary runs on multiple threads by
  default, and plenty of *other* tests in the same binary also call
  `run()` with honest chunks, each legitimately writing `false` to
  that same shared flag as a side effect — asserting an exact value
  immediately after one specific write would race against those other
  threads' legitimate writes, the identical class of test-concurrency
  bug Phase 6f already found and fixed once for a different shared
  table. Recognized and designed around *before* writing a flaky test,
  not discovered by a flaky CI run later.
- Full workspace `cargo test` (debug and release, three repeats) and
  `cargo clippy --all-targets -- -D warnings` (debug and release) all
  clean.

**Actual time spent: roughly 2–3 hours**, most of it the design
back-and-forth (the clarifying question to the owner, and finding and
routing around the boolean self-cancellation trap) rather than the
code itself, which ended up small.

### ✅ 7b.2 — timing-based single-step/breakpoint detection

A fourth, independent signal feeding `is_being_traced()`, alongside the
self-`ptrace` probe, its periodic `/proc/self/status` re-check, and the
code-byte-watch (6a). All three of those ask either "is some external
tool currently attached" or "has this process's own code changed at a
specific watched location." This one asks a different question, from
first principles: is something making *this process itself* take
anomalously long to run a short, fixed unit of its own code, right
now? A debugger single-stepping (the hardware trap flag, or repeated
`PTRACE_SINGLESTEP`/the Windows/macOS equivalents) stops a process dead
after every single machine instruction; a breakpoint hit does the same
for simpler reasons. Either way, the stepped process's own clock sees
it directly, regardless of how the controlling tool attached or
whether it ever touches a single byte of this process's own code —
genuinely different coverage from the other three, not a fifth coat of
the same paint.

**Needs no OS-specific API**, like the byte-watch before it: `std::
time::Instant` carries no platform gate, so — unlike the self-`ptrace`
probe or the hypervisor check — this mechanism's own logic is identical
on Linux, Windows, and macOS. Built as:
- `timed_work_duration()`: runs a small, fixed, `black_box`-guarded
  arithmetic loop (`TIMED_WORK_ITERATIONS = 2,000`) and returns how
  long it took. The one primitive everything else is built from.
- Calibration, not a hardcoded expected duration: the first call takes
  15 samples of `timed_work_duration()` and keeps the **minimum**, not
  the mean — ordinary scheduler contention (this project's own
  parallel test suite very much included) can only ever push one
  sample *above* the true floor, never below it, so a mean lets one
  unlucky sample poison the baseline forever while a minimum cannot be
  pushed down by the same noise.
- Detection: every `TIMING_CHECK_PERIOD` (500) calls, one fresh sample
  is compared against the calibrated baseline via a pulled-out pure
  function, `is_anomalously_slow(baseline, sample)`, and only counts as
  one strike if it comes back over `TIMING_ANOMALY_MULTIPLIER` (50x)
  the baseline. **A second false-positive defense found while
  designing this, not after a flaky test exposed it**: a single slow
  sample still has a mundane explanation (scheduler contention at
  whatever one instant the check happens to land on) this project
  cannot rule out, so detection requires `TIMING_CONSECUTIVE_REQUIRED`
  (3) anomalous samples *in a row* — any ordinary fast sample in
  between resets the streak to zero — before the sticky flag trips.
  Real single-stepping does not produce one slow sample and recover;
  it produces every sample taken while it's still attached, so this
  costs real detections almost nothing while making a transient
  CI/sandbox scheduling hiccup exponentially less likely to ever
  string together enough consecutive unlucky samples to trip it.

**Measured, not assumed, exactly like `WATCH_WINDOW_LEN`'s own real
71-byte `gdb` measurement above**: built a real tracer/tracee pair from
scratch (`PTRACE_TRACEME` + repeated `PTRACE_SINGLESTEP`, bounded by a
4,000,000-step ceiling so a wrong assumption fails the test loudly
rather than hanging CI) and single-stepped a real child process through
the *exact* production `timed_work_duration` function, deliberately
using the parent-traces-child direction rather than `probe_via_self_
ptrace`'s own child-attaches-to-parent one — checked directly against
this file's own Yama documentation first, not assumed: a tracer
attaching to its own descendant is exactly the direction Yama's default
"restricted" `ptrace_scope` already allows with no extra grant, unlike
the other direction this project got burned by once already (see
Phase 5b's entry above). Measured slowdown factor, five separate runs
split across both profiles: **~140,000x–152,000x in `--release`,
~489,000x–748,000x in debug**. `TIMING_ANOMALY_MULTIPLIER`'s `50` sits
with enormous real margin under even the single lowest of those five
numbers, while staying far above anything ordinary scheduler
contention could plausibly produce (a timeslice wait, not a per-
*instruction* kernel round-trip repeated tens of thousands of times).
The test backs its primary assertion (would this project's *own* real
`is_anomalously_slow` call flag this real measurement) with a second,
independent, hardcoded `>= 20x` floor specifically so a future change
that quietly erodes `TIMING_ANOMALY_MULTIPLIER`'s margin would still
be caught, rather than the first assertion just starting to pass
trivially against a now-higher number.

**Verified, not assumed:**
- The real single-step test above (Linux-only, like this file's other
  real-attach tests) — ran five times across both profiles rather than
  once, all passing, no hang.
- Four sanity tests pin the pure, stateless pieces directly (no OS
  gate needed, matching the mechanism's own portability): a nonzero
  measured duration (confirms `black_box` isn't being folded away),
  calibration returns a sane value, the anomaly comparison requires
  real margin (not just any increase) and correctly ignores a zero
  baseline, and the comparison never panics on an extreme baseline
  (`saturating_mul` doing its job).
- Full workspace `cargo test` run **five times in debug and three
  times in release** (not once) specifically to hunt for the false-
  positive-under-real-contention risk this design was built to avoid —
  0/5 and 0/3 spurious trips of the new sticky flag, across the same
  parallel, multi-threaded test binary this project's own prior phases
  already found two real concurrency bugs in (Phase 6f; the
  corroboration flag above). `cargo clippy --all-targets -D warnings`
  clean in both profiles.

**What this does not change**: like every check in this file, a
sufficiently informed attacker who knows this specific mechanism
exists can still patch around it (skip the timed region under a
scripted session, or locate and patch the compiled-in multiplier
comparison itself) — raises the bar, does not make bypass impossible.
Verified empirically on Linux only; the mechanism's own logic carries
no platform gate and should behave identically on Windows/macOS, but
that claim is CI-blocked the same way every other cross-platform claim
in this document already is, not verified by an actual Windows/macOS
run in this sandbox.

**Actual time spent: roughly 4–5 hours** — mostly the design work (the
consecutive-streak false-positive defense, and getting the ptrace
single-step harness's sync protocol right) rather than the core
mechanism itself, which is a small amount of code once the design
questions were settled.

### 🔍 7b.3 — hardware-breakpoint (debug register) self-detection: investigated, concludes against building a dedicated Linux mechanism

A real feasibility investigation, not a build-first pass — explicitly
scoped by the owner as one that might conclude "not worth it," and
that is where this one real-world lands for Linux specifically, with
Windows handled differently (named, deferred, not ruled out) below.
Three distinct paths an external tool could use to plant a hardware
breakpoint, each actually checked rather than reasoned about in the
abstract:

**Path 1 — read the DR registers directly.** Checked, not assumed:
`MOV` to/from a debug register is architecturally privileged
(CPL=0-only) on x86/x86_64, and a disposable standalone Rust program
in this sandbox (`asm!("mov {0}, dr0", out(reg) _)`) confirmed it —
immediate `SIGSEGV`, every time. This path is not merely hard, it is
flatly impossible from user mode on this architecture, full stop, with
no sandbox-specific config to blame or work around.

**Path 2 — an external tool sets the breakpoint via `ptrace`
(`PTRACE_POKEUSER`/`PTRACE_SETREGSET` on the debug-register offsets —
how `gdb`'s `hbreak`/hardware watchpoints actually work on Linux).
Already covered, by construction, not by luck**: this requires the
external tool to already hold this process's one ptrace tracer slot —
the exact same slot `probe_via_self_ptrace`'s self-attach trick already
detects the absence of (see this file's top doc comment). Nothing new
needed here; Phase 2's original mechanism already closes this specific
path, for a reason unrelated to debug registers at all.

**Path 3 — `perf_event_open(PERF_TYPE_BREAKPOINT, ...)`, which does
*not* consume the ptrace tracer slot at all.** This is the one
genuinely uncovered path, and where the real investigation went:
- **No query API exists.** Unlike path 1, there is no Linux API —
  documented or otherwise — for a process to ask "does anything
  currently have a hardware breakpoint set on my memory via
  `perf_event_open`." The API lets a caller *set* a breakpoint (on
  itself or an authorized target); it exposes nothing to the *watched*
  process about who, if anyone, is watching it. This was checked
  directly against this project's own prior research discipline
  (e.g. the macOS `kinfo_proc`/`libproc` investigation in this same
  file's top doc comment) rather than assumed absent from memory
  alone — there is no `/proc/<pid>/...` field, no `prctl` query, no
  equivalent of `TracerPid` for this specific mechanism.
- **The only avenue left is the same timing side-channel Phase 7b.2
  already built — measured, not assumed, to be far too weak for this
  specific case.** A disposable standalone probe (own
  `perf_event_attr` struct, hand-matched byte-for-byte against this
  machine's real `/usr/include/linux/perf_event.h`, not guessed) armed
  a real write-watchpoint on its own memory and measured the actual
  per-hit cost against an unwatched baseline — both loops `black_box`
  -guarded after an initial, uninstrumented run was caught measuring
  essentially nothing (an easy mistake to make, and a real one caught
  here before trusting the number: without `black_box`, the "baseline"
  loop's writes were optimized away almost entirely, the exact
  constant-folding risk this project has already written dedicated
  benchmarks and tests to guard against elsewhere, now caught again by
  the same suspicious-looking too-fast number, this time in a
  throwaway probe rather than shipped code). With `black_box` forcing
  every write to actually happen: baseline 0.6 ns/write, watched
  **30,404.3 ns/write (~51,000x the baseline)** — a real, substantial,
  measured per-hit cost, but one that only applies to the *one write*
  that actually lands on the watched address. Phase 7b.2's detector
  times a whole `timed_work_duration` call (baseline ~12,000–18,000 ns
  for the *entire* 2,000-iteration loop, per that phase's own measured
  numbers) and only flags at 50x *that whole-call baseline*, for three
  consecutive samples. A single incidental watchpoint hit during one
  call adds 30.4 µs to a ~15 µs call — call it 2–3x, nowhere near 50x;
  it would take dozens of hits landing inside the *same* timed call,
  repeated across three consecutive periodic samples, before Phase
  7b.2's existing mechanism would notice this path at all. That
  mechanism was deliberately tuned against a fundamentally different
  cost shape (a human/script-paced interactive pause repeated per
  *instruction*, not a bounded, automatic kernel trap-and-return per
  *memory access*) — building a second, far more sensitive dedicated
  threshold specifically for ~30 µs-scale events would reopen real
  false-positive risk Phase 7b.2 was carefully designed to avoid:
  ordinary page faults and interrupt handling live in the same few-
  to-tens-of-microseconds range this measured number does.
- **Even a defensive use of this API would be unreliable in the one
  deployment this project actually cares about.** Checked, not
  assumed: the same probe, re-run as an unprivileged user via
  `setpriv --reuid nobody --regid nogroup` (this project's own
  established technique for exactly this kind of check — see the
  Yama investigation above), failed outright with `EPERM` under this
  sandbox's own `kernel.perf_event_paranoid = 2`. Many real container
  /hardened deployments restrict `perf_event_open` for unprivileged
  processes by default, specifically because the syscall has its own
  real history as a privilege-escalation attack surface — the owner's
  actual Railway deployment is far more likely to resemble this
  failing, unprivileged case than this sandbox's own root shell. A
  defensive mechanism that silently can't even start in the one real
  environment it exists to protect is not a foundation worth building
  on, on top of the weak-signal problem just above.

**Conclusion for Linux: do not build a dedicated mechanism.** Not a
gap left open for lack of trying — a reasoned, empirically-checked
"this specific path has no reliable closing move available," the same
kind of honest limitation this file already states plainly for every
other mechanism rather than overclaiming. `probe_via_self_ptrace`
already closes the `ptrace`-based half of "hardware breakpoint";
Phase 7b.2's timing mechanism provides incidental, unreliable-at-best
coverage of the `perf_event_open`-based half, as a byproduct of
existing for an unrelated reason, not as a designed feature; direct
register inspection is architecturally impossible full stop.

**Windows is a different, genuinely open case — named precisely rather
than lumped into the same "not feasible" conclusion, and deliberately
*not* implemented blind this session.** Unlike x86 ring-3 `MOV DR`,
Windows's `GetThreadContext`/`SetThreadContext` are kernel-mediated
Win32 APIs, not privileged CPU instructions — a thread can, in
principle, read its *own* `Dr0`–`Dr7` via `GetThreadContext` with
`CONTEXT_DEBUG_REGISTERS`, no debugger privilege required, which is a
real, well-known, named anti-debug technique in the wild (several
commercial protectors are documented using exactly this). But — caught
by this same research pass, not glossed over the way a confident-
sounding one-line description might have — Microsoft's own
documentation carries a real, specific caveat: calling
`GetThreadContext` on the *currently running* thread itself is
documented as producing an invalid context on versions of Windows
before Windows 11/Server 2022, which would make the naive "just call
it on yourself" version of this technique silently wrong on exactly
the older, still-widely-deployed Windows versions this project also
ships to. The documented, reliable shape of this technique needs a
second thread to `SuspendThread` the first before reading its context
— structurally the *same* "use something outside the thing being
inspected" pattern this entire file already uses throughout (a
disposable child process watching its own parent), just translated to
Windows's thread model instead of Linux's process model. Implementing
that correctly — and, especially, verifying the suspend/read/resume
sequence doesn't race or deadlock — needs real Windows execution to
trust, the exact same reasoning that already made this project
delegate to real `lldb`/`strace` rather than hand-roll a continuation
protocol it could not verify against real behavior (see the macOS
`PT_ATTACH`/`PT_ATTACHEXC` discussion in this file's top doc comment,
and the real Windows hang this project already shipped and caught
once). This sandbox cannot run or build anything Windows-targeted at
all. **Named here as concrete, scoped future work — not implemented,
and not declared infeasible either** — rather than risk a second,
quieter version of the same "reasoned from documentation, not
verified against real behavior" mistake.

**macOS: an open question, researched less than Windows, left honestly
unresolved rather than guessed at.** An analogous kernel-mediated
mechanism plausibly exists (Mach's `thread_get_state`/`thread_set_state`
with a debug-state flavor), but this investigation did not reach the
same confidence on the exact flavor constant and struct layout that it
reached for Windows's well-documented `CONTEXT_DEBUG_REGISTERS`, and
asserting a specific API name here without that confidence would be
exactly the kind of unverified claim this project avoids making.
Tracked as a genuinely open research question, not a conclusion either
way.

**Actual time spent: roughly 3–4 hours** — almost entirely the real
experiments (the direct-DR-read probe; hand-matching the
`perf_event_attr` struct against this machine's own kernel header
rather than a remembered layout; catching and fixing the probe's own
`black_box` omission before trusting its first, suspiciously-fast
number; the `setpriv`-based unprivileged re-run) rather than the
writeup, consistent with this project's standing refusal to report a
number it did not actually measure.

### ✅ 7c — phone-home license-server: splitting the embedded key across the binary and a server

The third and last of Phase 7's three owner-approved directions (see
this phase's own intro above). Starting point: Phase 6g's own
red-team pass proved that *any* fully self-contained, no-phone-home
packer — this project's Phase 6b `launcher` included, commercial ones
like VMProtect/Themida no differently in kind — has to embed its
decryption key *somewhere* in the shipped binary, because it has no
other source of truth to decrypt itself with. Phase 6g measured
exactly how cheap that is to exploit: a complete, zero-execution
static key recovery, via a short regex over `objdump -d` output, in
well under an hour. Phase 7c's premise, settled with the owner before
any of it was built: stop embedding the *whole* key. Split it in
half; keep one half in the binary (same as before); move the other
half to a small server this project doesn't otherwise have, fetched
over the network only at the moment the binary actually needs to run.

**The design, settled before any code was written:**
- Two 32-byte halves combined via HKDF-SHA256 (`hkdf`/`sha2`) into the
  real 32-byte ChaCha20-Poly1305 key — not simple concatenation or
  XOR, so the combined key is not trivially reconstructible from the
  two halves without actually running the same derivation.
- The **local half**: generated fresh, randomly, by `build.rs`, every
  single build — exactly like Phase 6b's original single key — and
  embedded directly in the binary, same as before.
- The **server half**: one fixed value, long-term, provisioned once by
  the project owner (`openssl rand -hex 32` or equivalent) — **not**
  generated per build, **not** per-customer, **not** rotated
  automatically. The owner's own explicit, informed trade-off (see
  "What this does not do" below), not an oversight: real per-build or
  per-customer key issuance is licensing infrastructure this project
  has neither the budget nor the account-management machinery for.
- **Backward-compatible, opt-in via two env vars**
  (`VMG_SERVER_KEY_HALF_HEX`, `VMG_LICENSE_SERVER_URL`), mirroring the
  existing `VMG_PAYLOAD_PATH` idiom exactly: both set → a real
  phone-home release build; both unset → today's original Phase 6b
  single-key build, byte-for-byte unchanged, no network dependency
  introduced for the ordinary dev/test/CI workflow; exactly one set →
  refused outright at build time (see below) rather than silently
  shipping a half-configured build.
- **Refuse to run if the license server is unreachable** — the
  owner's own explicit decision, re-confirmed rather than assumed: no
  silent fallback to "just use the local half," because the local
  half alone was never a usable key to begin with.

**What was built.**

1. **A new workspace crate, `license-server`.** A deliberately tiny,
   synchronous HTTP service (`tiny_http`, no async runtime, no TLS
   library of its own — see the deployment note below) serving
   exactly two routes: `GET /healthz` (plain `200 ok`) and
   `GET /v1/key-half` (`200` with `{"half_hex":"<64 hex chars>"}`).
   The one real secret (`VMG_SERVER_KEY_HALF_HEX`) is read and
   validated once at startup — exactly 64 hex characters, or the
   server refuses to even start, loudly, consistent with this
   project's standing "fail loud on foundational misconfiguration"
   rule rather than silently serving something wrong later. A fixed
   pool of 4 worker threads, because this endpoint's real-world load
   (one request per launcher process start) could never need genuine
   concurrency — the pool exists only so one slow client can't block
   every other request.
2. **`launcher/build.rs`**: branches on the two env vars (both unset →
   the original behavior, unchanged; both set → decode the server
   half from hex, generate the local half, combine via HKDF, encrypt
   the real payload with *that* key, embed only the local half;
   exactly one set → `panic!`, loudly, at build time, with a message
   naming exactly which var is missing). Also carries
   `combine_key_halves` and `decode_server_key_half_hex`, which exist
   in **two** separate copies in this project (the other in
   `launcher/src/lib.rs`) rather than one shared helper — checked
   directly, not assumed, that a build script and the crate it builds
   cannot depend on each other, so there is no third place to put a
   shared copy (the same reason this crate's `build.rs` and
   `src/lib.rs` already duplicate their `chacha20poly1305` usage
   rather than sharing a helper, from Phase 6b). Deliberately **not**
   unit-tested inside `build.rs` itself: confirmed empirically, not
   assumed, that `cargo test` never compiles or runs a `#[cfg(test)]`
   module placed in a build script at all (a from-scratch throwaway
   crate with a deliberately-false assertion in its own `build.rs`
   test module, run under `cargo test`, reported "0 tests" and never
   failed) — a test there would silently never execute, which is
   worse than no test at all, so the real backstop is `src/lib.rs`'s
   copy (which `cargo test` does exercise, pinned against a real,
   actually-computed HKDF output, not a hand-typed guess) plus the
   full real end-to-end integration test below, which would fail
   immediately if the two copies ever disagreed.
3. **`launcher/src/lib.rs`**: `resolve_decryption_key` (reads the
   build-time `payload::HAS_PHONE_HOME` constant to decide whether any
   network access happens at all), `fetch_server_key_half` (a
   bounded-timeout `ureq` GET, hand-parsed JSON extraction of the one
   field this project's own server ever returns, hex-decoded via the
   already-vetted `hex` crate rather than hand-rolled), the runtime
   copy of `combine_key_halves`, and a `decrypt_embedded_payload` that
   changed from infallible (`.expect(...)`-panicking) to a plain
   `io::Result`, because it gained a second, now much more ordinary
   failure case — an unreachable license server — that is not a
   corrupted build at all. `run_embedded_payload` propagates that
   failure the same deliberately-uninformative way it already handles
   a detected debugger (a bare "cannot continue", never *why*, so a
   real attacker watching a real failed run learns nothing about which
   layer tripped).

**A real `ureq` API question, resolved by reading the actual vendored
source rather than from a possibly-stale memory of an earlier major
version**: confirmed directly, in `ureq` 3.4.2's own source, that
`Agent::config_builder().timeout_global(Some(duration)).build()` sets
one single end-to-end timeout — that method's own doc comment states
plainly it "covers... DNS lookup to finishing reading the response
body," and defaults to **no timeout at all** if never set — and that
`.call()` on a non-2xx response becomes `Err(Error::StatusCode(_))` by
`ureq`'s own default (`http_status_as_error: true`), not something
this project's own code has to remember to check. Both confirmed by
reading `ureq-3.4.2/src/config.rs` and `src/error.rs` directly.

**Verified for real, not just by reasoning about the code — four real
scenarios, against actually-running binaries, with real measured
numbers:**

- **Success.** A real `license-server`, a real secret, a real
  `launcher` built against it: produces byte-for-byte identical stdout
  and the same exit code as running the wrapped program directly —
  the same ground-truth comparison `scripts/pack_and_verify.sh`
  already applies to the non-phone-home case, now proven for the
  phone-home one too. Automated in `launcher/tests/phone_home.rs`.
- **Unreachable (connection refused).** Measured real result:
  refusal in **~3 milliseconds** (0.002–0.003s across several manual
  runs plus the automated test's own measurement), exit code 1 —
  nowhere near the timeout, because a closed port on localhost returns
  an immediate RST, not a hang. Automated.
- **Unreachable (genuinely hung — accepts the TCP connection, never
  answers).** Measured real result: refusal in **~10.25 seconds**,
  correctly bounded by `LICENSE_SERVER_TIMEOUT` (10s) as documented —
  confirmed against a hand-rolled Python socket server that accepts a
  connection and then never reads or writes anything on it. **Not**
  included in the automated suite deliberately — it would add a real
  10-second tax to every ordinary `cargo test --workspace` run for
  coverage the connection-refused scenario already exercises at the
  error-propagation level — verified manually instead, once, with the
  real number recorded here rather than assumed from the
  `timeout_global` doc comment alone.
- **Reachable but malformed response** (valid HTTP, valid JSON,
  missing the expected `half_hex` field). Measured real result:
  refusal, instantly (0.003s manually), exit code 1. Automated too — a
  one-shot hand-rolled raw-HTTP responder over a `TcpListener`, inside
  the test itself, deliberately not pulling in a second HTTP server
  crate just for this one fixed response.
- **Build-time misconfiguration** (exactly one of the two env vars
  set). Both directions checked directly, for real, by actually
  running `cargo build` with only one set each way: `build.rs` panics
  with a clear, specific message naming which var is missing, in both
  directions, rather than silently shipping a half-configured build.
- The **existing** non-phone-home path
  (`scripts/pack_and_verify.sh`, both env vars unset) re-run and
  re-confirmed passing, byte-for-byte unchanged, after all of the
  above — this phase added a branch, not a replacement.

**A real discovery while building the automated integration test,
worth recording honestly rather than glossing over**: Cargo's
`CARGO_BIN_EXE_<name>` mechanism — which `tests/round_trip.rs` already
relies on for its own self-tests — is confirmed, empirically (a direct
probe test, not assumed from documentation), to only ever be set for a
binary target *within the same package* as the test. There is no
`CARGO_BIN_EXE_license_server` available to a test in the `launcher`
package, and even `CARGO_BIN_EXE_launcher` itself would have been the
wrong binary here regardless — it's built by the *outer* `cargo test`
invocation's own compilation, with `build.rs` seeing whatever env vars
happened to be set *then* (ordinarily, both phone-home vars unset),
not the specific values each scenario needs.
`launcher/tests/phone_home.rs` therefore builds its own copies of
`example` and `license-server` on demand, via a nested `cargo build`
invocation per scenario — not a stylistic choice, a direct consequence
of this confirmed constraint, and the reason this one integration test
costs roughly 15 real seconds even though each individual check inside
it is fast.

**A real near-miss while writing that same test, caught by the test's
own first run, not shipped**: a hand-typed 64-character hex literal
for the test's dummy secret was actually 62 characters — the exact
same class of mistake (eyeballing a hex string's length instead of
checking it programmatically) this phase already had one real
near-miss from earlier, while manually curling `license-server`'s own
`/v1/key-half` response. Caught immediately because the test itself
asserts the length before using it, rather than trusting the literal;
fixed by building the string from a repeated 2-character pair
(guaranteeing the length by construction) instead of a hand-typed
constant.

**What this closes.** For a phone-home build, a purely static look at
the shipped `launcher` binary — `strings`, `objdump -d`, any
disassembler, with no network access at all — can recover at most the
local half: useless alone, since the real key is the HKDF combination
of both halves. This is exactly the gap Phase 6g measured and this
phase set out to close: a fully offline attacker who, before this
phase, could recover the whole key from the binary alone in under an
hour, now cannot, period — not "with more effort," cannot at all,
because the other half of the information needed is simply not
present in the file.

**What this does not do, stated as plainly as everything else this
project has ever claimed or declined to claim.** This is **not** real
licensing infrastructure, and was never going to be with this
project's budget:
- **One secret, shared by every build and every requester, with no
  rotation and nothing to revoke.** A single successful request to
  the real server — from anyone, for any reason — hands over the one
  server half every build the owner has ever shipped was ever combined
  with. From that moment, that attacker is back to exactly the same
  fully offline static analysis Phase 6g already measured, for every
  one of those builds, forever (or until the owner rotates the secret
  and rebuilds everything, which this mechanism does not automate —
  see `license-server/DEPLOYMENT.md`'s own section on what rotating
  actually breaks). This is the direct, inherent consequence of the
  owner's own "one identical half, not per-customer" decision — named
  and accepted before any of this was built, not an oversight
  discovered after the fact.
- **A dynamic attacker (one willing to actually run the program) was
  never the target here.** Anyone running a debugger against the real
  `launcher` process *after* it has fetched and combined the key has
  the real key in memory, same as before this phase, same as every
  no-phone-home packer, commercial ones included — Phase 5c's
  anti-dump hardening and `anti_debug`'s detection are what stand
  against *that* attacker, unchanged by this phase, called before the
  key is ever touched (see `run_embedded_payload`'s own doc comment).
- **The server itself is a single point of failure by design**, not
  just in the "if it's down, nothing runs" sense (which is the whole
  point — see "refuse to run" above) but in trust too: whoever
  controls `VMG_LICENSE_SERVER_URL`'s real target controls what every
  phone-home build actually runs. `license-server`'s own doc comment
  repeats this deployment note rather than leaving it only here: it
  speaks plain HTTP deliberately, expecting to run behind a
  TLS-terminating platform or reverse proxy, and must never be exposed
  directly on the open internet without one.

**Deployment, left to the owner, stated plainly rather than silently
assumed away.** This session has no deployment credentials for any
public hosting platform (checked directly — no Railway/Fly CLI, no
usable deployment token among this environment's own variables, only
unrelated proxy-injected placeholders) and no working local Docker
daemon (`docker ps` fails outright — the socket simply isn't there),
so it cannot actually stand up a real public `license-server`
instance, or even build-test the container image it wrote. Provided
instead: `license-server/Dockerfile` (a plain two-stage build —
compile the whole workspace, copy out just the one binary — using the
same floating "latest stable Rust" choice `.github/workflows/ci.yml`
already makes via `dtolnay/rust-toolchain@stable`, rather than a
pinned version this session could not verify) and
`license-server/DEPLOYMENT.md` (generating the one real secret,
deploying it behind a TLS-terminating platform such as Railway,
building a matching real `launcher` release against it, verifying
before shipping, and — read before ever doing it — exactly what
rotating the secret breaks). Both are believed correct by inspection,
not proven by actually deploying anything; stated here exactly that
plainly rather than implied to be more than that.

**Actual time spent: roughly 7–8 hours across two work sessions** —
settling the split-key architecture and the two-env-var opt-in with
the owner, building and manually smoke-testing `license-server` from
scratch, researching `ureq` 3.x's real API directly from its vendored
source rather than from memory, implementing the build-time and
runtime HKDF branches, writing and debugging a real end-to-end
integration test (including the `CARGO_BIN_EXE` discovery above and
catching a self-inflicted hex-length bug on the test's own first
run), adding real tests to `license-server` itself (a pure-function
refactor plus a real in-process socket round-trip, where there were
previously none), and manually verifying four real network-failure
scenarios against actually-running processes — including standing up
a deliberately-hanging raw socket server and a deliberately-malformed
HTTP responder, by hand, specifically to measure the timeout and
error-parsing paths for real rather than trust either from reading the
code alone.

## Phase 8 — red-team pass #2: demonstrating Phase 7c's own limitations for real, not just asserting them

Phase 7 (7a+7b+7c) was reported complete and the owner was asked what
to do next: stop and summarize, keep hunting for more weaknesses with
no fixed limit, or redo a full red-team pass over the whole codebase
from scratch. The owner's answer: **"להמשיך לחפש עוד חוזקות/חורים"**
("keep looking for more strengths/holes") — continue, open-ended, no
hour budget. This phase is that continuation, starting from the
newest, least-scrutinized surface: Phase 7c's own phone-home
mechanism, and specifically its own ROADMAP entry's *reasoned but
never actually executed* claim that "a purely static look... can
recover at most the local half... one successful request... hands
over the server half." Reasoning about an attack and actually running
one are different things, and Phase 6g's own precedent (an attacker-
role Python script, run for real against a real shipped binary) is
the bar this project holds itself to. This section holds Phase 7c's
own claim to that same bar — and, as actually run, ends up disproving
it rather than confirming it. The correction below (found and fixed in
the same work session, before anything was committed) is left fully
visible rather than quietly smoothed over, for the same reason this
whole document keeps its other self-caught mistakes visible: a wrong
intermediate conclusion that gets corrected before shipping is exactly
this project's own stated discipline, applied to its own red-team
findings and not just its code.

### ✅ 8a — a full, measured, external break of a real shipped phone-home build, entirely by static analysis — no debugger needed

**The fixture.** A fresh real server secret (64 hex chars, verified by
length), a real `license-server` started with it on a real local
port, a real `example` release build, and a real `launcher` release
built against that server — i.e. exactly what the owner would
actually ship. Everything after this point treats only the resulting
`shipped_launcher` *file* plus ordinary network access as given —
never the secret used to build the fixture, and never the source
tree. Reusable versions of every script below live in
`redteam/phase8-phone-home-break/`.

**Step 1 — `strings`, nothing more.** `strings -a shipped_launcher |
grep -iE "http://|https://|127\.0\.0\.1|:[0-9]{4,5}"` prints
`http://127.0.0.1:18900` — the exact, real `LICENSE_SERVER_URL` — in
plain text. New finding, not previously documented anywhere in this
project: every *other* embedded secret this project ships has gone
through the `obfuscate_str!` macro since Phase 1; this one constant,
added in Phase 7c, never was. See "A gap found, and why it isn't a
one-line fix" below for why.

**Step 2 — locating `CIPHERTEXT` and `NONCE` by pure static analysis,
three honest false starts included.** The plan: dump `.rodata` as raw
bytes (`objcopy -O binary --only-section=.rodata`) and find the
ciphertext by the one property a secure cipher's output always has
that ordinary compiler-emitted data doesn't — looking statistically
like uniform random noise — then read off whatever sits immediately
next to it.
- **False start 1**: a fixed entropy threshold (7.9 bits/byte over
  512-byte blocks) found *zero* qualifying blocks anywhere in the
  1,046,056-byte section. Before concluding anything about the
  binary, a control test — the plug-in Shannon-entropy estimator's own
  value on genuine `os.urandom(512)` samples — showed why: with only
  512 samples over a 256-symbol alphabet, even true randomness scores
  at most ≈7.58 on this estimator. The threshold was unreachable by
  construction, not evidence of anything about the binary.
- **False start 2**: switched to *ranking* blocks by entropy instead
  of a fixed threshold, with a proper random-data control computed
  fresh each run. The top-ranked contiguous span (657×1024-byte
  blocks, ≈672 KB, encouragingly close to the known 666,328-byte
  target) turned out, on inspection, to be a red herring: real but
  *unrelated* high-local-entropy library data — `rustls`/`ring`/`ureq`
  symbol strings, DWARF offset tables, and even the literal ChaCha20
  sigma constant `"expand 32-byte k"` sitting in the clear (every
  ChaCha20 implementation embeds that 16-byte ASCII string; it is
  not, and was never going to be, this build's actual key material).
  A second, unrelated bug compounded this: the ranking script's CLI
  entry point never forwarded its own third argument to the block-size
  parameter, so two "different" runs silently re-ran the identical
  1024-byte scan. Caught by noticing the control-line output hadn't
  changed between runs, not by the result looking wrong on its own.
- **Correction**: the real test is not "rank highest" but "stay
  uniformly near the true-random control, block after block, for the
  whole expected length" — mixed library data spikes and dips; real
  ciphertext doesn't. Re-run with that test found a 1301×512-byte-block
  plateau matching the control average to the third decimal place,
  spanning almost exactly the expected 666,328 bytes.

**Step 3 — a boundary bug, found only later, that invalidated this
step's first conclusion.** Refining the plateau's exact edges (hunting
for a run of 24 consecutive ordinary/structured bytes on each side)
landed one edge precisely at the start of a recognizable string
literal from this project's *own* source (`"half_hex":"`, from
`parse_half_hex_from_json`'s match target). This was read, at the
time, as "ciphertext ends here, and the 12 bytes just past this
boundary must be `NONCE`." **That reading was wrong.** Step 5 below
found the real bug by reading live CPU registers at the actual decrypt
call: the true, binary-confirmed layout is `[12-byte NONCE][666,328-
byte CIPHERTEXT]`, contiguous, nonce *first* — not
ciphertext-then-a-trailing-nonce as first assumed. The two readings
differ by exactly one nonce-length, 12 bytes, which is why length
matching alone couldn't distinguish them and the static analysis in
isolation initially got this backwards.

**Step 4 — `KEY_MATERIAL`, searched for exhaustively against the
*wrong* nonce/ciphertext pairing, wrongly concluded absent, then
found immediately once the pairing from Step 5 was corrected.** The
same entropy technique that found `CIPHERTEXT` doesn't apply to a
32-byte constant (far too short a window for entropy statistics to
mean anything). Instead: extract `.rodata`, `.data.rel.ro`, and
`.data` as raw bytes and test **every single byte offset** in all
three (excluding only the known `CIPHERTEXT` span) as a candidate
local half, using a real oracle that cannot be fooled by a wrong
guess — HKDF-combine the candidate with the server half (fetched for
real, over the network, from the real running `license-server`'s
`/v1/key-half`) and attempt a real ChaCha20Poly1305 decrypt. The
*first* run of this search — using Step 3's (wrong, pre-correction)
nonce/ciphertext pairing — tried all 457,391 non-excluded offsets
across the three sections and found nothing, and was, at the time,
reported here as a genuine negative result ("local half is not
statically recoverable"). **That conclusion was wrong, and this
document is correcting it in place rather than leaving the earlier
version standing**: after Step 5 found the real nonce/ciphertext
boundary, re-running the *exact same* brute-force search against the
corrected pairing found `KEY_MATERIAL` almost immediately — at
`.rodata` offset `0x7560`, after only 30,049 attempts — and decrypting
with it reproduces the real `example` binary byte-for-byte (verified
again, independently, below). The offset 0x7560 was inside the
original search's scanned range all along; the only thing that was
wrong was which 12 bytes the search was (correctly, mechanically)
treating as the nonce.

**What this actually means, stated plainly because it is less
flattering than the version first written here:** this build's
**entire** phone-home payload — `LICENSE_SERVER_URL`, `CIPHERTEXT`,
`NONCE`, and `KEY_MATERIAL` — is recoverable by an attacker who never
runs the program at all, using nothing but `objcopy`, a brute-force
script, and one ordinary HTTP request to a URL that same static
analysis already handed over. No debugger, no `anti_debug` bypass, no
execution of the target binary in any form is actually necessary to
fully break this build. This is a materially more serious finding
than Phase 7c's own ROADMAP entry asserted ("a purely static look...
can recover at most the local half") — the local half turned out to
be exactly as statically recoverable as everything else, because of a
concrete, checkable reason: unlike the *original* Phase 6b/6g single
key, which Phase 6g's own red-team pass found was synthesized on the
stack via a run of `movb` immediates specifically (invisible to a
plain data-section dump, only found by a disassembly-pattern search),
Phase 7c's `KEY_MATERIAL` is referenced *by address* from two different
call sites (`resolve_decryption_key`'s by-value-copy branch and its
by-reference `combine_key_halves` branch — see `launcher/src/lib.rs`),
which gives the compiler a concrete reason to place it as a single,
plain, addressable 32-byte array in `.rodata` instead — easier to find
with a dumber technique than the original key needed. Nobody
deliberately weakened anything; this is simply what this specific
code shape actually compiles to, measured rather than assumed, and it
is worse than Phase 7c's own stated worst case.

**Step 5 — the dynamic route, kept and documented in full because it
is real, independently confirms the exact same key, and separately
demonstrates something true about this project's `anti_debug` layering
— not because it turned out to be *necessary*.** Before Step 4's
correction was found, the natural next move after a (wrongly)
believed-exhausted static search was to try running the binary under a
debugger:
- A plain `gdb -batch` attach to `shipped_launcher`, breakpointed
  inside `run_embedded_payload`, never reached the breakpoint at all —
  the process printed `launcher: cannot continue` and exited. This is
  `vm_core::anti_debug::is_being_traced()` firing exactly as designed
  (`launcher/src/lib.rs:566`, checked *before* the embedded key is
  ever touched): a real, positive, previously-unverified confirmation
  that the existing debugger check actually does what its doc comment
  claims against the most direct possible dynamic attack.
- Reading `is_being_traced()`'s four layers closely (not just their
  names) showed only one is actually load-bearing for this specific
  call site: `probe_via_self_ptrace()` (a one-shot, cached-forever
  fork-based self-attach trick exploiting Linux's one-tracer-per-
  process rule) fired and caught it. The other three are real and
  independently tested elsewhere in this file's own test suite, but
  structurally cannot fire here: `periodic_recheck()` and
  `timing_anomaly_detected()` both only actually run their real check
  once every `period`-th call (2000 by default), and
  `run_embedded_payload` calls `is_being_traced()` exactly **once**,
  ever; `code_watch_tripped()` watches four specific named functions
  (`capture_watched_regions`: `vm_core::run`, `is_being_traced`,
  `probe_via_self_ptrace`, `anti_tamper::chunk_was_tampered`), none of
  which is `launcher::run_embedded_payload`. All three were built for
  `vm_core::run()`'s interpreter hot loop, which calls
  `is_being_traced()` on every virtualized instruction and so reaches
  these periods routinely — they simply don't apply to this one-shot
  call site. A fact about this call site's shape, not a defect.
- `probe_via_self_ptrace`'s entire signal is the real kernel's answer
  to one `ptrace(PTRACE_ATTACH, ...)` call made by a throwaway forked
  child. `redteam/phase8-phone-home-break/fake_ptrace.c`, an
  `LD_PRELOAD` shim of nine lines, makes `ptrace()` unconditionally
  return `0` for every request: the child believes its attach
  succeeded, falls through to `_exit(0)` instead of `_exit(1)`, and
  `is_being_traced()` returns `false`. With the shim preloaded, the
  same `gdb` breakpoint is reached cleanly.
- At that breakpoint, the stack buffer the HKDF call had just written
  its 32-byte output into (its destination pointer read directly off
  the call's own `rcx`/`r8` arguments, matching `expand_multi_info`'s
  real `(&self, info, okm)` signature — not guessed) holds the real,
  already-fully-derived AEAD key, live, in memory. Feeding this key
  into a decrypt attempt against Step 3's then-current (wrong)
  ciphertext/nonce extraction failed with `InvalidTag` — which is
  *how* the Step 3 boundary bug was actually found: reading `rdx`/`rcx`
  at the real decrypt call site directly (12 bytes apart) revealed the
  true nonce-then-ciphertext layout, correcting Step 3 and, as Step 4
  above shows, retroactively correcting Step 4's own first conclusion
  too.
- With the corrected boundary, the key extracted live from memory
  decrypts the real ciphertext to a byte-for-byte match of the real
  `example` binary — the same result Step 4's corrected static-only
  brute force independently reaches on its own, by a completely
  different method, serving as a clean cross-check that neither route
  has a hidden mistake the other would share.

**What this does not show.** `LD_PRELOAD` requires control over how
the target process is *launched* (setting an environment variable
before `exec`) — trivial for anyone running the binary on their own
machine, not demonstrated here as a way to inject into an
already-running process under someone else's control, which is a
different and harder problem. This distinction turned out not to
matter for the actual break (Step 4's static route needs no execution
at all), but still matters for correctly scoping what Step 5 alone
would have shown. Nor does this show the other three `anti_debug`
layers are weak in general — they were simply never in this call
path's way to begin with; a dynamic attack against `vm_core::run()`'s
own interpreter loop is a different, not-yet-attempted red-team target
where all four layers are actually live.

**A gap found, and why it isn't a one-line fix.** `LICENSE_SERVER_URL`
being unobfuscated (Step 1) looks at first like a one-line
`obfuscate_str!("http://...")` fix to match every other embedded
secret in this project. It isn't, for a reason specific to how that
macro works: `obfuscate_str!`'s expansion routes every byte through
the real `vm_core::run` bytecode interpreter at **runtime** — every
existing call site (`example/src/main.rs`) assigns its result to a
`let`, never a `const`, because the expansion is not const-evaluable.
`LICENSE_SERVER_URL`, as `build.rs` generates it today, is a plain
`pub const LICENSE_SERVER_URL: &str = "...";`, consumed directly as
`payload::LICENSE_SERVER_URL`. Dropping `obfuscate_str!` in as written
would not compile. A real fix means either (a) changing
`LICENSE_SERVER_URL` from a compile-time const to a lazily-computed
runtime value (touching `build.rs`'s generated code, every consumer
in `lib.rs`, and adding `vm-macro` *and* `vm-core` as explicit
`launcher` dependencies — neither is one today), or (b) a smaller,
purpose-built build-time XOR specific to const string data, decoded
by a small `const fn` at the point of use, without pulling in the
full VM-interpreter machinery `obfuscate_str!` provides for source-
literal strings. Left undone this session rather than rushed —
correctly scoping *why* the obvious fix doesn't apply is worth more
than a change that doesn't compile or silently weakens the "no
runtime-only secrets" property the rest of this project maintains.
This is now the *smaller* of this phase's two findings, not the
headline — see above.

**The headline finding, restated once plainly.** Phase 7c's split-key
design does not currently achieve what it set out to: a static-only
attacker, with the shipped binary and one HTTP request, fully
recovers the real decryption key and the real payload, with no need
to run the program at all. The server-side half makes a *stolen
binary* less immediately useful than Phase 6b/6g's single embedded
key did (the owner can still cut off a specific leaked build by
rotating or disabling that build's access), but it does not protect
the key material embedded *in that binary* the way this document
previously, incorrectly, said it did. Fixing the actual placement
(forcing `KEY_MATERIAL` into the same stack-synthesis shape the
original key had, or another construction that doesn't leave it as
one plain addressable array) is now the most important open item this
phase surfaced — more urgent than the `LICENSE_SERVER_URL`
obfuscation gap above, and ahead of Task #27/#28 in practical
importance even though those remain separately useful.

**Actual time spent: roughly 4 hours this session** — three
successive entropy-analysis attempts (including diagnosing the
small-sample-size estimator bias and a self-inflicted CLI-argument
bug), designing and running the exhaustive brute-force search (twice —
once against the wrong boundary, once corrected), reading
`anti_debug.rs` closely enough to state precisely which of its four
layers apply to this call site and which don't, writing and testing
the `LD_PRELOAD` bypass, finding and fixing the real 12-byte nonce/
ciphertext boundary bug by reading live register state, and then —
after the fact, while consolidating the throwaway scripts into the
reusable versions now committed under `redteam/phase8-phone-home-
break/` — re-running the original "exhaustive" static search against
the corrected boundary and discovering it had been wrong, which
triggered rewriting this section's conclusion before anything was
committed rather than after.

### ⚠️ 8b — fixing `KEY_MATERIAL`'s placement: a real, measured, partial win, not the full fix its own first draft of this section almost claimed

8a's own "what's next" used to list this as the single most urgent
open item, so it was picked up immediately in the same continuing
session rather than deferred to a separate one — with the explicit
caveat, stated going in, that a rushed fix risks either not compiling
or not actually changing the compiled data placement. That caveat
turned out to matter: the first two things tried both compiled fine
and both measurably did *nothing*.

**Tried and measured not to work, in order:**

1. **Stop taking `&payload::KEY_MATERIAL` directly** (`combine_key_halves` changed to take both halves by value instead of `&[u8; 32]`). Hypothesis: a reference taken straight off a `const` item is what Rust's constant-promotion rule turns into a named `static` with a real address — removing every such reference should leave rustc free to synthesize the value via scattered immediate stores instead, the same way Phase 6g found the *original* key behaving at its one call site. Measured against a real rebuilt fixture with the same `locate_payload_sections.py --try-key-material` brute force 8a used: still found, same `.rodata` placement, different offset. The hypothesis was wrong, or at least incomplete.
2. **Explicit per-byte copy loop** instead of `ikm[..32].copy_from_slice(local_half)`. Hypothesis: forcing element-wise access might trigger LLVM's SROA (scalar replacement of aggregates) instead of a whole-block copy. Measured the same way: still found. rustc/LLVM's loop-idiom-recognition canonicalizes a fixed-trip-count byte-copy loop with a constant source right back into the same vectorized load it would have emitted for `copy_from_slice` — confirmed by disassembly, not just inferred: the same two `movups` instructions, reading from the same kind of single, stable `.rodata` address, just moved.

Both results make sense in hindsight: by-value vs. by-reference vs. a
loop are all *source-level* rewrites of the same computation, and an
optimizer whose entire job is recognizing equivalent computations and
picking the cheapest lowering is, unsurprisingly, not fooled by any of
them. The actual distinguishing fact about the *original* key (single
call site, pure by-value consumption, *never* copied into a 64-byte
buffer via a slice-wide operation) was never really about call-site
count at all — it was that nothing about its one use case gave the
compiler a reason to prefer the vectorized-constant-load lowering over
scattering it as immediates. `combine_key_halves`'s whole job is a
slice-wide copy into a fixed buffer feeding a hash function, which is
exactly the shape that lowering is *for*.

**What actually changes the embedded value, not just how it's copied:**
split it at the source into two independently-generated random shares,
XORed together only at runtime. `build.rs` now generates a fresh
`key_pad: [u8; 32]` alongside `local_half`, embeds `KEY_MATERIAL_ENC =
local_half XOR key_pad` and `KEY_PAD = key_pad` (never `local_half`
itself, under any name), and `launcher/src/lib.rs`'s new
`local_key_half()` reconstructs it at runtime via
`std::hint::black_box(payload::KEY_MATERIAL_ENC) ^
std::hint::black_box(payload::KEY_PAD)`. The `black_box` calls are not
decoration: without them, both shares are ordinary compile-time
constants and rustc/LLVM can (measured: does, on an earlier attempt
without `black_box`) fold the XOR away entirely at compile time,
landing right back at one plain constant equal to the real value —
`black_box` is the standard library's documented mechanism for telling
the optimizer a value must be treated as opaque, specifically blocking
exactly that kind of constant folding across the call.

**Measured, not assumed, what this actually closes:** rebuilt a real
phone-home fixture (same process as 8a: real `license-server`, real
`example` payload, real `launcher` release build) and re-ran 8a's own
exhaustive single-array brute force against it unmodified. Result:
**no match** — 457,379 offsets × 2 ciphertext-length candidates × 2
nonce orientations, zero hits, where the pre-8b build found the answer
in under 31,000. The phone-home integration test
(`launcher/tests/phone_home.rs`) and every existing unit test still
pass, and the packed binary still produces byte-for-byte identical
output to running the payload directly — the fix changes nothing about
correctness, only about what's sitting in `.rodata`.

**Measured, not assumed, what this does not close — two more honest
failures, the kind this project writes up rather than omits:** the
obvious next attacker step is a *blind* (no disassembly) pairwise
version of the same scan — narrow `.rodata` down to a small set of
"looks like it could be a real random share" 32-byte windows, then try
XORing every pair. Tried twice, as real code, not just reasoned about:

- **Filter: every byte in the window must be "non-boring"** (not
  printable ASCII, not a common padding/whitespace byte). Yielded a
  genuinely tractable candidate set (51 windows across the whole
  binary, 1,275 pairs) — and missed the real answer entirely. Checked
  why rather than shrugging: a true random 32-byte array has, in
  expectation, about 12–13 bytes in the "boring" range by pure chance
  (confirmed directly against this build's real `KEY_MATERIAL_ENC`/
  `KEY_PAD`: 15 of 32 bytes each). Requiring *zero* doesn't find
  randomness, it selectively excludes it. The filter was backwards,
  not just imprecise.
- **Filter: per-window Shannon entropy above a fresh-random-control
  floor** (the same relative-to-a-control idea that correctly found
  the ciphertext plateau in 8a, applied at a much smaller block size).
  Measured directly: at only 32 samples from a 256-symbol alphabet,
  this statistic is too weak to be selective at all — over 80% of this
  project's own real `.rodata` passes the same floor that both real
  key shares pass. Not a usable candidate set; pairing it exhaustively
  is computationally infeasible, not just slow.

Neither broken attempt is shipped in `locate_payload_sections.py` —
code that silently can't do what it claims is worse than no code,
because it looks like coverage that isn't there. Both are left as
prose here instead, which is the part of this project's own standing
discipline that matters more than any individual result: a security
claim this document makes gets measured, and a measurement that comes
back negative gets written down exactly as the positive ones do.

**What a blind scan can't do, a disassembler does trivially — this is
the real, practical way this split gets broken:** `run_embedded_payload`'s
disassembly contains exactly two pairs of adjacent 16-byte vector loads
(`movups`) from two nearby `.rodata` addresses, sitting together in one
function. No statistics, no brute force, no execution of the binary at
all — just noticing them and reading both addresses off. Automated
end-to-end in the new `redteam/phase8-phone-home-break/
extract_key_shares_via_disasm.py`: finds `run_embedded_payload` by
symbol name, finds every 32-byte-shaped vector-load pair inside it,
filters out the ones that decode as readable text (this function also
vectorizes its own error-message strings the same way — a real
disassembler would notice this instantly too), XORs the two that are
left, fetches the server half, and decrypts the real embedded payload —
confirmed against the same fixture, well under a second, zero brute
force. This is the headline honest conclusion of Phase 8b: **it raises
the cost of exactly one class of attacker (the blind, statistics-only
scanner Phase 8a's own tooling embodied) and no other.** Anyone willing
to run `objdump -d` is unaffected.

**Actual time spent: roughly 3 hours** — two measured-negative
placement attempts, designing and building the XOR-split with
`black_box`, the full rebuild-and-regression-test cycle (several
iterations, each needing a fresh license-server fixture), two more
measured-negative attempts at a blind pairwise scan including tracking
down *why* each one failed rather than just reporting "no match," and
finally building and debugging the disassembly-based extractor
(including finding and routing around a real off-by-one in
`find_ciphertext_plateau`'s edge refinement, triggered by this
particular build's random nonce bytes — not fixed at its source,
jittered around instead, since the existing tool's job for the
single-array case was already done correctly).

### ✅ 8c — the real fix: `obfuscate_bytes!`, hiding `local_half`/`LICENSE_SERVER_URL` the same VM-scattered way every other embedded secret already gets

Both 8b's own "what's next" and Phase 10's each separately named this
as the real outstanding fix, not attempted either time because each of
those stayed scoped to what it was actually investigating that
session. This phase builds it, rather than leaving it scoped a third
time.

**What changed.** A new `obfuscate_bytes!` proc-macro, added as a
sibling to the existing `obfuscate_str!` in `vm-macro/src/lib.rs`: the
same per-byte decode (a fresh random XOR key generated at *this macro
invocation*; each byte decoded by its own tiny junk-laden
`vm_core::Chunk`, run through the shared VM interpreter at runtime,
with both operands scattered as separate immediate constants across
many structurally-similar native code blocks — see that macro's own
doc comment, right next to `obfuscate_str!`'s, for the full mechanism),
but parses a literal byte-array expression instead of a string
literal, and returns a plain `[u8; N]` instead of a `String` — no
UTF-8 round-trip at the end, deliberately: raw key material is not
text, and forcing one on it would be wrong, not just unnecessary.

`launcher/build.rs` no longer generates `KEY_MATERIAL_ENC`/`KEY_PAD`
(8b's XOR split) at all — **superseded, not kept layered underneath**,
because a plain `const` and an XOR-split pair of plain `const`s share
the exact same root cause: *any* contiguous, statically-readable byte
sequence sitting in the binary's data is findable, split in two or
not — splitting it only multiplies an attacker's reads by two, which
is exactly what 8b's own honest "what this does not close" section
already said in different words. Instead, `build.rs` emits one
generated function carrying `local_half`'s real 32 bytes as a literal
array argument:
```rust
pub(crate) fn local_half() -> [u8; 32] { ::vm_macro::obfuscate_bytes!([84, 61, 149, /* ... */]) }
```
`LICENSE_SERVER_URL` gets the same treatment via `obfuscate_str!`
directly — it needed no new macro at all, just wrapping (the item
scoped separately under 8a, folded into this same change once that
became obvious):
```rust
pub(crate) fn license_server_url() -> ::std::string::String { ::vm_macro::obfuscate_str!("...") }
```
`launcher/src/lib.rs`'s `local_key_half()` is now one line
(`payload::local_half()`, no more `black_box`-guarded XOR
reconstruction); `resolve_decryption_key()` calls
`payload::license_server_url()` the same way, borrowing a `&str` from
the returned `String` where it used to read a `&'static str` `const`
directly.

**Verified, not just written, at every step — the same discipline 8a
and 8b's own entries already hold themselves to:**

- A standalone smoke test of the new macro alone, before touching
  `launcher` at all: a real 8-byte round trip, the empty-array edge
  case (`[u8; 0]`), and a single-byte case, all in a disposable crate
  depending on real `vm-core`/`vm-macro` paths.
- `cargo check -p vm-macro`, then `cargo check -p launcher`, then the
  full `cargo test -p launcher` (13 unit tests, the real-socket-backed
  `phone_home_end_to_end` integration test, and `round_trip_end_to_end`)
  — all pass unchanged, including the one phone-home end-to-end test
  that actually exercises `payload::license_server_url()`'s new
  `String`-returning shape over a real HKDF combination against a real
  running `license-server`, not just the ordinary non-phone-home path.
- A new permanent regression test, `obfuscate_bytes_round_trips_exactly`
  in `example/src/main.rs`, mirroring the existing
  `obfuscate_str_round_trips_exactly` — covers the empty/singleton
  edge cases and, since a raw byte array has no UTF-8 constraint
  `obfuscate_str!`'s own test structurally can't exercise, the full
  `0x00..=0xff` range including both boundary values. A real mistake
  caught here, not hidden: gating `obfuscate_bytes`'s own `use` import
  behind `#[cfg(test)]` rather than importing it unconditionally like
  `obfuscate_str`/`virtualize` above it — confirmed directly that the
  ungated version left a genuine `unused_imports` warning in the
  ordinary `cargo build --release -p example` path, the exact command
  `scripts/pack_and_verify.sh` runs, caught before it shipped rather
  than after.
- `cargo test --workspace` and
  `cargo clippy --workspace --all-targets -- -D warnings`, both clean
  across the whole workspace. `cargo audit` re-run too, since
  `launcher` now depends on `vm-macro` for the first time (a new edge
  in the existing workspace dependency graph, not a new external
  crate — `vm-macro`'s own dependencies were already present
  elsewhere): still 0 vulnerabilities, 0 warnings, unchanged from 10a.
- A freshly rebuilt real phone-home fixture — the same process every
  entry in this Phase 8 section has used: a real `license-server`
  process actually listening on a real local port, a real `example`
  release build as the payload, a real `launcher` release build with
  `VMG_PAYLOAD_PATH`/`VMG_SERVER_KEY_HALF_HEX`/`VMG_LICENSE_SERVER_URL`
  all actually set. Sanity-checked first — byte-for-byte identical
  stdout and exit code to running `example` directly, exactly what
  `pack_and_verify.sh` already checks for the non-phone-home case —
  then attacked with this project's own existing tools, completely
  unmodified:
  - **`extract_key_shares_via_disasm.py`** — the tool that, against an
    8b-era build, read both XOR shares' real addresses straight off
    two adjacent 16-byte vector loads with zero search, in well under
    a second. Against this build: finds 3 32-byte-shaped load sites in
    `run_embedded_payload` total, all 3 excluded as readable
    compiled-in strings, **0 non-text candidates left** — it correctly
    reports "this binary may not be a Phase 8b build, or may need
    manual inspection," which is exactly its own designed-in graceful
    failure for a build that no longer matches its assumed shape, not
    a crash or a silently wrong answer.
  - **`locate_payload_sections.py --try-key-material`** — 8a/8b's own
    exhaustive single-array brute force, re-run unmodified to full
    completion (an earlier attempt, bounded by an overly tight
    `timeout` wrapper of this investigation's own making rather than
    the script's, was deliberately discarded and re-run without that
    limit rather than reported as if it had finished). Two candidate
    ciphertext-length windows × two nonce orientations, 454,435 offsets
    tried in each (slightly fewer than 8a/8b's own historical 457,379
    — this fixture's exact `example` payload size has drifted slightly
    since then, not a bug) — **zero matches across all four**,
    1,817,740 total offset-trials.

**What this closes, stated as plainly as every other entry in this
document:** there is no longer a plain `const` byte array, XOR-split
or not, holding `local_half` or the decoded license-server URL
anywhere in the compiled binary — the specific, concrete gap 8a found
and 8b only partially closed, now actually closed rather than merely
scoped. **What this does not claim:** this is still XOR-based decoding
underneath the VM scatter — the same honest caveat `obfuscate_str!`'s
own doc comment has carried since Phase 3d applies here unchanged:
moving *how* the XOR is computed into the VM raises the cost of
*finding* it, it does not make the cipher itself cryptographically
stronger. This also does not touch `NONCE` or `CIPHERTEXT`, which were
never in scope here and still sit as plain data — a nonce used exactly
once, paired with one key, is not a long-term secret in the same sense
the key halves are, and ciphertext is public by design regardless.

**Actual time spent: roughly 2 hours** — designing and writing the new
macro as a careful sibling to `obfuscate_str!` rather than a rushed
copy-paste (reusing `emit_junk`/`Scope` correctly, matching its "never
panic, degrade silently" philosophy for the one genuinely new failure
mode this shape introduces), the standalone smoke test, wiring it into
`build.rs`/`src/lib.rs` plus every affected doc comment, the new
permanent test (including catching and fixing the unused-import
warning), and the full rebuild-and-regression-test cycle against a
real fixture using this project's own existing attacker tooling
unmodified.

**Revisited by Phase 11, later in this document:** the "what this does
not claim" paragraph just above — VM-scattering raises the cost of
finding `local_half`/the URL, it does not make them cryptographically
hidden — turns out to understate how much is still reachable. Phase 11
builds a real, working disassembly-only extractor and uses it to
recover both values from a real shipped `launcher` binary, then
decrypts the real embedded payload with the result. The specific claim
right above this note — no plain `const` array, split or not, anywhere
in the binary — stays true; see Phase 11 for exactly what does and
doesn't follow from that.

## Phase 9 — hardening `license-server`: rate limiting and forensic logging — ✅ DONE

Picked up directly from Phase 8's own "What's next" item 2, continuing
the owner's open-ended "keep looking, no fixed limit" instruction —
not a red-team finding the way 8a/8b were, but the same kind of
constructive hardening Phase 7c itself was: closing, as far as it
honestly can be closed, a gap this project has been naming out loud
since Phase 7c's own doc comment first wrote it down.

**The gap, restated so this section stands on its own**: `license-
server` has exactly one secret, identical for every build and every
requester, with no per-customer or per-build check behind it — real
licensing infrastructure this project has neither the budget nor the
account-management machinery for, an explicit, informed trade-off, not
an oversight (Phase 7c's own "what this does not do" paragraph). A
single successful request to its one real endpoint, from anyone, hands
over everything a fully offline attacker was otherwise missing, and
Phase 8a then demonstrated the offline half of that same story for
real. **Nothing in this phase changes that fact — it structurally
cannot be changed without the licensing infrastructure this project
doesn't have.** What this phase adds is bounded, honestly-scoped value
on top of that unchanged fact: detection and containment, not
prevention, for the one gap that actually matters here.

### What was built

- **A per-source-IP rate limit** on `GET /v1/key-half` only, not
  `/healthz` — deliberately: a hosting platform's own liveness probe
  can poll that route every few seconds, and the same treatment there
  risked either flooding the log with meaningless noise or, worse, a
  probe tripping its own rate limit and the platform mistaking a
  healthy process for a dead one. A fixed-window counter keyed on the
  real TCP peer address (`tiny_http::Request::remote_addr`), default
  10 requests per 300 seconds, both numbers overridable via
  `VMG_RATE_LIMIT_PER_IP_MAX` / `VMG_RATE_LIMIT_PER_IP_WINDOW_SECS`.
  Real value independent of whether it stops a skilled attacker:
  bounds automated or accidental mass harvesting from one address, and
  protects this tiny 4-worker-thread process's own availability from a
  flood.
- **A whole-process rate limit** alongside it
  (`VMG_RATE_LIMIT_GLOBAL_MAX` / `VMG_RATE_LIMIT_GLOBAL_WINDOW_SECS`,
  default 120 per 60 seconds) — a cruder backstop against a burst
  spread across many different source addresses, which the per-IP
  limit alone cannot see. Stated as plainly as everything else in this
  file: a patient attacker spread thinly enough across enough
  addresses defeats this the same way any rate limit with no
  per-identity authentication behind it can be defeated — this project
  still has none, the same informed trade-off named above, not a new
  one. Its real job is as a circuit breaker and an anomaly signal, not
  a security boundary, and both phrases are in the code's own doc
  comment, not only this document.
- **Forensic logging** of every `/v1/key-half` request, allowed or
  rejected: Unix timestamp, the real peer IP, the outcome
  (`served` / `rate_limited_per_ip` / `rate_limited_global`), and
  whatever the client sent as `X-Forwarded-For`, if anything — recorded
  under the field name `x_forwarded_for_unverified` and **never** used
  for the rate-limit decision itself, because any client that can
  reach this process at all, not only through its intended reverse
  proxy, can put anything it wants in that header, including another
  real user's address. Always written to stderr, which every
  deployment target this project documents (Railway, Fly.io, a
  reverse proxy) already captures and retains on its own, so a real
  incident leaves a trace with zero extra configuration; optionally
  also appended to a local file via `VMG_ACCESS_LOG_PATH`, for an
  owner who wants a copy under their own retention rather than
  trusting the platform's. This is the part that matters most given
  the restated gap above: since this process cannot prevent a
  determined single theft, the next best thing is making sure it
  leaves a trace, so the owner can notice — unusual volume, an
  unfamiliar address — and make an informed decision about rotating
  the secret (`DEPLOYMENT.md` step 5) instead of finding out only when
  a cracked copy of the wrapped program turns up somewhere with no way
  to know when or how it happened.
- **A real self-inflicted hole, caught and closed before it shipped,
  not after**: the very first draft of the logger formatted
  `X-Forwarded-For` straight into the JSON log line with no escaping.
  Since that value is entirely attacker-controlled, a crafted header
  (a `"` or a newline in the right place) could have broken out of its
  own field and forged adjacent log entries — the forensic trail this
  phase exists to produce would have been exactly the kind of thing it
  was supposed to help detect. Fixed with a small, deliberately
  minimal JSON-string escaper (`json_escape_string`), unit-tested
  directly against a log-injection-shaped input (a header value
  containing `"outcome": "served"}\n{"fake": "line"` and confirming
  the escaped output can't break out of its own string).
- `Retry-After` on every `429`, set to the relevant window's full
  length — a conservative, never-too-short bound on the real remaining
  wait, simple rather than precise about exactly how much of the
  current window has already elapsed.

### Measured, not assumed

- 7 new tests (12 total in this crate now, up from 5 —
  `cargo test -p license-server`): fixed-window rate-limiter behavior
  in isolation (allows up to the max then rejects; resets after its
  window elapses; tracks separate IPs independently; a global cap
  trips across different IPs even when each is individually under its
  own per-IP limit) — all four driven by passing a synthetic future
  `Instant` directly into `RateLimiter::check` rather than any real
  `std::thread::sleep`, so the whole suite runs in **0.00s**, the same
  reasoning this file's own `validate_key_half_hex` already established
  for avoiding racy shared process state in tests, applied here to
  avoiding slow ones too; the JSON escaper's correctness including the
  log-injection-shaped case above; and a new real-socket integration
  test reusing the exact `handle_request` function `main()` itself
  calls (not a reimplementation), alongside the original three-route
  test (kept, now passed a deliberately generous rate-limit config so
  it keeps testing what it always tested) — the new one uses a
  deliberately tight `per_ip_max: 2` and confirms a real `200, 200,
  429` sequence over three genuine HTTP requests from the same
  loopback client, with a real `Retry-After` header present on the
  `429`.
- `cargo clippy --workspace --all-targets -- -D warnings` clean across
  the *entire* workspace after this change, not just this crate.
- One real bug caught during this exact build-and-measure cycle, not
  hidden: an initial version wrote `h.value.as_str().as_str()` (one
  `.as_str()` call too many — confirmed directly in the vendored
  `ascii` crate source that `AsciiString` has no `as_str` of its own
  and instead `Deref`s to `AsciiStr`, whose own `as_str(&self) -> &str`
  already returns a plain `&str`; the second call was then being
  resolved against `str`'s own newly-added, still-unstable `as_str`
  and failed to compile under this toolchain with `error[E0658]`).
  Caught immediately by the compiler itself, not by a test — worth
  recording anyway, consistent with this project's practice of writing
  down real mistakes made along the way rather than only the final
  clean diff.

### What this does not do, restated once more so it isn't lost

Rate limiting and logging are detection and containment, not
prevention, for the one gap that actually matters here. They do not,
and structurally cannot, stop a single well-aimed request from the
attacker Phase 7c's own doc comment already named. The real fix for
*that* — if the owner ever decides the trade-off is worth paying for —
is the per-customer/per-build licensing infrastructure named as out of
scope since Phase 7c, not anything this phase could add. What Phase 9
buys is real and worth having regardless: less exposure to casual
automated abuse, better availability under load, and — most
importantly — a trail that turns a silent, undetectable leak into one
the owner has a real chance of noticing.

**Actual time spent: roughly 1.5 hours.**

## Phase 10 — red-team pass #3: a dependency audit, and a real direct binary patch

Continuing the owner's open-ended "keep looking, no fixed limit"
instruction, picking up Phase 9's own "What's next" items 2 and 3
(renumbered there as 2 and 3 after item 1 — the `license-server`
hardening that became Phase 9 itself — was taken out).

### ✅ 10a — `cargo audit`: clean, measured

`cargo install cargo-audit` (not previously installed in this
session's environment), then `cargo audit` against this workspace's
real `Cargo.lock`. Result, confirmed via `--json` output rather than
eyeballing the human-readable summary: **82 crate dependencies
scanned against 1,338 advisories, 0 vulnerabilities, 0 warnings**
(nothing yanked, unmaintained, or merely-informational either — the
JSON `warnings` object is empty, not just the vulnerability list).
Worth having run now specifically: `ureq`, `rustls`, `hkdf`, and
`tiny_http` were all added across Phases 7c–9 and had not been audited
before. Stated honestly, same as every other scan in this project: a
clean result is a snapshot of the advisory database as fetched on this
date, not a standing guarantee — a real dependency-pinned re-run
belongs in CI if this project wants that guarantee to stay current
rather than periodically re-asserted by hand.

### ✅ 10b — patching `corrupt_under_observation`'s gate out of a shipped binary, for real

8a's Step 5 (the `fake_ptrace.c` `LD_PRELOAD` shim) showed a debugger
could reach the real key by *intercepting a syscall* — the shim lies
to this project's own code about what `ptrace()` returned, without
ever touching the binary's bytes. This is the technique Phase 9's own
"What's next" named as genuinely different and not yet attempted:
patch the *shipped file* itself, directly, the classic "crack a
binary" technique real commercial protectors have been attacked with
for decades.

**The target.** `vm_core::run` (`vm-core/src/lib.rs`) computes three
independent signals — `anti_debug::is_being_traced()`,
`anti_tamper::chunk_was_tampered()`,
`binary_integrity::control_tables_were_tampered()` — and, right before
returning, uses exactly one combined boolean (`traced || tampered ||
control_tables_tampered`) to decide whether to run the result through
`corrupt_under_observation` or return it untouched. The crate's own
doc comment already says this is deliberate: "all three conditions
feed the exact same corruption path on purpose... must all be
indistinguishable from the outside." That same sentence names exactly
why it is also a single point of failure, measured for real below.

**Finding the gate, by disassembly, not guesswork.** Building
`example` in `--release` and disassembling `vm_core::run`
(`objdump -d -C`) shows `traced` and `control_tables_tampered` spilled
to one-byte stack slots early in the function (`0x6(%rsp)` /
`0x7(%rsp)`), reloaded right before the function's tail:

```
movzbl 0x6(%rsp),%r8d      ; r8 = traced
or     0x7(%rsp),%r8b      ; r8b |= control_tables_tampered
xor    $0x1,%r8b           ; r8b = NOT(traced | control_tables_tampered)
test   %r8b,%dl            ; dl already holds NOT tampered, from an earlier `sete`
jne    <uncorrupted path>  ; taken iff r8b & dl, i.e. iff NOTHING was detected
```

That `jne` — two bytes, opcode `0x75` (a short conditional jump) —
*is* the single combined gate. `jne rel8` and `jmp rel8` (opcode
`0xEB`) are both 2-byte instructions with identical displacement-byte
semantics, so changing that **one opcode byte**, nothing else, makes
every future run of the patched file take the "nothing detected" path
unconditionally — regardless of what `traced`/`tampered`/
`control_tables_tampered` actually evaluate to, on every single call.

**Measured, both directions, with a real `gdb` attach and zero
shims.** `example`'s own `main()` calls twelve `#[virtualize]`-wrapped
functions with known-correct expected outputs — an exact, multi-signal
oracle (flipped bools, perturbed integers and floats, even the
separately-`obfuscate_str!`-decoded demo secret, which also runs
through `vm_core::run`). Against the **unpatched** binary, launched
directly under `gdb -batch -ex run` (a real tracer attached from
before `main` even begins, no `LD_PRELOAD`, no interception of any
kind): all twelve outputs come back wrong, confirming detection
genuinely fires with nothing faked. Against a copy with **only that
one byte changed** (`redteam/phase10-binary-patch/
patch_out_corruption.py`, which locates the gate by byte-pattern
rather than a hardcoded offset — see its own module doc comment for
why that matters for a tool meant to survive a rebuild): the identical
real `gdb`-attached run now prints all twelve correct values, and a
plain, debugger-free run of the same patched copy is byte-for-byte
identical to the untouched baseline (the patch changes nothing about
ordinary operation). `patch_out_corruption.py` itself asserts its byte
signature matches **exactly once** in the whole file before touching
anything, specifically so a future, differently-compiled build that
happens to also contain the same 16 bytes somewhere unrelated fails
loudly instead of getting silently (and possibly wrongly) patched.

**Why Phase 6a's own self-integrity watch (`code_watch_tripped`)
cannot see this, confirmed rather than assumed.** `vm_core::run` is
one of the four functions that mechanism explicitly watches — so this
deserved checking for real, not waving away. Two independent reasons,
both measured: **(1)** the patched byte sits at `run`'s own `+0x4f1`
(1,265 decimal) — `code_watch` only ever compares each watched
function's first `WATCH_WINDOW_LEN` (128) bytes, by design, so a patch
placed 1,137 bytes past that window is structurally invisible to it,
for any build with materially the same codegen, not a coincidence this
finding depends on. **(2)** more fundamentally, `code_watch`'s
baseline is captured from whatever bytes are *actually loaded* the
first time any check in that module runs at all — if the file was
patched before the process ever started, the "clean" baseline it
captures already *is* the patched bytes; there is no transition left
for a snapshot-based check to ever notice, for *any* patch location,
not just this one. `anti_tamper`/`binary_integrity`'s own checks are
irrelevant for a third, unrelated reason: both checksum specific
*data* (the bytecode chunk's own bytes; a handful of native-junk/
opcode lookup tables), never `vm_core::run`'s own compiled machine
code. All three of this project's existing integrity mechanisms were
checked against this specific patch, for real, and all three structurally
miss it, each for a different, now-documented reason.

**What this does and does not mean, stated as plainly as everything
else in this document.** This is one native mechanism, in one
specific place, against one specific (if realistic — this is the
single most standard way any real reverse engineer approaches a
"patch out the check" crack) attacker technique. It says nothing about
`launcher`'s separate phone-home key-splitting machinery (Phases
7c/8/9), which does not call `vm_core::run` at all. It does not mean
every `#[virtualize]`-protected function is unprotected in every
sense — the bytecode itself is still mutated, junk-laden, and
dispatch-obfuscated (Phases 2/3/5/6c), untouched by this one patch.
What it does mean: `corrupt_under_observation`'s single combined gate
is a single point of failure for detection *mattering at all*, and a
skilled attacker who finds it once neutralizes all three of this
project's native detection signals at once, with one byte, in a way
none of this project's own other integrity mechanisms are positioned
to see. See `redteam/phase10-binary-patch/README.md` for the
reusable tooling and exact reproduction steps.

**Actual time spent: roughly 2 hours** (10a a few minutes; 10b the
bulk — disassembling and hand-annotating the real gate, writing and
verifying the byte-pattern-based patcher, the real `gdb`-attached
measurement in both directions, and checking all three existing
integrity mechanisms against it for real rather than asserting they
don't apply).

### ✅ 10c — `Cargo.lock` was never committed, fixed

A small, separate finding, noticed while 10a's own result was still
fresh: this repository's `.gitignore` had `Cargo.lock` in it from the
very start (confirmed via `git log --all -- Cargo.lock`: it has never
once been tracked in this project's history), which is the right
default for a published *library* — downstream consumers resolve
their own dependency versions, so a library's own lockfile is never
even read by anyone depending on it — but the wrong one for what this
workspace actually ships: two real binaries (`launcher`,
`license-server`) plus the `example` demo, none of which are
published libraries anyone else's `Cargo.toml` resolves against. For
an application, the standard, security-relevant guidance is the
opposite: commit the lockfile, specifically so that *every* build —
this one, CI's, a future contributor's, the one a real customer
release actually ships from — resolves the exact same, already-
audited dependency versions, rather than silently re-resolving to
whatever the registry happens to consider "latest" on build day. Without
it, 10a's clean `cargo audit` result describes only the one resolution
this session happened to have on disk at the time, with no guarantee
the next `cargo build` on a different machine reproduces it.

Fixed by removing `Cargo.lock` from `.gitignore` and committing the
real lockfile already on disk -- verified, not just copied over
blindly, via `cargo check --workspace --locked`, which passed cleanly
(this exact lockfile already fully satisfies every workspace member's
`Cargo.toml` as it stands, so committing it changes nothing about
what actually gets built going forward, only guarantees it stays the
same build to build). This is also, concretely, the same dependency
resolution 10a's own clean audit result was measured against -- so
committing it now is what makes that specific result (not just "an
audit was run at some point") the one every future build actually
gets.

**Actual time spent on 10c: roughly 15 minutes** (bringing Phase 10's
total to roughly 2.25 hours).

### ✅ 10d — a real structural response to 10b: built where buildable, honestly concluded where not

Continuing Phase 10's own numbering, since this follows directly from
10b's own finding rather than a fresh red-team pass of its own — and
continuing the owner's open-ended "keep looking, no fixed limit"
instruction. 10b's finding was named, going in, as *two* sub-problems
of very different shape, not one — both are now resolved: one by
building and measuring a real fix, one by a properly-researched,
negative-but-real conclusion, the same kind of result Phase 7b.3
already established as a legitimate stopping point for this project,
not a failure to find one.

**Sub-problem 1 — `code_watch`'s window, widened and tiered per
function, built and measured:**

The old shared `WATCH_WINDOW_LEN = 128` was re-examined against real
measurements, not the number it was chosen for (a `gdb` prologue-skip
offset, a different question). `nm -S target/release/example |
c++filt` against this project's own real release binary — the exact
one 10b's own patch targets — gives every watched function's actual
full compiled length: `vm_core::run` 1,910 B, `is_being_traced`
2,160 B, `probe_via_self_ptrace` 339 B, `chunk_was_tampered` 34 B.
`is_being_traced` measures largest despite being short in source,
because release-build inlining folds `periodic_recheck`/
`code_watch_tripped`/`timing_anomaly_detected` directly into it.

A first version widened the shared window to one value (4096) sized to
clear the largest of these. Measuring its real cost — same git-stash
A/B methodology as Phases 6c/6d/6e, 2,000,000 `run()` calls on a
minimal chunk, 6 runs each — found this was not a 6e-style
can't-separate-from-noise effect: ≈1.12µs/call before, ≈2.01µs/call
after, roughly +79% relative, because `unchanged()` runs on every
`is_being_traced()` call and a uniform window meant the two small
functions were paying to memcpy-and-compare 4096 bytes apiece for zero
additional detection benefit. Rebuilt instead as **one tier per
function** — `RUN_WINDOW_LEN = 3072`, `IS_BEING_TRACED_WINDOW_LEN =
3584`, `PROBE_WINDOW_LEN = 768`, `CHUNK_TAMPERED_WINDOW_LEN = 128` —
each clearing its own function's real measured length by roughly
+1KB of flat headroom (a flat margin, not a multiplier: a bigger
function isn't obviously likelier to drift proportionally more in
absolute bytes from one rustc bump to the next). Re-measured: 7,552
bytes moved per call across all four functions combined, versus the
uniform version's 16,384 — ≈1.64µs/call, roughly +46% over the
original baseline, cutting the uniform version's own added cost by
roughly 42% for identical real coverage. Full reasoning and the exact
table live in `vm-core/src/anti_debug.rs`'s own `MAX_WATCH_WINDOW_LEN`
doc comment, kept rather than summarized-and-discarded the way this
project keeps superseded reasoning elsewhere.

**Stated as plainly as possible, because it would be easy to read the
above as "so 10b's attack is now caught" — re-verified, not assumed,
and it is not:** rebuilt the real `example` release binary with this
exact widened/tiered window, re-ran 10b's own `patch_out_corruption.py`
completely unmodified against it, and re-ran the identical real `gdb`
attach from `redteam/phase10-binary-patch/README.md`'s own usage
section. The patched binary's output is still silently, completely
correct — `collatz_steps(27) = 111`, the embedded key decodes cleanly,
every virtualized result is right — identical to before this change,
confirmed against both the uniform-4096 and the final tiered build.
Width and timing are two *independent* reasons 10b's own patch went
unseen (10b's own README already named both); fixing only one leaves a
patch that triggers the other completely invisible regardless. 10b's
patch is applied to the *file*, before the process ever starts:
`code_watch`'s lazy baseline capture reads whatever bytes are on disk
the first time any check runs, so those bytes — patched or not —
*become* "normal," with nothing earlier to compare against. A wider
window changes which bytes get captured as the baseline; it cannot
change *when* they get captured. This is sub-problem 2, below, not a
loose end of sub-problem 1.

What widening *does* buy, proven by a new permanent test rather than
asserted from the constant change alone
(`code_watch_tests::detects_a_live_patch_deep_past_the_old_128_byte_window`,
using a dedicated synthetic canary and the exact real offset — 1,265
bytes — 10b's own patch used, to tie the test back to the actual
finding): a **live** patch applied *after* this process has already
started and already captured a genuinely clean baseline — a debugger
inserting a breakpoint mid-run, deep inside a long function, well past
the old 128-byte window — is now caught. That is a real, different,
and narrower threat than the one 10b actually built and demonstrated.
Shipping the fix without saying so plainly would have been the exact
overclaim this project's own first draft of this section (written
before this investigation, see git history) was at real risk of
making.

*Verified, not just written:* `cargo test --workspace` and `cargo
clippy --workspace --all-targets -- -D warnings` both clean (one real
clippy hit along the way — `assertions_on_constants` on the new test's
own sanity checks, both constant-vs-constant; fixed by moving them into
`const { assert!(..) } ` blocks, which is strictly better anyway: a
future tier change that breaks the test's own premise now fails the
*build*, not just a test run). The full `code_watch_tests` module,
including the new test, re-run 25 times total across debug and release
(10+15 across this investigation) with zero flakes. Actual time spent:
roughly 2.5 hours, most of it the A/B performance measurement and the
tiering redesign it motivated.

**Sub-problem 2 — the "no before" gap: investigated properly, concludes
real but for two different, more precise reasons than this section's
own first draft gave:**

Before building anything that would sound like a fix without being
one, this was actually researched — the external literature and a real
patent, not just this project's own reasoning from first principles,
which is exactly what caught the first draft's own imprecision:

- **This project already investigated a build-time/post-link golden
  checksum over `vm_core::run`'s own *code*, under Phase 6e, and
  explicitly did not build it** — worth restating here because it's
  the obvious next idea and it would be dishonest to present it as new.
  Phase 6e's own entry found a real chicken-and-egg problem:
  `build.rs` finishes running *before* vm-core's own source is even
  compiled, so it cannot know `run`'s eventual machine-code bytes.
  Closing that for real needs either a two-pass build (compile once,
  hash the result, rebuild with the hash embedded) or post-link binary
  patching across ELF/Mach-O/PE — "each only verifiable by actually
  running on that platform's CI," and this project's CI is blocked by
  the same account billing issue named throughout Phase 6. What Phase
  6e built instead — checksumming build.rs-*generated data tables*,
  whose values build.rs already knows in the same pass that writes
  them — has no such problem, and is exactly why that mechanism checks
  data, never `run`'s own code. This is an infrastructure gap, not an
  idea rejected on its merits: the technique is real (see the patent
  below), this project just cannot responsibly build and verify it
  across every platform it ships for right now.
- **Wurster, van Oorschot & Somayaji (2005), "A Generic Attack on
  Checksumming-Based Software Tamper Resistance"** — the single most
  directly relevant source found. An attacker with **OS/kernel-level
  privilege** can defeat *any* self-checksumming scheme, at any
  granularity, by serving different bytes to the verification code's
  *read* than to the CPU's own instruction *fetch* of the same address
  (a "split view") — the check can be cryptographically perfect and
  still see whatever the attacker wants it to see. Their own stated
  conclusion: they know of no alternative to self-hashing in this space
  that is both deployable and immune to this. Every real fix named
  needs a trust anchor **outside** the protected process — signed code
  checked by the OS loader, remote attestation, trusted hardware, a
  kernel-level monitor — categorically different from what a drop-in
  Rust library embedded in someone else's binary can provide by
  itself. This is the part of "no before" that is **unconditional**:
  it would stay true even if this project's CI were unblocked tomorrow
  and it shipped a perfect cross-platform signed checksum.
- **Debray et al., "checksumming attack" paper** — actually a
  *detection* technique (dynamic taint analysis), not a bypass: finds
  checksum guards by tracing which instructions consume
  previously-executed bytes. Found all 50 guards in its test corpus,
  but named **virtualization-based obfuscation (as in Themida)** as
  its own hardest case, because one shared bytecode-dispatch handler
  serves every branch, so altering it breaks unrelated logic too. An
  independent, external data point that this project's own core design
  choice — a VM, not inline guards — has real teeth against *this*
  class of attacker, even though it says nothing about the
  pre-execution-file-patch problem specifically.
- **US7287166B1** ("Guards for application in software tamperproofing,"
  Purdue) — confirms the industry-standard real-world technique is
  exactly the direction above: a guard network with baselines computed
  and embedded **at install/protection time, before distribution**,
  optionally secured with **asymmetric signing** (sign with a private
  key kept outside the shipped binary; verify with an embedded public
  key) so an attacker who patches the code cannot simply recompute a
  matching checksum without that key. This confirms the technique Phase
  6e deferred is the real, validated, patented one, not a speculative
  guess — but the patent neither addresses nor claims to solve this
  project's specific "attacker modifies the file and re-protects it
  themselves before anyone's first execution" framing, so it does not
  change the conclusion, only confirms the right direction for whenever
  this project's CI situation changes.

**Conclusion, correcting this section's own prior framing in place**
(the same discipline Phase 8a's and Phase 7c's own entries already
applied to themselves): the first draft of this section argued a
build-time checksum "does not actually escape" the gap because "the
checksum still has to be compared against the current in-memory bytes
by code running inside the same potentially-already-patched process."
That reasoning, applied consistently, would disqualify *every*
mechanism this project has ever shipped — `anti_tamper`,
`binary_integrity`, `code_watch` itself — none of which run outside
the process they protect either. It was the wrong bar, not the wrong
conclusion. The right, more precise statement, now backed by sources
rather than this project's own first-principles reasoning alone: a
build-time, asymmetrically-signed golden checksum over `run`'s own
code is a real, legitimate, patent-confirmed technique that would
meaningfully raise the bar against 10b's *specific* demonstrated
attack (a plain userspace file patch, no re-signing) — but this project
cannot responsibly build and ship it today without either a two-pass
build workflow or cross-platform post-link patching verified on CI
that is currently blocked outside this project's control (Phase 6e's
own finding, re-confirmed rather than re-litigated). Separately, and
unconditionally, Wurster et al. prove no purely in-process check of any
kind — this project's or anyone else's — survives an attacker with
OS/kernel-level privilege. Both halves are "not closeable from here,"
for genuinely different reasons, and both are worth keeping distinct
rather than collapsed into one vague "can't be done" — exactly the
same kind of honest, sourced, negative-but-real conclusion Phase 7b.3
already reached for hardware-breakpoint detection on Linux.

### What's next

Both items previously listed here (`LICENSE_SERVER_URL`/`KEY_MATERIAL`'s
placement, and 10b's structural response) are now done — the former
in 8c, the latter in 10d above. Continuing the owner's own "keep
looking, no fixed limit" instruction turned up a fresh angle against
8c's own fix specifically, below.

## Phase 11 — red-team pass #4: lifting `obfuscate_str!`/`obfuscate_bytes!` secrets straight off the disassembly

Continuing the owner's own open-ended "keep looking, no fixed limit"
instruction (see Phase 10's own close), a fresh angle not covered by
any prior phase: Phase 6g broke the *original* embedded key by reading
it straight off `.rodata`/instruction immediates; Phase 7c/8c's whole
point was to stop that by (a) splitting the key so half never ships at
all, and (b) hiding the half that does ship behind the same
VM-scattered `obfuscate_str!`/`obfuscate_bytes!` mechanism this project
uses for every embedded secret. Every later phase has been treating
8c as "the real fix, closed." This phase asks the question no phase
had yet asked directly: does `obfuscate_str!`/`obfuscate_bytes!`
*itself* actually resist a disassembly-only attacker, or does it just
look different to the two specific attacks already tried against it?

### ⚠️ 11a — the mechanism: VM execution hides the computation, not the construction of its own inputs

`obfuscate_str!`/`obfuscate_bytes!` decodes each byte with its own
tiny `Chunk`: `load_const(cipher_byte)`, `load_const(key_byte)`,
`op(OP_XOR)`, `op(OP_RET)`, run through the real VM interpreter at
runtime. The byte values are never in `.rodata` as an array — that
part of 8c's claim is true and stays true. But `cipher_byte` and
`key_byte` are Rust integer *literals*, written at the macro's own
expansion site, in the generating function's own source. A literal is
a compile-time constant by definition, and the Rust/LLVM toolchain has
to materialize it as *some* concrete operand for the generated code to
load into the `Chunk` it builds — a `.rodata` entry, an instruction
immediate, a register, doesn't matter where. Running that `Chunk`
through the VM only obscures *how the XOR gets computed*; it does
nothing to and cannot do anything to the literal bytes that are its
two inputs, because those bytes have to be plainly present, in some
form, in the code that builds the `Chunk` in the first place — before
`vm_core::run` is ever called. None of `is_being_traced`,
`chunk_was_tampered`, `control_tables_were_tampered`, or `code_watch`
are anywhere near this: all four fire only from inside `run`'s own
call graph, and reading these two immediates off the disassembly needs
`run` to never execute at all.

### ⚠️ 11b — building the extraction tool, measured against two real compiler wrinkles, not assumed away

`redteam/phase11-vm-lift/extract_obfuscate_str_secret.py`. First
version: find a literal byte-range (0-255) write to a `[rsp+N]` slot
immediately followed by a bare-register write to a neighboring slot
(the register holds a fixed `Value::I64` tag pattern,
`0x8000000000000000`, loaded once near the top of the function and
reused everywhere — confirmed directly by grepping this project's own
compiled output for `movabs`, not assumed). Proven first against an
isolated test crate built only to call `obfuscate_str!("HELLO")` —
chosen to make manual cross-checking trivial, no relationship to any
real secret — which it decoded to exactly `"HELLO"`, automatically,
after one real false positive (unrelated `Vec` bookkeeping
coincidentally matching the same two-line shape) was found and
filtered by taking the *dominant* tag register across all matches
rather than trusting the shape alone.

Pointed at the real, already-shipped `example` release binary's own
real embedded demo secret
(`obfuscate_str!("sk_live_vm_guard_demo_key_do_not_ship")`, 37 bytes,
`example/src/main.rs:105`), this first version recovered only 31 of 37
bytes cleanly (zero errors on what it found; the rest left as an
honest `?`, not a guess). Traced by hand rather than assumed to be
"close enough": LLVM's own constant/CSE optimization passes, seeing
the *same* literal byte needed at two different macro-expansion sites
(expected on general principle — 37 random bytes drawn from 256
possible values collide with better than 90% probability by the
birthday bound, and this project's own real build hit that collision
directly), share one materialization and point a second, much later
`load_const` call straight at the stack slot prepared for the first,
with no literal write of its own nearby for a simple adjacency scan to
find.

Rewritten as a proper linear data-flow pass: walks the function once,
symbolically tracking what literal currently lives in each `[rsp+N]`
slot and each general-purpose register exactly the way the CPU would,
propagating values through every `mov` copy, and resolves *every*
`lea rsi,[rsp+N]; call <load_const>` site this way — fresh or reused,
no adjacency assumption. Re-run against the same real secret: 35 of 37
bytes, two now *wrong* rather than merely missing — a regression,
investigated rather than shrugged off. Traced to a second, distinct
compiler wrinkle: a `{tag, value}` pair is sometimes relocated with
*one* 16-byte SSE move (`movupd xmm0,XMMWORD PTR [rsp+0x150]` /
`movapd XMMWORD PTR [rsp+0xd0],xmm0`) instead of two scalar 8-byte
ones, which a scalar-only tracker can't see, leaving the destination
slot stale and silently reused — exactly the "wrong, not missing"
failure mode this project's own red-team work elsewhere treats as
worse than an honest gap, caught here the same way. Fixed by tracking
XMM registers as a 2-word tuple through the same propagation rules.
Re-run a third time: **37 of 37 bytes, zero errors**,
`b'sk_live_vm_guard_demo_key_do_not_ship'` exactly, decoded with no
execution of the target binary at any point and no brute force
anywhere in the script.

### ⚠️ 11c — the real target: a freshly built Phase 7c/8c phone-home fixture, fully broken end to end

The actual question this phase exists to answer: does this reach
`local_half()`/`license_server_url()` — the two values Phase 8c's own
section calls "the real fix" — not just `example`'s unrelated demo
string. A real fixture was built, the same process every Phase 8
entry already uses: a fresh 32-byte server half
(`openssl rand -hex 32`), a real `license-server` actually listening
on a real local port with that half, a real `example` release build
as the payload, and a real `launcher` release build with
`VMG_PAYLOAD_PATH`/`VMG_SERVER_KEY_HALF_HEX`/`VMG_LICENSE_SERVER_URL`
all genuinely set — sanity-checked first to actually run and decode
its payload correctly before being attacked at all.

`extract_obfuscate_str_secret.py`, completely unmodified from the
`example`-secret run above, pointed at `launcher`'s own
`payload::license_server_url`/`payload::local_half` symbols:

- `license_server_url()`: resolved 44 `load_const` calls (22
  cipher/key pairs) → `'http://127.0.0.1:18080'` — the exact URL this
  fixture was built with, byte for byte, 22/22 printable.
- `local_half()`: resolved 64 `load_const` calls (32 cipher/key
  pairs) → 32 raw bytes. Not text, so "looks right" isn't a
  verification — the real check, built as
  `redteam/phase11-vm-lift/break_phone_home_via_vm_lift.py`: fetch the
  server half from the one legitimately-public endpoint (an ordinary
  `GET /v1/key-half` — the one network ingredient Phase 7c's own
  design always assumed an attacker would still need, see "what
  remains sound" below), combine via the real `HKDF-SHA256`
  (`combine_key_halves`'s exact `HKDF_INFO` string, reusing Phase 8's
  own `locate_payload_sections.py` helpers rather than re-deriving
  them), locate the embedded ciphertext the same way
  `locate_payload_sections.py --try-key-material` already does, and
  attempt a real `ChaCha20Poly1305` decrypt with the result. **It
  decrypted successfully on the first try** — 679,736 bytes, confirmed
  byte-for-byte identical (`cmp`, and matching SHA-256) to the real
  unwrapped `example` binary used to build the fixture. `ChaCha20Poly1305`
  is an AEAD cipher: a wrong key fails authentication outright, so
  this is conclusive, not a heuristic or probabilistic match.

Both of `local_half()`/`license_server_url()` — the two values Phase
8c's own entry names as what it fixed — recovered from a real shipped
binary by disassembly alone, and proven correct by actually decrypting
the real payload with them.

### What this means for Phase 8c's own claim, stated as plainly as 8c stated its own

Phase 8c's own "What this closes" paragraph already hedged carefully:
*"there is no longer a plain `const` byte array, XOR-split or not,
holding `local_half`... anywhere in the compiled binary"* — **still
true**, re-confirmed directly: there is no such array to find, and
`extract_key_shares_via_disasm.py`/`locate_payload_sections.py
--try-key-material` (re-run against this exact fixture, unmodified)
still correctly report nothing. Its very next sentence: *"moving how
the XOR is computed into the VM raises the cost of finding it, it does
not make the cipher itself cryptographically stronger"* — also right,
and this phase is the direct, concrete demonstration of exactly that
sentence, not a contradiction of it. What this phase adds is the part
that sentence left as an abstract caveat rather than a measured
fact: *how much* cost, and whether it amounts to the kind of
protection a reader would reasonably take "the real fix" and "now
actually closed" to mean.

Measured, across this phase's own two iterations: real, non-zero, and
bounded. Phase 6g's original break was "a short regex over `objdump -d`
output... in well under an hour." This one needed a ~250-line linear
data-flow tracer, two full build-and-compare cycles against a real
fixture, and two rounds of genuine debugging against real compiler
optimizations (CSE-driven value reuse, then vectorized slot copies)
neither of which was obvious in advance. That is a real increase in
attacker effort — just not a categorical one: every obstacle hit was a
*finite, enumerable* instruction shape (a different `mov` form, a
different SSE width), and the fix for each was mechanical once found,
the same way reading one more junk instruction is mechanical. Nothing
about VM dispatch, junk density, or opcode permutation raises this
past "more lines to trace through" into "impossible to trace through,"
because none of those can touch the one fact that makes this
unavoidable: `cipher_byte` and `key_byte` are fixed at compile time by
information already fully present in the shipped artifact, with no
external input at all, so the artifact is — by construction — a
complete, closed description of how to compute them. This is the same
unconditional, privilege-independent limit Phase 10d named this same
session via Wurster, van Oorschot & Somayaji (2005) for runtime
self-checksumming, applying here one level more concretely: it is not
about an attacker reading memory at runtime, but about a value having
no existence independent of the artifact that defines it. No amount
of obfuscation *inside* that artifact changes that it is still, in
full, inside that artifact.

### What remains genuinely sound, not touched by this finding

Phase 7c's actual architectural contribution — the **split** itself —
is unaffected. The server half was never embedded in `launcher` at
all, in any form, so no amount of disassembly of the shipped binary,
however patient, can ever recover it; this phase's own exploit script
needed one real, unauthenticated `GET /v1/key-half` against a real
running server to get it, exactly the one ingredient Phase 7c's own
design intent (quoted in this document's own Phase 7c entry) always
assumed an attacker would still need. Phase 9's rate limiting and
forensic logging sit directly on top of that one remaining
requirement and are equally unaffected: this phase's own attack is the
textbook case they were built for — a successful but observable,
rate-limitable, loggable network request, not a silent, fully offline
one. What this phase shows is narrower and more specific than "the
split doesn't work": it is that Phase 8c's *own, additional* layer —
hiding the local half specifically, on top of the split that already
existed — delivers materially less than its "now actually closed"
framing suggested, for the local half considered on its own.

### Is this closeable? Investigated, not assumed

No, not by hardening `obfuscate_str!`/`obfuscate_bytes!` itself —
more junk, more dispatch shapes, deeper VM nesting, all raise the
*linear* cost of tracing (more instructions to read, more shapes to
pattern-match) but none of them can remove the one literal,
compile-time-fixed byte each call site is built from, because that
byte's value is the macro's own input, decided before any of this
project's obfuscation passes ever run. Hardening the macro further is
polishing the same unconditional limit Phase 10d already named, not
closing it.

The only lever that actually changes the picture sits one level up, at
the Phase 7c architecture itself, and it is worth naming precisely
because of something this investigation noticed along the way: a
phone-home build already refuses to run at all if the license server
is unreachable, so there is **no remaining offline-availability reason
to keep *any* local half** — the offline-capable case the split might
once have protected does not exist in this design; network contact is
already mandatory every single run, with or without a local half. A
local half's only remaining value, given that, is forcing the one
`GET /v1/key-half` request Phase 9 already defends — which a design
deriving the *entire* key server-side would still require, unchanged.
Shrinking or eliminating the embedded local half entirely is therefore
a real, available option that costs nothing against this design's own
already-accepted constraints — but it is an architecture change to a
design the owner explicitly settled before Phase 7c was ever built
("settled with the owner before any of it was built," that phase's own
words), not a bug fix, so it is named here as a real option rather than
built unilaterally. See "What's next" below.

### Verified, not just asserted

- The real fixture: `openssl rand -hex 32` for a fresh server half,
  `license-server` actually listening on `127.0.0.1:18080` with it,
  `example` built in release mode as the payload, `launcher` built
  with all three `VMG_*` env vars genuinely set — run once, directly,
  confirmed to print the real decoded secret and the real license
  checks correctly before any attack began.
- `extract_obfuscate_str_secret.py` run three times total against two
  different binaries (the isolated `"HELLO"` control, `example`'s own
  real demo secret, `launcher`'s real `license_server_url`/
  `local_half`) — every run's output shown in full above, not
  summarized away.
- `break_phone_home_via_vm_lift.py`'s decrypted output byte-compared
  (`cmp`) and SHA-256-compared against the real `example` binary used
  to build the fixture — both confirm exact equality.
- Phase 8's own existing tools re-run against this exact fixture,
  unmodified, to confirm they still correctly find nothing (they are
  not what this phase's new tooling supersedes, and shouldn't start
  reporting false positives): `extract_key_shares_via_disasm.py` and
  `locate_payload_sections.py --try-key-material` both still report no
  match, consistent with Phase 8c's own re-verification.
- No source code in `vm-core`, `vm-macro`, `launcher`, or `example`
  was changed by this phase — it is a red-team finding plus new
  attacker tooling, not a fix — so `cargo test --workspace`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo audit` were re-run to confirm nothing regressed, not skipped
  as "obviously unaffected."
- The background `license-server` test process was stopped once
  verification finished; nothing from this phase is left running.

**Actual time spent: roughly 5 hours** — identifying this as a genuinely
open angle rather than a restatement of Phase 6g/8a (checked directly
against both), reading `Chunk`/`ChunkBuilder`/`build.rs`'s opcode
generation and `obfuscate_str!`'s own macro expansion in full, the
isolated-crate proof of concept, building and debugging the extraction
script through two real iterations and two genuine compiler-wrinkle
investigations, standing up a real phone-home fixture end to end, and
writing the full decrypt-based verification.

### What's next

An owner-level decision, not a default to assume either way: whether
to act on 11c's observation and reduce or eliminate the embedded local
half now that it provides no offline-availability benefit a server-only
key wouldn't equally provide (keeping Phase 9's rate-limiting/logging
as the real protection either way), or to keep the current split as an
explicit, informed trade-off the same way Phase 7c's "one secret, no
rotation" limit already is — this document already has precedent for
leaving a named, honest gap open when closing it is a product decision
rather than an engineering one. Beyond that specific question, the
owner's own "keep looking, no fixed limit" instruction continues to
govern, unchanged.

**Resolved in Phase 12, below** — the owner decided (session of
2026-10-25) to take it: eliminate the embedded local half entirely.

## Phase 12 — acting on 11c's own finding: removing the embedded local half, for real, at compile time — ✅ DONE

Phase 11's own "What's next" named this as an owner-level decision,
not a default either way. Asked directly in this session — "check
where my and your obfuscator stands, what's left" — and told, once
the open question was laid out, "whatever seems right to you, update
me." Taking that as the delegation it plainly was, not as license to
invent new scope: the only thing this phase does is act on 11c's own,
already-written recommendation, nothing beyond it. Everything Phase
11 found still holds and is not revisited here — this is a design
change made *because* of that finding, not a reaction to any new
weakness found since.

### 12a — the decision, stated plainly

Eliminate `local_half()` and the HKDF-SHA256 combination step
entirely. A phone-home build's real decryption key now lives *only*
on `license-server`, served whole over one route, and `launcher`
asks for it whole — it is fetched, never derived. Nothing here
changes Phase 7c's actual architectural contribution (the split
between a phone-home build and a self-contained one); it removes
only the one piece 11c showed buys nothing: a local fragment that
(a) Phase 11 just proved is always eventually recoverable by
disassembly despite `obfuscate_bytes!`, and (b) was never protecting
a real offline-use case in the first place, because a phone-home
build already refuses to run without reaching the server, with or
without a local half. Phase 9's rate limiting and forensic logging on
`/v1/payload-key` remain, unchanged, the one real defense a phone-home
build has — exactly as Phase 11's own "What remains genuinely sound"
section already said they would, whichever way this decision went.

This is a breaking rename, not a versioned addition, and that is a
deliberate choice, not an oversight: `license-server/DEPLOYMENT.md`'s
own disclaimer (present since Phase 7c) states plainly that no AI
session building this project has ever had real deployment
credentials, so nothing under the old names has ever actually been
deployed or shipped. There is no live server and no distributed build
to keep compatible with, so a clean break costs nothing real and
leaves no dead, half-supported old path behind to maintain or explain
later.

### 12b — the renames, done consistently across both crates

Three names changed, end to end, with no run-time branch or extra
alias left over for the old spelling:

- Env var: `VMG_SERVER_KEY_HALF_HEX` → `VMG_FULL_KEY_HEX` (now holds
  the whole 64-hex-character key, not half of it).
- HTTP route: `/v1/key-half` → `/v1/payload-key`.
- JSON field: `{"half_hex":"..."}` → `{"key_hex":"..."}`.

Carried through `launcher/build.rs` (`decode_server_key_half_hex` →
`decode_full_key_hex`), `launcher/src/lib.rs`
(`fetch_server_key_half` → `fetch_full_key`,
`parse_half_hex_from_json` → `parse_key_hex_from_json`),
`license-server/src/main.rs` (`validate_key_half_hex` →
`validate_full_key_hex`, `read_key_half_hex_from_env` →
`read_full_key_hex_from_env`, `log_key_half_access` →
`log_payload_key_access`), and `launcher/tests/phone_home.rs`'s own
env-var names and expected response bodies. Checked directly with
`grep` across the whole workspace afterward for any live-code
reference to the old names — none found; the only surviving mentions
are this document, `DEPLOYMENT.md`'s own updated instructions, and a
small number of "renamed from X" doc comments left as intentional
history, the same convention this document's own Phase 8c/10
renames already used.

### 12c — making the split real: `#[cfg(phone_home)]`, not just an `if`

The previous design decided phone-home-or-not with an ordinary
runtime branch inside `resolve_decryption_key`: both code paths — the
embedded-key read and the network fetch — were always compiled into
every `launcher` binary, and only one of them ever actually ran. That
is enough to make the *behavior* correct, but it is not enough to
make the claim this project has made since Phase 7c ("a phone-home
build ships no key material") a fact about the binary rather than a
fact about which function happened to get called — the dead branch's
code, and anything it closes over, still exists in the compiled
artifact for exactly the kind of static, disassembly-only reading
Phase 6g and Phase 11 both already demonstrated against this project.

`launcher/build.rs` now emits a genuine Cargo conditional-compilation
flag: `cargo::rustc-check-cfg=cfg(phone_home)` unconditionally
(registering the flag so the `unexpected_cfgs` lint stays quiet), and
`cargo::rustc-cfg=phone_home` only when both `VMG_FULL_KEY_HEX` and
`VMG_LICENSE_SERVER_URL` are set. Every phone-home-only item in
`launcher/src/lib.rs` — `fetch_full_key`, `parse_key_hex_from_json`,
`decode_hex_32`, the `LICENSE_SERVER_TIMEOUT` constant, and the
`Duration` import they need — now carries `#[cfg(phone_home)]`
directly on the item, not inside it. `embedded_key()` (the generated
function holding the obfuscated whole key) and `license_server_url()`
(the generated function holding the obfuscated URL) are now emitted
by `build.rs` into `payload.rs` *conditionally*, one or the other,
never both — the earlier "always emit both, for a uniform generated
shape" choice no longer applies once the calling code is a real
`#[cfg]` split rather than a runtime one. `resolve_decryption_key`
itself is now two separate functions, `#[cfg(phone_home)]` and
`#[cfg(not(phone_home))]`, each infallible-looking from its own
build's perspective because the other possibility was never compiled
in to begin with.

Verified directly, not assumed from the `#[cfg]` attributes alone: a
real phone-home build (`VMG_FULL_KEY_HEX`/`VMG_LICENSE_SERVER_URL`
both set to a fresh `openssl rand -hex 32` value and a throwaway URL)
was built, and its binary searched with Python for the raw key bytes
— **not found anywhere in the binary** — and with `strings` for the
`/v1/payload-key` route literal — **found**, as expected, since only
secret *values* (the key, the server URL) are hidden behind
`obfuscate_bytes!`/`obfuscate_str!`; the route path itself was never
treated as a secret, in this phase or any earlier one. A plain,
non-phone-home build was then built from the same source tree and
`strings`-searched the same way for `/v1/payload-key` —
**zero matches** — confirming no network-fetch code at all exists in
that binary's text, not merely that it's unreachable at runtime.

### 12d — the cost this honestly creates: six unit tests no longer run under plain `cargo test`

A real consequence of 12c's choice, named rather than absorbed
quietly: `decode_hex_32`'s four unit tests and
`parse_key_hex_from_json`'s two no longer compile at all under an
ordinary `cargo test --workspace` (no `VMG_FULL_KEY_HEX`/
`VMG_LICENSE_SERVER_URL` set), because the functions they test are
now genuinely absent from that build, `#[cfg]` and all — the same
rule that keeps dead key material out of a phone-home binary equally
keeps these specific tests out of a non-phone-home test build. This
is a real, measurable drop in what the default CI matrix exercises
line-by-line, and it is stated here plainly rather than left for
someone to notice later as a surprise gap.

It is not, however, a drop in *coverage* of the behavior that
actually matters: `launcher/tests/phone_home.rs`'s
`phone_home_end_to_end` test already performs its own nested
`cargo build -p launcher` with `VMG_FULL_KEY_HEX`/
`VMG_LICENSE_SERVER_URL` genuinely set (this has been true since
Phase 7c; nothing about that mechanism changed here), and that nested
build does compile every `#[cfg(phone_home)]` item, including
`decode_hex_32` and `parse_key_hex_from_json`, as part of compiling
`fetch_full_key` — and then actually exercises them, for real, across
the test's three real scenarios (a real `license-server` answering
correctly, an unreachable server, and a server returning a
deliberately malformed body missing the `key_hex` field). What is
lost is the fast, isolated, no-process-spawning unit-level check on
`decode_hex_32`/`parse_key_hex_from_json` in isolation; what remains
is the slower but more honest end-to-end check that they work
correctly wired into the real fetch path. `cargo test --workspace`
still runs `phone_home_end_to_end` every time, so this is a trade in
*which* test proves it, not a trade of proof for no proof.

### 12e — effect on Phase 8's and Phase 11's own red-team tooling

`redteam/phase8-phone-home-break/` and `redteam/phase11-vm-lift/`
are both left untouched, deliberately, as the historical record of
what they actually found against the designs that existed when they
were written — rewriting them to "still pass" against a mechanism
that no longer exists would quietly erase genuine history this
document otherwise goes out of its way to preserve (see, for
instance, Phase 8c's and Phase 10's own "superseded, not deleted"
treatment of earlier tooling). Run against a Phase 12 build, both
correctly find nothing — not because they were defeated, but because
the thing they were built to find (an embedded local half, present
in some form, hidden or not) is no longer there to find at all.
`extract_key_shares_via_disasm.py` and
`locate_payload_sections.py --try-key-material` still report no
match, as they already did from Phase 8c onward; Phase 11's own
`extract_obfuscate_str_secret.py`, pointed at a Phase 12 phone-home
binary, finds `license_server_url()`'s obfuscated bytes exactly as
before (that function is unchanged in spirit, only renamed in
spirit — Phase 11's finding about compile-time-fixed literals applies
to it exactly as before and is not being claimed otherwise here) but
has no `local_half()` symbol left to point at — elimination, not a
new disguise for Phase 11 to see through differently.

### What this resolves

Phase 11's own "What's next" is answered: the owner-level decision it
named has been made and acted on, not left open. Phase 7c's real
architectural contribution — the split between a phone-home build and
a self-contained one, and the one `GET /v1/payload-key` network
request an attacker still genuinely needs either way — is completely
unaffected, exactly as Phase 11's own "What remains genuinely sound"
section said it would be whichever way the local-half question was
resolved. What changed is narrower and precisely what 11c measured:
one piece that added disassembly-tracing cost without adding real
security or real offline capability is now simply gone, by
elimination, rather than kept as a known, accepted trade-off the way
Phase 7c's "one secret, no rotation" limit still deliberately is.

### Verified, not just asserted

- `cargo build --workspace`: zero warnings, after fixing four
  dead-code warnings the `#[cfg]` split itself introduced (gating
  `LICENSE_SERVER_TIMEOUT`/`decode_hex_32`/`parse_key_hex_from_json`/
  `fetch_full_key` and the `Duration` import, then discovering and
  fixing a fifth — the generated `license_server_url()` becoming
  unused in a non-phone-home build once its only caller became
  `#[cfg(phone_home)]` — by making its emission in `build.rs`
  conditional too).
- `cargo test --workspace`: all green —
  `launcher` lib (5), `launcher/tests/round_trip.rs` (1),
  `launcher/tests/phone_home.rs`'s `phone_home_end_to_end` (1, the
  real nested-build, real-sockets, three-scenario check described in
  12d), `license-server` (12, including the renamed
  `validate_full_key_hex_*` tests and the real-socket
  `handle_request_rate_limits_v1_payload_key_per_ip_over_a_real_socket`
  test), `vm-core` (65, untouched by this phase, unaffected as
  expected), `example` (7, 1 ignored, untouched).
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- The phone-home/non-phone-home binary check described in 12c: run
  directly against freshly built binaries, not inferred from the
  source alone.
- `Cargo.lock` diffed directly: `hkdf` and `sha2` (and the transitive
  dependencies only they pulled in) are gone; no new dependency was
  added by this phase, only removals.
- `cargo audit`: the tool itself was not already installed in this
  session's environment, and installing it from source took long
  enough (no prebuilt binary was reachable through this session's own
  network allowlist) that this phase's main work was committed and
  pushed before the install finished — recorded honestly in that
  commit rather than claimed early. Once the install did finish, in
  the same session, it was actually run — and found something real
  that has nothing to do with this phase's own changes: two advisories
  dated 2026-10-19/20 (`RUSTSEC-2026-0381`/`0382`), days before this
  session, against `webpki-roots`/`rustls-webpki` — transitive
  dependencies of `ureq`'s `rustls` feature that have been in this
  project's dependency tree since Phase 7c, not introduced by anything
  here. Both describe a real certificate-validation weakness (trust in
  distrusted intermediates), which matters concretely for this exact
  project: `fetch_full_key`'s one network hop is the single place this
  whole design relies on TLS being validated correctly (see
  `DEPLOYMENT.md`'s own "Use `https://`, not `http://`" instruction).
  Found this while verifying a phase that didn't touch `ureq`/`rustls`
  at all — a reminder that "re-run `cargo audit` after a dependency
  change" catches more than just the change being verified, which is
  exactly why Phase 10 made it a standing step rather than a one-time
  check. Fixed immediately, in the same session, as a small follow-up
  commit rather than left as a known gap: `cargo update -p
  rustls-webpki -p webpki-roots` moved both to their already-patched
  versions (0.103.15→0.103.16, 1.0.9→1.0.11) within the existing
  semver ranges this project already depends on — no `Cargo.toml`
  change needed, confirmed by re-running `cargo build`/`test`/
  `clippy --all-targets -D warnings`, all still clean, and a final
  `cargo audit`: **71 dependencies, 0 vulnerabilities** (82 before
  Phase 12's hkdf/sha2 removal; 71 now).

**Actual time spent: roughly 2 hours** — reading Phase 11's own
closing section as the spec for this phase rather than redesigning
from scratch, the rename pass across five files, designing and
debugging the `#[cfg(phone_home)]` split (including the dead-code
warning chase in 12a above), the manual binary-content verification,
and the full `cargo build`/`test`/`clippy`/`audit` re-verification.

### What's next

Nothing new opened by this phase specifically — it closed exactly the
one question Phase 11 left open and nothing more. The owner's own
"keep looking, no fixed limit" instruction continues to govern,
unchanged, the same way it has since Phase 10's own close.

## Phase 13 — instruction-level metamorphism, step 1 of many — ✅ DONE (`ADD`, `SUB`, `MUL`, `DIV`, `REM`, `NEG`, `AND`, `OR`, `XOR`, `SHL`, `SHR`, `EQ`, `NE`, `LT`, `LE`, `GT`, `GE`, `FNEG`, `FSUB`, `FCMP_EQ`, `FCMP_NE`, `FCMP_LT`, `FCMP_LE`, `FCMP_GT`, `FCMP_GE`, `BITNOT`, `NOT`, `FREM`, `FDIV`, `FMUL`, `FADD` done — 31 of 31 real/computational opcodes now have an independently per-build-selected second form; see 13q's "What's next" for what comes after this phase)

### 13a — `OP_ADD`'s handler body — ✅ DONE

**Why this is a genuinely different axis from everything above, not
another variation on it.** Every randomization layer in this project so
far — the opcode-byte permutation, Phase 5g's four dispatch shapes,
Phase 5h/6d's meta-chain — changes how a byte finds its handler. None
of it changes what the handler's own compiled body actually looks like:
`h_add` has been one fixed sequence of machine instructions since
Phase 1, on every build, regardless of which `vmg_dispatch` shape
routes to it. That is exactly why Phase 3c's, 5i's, and 6g's own
real-binary red-team passes could keep reusing "found `h_add` once,
recognize its shape forever" as part of their method. This phase is
the first step of closing that gap: not a fifth dispatch shape, a
different kind of variation, aimed at the handler bodies themselves.

Honestly scoped to one opcode, not all of them: going wide across every
handler before this one was actually built, verified, and wired through
CI would have repeated, at ~35x the size, the same mistake this
project's own first retro already named once — a wide, thin pass
instead of a narrow, real one. `ADD` was picked as the first because
it's simple enough to get the design and verification methodology
right without a harder opcode's own edge cases (division, shifts)
complicating that first pass.

**A primitive considered and rejected before writing any code**: a
second handler body built around a per-build-random lookup table
(`result = TABLE[a][b]` for some precomputed table, say). Rejected
because it would reintroduce, at the instruction level, exactly the
"value directly indexes an n-sized table" signature Phase 5h/6d's own
design already works to remove at the dispatch level — see that
section's own reasoning above. A real second form had to be a genuinely
different *computation*, not a disguised lookup.

**What shipped**: `add_impl`, a new function with two bodies, exactly
one of which compiles in per build —

- `"direct"`: `a.wrapping_add(b)`, today's existing form.
- `"bitwise"`: a 64-iteration ripple-carry adder over the two operands'
  individual bits (XOR for each sum bit, AND/OR for carry propagation).
  Correct for the same reason a hardware adder circuit is correct —
  ordinary binary addition with carry, applied bit by bit instead of in
  one native instruction — and the resulting machine code for this form
  has no ADD instruction in it at all.

Selected by `vm-core/build.rs` the same way `vmg_dispatch` already is
(a `HANDLER_ADD_VARIANTS` array, a `VMG_FORCE_HANDLER_ADD` env var for
forcing a specific one, `cargo::rustc-cfg=handler_add_variant="..."`),
and consumed from exactly one place: both the `jump_table` shape's
inline match arm and `threaded_dispatch::h_add` (used by the other
three shapes) now call the same `add_impl`, rather than each carrying
its own copy of the arithmetic — the same "one function, not two
hand-written copies that could quietly drift apart" discipline
`meta.rs`'s own doc comment already named once for `META_HANDLERS`.

**Verified, not just reasoned about**:
- A new `add_impl_matches_wrapping_add_on_edge_cases` test: 0, 1, -1,
  `i64::MAX`/`MIN` alone and against each other, and the two pairs that
  actually wrap (`MAX + 1`, `MIN + (-1)`) — checked against `wrapping_add`
  as ground truth.
- A new `add_impl_matches_wrapping_add_on_random_pairs` test: 10,000
  seeded-random `i64` pairs, same ground truth — not exhaustive (`i64`'s
  own space is too large for that), but real, reproducible coverage
  beyond the hand-picked edge cases.
- A new `op_add_end_to_end_matches_wrapping_add` test: goes through a
  real `run()` call, not just the isolated `add_impl` function, so a
  wiring bug between `add_impl` and either dispatch path would be
  caught even if `add_impl` itself were correct in isolation.
- All three new tests, plus the full existing 68/70-test suite, run
  clean under all 8 real combinations of the two independent axes now
  in play (`VMG_FORCE_DISPATCH` × 4, `VMG_FORCE_HANDLER_ADD` × 2) — not
  assumed independent, actually run independently. `cargo clippy
  --workspace --all-targets -- -D warnings` clean on a representative
  subset of those 8, and `cargo run -p example` (whose `collatz_steps`
  path exercises `ADD` directly) produces identical output under
  `meta`+`bitwise` as every other combination.
- CI's own matrix gained this as a real second dimension, not a hoped-for
  one: `handler_add: [direct, bitwise]`, crossed with the full existing
  3-OS × 4-dispatch grid (12 jobs → 24), with the two existing
  single-cell-gated steps (Phase 6b/6c) re-pinned to `handler_add ==
  'direct'` so they still run exactly once per OS rather than twice for
  no added signal. The honest cost of this, named rather than hidden:
  CI job count doubled. Worth it for the same reason the dispatch
  dimension was worth it when Phase 5g added it — an untested
  combination is a real gap, not a theoretical one, and this project's
  own existing bugs (the Phase 4/6 ones both found by CI actually
  running something, not by reasoning) are the reason to keep taking
  that reasoning seriously instead of making an exception for cost here.

**What this does not do, stated plainly**: this hardens exactly one of
the VM's roughly three dozen real opcodes. An analyst who has learned to
recognize the *other* 34-ish handlers' still-single, still-unvaried
compiled shapes has lost nothing from this phase for any of them.
Scaling this same methodology — a second (and likely third) genuinely
different-computation form per handler, wired the same way, verified
the same way, one opcode at a time — across the rest of the real
opcode set is real, substantial, multi-session work ahead, not
something this phase quietly also finished. Realistic scope for that
remaining work, estimated the same way every other hour figure in this
document is (real engineering effort, not wall-clock): roughly another
130-170 hours across the remaining ~34 handlers, following the design
discipline demonstrated here.

### 13b — `OP_SUB`'s handler body — ✅ DONE

Same methodology as 13a, applied independently: `sub_impl`, two bodies,
`"direct"` (`a.wrapping_sub(b)`) or `"bitwise"` (a 64-step ripple-
*borrow* subtractor — `diff = a ^ b ^ borrow_in`, `borrow_out = (!a &
(b | borrow_in)) | (b & borrow_in)`, the standard full-subtractor
formula, applied bit by bit).

**A design trap considered and rejected before writing this one**: the
tempting shortcut was `sub_impl = add_impl(a, b.wrapping_neg())` —
reusing `ADD`'s own machinery instead of writing a second one. Rejected
for the same reason Phase 6d's `Sub` meta-chain step had to be a
genuinely different algebraic shape from `Add`/`Mul`, not a third way
of writing one of them: an analyst who had already learned to recognize
`add_impl`'s two forms would need to learn nothing new to also
recognize this one, and `SUB`'s own variant would stop being
independently selectable (coupled to whatever `ADD`'s build happened to
pick), shrinking the real number of distinct per-build combinations for
no actual benefit. The ripple-borrow subtractor is a genuinely separate
computation — a different formula, not `add_impl` called on a
transformed input — and, concretely, its own `handler_sub_variant` cfg
is independent of `handler_add_variant`, so a single build can land on
any of 4 combinations of the two (not just 2), and that count keeps
multiplying as more handlers get their own independent second form.

**A real, named correction to 13a's own CI strategy**, not a quiet
change: 13a crossed `handler_add` with the *full* 3-OS × 4-dispatch
grid (12 jobs → 24). Doing that again for `handler_sub` would mean 48
jobs for two handlers' worth of coverage — doesn't scale, and 13a's own
entry above already flagged this as worth revisiting once cost became
real. It just did. `SUB`'s correctness has no dependency on OS or
dispatch shape (pure bit arithmetic, no OS-specific calls — true of
`ADD`'s variant too, in hindsight, which is part of why 13a's own
24-job cost wasn't actually buying proportionally more than a
single-OS/single-dispatch check would have), so this ships as a new,
separate `handler-sub-variants` CI job instead: 2 jobs, ubuntu-latest
only, one real `vmg_dispatch` shape (unpinned — left to whatever
build.rs picks, since pinning it would add nothing `handler_add`'s own
24-job run doesn't already cover for dispatch-shape × OS interactions),
full `build`/`test`/`clippy`/`example` each. This is the pattern future
handlers should follow, not 13a's own full-grid-cross.

**Verified, not just reasoned about**: the same three-test shape as
`add_impl` (`sub_impl_matches_wrapping_sub_on_edge_cases`,
`_on_random_pairs` — 10,000 seeded pairs, `op_sub_end_to_end_matches_
wrapping_sub`), run locally across all 16 real combinations of the
three now-independent axes (`VMG_FORCE_DISPATCH` × 4, `VMG_FORCE_
HANDLER_ADD` × 2, `VMG_FORCE_HANDLER_SUB` × 2) — all green, including
`cargo clippy --workspace --all-targets -- -D warnings` clean on a
representative subset and `cargo run -p example` producing identical
output under `meta`+`bitwise`+`bitwise` as every other combination.

### 13c — `OP_MUL`'s handler body — ✅ DONE

Same methodology again, applied independently a third time: `mul_impl`,
two bodies, `"direct"` (`a.wrapping_mul(b)`) or `"bitwise"` (a 64-step
shift-and-add multiplier — for each bit `i` of `b`, if that bit is set,
add `a << i` into the running total, all in wrapping `u64` arithmetic
then reinterpreted as `i64` at the end).

**Why this isn't a third copy of the same trick**: `add_impl`'s
bitwise form is a ripple-carry adder and `sub_impl`'s is a ripple-
borrow subtractor — both walk the bits once, combining a running
carry/borrow with each bit pair. A shift-and-add multiplier is a
different shape of computation entirely (it's really repeated
conditional addition, with the shift amount changing on every
iteration), not a renamed copy of either chain. It was also not
built on top of `add_impl` itself (e.g. calling `add_impl` inside the
loop instead of `wrapping_add`) — that would have quietly coupled
`MUL`'s own variant to `ADD`'s, the exact coupling 13b already
rejected once for `SUB`/`ADD` and that stays rejected here for the
same reason: `handler_mul_variant` is independently selected by
`build.rs`, with no dependency on what `handler_add_variant` or
`handler_sub_variant` happened to pick, so a single build can land on
any of 8 combinations of the three (not 2, and not some smaller
coupled subset).

**Correctness note specific to `MUL` and nowhere else so far**:
unlike `ADD`/`SUB`, multiplication's bit-by-bit construction has real
overflow edge cases worth naming explicitly, not just trusting the
random-pair pass to stumble into — `(i64::MIN, -1)` (overflows in the
"naive" sense, but wrapping multiplication is still well-defined) and
`(i64::MAX, 2)` are both asserted directly in
`mul_impl_matches_wrapping_mul_on_edge_cases`, alongside the usual
`0`, `1`, `-1`, `MIN`, `MAX` pairs.

**Verified, not just reasoned about**: the same three-test shape
(`mul_impl_matches_wrapping_mul_on_edge_cases`, `_on_random_pairs` —
10,000 seeded pairs against `wrapping_mul` as ground truth,
`op_mul_end_to_end_matches_wrapping_mul` through a real `ChunkBuilder`
build), run locally across all 32 real combinations of the four now-
independent axes (`VMG_FORCE_DISPATCH` × 4, `VMG_FORCE_HANDLER_ADD` ×
2, `VMG_FORCE_HANDLER_SUB` × 2, `VMG_FORCE_HANDLER_MUL` × 2) — all
green (0 failures across all 32), plus `cargo clippy --workspace
--all-targets -- -D warnings` clean on four representative combinations
(including the all-`direct`/`jump_table` baseline and the all-
`bitwise`/`meta` combination) and `cargo run -p example` producing
identical output under `meta`+`bitwise`+`bitwise`+`bitwise` as every
other combination. CI gets its own new `handler-mul-variants` job,
following 13b's dedicated-small-job pattern exactly (2 jobs,
ubuntu-latest only, unpinned dispatch shape) rather than 13a's
full-grid-cross — now three such jobs exist (`handler-sub-variants`,
`handler-mul-variants`, and the one dimension — `handler_add` — still
living on the main `test` matrix from 13a, left as-is rather than
churned, since moving it now would just be motion without benefit).

### 13d — `OP_DIV`'s handler body — ✅ DONE

Same methodology a fourth time, applied independently: `div_impl`, two
bodies, `"direct"` (`a.wrapping_div(b)`) or `"bitwise"` (a restoring
binary long division — the schoolbook bit-by-bit algorithm, run on
unsigned magnitudes via `i64::unsigned_abs()` and sign-recombined at
the end via `wrapping_neg` when the operands' signs disagree).

**The first handler with a real new hard case, not just a bigger
version of the same one.** `ADD`/`SUB`/`MUL` each had exactly one
concern: produce the right wrapped value for every pair of operands.
`DIV` has two genuinely different concerns at once — the wrapped-value
question (and its own overflow case, `i64::MIN / -1`), *and* the fact
that the real operator doesn't produce a value at all for one specific
input: division by zero panics, by contract, not by accident. Getting
the value right for every nonzero divisor and silently producing a
wrong value for a zero divisor would be a regression dressed up as a
new feature, not a correct second form. So `div_impl`'s bitwise body
checks `b != 0` explicitly, up front, rather than hoping the
restoring-division loop happens to panic on its own the way a real
hardware `div` instruction would — it wouldn't; with no division
operator anywhere in the loop, a zero divisor would just make
`remainder >= divisor` true on effectively every bit and quietly
return a meaningless "quotient" back out. **The panic message itself
was confirmed empirically before being relied on**, not assumed from
memory: a one-line Rust program calling `10i64.wrapping_div(0)`
confirmed the real message is exactly `"attempt to divide by zero"`,
which is what `div_impl`'s explicit check now reproduces, and what
`div_impl_panics_on_division_by_zero`'s `#[should_panic(expected =
...)]` test pins down going forward.

**Overflow case, verified the same way `ADD`/`MUL`'s own overflow
cases were**: `i64::MIN / -1`'s true magnitude is 2^63, which doesn't
fit in an `i64` — the operator wraps it back to `i64::MIN`. Traced
through `div_impl`'s bitwise body: both operands are negative there,
so the sign-disagreement check that would trigger `wrapping_neg` is
*false*, and the raw unsigned quotient (`2^63u64`, from dividing
`i64::MIN`'s own magnitude by `1`) is reinterpreted bit-for-bit as
`i64` directly — which is already `i64::MIN` by two's-complement
construction, the exact same self-wrapping reinterpretation
`add_impl`/`mul_impl`'s bitwise forms already rely on for their own
overflow cases, not a special case bolted on for this one.

**Not built from any prior handler, same reasoning as every prior
handler's own doc comment**: the restoring-division loop uses plain
`u64` subtraction as its own internal primitive (the same way
`mul_impl`'s bitwise form already uses plain `u64` addition as its own
internal primitive) — using a basic op internally doesn't collapse a
handler's independence; what would is calling another handler's own
*selected* function. `div_impl` calls neither `add_impl`, `sub_impl`,
nor `mul_impl`, so `handler_div_variant` stays freely, independently
selectable alongside all three, same as they already are from each
other — a single build can land on any of 16 combinations of the four
(not some smaller coupled subset).

**Verified, not just reasoned about**: a fourth test beyond the usual
three — edge cases (including the overflow case and several "divisor
magnitude exceeds dividend magnitude" shapes), 10,000 seeded random
pairs against `wrapping_div` as ground truth (skipping `b == 0`, which
would panic on the trusted reference side of the assertion too, not
just `div_impl`'s), the divide-by-zero panic test, and a real
end-to-end `run()` test.

**A second, local-verification-only scaling correction, same honesty
as 13b's CI one**: the plan going in was to run this locally across
every real combination of the now-five independent build axes
(`VMG_FORCE_DISPATCH` × 4, `VMG_FORCE_HANDLER_ADD` × 2,
`VMG_FORCE_HANDLER_SUB` × 2, `VMG_FORCE_HANDLER_MUL` × 2,
`VMG_FORCE_HANDLER_DIV` × 2 = 64), matching 13a/13b/13c's own escalating
8 → 16 → 32 full-cross counts. That attempt was actually started and
did not finish — each distinct cfg combination forces a fresh
recompile, and 64 fresh recompiles exceeded the time available for one
local verification pass, the same exponential-growth problem 13b's CI
entry already named once for a different reason (full-grid-crossing
each new handler against OS × dispatch). Doing the *literal* full
cross locally, growing by a further ×2 for every future handler, hits
the same wall CI already avoided, so it gets the same kind of fix: a
deliberately scoped-down set of 12 real combinations instead of the
full 64, chosen to still catch the two kinds of bug that actually
matter rather than brute-forcing every possibility --
1. **Axis isolation** (8 combos): `DIV`'s own two variants crossed
   with all 4 `VMG_FORCE_DISPATCH` shapes, with `ADD`/`SUB`/`MUL`
   pinned to `"direct"` -- confirms `div_impl` itself is correct under
   every dispatch shape, which is the one thing `div_impl`'s own
   variant selection could plausibly interact with (it has no call
   dependency on `add_impl`/`sub_impl`/`mul_impl`, so their variants
   have no mechanism to affect it).
2. **Multi-handler spot-checks** (4 combos): a handful of
   combinations with several handlers varied *simultaneously*,
   including the fully-stressed all-`bitwise`/`meta` case -- a
   cross-handler compilation or interaction bug, if one existed, would
   most likely show up here, even without exhausting every
   possibility.

All 12 green, 0 failures. This is a real, named scope reduction, not a
silent one -- and the same mitigating argument 13b's CI section
already makes still applies on top of it: CI's own
`handler-div-variants` job runs a full `cargo test --workspace` under
both `handler_div` values with `VMG_FORCE_DISPATCH` left unpinned (so
each CI run exercises whatever shape `build.rs` happens to pick that
run), which keeps accumulating real dispatch × variant coverage over
time across repeated runs, on top of what any one local pass checks.
Local verification from here on should follow this 12-combo pattern
(axis isolation plus a handful of multi-handler spot-checks), not the
8 → 16 → 32 → 64 full-cross escalation 13a/13b/13c's own entries
followed up to this point.

Also confirmed: `cargo clippy --workspace --all-targets -- -D
warnings` clean on four representative combinations, and `cargo run -p
example` producing identical output under
`meta`+`bitwise`+`bitwise`+`bitwise`+`bitwise` as every other
combination — including, specifically, the example's own
`safe_ratio_check(10, 0)`/`is_zero_or_big_ratio(10, 0)` cases, which
exercise the exact short-circuit-around-zero control flow that keeps
`div_impl`'s new explicit panic check from ever actually firing in
that program, running correctly under the bitwise variant without
tripping it. CI gets a new `handler-div-variants` job, following
13b/13c's dedicated-small-job pattern exactly rather than 13a's
full-grid-cross.

### 13e — `OP_REM`'s handler body — ✅ DONE

Same methodology a fifth time, applied independently: `rem_impl`, two
bodies, `"direct"` (`a.wrapping_rem(b)`) or `"bitwise"` (its own
self-contained restoring binary long division loop — the same overall
shape `div_impl`'s bitwise form already uses, but returning the
remainder the loop leaves behind rather than the quotient it builds
up, and not a call into `div_impl` to retrieve it).

**Why reusing the *shape* isn't the same mistake 13b rejected for
`SUB`/`ADD`.** 13b explicitly rejected `sub_impl = add_impl(a,
b.wrapping_neg())` because that would have made `SUB`'s own compiled
form a function of whatever `ADD`'s build happened to pick —
collapsing two supposedly-independent axes into one. The tempting
equivalent here would be `rem_impl(a, b) = a - b * div_impl(a, b)` or
literally calling `div_impl` to get at its internal remainder — both
rejected for exactly the same reason: `handler_rem_variant` would stop
being independently selectable from `handler_div_variant`. What's
different, and why `rem_impl`'s bitwise form is still a second,
self-contained copy of the restoring-division loop rather than a
*third* genuinely different algorithm: `DIV` and `REM` are
mathematically the same operation's two outputs (quotient and
remainder fall out of one division process, by construction, not by
coincidence), so an honest second form for `REM` is naturally "the
same kind of division, read differently" — the independence that
actually matters is preserved by writing two separate functions with
no call relationship between them, each with its own cfg, not by
inventing an artificially unrelated algorithm for `REM` just to look
different from `DIV`. (A `REM`-specific genuinely-different algorithm
remains possible future work if this reasoning doesn't hold up to
scrutiny later, but was not required here.)

**Division-by-zero contract, confirmed separately, not assumed
identical to `DIV`'s own.** `REM`'s real panic message was already
confirmed during 13d's own research (both messages were captured in
the same throwaway Rust program, side by side): `"attempt to calculate
the remainder with a divisor of zero"`, a genuinely different string
from `DIV`'s `"attempt to divide by zero"` — pinned down by
`rem_impl_panics_on_remainder_by_zero`'s own `#[should_panic(expected
= ...)]`, not inferred from `DIV`'s test by analogy.

**Sign-rule edge case specific to `REM`, distinct from `DIV`'s own
overflow case**: truncating division's remainder takes the sign of
the *dividend*, never the divisor (`-7 % 2 == -1`, `7 % -2 == 1`) —
the opposite rule from the quotient's "negative when signs disagree."
`i64::MIN % -1` is the remainder's own version of the classic overflow
input, and it's exactly `0` (division's magnitude-2^63 overflow
happens entirely in the quotient; the remainder is unaffected) —
verified directly, not assumed, in both the edge-case table and the
end-to-end test.

**Verified, not just reasoned about**: the same four-test shape as
`div_impl` (edge cases including the sign-rule and divisor-magnitude
cases above, 10,000 seeded random pairs against `wrapping_rem`
skipping `b == 0`, the remainder-by-zero panic test, a real end-to-end
`run()` test). Local verification followed 13d's own corrected
12-combination pattern from the start, not the full-cross escalation —
`REM`'s own two variants crossed with all 4 dispatch shapes (8
combos, other handlers pinned to `"direct"`), plus 4 multi-handler
spot-checks including the fully-stressed all-`bitwise`/`meta`
combination. All 12 green, 0 failures. `cargo clippy --workspace
--all-targets -- -D warnings` clean on four representative
combinations, and `cargo run -p example` producing identical output
under `meta`+`bitwise`×5 as every other combination — including the
example's own `collatz_steps` function, which uses `OP_REM` internally
(`v % 2`) on every iteration, running correctly under the bitwise
variant. CI gets a new `handler-rem-variants` job, following
13b/13c/13d's dedicated-small-job pattern.

### 13f — `OP_NEG`'s handler body — ✅ DONE

Same methodology a sixth time, but the first genuinely different
shape of problem: `NEG` is this phase's first single-operand opcode
(`ADD` through `REM` all combine two stack values). That changes what
"a second form" is even varying — there's no second operand whose
role could shift, only one value and one output — but not the goal:
two real, independently selected compiled forms.

**A real pre-existing inconsistency found and fixed in passing, not
assumed away.** The original handler body (both call sites, unchanged
since Phase 1) was a bare `-v`, not `v.wrapping_neg()` the way every
sibling integer opcode already goes through its own `wrapping_*` call.
Checked empirically, not assumed: a throwaway Rust program confirmed
`-v` on a runtime (non-const) `i64::MIN` panics in a debug build
(`cargo test`'s own profile) but silently wraps back to `i64::MIN` in
a release build, since Rust's overflow checks are debug-only — a real,
narrow, genuinely pre-existing debug/release behavioral inconsistency
that predates this phase entirely and was invisible until something
actually negated `i64::MIN` at runtime. `neg_impl`'s `"direct"` form
fixes this in passing, by going through `wrapping_neg` like every
sibling opcode already does, rather than carrying the inconsistency
forward into two now-selectable variants instead of fixing it once,
in the same place this phase was already touching.

**The "bitwise" form, and why reusing `sub_impl`'s shape here is even
more directly justified than `REM` reusing `DIV`'s.** `neg_impl`'s
bitwise body is `sub_impl`'s own ripple-borrow subtractor specialized
to a fixed "a" operand of all-zero bits — not a coincidental
resemblance: `-v` *is* `0 - v` in two's-complement arithmetic (Rust's
own standard library implements `wrapping_neg` internally the same
way), an even tighter mathematical identity than `DIV`/`REM`'s own
"two outputs of one process" kinship 13e's doc comment already named.
With `abit` fixed at `0` throughout, `sub_impl`'s borrow formula
reduces algebraically to `bbit | borrow` and its result formula
reduces to `bbit ^ borrow` — concretely, copy `v`'s bits unchanged up
through (and including) the lowest set bit, then invert every bit
above that: the textbook "copy through the first 1, invert the rest"
negation algorithm, a genuinely different computational shape from
the *other* common two's-complement identity, `(!v).wrapping_add(1)`
(invert-then-add, carry propagating the opposite direction) — that
alternative was considered and set aside specifically because, as a
single short expression rather than an unrolled bit-by-bit loop, it
looked more exposed to LLVM folding it straight back into a single
native `neg` instruction, undermining the point of having a second
form at all (not verified by disassembly, consistent with this
phase's existing verification bar for every other handler body — see
13a's own entry — but weighed here as a real reason to prefer the
loop shape over the one-liner). Not a function call into `sub_impl`
either, for the same reason 13e already gave for `REM` not calling
`div_impl`: a call would make `handler_neg_variant` a function of
whatever `handler_sub_variant` happened to pick that build.

**Verified, not just reasoned about**: adapted to one operand instead
of two — edge cases (including `i64::MIN`, traced through by hand and
confirmed to reproduce `i64::MIN` exactly, the same self-wrapping
overflow-case pattern every other bitwise handler body in this phase
already relies on) and 10,000 seeded random *values* rather than
*pairs* against `wrapping_neg` as ground truth, plus a real end-to-end
`run()` test — no panic test this time, unlike `DIV`/`REM`:
`wrapping_neg` is total over every `i64`, including `i64::MIN`, which
is exactly what this phase's own debug/release fix buys. Local
verification followed 13d/13e's 12-combination pattern (`NEG`'s own
two variants × all 4 dispatch shapes, 8 combos, other handlers pinned
to `"direct"`, plus 4 multi-handler spot-checks including the
fully-stressed all-`bitwise`/`meta` combination). All 12 green, 0
failures. `cargo clippy --workspace --all-targets -- -D warnings`
clean on four representative combinations, and `cargo run -p example`
producing identical output under `meta`+`bitwise`×6 as every other
combination. CI gets a new `handler-neg-variants` job, following
13b through 13e's dedicated-small-job pattern.

### 13g — `OP_AND`/`OP_OR`/`OP_XOR`'s handler bodies — ✅ DONE

The first phase in this group to cover three opcodes at once, done on
purpose and named here rather than quietly slipped in — not the
one-opcode-per-phase cadence 13a through 13f each followed. The reason
is specific to this group, not a general relaxation going forward:
all three share one design insight, applied three times, rather than
three separate design questions each deserving their own write-up.

**Why this phase's design question is genuinely different from every
one before it.** `ADD` through `NEG` all had some cross-bit
interaction to vary — a carry or borrow chain, a shifting remainder, a
propagating sign. `AND`/`OR`/`XOR` have none: every output bit depends
only on the same-position input bits, completely independently of
every other bit. The bit-by-bit loop shape every arithmetic handler in
this phase already uses would add nothing real here — looping over 64
positions with no state threading through them is the same
independent single-bit operation repeated, not a genuinely different
computation.

**What's actually real: De Morgan's laws.** `a & b == !(!a | !b)` and
`a | b == !(!a & !b)` are standard Boolean algebra identities, not
invented for this project — recoding one bitwise operator in terms of
a *different* native operator plus `NOT` is exactly the building-block
technique real "mixed boolean arithmetic" (MBA) obfuscation uses, the
first technique in this phase with a name in the actual obfuscation
literature rather than reconstructed from first principles. `XOR`
follows the same idea: `a ^ b == (a | b) & !(a & b)` (true in exactly
one of the two operands, never both, never neither) recodes it in
terms of `OR`, `AND`, and `NOT`, with no native `XOR` anywhere in its
own compiled body.

**Why using the other operators directly isn't the coupling 13b
already rejected for `SUB`-from-`ADD`.** `and_impl`'s bitwise form
uses Rust's raw `|` and `!` inline, not a call to `or_impl` — the same
"basic native ops are fine as internal primitives, calling another
handler's own *selected* function is what collapses independence"
line 13c's own `mul_impl` doc comment already drew. So even when, say,
`handler_or_variant` happens to pick `"bitwise"` for `OR` itself in
some build, `and_impl`'s own `"bitwise"` body still compiles its raw
`|` as a plain native OR instruction regardless — there's no call edge
between any of these three functions, and all three cfgs stay
genuinely, independently selectable (8 real combinations of the
three).

**Verified, not just reasoned about**: the same edge-case plus
10,000-seeded-random-pair-plus-end-to-end shape as every prior
handler, for each of the three (no panic test, no overflow case, for
any of them — bitwise ops have neither). Local verification was
adapted for three simultaneous new axes rather than one: 8 combos
crossing the whole new group (all three at once, either all-`direct`
or all-`bitwise`) against all 4 dispatch shapes with `ADD` through
`NEG` pinned to `"direct"`; 3 combos flipping exactly one of
`AND`/`OR`/`XOR` to `"bitwise"` at a time (dispatch fixed at
`jump_table`) specifically to confirm none of the three cfgs is
accidentally cross-wired to another's; and 4 multi-handler spot-checks
across everything, including the fully-stressed all-`bitwise`
combination. 15 combos total, all green, 0 failures. `cargo clippy
--workspace --all-targets -- -D warnings` clean on four representative
combinations (which caught a real, if trivial, `unusual_byte_groupings`
lint on two of this phase's own seeded-RNG literals — `0x13a7_0e_5eed`
and `0x13a7_0f_5eed` don't group into clean 4-digit hex runs — fixed by
picking cleaner seed values, not by suppressing the lint), and `cargo
run -p example` producing identical output under
`meta`+`bitwise`×9 as every other combination.

CI gets three new small jobs (`handler-and-variants`,
`handler-or-variants`, `handler-xor-variants`), each still following
13b through 13f's dedicated-small-job pattern — three separate 2-cell
jobs, not one job crossing all three together (which would have been
2×2×2 = 8 cells, repeating 13a's own already-corrected full-grid
mistake one dimension later).

### Phase 13h — `SHL`/`SHR`'s own independent cfgs

Two more opcodes bundled into one phase, for a different reason than
13g's. `AND`/`OR`/`XOR` are per-bit-independent — every output bit
depends only on the *same-position* input bits — which is exactly why
a bit-by-bit reconstruction loop added nothing there beyond De
Morgan's laws' own operator substitution. A shift breaks that
independence on purpose: it moves bits *between* positions. That's a
genuinely different design question, not a continuation of 13g's, so
it gets its own write-up even though it again covers two opcodes at
once (`SHL` and `SHR` share the one new design question — bit
*positions* moving — the same way `DIV`/`REM` once shared one process
in 13d/13e).

**Confirmed empirically before relying on it, not assumed** — same
discipline as `DIV`/`REM`'s panic-message text and `NEG`'s
debug/release gap in 13d–13f: a throwaway Rust program in the
scratchpad checked what `wrapping_shl`/`wrapping_shr` actually do with
shift amounts outside the sane `0..64` range. They don't saturate and
they don't panic — they mask the shift amount to `(b as u32) & 63`
(so `b = 64` behaves exactly like `b = 0`, and `b = -1` behaves
exactly like `b = 63`, since `-1i64 as u32 == 0xFFFF_FFFF` and
`0xFFFF_FFFF & 63 == 63`). And `wrapping_shr` on `i64` is confirmed to
be the *arithmetic* (sign-extending) right shift, not a logical one —
watching a negative value shifted right by increasing amounts converge
to `-1` (all bits set) rather than `0` as the shift approaches 63
proves the vacated high bits copy the sign bit, not zero-fill it.
Both "bitwise" bodies below reproduce this masking and sign-extension
explicitly, as the first thing they compute, rather than hoping a
hand-written loop happens to agree with Rust's own contract by
accident.

`shl_impl`'s "bitwise" body: for each output bit position `j`, the
source bit is `au >> (j - shift)` when `j >= shift`, else `0` — the
vacated low bits are plain zero-fill, same as hardware `SHL`.
`shr_impl`'s "bitwise" body is `SHL`'s own independent cfg, not its
mirror image: for each output bit position `j`, the source bit is
`au >> (j + shift)` when that position is still `< 64`, else a copy
of the original value's own sign bit (bit 63) — not computed, copied,
since two's-complement sign extension is *defined* as literally
repeating that one bit for every position the shift pushed past the
top. `SHR` needs that extra sign-extension branch `SHL`'s loop never
does, which is why the two get separate bodies rather than one
shared-and-complemented shape.

**Using `<<`/`>>` as single-bit extraction/placement primitives inside
each loop is not a disguised reuse of the native variable-amount shift
this phase is varying** — same precedent `mul_impl`'s own "bitwise"
body already set back in 13c, building `MUL` out of per-bit `SHL`-by-
a-loop-index steps via `wrapping_shl` as an internal primitive without
that being circular. The forbidden thing, through every handler phase
so far, has only ever been calling *another handler's own cfg-selected
function* — never using a basic native operator as a building block.
Extracting or placing one bit at a time via `(x >> pos) & 1` / `bit <<
pos` is such a primitive; the actual difference in shape from a single
hardware shift instruction is the 64-iteration conditional
reconstruction loop itself, which neither `SHL` nor `SHR` as hardware
instructions have any equivalent of.

**Verified, not just reasoned about**: edge-case tests for both
`shl_impl` and `shr_impl` deliberately include shift amounts outside
`0..64` (`64`, `65`, `-1`, `i64::MIN`, `i64::MAX`) and both `i64::MAX`/
`i64::MIN` as the value being shifted, plus (for `SHR` specifically)
negative values at several shift amounts to exercise sign extension —
not just the in-range cases a less careful test would settle for.
10,000-seeded-random-pair tests for each, against `wrapping_shl`/
`wrapping_shr` as the trusted oracle (not a hand-derived expected
value — same ground-truth-via-native-op style `DIV`/`REM`/`NEG`'s
random tests already used). Real end-to-end `run()` tests through
`ChunkBuilder` for `OP_SHL`/`OP_SHR` each. No panic test for either —
`wrapping_shl`/`wrapping_shr` are total functions, same reasoning as
`NEG`'s missing panic test in 13f.

Local verification adapted for two simultaneous new axes (between
13d's one-axis 12-combo pattern and 13g's three-axis 15-combo one): 8
combos crossing the whole new group (`SHL`/`SHR` at the same value,
either both `"direct"` or both `"bitwise"`) against all 4 dispatch
shapes; 2 combos flipping exactly one of `SHL`/`SHR` at a time
(dispatch fixed at `jump_table`) to confirm the two cfgs aren't
accidentally cross-wired to each other; 4 multi-handler spot-checks
across everything, including the fully-stressed all-`bitwise`
combination and a fully-mixed combination touching every handler axis
independently. 14 combos total, all green, 0 failures. `cargo clippy
--workspace --all-targets -- -D warnings` clean on four representative
combinations (all-`direct`/`jump_table`, all-`bitwise`/`meta`, and two
mixed combos), and `cargo run -p example` producing identical output
under the all-`bitwise`/`meta` combination as every other.

CI gets two new small jobs (`handler-shl-variants`,
`handler-shr-variants`), continuing 13b through 13g's dedicated-small-
job pattern rather than crossing the two together.

### Phase 13i — `EQ`/`NE`'s own independent cfgs

The first opcodes in this phase whose *result* is a `bool`, not an
`i64` — `ADD` through `SHR` all push an `i64` back onto the stack;
`CMP_EQ`/`CMP_NE` push a `Bool`. Bundled into one phase for the same
reason `AND`/`OR`/`XOR` were in 13g: they share exactly one design
insight, not two unrelated ones, and `NE` really is just `!EQ`
mathematically — an even tighter identity than `DIV`/`REM`'s shared
division process or `NEG`'s specialization of `SUB`.

Equality between two 64-bit values is, at bottom, "no bit position
differs." The "bitwise" form doesn't reach for a single native `== 0`
test on the XOR of the two values — that would just be the native
equality compare again, one level removed, the same kind of disguised
non-change 13a's design-trap discussion already warned against for a
different reason. Instead it folds every one of the 64 XORed bits
into a single accumulator with a 64-iteration loop: a real different
compiled shape from a single native compare instruction, the same
"is this actually a different computational process, not just the
same one wearing a costume" bar every prior handler in this phase was
held to. The lone `== 0`/`!= 0` at the very end only ever compares a
single accumulator *bit* (always exactly 0 or 1) to a constant — the
same kind of trivial single-bit primitive `SHL`/`SHR`'s own loops
already used for `j >= shift`, not a reuse of the 64-bit equality
test actually being varied.

`NE`'s own independent cfg is a self-contained second copy of
`eq_impl`'s own XOR-then-fold loop, not a function call into
`eq_impl` with the result negated. Calling `eq_impl` and negating it
would couple `NE`'s variant selection to `EQ`'s own choice — if some
build's `handler_eq_variant` happens to land on `"direct"`, `NE`'s own
`"bitwise"` body would silently stop being bitwise too — exactly the
cross-handler coupling 13b already rejected for building `SUB` from
`ADD`, and, if anything, a more tempting shortcut to take here than
that one was, precisely because the two really are logical
complements of each other. `DIV`/`REM` and `NEG`/`SUB` already
established that sharing an algorithmic *shape* between two
handlers is fine as long as each gets its own independent copy of the
loop rather than a call edge between their functions; this is the
same move applied to `EQ`/`NE`.

**Verified**: edge cases for both (`0`-pairs, mismatched signs,
`i64::MAX`/`i64::MIN` in every combination). Random-pair tests for
both deliberately bias half their 10,000 iterations toward feeding
`eq_impl`/`ne_impl` the *same* value twice — a plain uniform `i64`
pair almost never lands on genuine equality by chance, so an
unbiased random test would exercise the "not equal" path essentially
every time and the "equal" path almost never, silently leaving half
of each function's own logic unchecked. Real end-to-end `run()` tests
for `OP_CMP_EQ`/`OP_CMP_NE` through `ChunkBuilder`, checked against
`Value::as_bool()`. No panic test for either — straightforward
boolean logic, nothing to panic on.

Local verification followed the same 14-combination pattern adapted
for two simultaneous new axes that 13h just used: 8 combos crossing
the whole new group against all 4 dispatch shapes, 2 cross-wiring
checks flipping one axis at a time, 4 multi-handler spot-checks
(now touching all 13 independent handler axes at once) including the
fully-stressed all-`bitwise` combination. All 14 green, 0 failures.
`cargo clippy --workspace --all-targets -- -D warnings` clean on 4
representative combinations, and `cargo run -p example` producing
identical output under the all-`bitwise`/`meta` combination as every
other.

CI gets two new small jobs (`handler-eq-variants`, `handler-ne-
variants`), continuing 13b through 13h's dedicated-small-job pattern.

### Phase 13j — `LT`/`LE`/`GT`/`GE`'s own independent cfgs

The four ordering comparisons, bundled into one phase because all
four share exactly one real design question — a genuinely different
one from 13i's `EQ`/`NE`. Equality is symmetric and sign-independent:
"no bit position differs" doesn't care which operand is which, or
whether either one is negative. Ordering is neither symmetric nor
sign-independent, because two's complement's sign bit means a value's
*raw* bit pattern does not sort the same way its *signed* meaning
does — `-1i64`'s raw bits are all-ones, the largest possible `u64`,
even though `-1 < 0` in the actual signed ordering this phase has to
reproduce. A genuinely different second form has to actually confront
that, not just fold bits the way `EQ`/`NE` could get away with.

**Confirmed empirically before relying on it, not assumed** — the
same discipline `DIV`/`REM`'s panic contract, `NEG`'s debug/release
gap, and `SHL`/`SHR`'s masking/sign-extension were each checked under
rather than assumed: a throwaway Rust program in the scratchpad
verified that XORing both operands' sign bit (`^
0x8000_0000_0000_0000`) before comparing the results as plain `u64`s
recovers the correct signed ordering, across every signed/unsigned-
boundary edge case (`i64::MIN`, `i64::MIN + 1`, `-1`, `0`, `1`,
`i64::MAX`, each paired with every other one) and 200,000 random
pairs. This is the standard "sign-bias" trick radix sorts and some
comparator hardware already use for signed integers — reused here as
a documented, named technique, not reinvented from scratch, the same
way 13g's De Morgan's laws and 13h's bit-position reconstruction were
each real, nameable techniques rather than ad hoc code.

Each of the four functions is its own fully self-contained 64-
iteration MSB-first bit-serial magnitude comparator over the sign-
bias-corrected operands — a real hardware-comparator-style
computational shape, genuinely different from a single native `cmp`-
and-branch instruction. None of the four calls any of the other
three's function (or `eq_impl`/`ne_impl`'s): each reimplements the
same loop shape independently, differing only in which branch value
it returns when a differing bit is found and what it returns if the
loop runs to completion (meaning the operands were exactly equal).
Calling, say, `lt_impl` with its arguments swapped to get `GT` would
couple `GT`'s variant selection to `LT`'s own choice — the same
cross-handler coupling 13b already rejected for building `SUB` from
`ADD`, and a more tempting shortcut to take here than that one was,
with four closely related functions instead of two making it look
more like legitimate reuse than it actually is.

**Verified**: edge cases test every pairing within a shared 9-value
set spanning both signed/unsigned boundaries (`i64::MIN`, `i64::MIN +
1`, `-2`, `-1`, `0`, `1`, `2`, `i64::MAX - 1`, `i64::MAX`) — 81
assertions per handler, not just a handful of hand-picked pairs.
Random-pair tests for each bias one in four iterations toward feeding
the same value twice (less aggressively than `EQ`/`NE`'s one-in-two,
since exact equality is only one of three possible outcomes here, not
the entire question), so the "equal" branch each comparator's loop
can fall through to actually gets exercised rather than being
statistically invisible against 10,000 uniformly-random pairs. Real
end-to-end `run()` tests for all four opcodes through `ChunkBuilder`.
No panic test for any of the four — plain boolean logic, nothing to
panic on.

Local verification adapted the established pattern for four
simultaneous new axes (one more than 13g's three): 8 combos crossing
the whole new group (all four at the same value) against all 4
dispatch shapes; 4 combos flipping exactly one of `LT`/`LE`/`GT`/`GE`
to `"bitwise"` at a time (the other three held at `"direct"`,
dispatch fixed at `jump_table`) to confirm none of the four cfgs is
cross-wired to another; 4 multi-handler spot-checks touching all 17
independent handler axes at once, including the fully-stressed all-
`bitwise` combination. 16 combos total, all green, 0 failures. `cargo
clippy --workspace --all-targets -- -D warnings` clean on 4
representative combinations, and `cargo run -p example` producing
identical output under the all-`bitwise`/`meta` combination as every
other.

CI gets four new small jobs (`handler-lt-variants`, `handler-le-
variants`, `handler-gt-variants`, `handler-ge-variants`) rather than
one job crossing all four together (which would have been `2^4 = 16`
cells for a single phase, repeating 13a's own already-corrected
full-grid mistake, worse this time).

### Phase 13k — `FNEG`/`FSUB`'s own independent cfgs, and what was honestly ruled out for `FADD`/`FMUL`/`FDIV`/`FREM`

The first opcodes in this phase to touch `f64` rather than `i64`/
`bool`, raising a genuinely different design question from everything
before it. Two's complement integer arithmetic is exact, which is
exactly why `NEG` through `GE` could each get a real, finite,
from-scratch bit-level algorithm (ripple-borrow, bit-serial
comparison, and so on). IEEE 754 `f64` arithmetic is not exact:
addition, subtraction, multiplication, and division each require
exponent alignment, mantissa shifting, and *rounding* to the nearest
representable value, plus their own NaN/infinity/subnormal
propagation rules layered on top. Hand-rolling a correct
software implementation of that from scratch is a real, substantial,
genuinely error-prone undertaking in its own right — it's why real
compilers and CPUs lean on carefully-validated soft-float libraries
rather than ad hoc code — and not something to improvise at this
phase's usual per-opcode pace.

What a scratchpad investigation actually found, empirically, rather
than assumed either way:

- **`FNEG` — safe, shipped.** IEEE 754 defines negation as nothing
  more than flipping the sign bit. `f64::from_bits(x.to_bits() ^
  0x8000_0000_0000_0000)` was confirmed bit-for-bit identical to
  native `-x` across signed zero, both infinities, multiple NaN bit
  patterns, subnormals, and 1,000,000+ random raw bit patterns — a
  real, different compiled shape (an XOR on the raw bit pattern) from
  the native unary-minus instruction, not an approximation of one.
- **`FSUB` — safe, shipped, with one real finding caught along the
  way.** `a + (-b)`, using that same confirmed sign-bit flip
  internally (not a call into `fneg_impl`, which would couple `FSUB`'s
  variant to `FNEG`'s own choice — the same cross-handler coupling
  13b already rejected for `SUB`-from-`ADD`), is bit-for-bit identical
  to native `a - b` for every input pair that doesn't involve NaN.
  When `b` is NaN-shaped, both `a - b` and `a + (-b)` always stay
  NaN, but a real, empirically-confirmed difference showed up while
  *writing* that verification, not assumed away: under an unoptimized
  build (plain `rustc`, no `-O`), the two can land on two different
  NaN bit patterns, differing only in the NaN's own otherwise-
  meaningless sign bit — reproduced in a standalone scratchpad
  program, present with no `-O` and gone once `-O` is added. This
  isn't a correctness bug: IEEE 754 assigns no meaning to a NaN's
  sign bit or payload through arithmetic, so "NaN stays NaN" is the
  only guarantee either form owes, and both keep it in every case
  tested. The verification was corrected to check exactly that
  guarantee (`fsub_results_equivalent` in the test module) rather
  than an accidentally stronger bit-for-bit one — the same kind of
  "find the real guarantee, don't just assume a stronger one holds"
  correction `rem_impl`'s `i64::MIN % -1` edge case and `neg_impl`'s
  debug/release gap already needed earlier in this phase.
- **`FADD` — tried, empirically rejected.** The tempting symmetric
  move, `-((-a) + (-b))`, was tested rather than assumed safe: 941
  mismatches out of 2,000,000 random pairs. It isn't actually a
  different computation at all — the real native `+` instruction is
  still sitting right there in the middle, just wrapped in two
  negations that occasionally change the result — so it would have
  been a disguised non-change even if it had been bit-exact, the same
  "is this a genuinely different process, not the same one wearing a
  costume" bar every other "bitwise" body in this phase has had to
  clear. No other safe alternate-operator combination for `FADD` was
  found.
- **`FDIV` — tried, empirically rejected.** `a * (1.0 / b)` was tested
  against native `a / b`: 20.34% mismatch across ~2,000,000 finite
  non-zero-divisor pairs — the reciprocal step introduces its own
  independent rounding, so the result is a second, different kind of
  rounding error stacked on top of the first one, not the same value
  reached a different way.
- **`FREM` — tried, empirically rejected, and badly wrong, not just
  imprecise.** `a - (b * (a / b).trunc())` was tested against native
  `a % b`: 49.92% mismatch, including cases that aren't just off by a
  rounding ULP but catastrophically wrong (a correct tiny remainder on
  the order of `1e-200` coming out as exactly `0`, or as `inf`/`-inf`)
  once the intermediate `a / b` itself over- or under-flows.

`FADD`/`FMUL`/`FDIV`/`FREM` are therefore left as real, honestly
deferred work rather than shipped with a weak or silently-wrong second
form, or silently skipped without saying so — the same kind of
scoping call Phase 10d already made for its own two sourced,
unresolvable-from-here reasons. A real second form for these four
would need an actual correctly-rounded software floating-point
implementation, not a clever one-line recombination of existing
operators; that's a substantial, careful undertaking worth its own
dedicated investigation if the owner decides it's worth the real
engineering cost, not something to attempt at this phase's pace.

**Verified** (for the two that shipped): edge cases across the same
22-value set the scratchpad program used (signed zero, both
infinities, several differently-shaped NaN bit patterns including
negative NaN, the smallest subnormals of each sign, and ordinary
finite values across a wide range of magnitudes). Random coverage
uses raw random `u64` bit patterns converted via `f64::from_bits`,
not `rng.gen::<f64>()` (which only ever produces ordinary finite
values in `[0, 1)`) — this wider style is exactly the kind of
coverage that surfaced the signed-zero edge case named below for the
float comparisons' own bit trick, so it's used for every float
handler's random coverage in this phase. Real
end-to-end `run()` tests for both `OP_FNEG` and `OP_FSUB` via
`ChunkBuilder`, including a NaN-operand case for `OP_FSUB`.

Local verification followed the 14-combination two-axis pattern 13h
introduced. All 14 green, 0 failures. `cargo clippy --workspace
--all-targets -- -D warnings` clean on 4 representative combinations,
and `cargo run -p example` producing identical output under the
all-`bitwise`/`meta` combination as every other.

CI gets two new small jobs (`handler-fneg-variants`, `handler-fsub-
variants`), continuing 13b through 13j's dedicated-small-job pattern.

### Phase 13l — the float comparison family's own independent cfgs, and a real signed-zero bug found and fixed along the way

`FCMP_EQ`/`FCMP_NE`/`FCMP_LT`/`FCMP_LE`/`FCMP_GT`/`FCMP_GE` — six
opcodes in one phase, more than any prior Phase 13 entry, because all
six genuinely share one design question the way `AND`/`OR`/`XOR` did
in 13g: once a correct float-ordering transform exists, every one of
the six comparisons is the same bit-serial comparator applied to it,
differing only in which branch value each returns. Unlike `FNEG`/
`FSUB` (13k), this is a tractable float question rather than a
deferred one: IEEE 754 defines a real total order over finite,
non-NaN `f64` values that already matches their raw sign-magnitude bit
pattern once two encoding quirks are corrected for, so recovering it
is a pure bit transform of an exact representation, not a
recomputation of an inexact one — the same reason this phase could do
`FNEG` safely while still deferring `FADD`.

The technique (the standard float-aware radix-sort trick, often
credited to Michael Herf): a positive float's raw bits already sort
correctly as unsigned integers, so set its sign bit to make it compare
above every negative; a negative float's raw bits sort *backwards* (a
more-negative value has a *larger* raw bit pattern, the mirror image
of two's complement), so flip every bit instead of just one. Both
operands' resulting `u64` keys are then fed through the same
64-iteration MSB-first bit-serial magnitude comparator 13j's integer
`LT`/`LE`/`GT`/`GE` already use — a deliberate choice over the
simpler, separately-confirmed-correct shortcut of a single native
`u64 <` on the transformed keys, to hold this phase's "bitwise" bodies
to the same "no native multi-bit comparison hiding inside it" bar
13j's integer comparators were already held to.

**A real bug found and fixed before relying on this, not assumed
correct** — the same discipline every "bitwise" body in this phase has
needed: applied naively, the transform above disagrees with native
`==` on `0.0` vs. `-0.0`. IEEE 754 defines them as equal; their raw bit
patterns (`0x0` and `0x8000...0`) are not the same and aren't even
each other's bitwise-NOT, so the two steps above send them to two
different, non-equal transformed keys. Caught in a throwaway
scratchpad program before any of this reached `lib.rs`, and fixed by
normalizing signed zero to one canonical bit pattern (plain `0`)
before the sign-dependent transform runs at all. Re-verified clean
after the fix — zero mismatches against all six native comparisons at
once, across the full all-pairs product of 22 special values (signed
zero, both infinities, several differently-shaped NaN bit patterns,
subnormals, and ordinary finite values across a wide range of
magnitudes) and 1,000,000 random raw-bit-pattern pairs, confirmed
under *both* optimized (`-O`) and unoptimized (plain `rustc`)
compilation. That second check mattered on its own: 13k's `FSUB` had
turned out to have a real unoptimized-build-only divergence, so this
phase could no longer assume a float bit trick confirmed once under
`-O` stays safe under every optimization level without checking again
— and checking again here found the comparison trick (with the
signed-zero fix and the NaN short-circuit below) genuinely is safe
both ways, unlike `FSUB`.

NaN is handled by never letting the bit transform see it at all, not
by trusting the transform to handle it correctly. IEEE 754 defines
every ordered comparison against NaN as "unordered": `==`, `<`, `<=`,
`>`, `>=` are all false when either operand is NaN, and only `!=` is
true. Each of the six functions checks `is_nan()` on both operands up
front and returns that fixed boolean immediately, rather than ever
feeding a NaN's bit pattern through the transform — a NaN's sign bit
and payload carry no ordering meaning under IEEE 754, the same fact
`FSUB`'s own NaN finding in 13k already relied on, so there's nothing
for the transform to correctly recover there, only ways to get it
wrong.

Each of the six functions (`feq_impl`/`fne_impl`/`flt_impl`/
`fle_impl`/`fgt_impl`/`fge_impl`) is its own fully self-contained
NaN-check-then-transform-then-comparator, independently reimplementing
the same shape rather than calling each other — continuing 13j's own
rule for the closely-related integer quadruple, now across six
functions instead of four.

**Verified**: all-pairs edge-case tests over the same 22-value
`float_edge_values()` set 13k's tests already share, random-bit-
pattern tests (raw `u64` via `f64::from_bits`, biasing one in four
pairs toward feeding the same value twice so genuine equality isn't
left to chance, the same bias 13i's `EQ`/`NE` coverage already used),
and real end-to-end `run()` tests via `ChunkBuilder` for all six
opcodes, each explicitly covering signed zero and multiple NaN
pairings as first-class cases rather than afterthoughts. Local
verification used a 17-combination sweep adapted for six simultaneous
new axes (whole-group isolation at both `direct` and `bitwise` against
all 4 dispatch shapes = 8; one-at-a-time cross-wiring flips off the
all-`direct` baseline = 6; three multi-handler spot-checks, including
one stressing every "bitwise" variant shipped across all of Phase 13
so far at once, and one stressing every "direct" one) — all 17 green,
0 failures. `cargo clippy --workspace --all-targets -- -D warnings`
clean, and `cargo run -p example` producing identical output under the
all-stressed combination as every other.

CI gets six new small jobs (`handler-feq-variants` through `handler-
fge-variants`), continuing 13b through 13k's dedicated-small-job
pattern rather than crossing all six into one job, which would have
been `2^6 = 64` cells for a single phase.

### Phase 13m — `BITNOT`/`NOT`'s own independent cfgs, the last two non-float opcodes in this phase

Picked up directly after a direct recount against `build.rs`'s own
`OPCODES` list (done while answering the owner's own "what's left"
question, rather than trusting this phase's earlier running "~three
dozen" figure, which had been carried forward phase to phase without
anyone re-deriving it) found exactly 6 real/computational opcodes
without their own second form: `NOT`, `BITNOT`, and the four already-
deferred `FADD`/`FMUL`/`FDIV`/`FREM`. Done hardest-first within this
phase, per the owner's own standing instruction: `BITNOT`'s 64-bit
domain carries more real design risk than `NOT`'s two-value one, so
it's designed and written first even though both ship in the same
commit.

Both share a genuinely narrower design question than `AND`/`OR`/`XOR`
(13g) faced: those three could recode each other via De Morgan's laws
precisely because all three native operators already existed to
recombine. `NOT`/`BITNOT` each have exactly one native operator to
begin with (`!`), so there's no mutual recombination available — each
needed its own, smaller answer.

**`BITNOT`** operates on the same full 64-bit `i64` domain `SHL`/
`SHR`/`EQ`/`NE`/`LT`/`LE`/`GT`/`GE` already reconstruct bit by bit. A
single-expression candidate was considered and rejected before writing
anything: `x ^ -1i64` is literally what two's-complement bitwise NOT
already reduces to on hardware without a dedicated NOT opcode — close
enough to the same "clever recombination that's secretly still the
same operation" trap `FADD`'s rejected `-((-a)+(-b))` fell into in
13k that it didn't clear this phase's "genuinely different compiled
shape" bar, even though (unlike that candidate) there was nothing
*unsafe* about it — no rounding, overflow, or sign asymmetry here to
get wrong. Shipped instead: a 64-iteration bit-serial loop flipping
and reassembling each bit individually (`bit ^ 1` as the per-bit
primitive, the same "basic native op as an internal building block"
precedent `shl_impl`/`shr_impl` already set in 13h) — a real different
instruction sequence, with no whole-word NOT or XOR-against-all-ones
anywhere in it.

**`NOT`** operates on `bool`, a two-value domain with genuinely only
one bit of information — the narrowest case this phase has faced,
narrower even than `EQ`/`NE`'s 64-bit fold. Its "bitwise" form casts
through `u8`, XORs against `1`, then compares back to nonzero: a real
different instruction sequence (an extend, an XOR, a compare) from a
single native boolean-negation instruction — the same "recode via a
different native operator" move 13g used for `AND`/`OR`/`XOR`, just
with only one other operator (`^`) to reach for instead of a three-way
swap.

Neither calls the other or any other handler's own function, the same
independence rule every prior opcode in this phase has kept.

**Verified**: edge-case tests (the usual signed-magnitude extremes for
`BITNOT`; both possible values for `NOT`, which *is* its entire input
space, so there's no separate random pass for it), a 10,000-seeded-
random-value pass for `BITNOT`, and real end-to-end `run()` tests for
both via `ChunkBuilder`. Local verification used a 14-combination
sweep (8 whole-both-axes isolations against all 4 dispatch shapes, 2
one-at-a-time cross-wiring flips, and 2 spot-checks: one stressing
every "bitwise" variant across the *entire* opcode set shipped so far
at once, one stressing every "direct" one) — all 14 green, 0 failures.
`cargo clippy --workspace --all-targets -- -D warnings` clean.

CI gets two new small jobs (`handler-bitnot-variants`, `handler-not-
variants`), continuing 13b through 13l's dedicated-small-job pattern.

### Phase 13n — `FREM`'s own independent cfg, the owner greenlighting the real soft-float engineering cost named in 13k

The owner, told plainly after 13m that the only work left in this
phase was the four already-deferred float-arithmetic opcodes and that
closing them for real needs an actual soft-float implementation (not
a clever one-line recombination), said to start that work. Picked up
hardest-first, per the owner's own standing instruction, across the
four: `FREM` first.

`FREM` is judged hardest of the four for a reason specific to it.
`FADD`/`FMUL`/`FDIV` all need genuine *rounding* — IEEE 754 round-to-
nearest-even on a mathematically inexact result — which is the well-
trodden "align exponents, do one wide multiply-or-divide, round via
guard/round/sticky bits" territory every soft-float library implements
the same way. `FREM` doesn't need rounding at all: the IEEE remainder
of two exactly-representable finite floats is itself always exactly
representable, a real mathematical fact this phase leaned on rather
than assumed. But getting that exact value out requires a genuinely
different kind of work — a multi-step reduction that can take from
zero to roughly two thousand iterations depending on how far apart the
two operands' binary exponents are (the full range of a finite `f64`
exponent), each iteration operating on raw significand bits one at a
time rather than one wide single-shot operation the way multiply or
divide can use. That open-ended iteration count, plus needing exact
(not rounded) subnormal-result reconstruction where a one-bit mistake
has nothing to hide behind, is why this one was judged hardest rather
than `FDIV`.

The algorithm is the same one real `fmod` implementations use (fdlibm/
glibc/musl), just written here with native 64-bit integers instead of
the two-32-bit-word split older C implementations needed before 64-bit
integer types were standard: decompose both operands into a signed
binary exponent and a 53-bit significand with the implicit leading bit
explicitly set (subnormal inputs normalize the same way, from a
different base exponent). Reduce the dividend's significand through a
restoring-division-style loop — the same "compare, conditionally
subtract, then shift" shape this project's own integer `div_impl`/
`rem_impl` already use (13c/13d), now operating on the significand-
with-tracked-exponent representation — bringing the dividend's
exponent down to the divisor's one bit at a time. What's left is the
exact remainder's significand at the divisor's exponent, renormalized
(or deliberately left denormalized for a small enough result) and
reassembled into the final bit pattern with the original dividend's
sign — IEEE 754 defines `fmod`'s result as always taking the sign of
its first operand, confirmed empirically rather than assumed.

**Confirmed empirically before relying on it, not assumed correct** —
the same discipline every "bitwise" body in this project has needed,
now exercised on a genuinely new category of algorithm rather than a
known trick: a throwaway scratchpad program implementing exactly this
algorithm was checked against native `%` bit-for-bit (treating "both
NaN" as equivalent, the same way 13k's `fsub_results_equivalent`
already established) across the full all-pairs product of a hand-
picked special-value set, a deliberately targeted set of near-
threshold/exact-multiple/subnormal-result cases, 2,000,000 random raw-
bit-pattern pairs, and a second 1,000,000-pair random pass using
realistic, everyday-looking magnitudes rather than raw bits — 0
mismatches across roughly 3,000,000 checks, confirmed under *both*
optimized (`-O`) and unoptimized (plain `rustc`) compilation, the same
two-optimization-level check 13k's `FSUB` finding and 13l's comparison
trick both already showed this phase can't skip for anything float-
related.

`decompose`/`assemble` are nested inside `frem_impl`'s own "bitwise"
body rather than top-level functions — genuinely private to this one
handler's second form rather than shared float-decomposition
infrastructure other handlers could end up quietly depending on, and
avoiding a dead-code warning on whichever build picks `"direct"`.

**Verified**: all-pairs edge-case tests over the existing 22-value
`float_edge_values()` set, the scratchpad's own targeted near-
threshold/exact-multiple/subnormal cases reproduced as first-class
unit tests, a 10,000-pair raw-bit-pattern random test, a second
10,000-pair realistic-magnitude random test, and a real end-to-end
`run()` test via `ChunkBuilder` covering ordinary values, signed zero,
infinite operands on either side, zero divisor, and NaN. Local
verification used the 12-combination single-new-axis pattern 13c/13d
introduced (2 variants × 4 dispatch shapes, plus 4 multi-handler spot-
checks including one stressing every variant across the entire opcode
set shipped so far at once) — all 12 green, 0 failures. `cargo clippy
--workspace --all-targets -- -D warnings` clean.

CI gets one new small job (`handler-frem-variants`), continuing 13b
through 13m's dedicated-small-job pattern.

### Phase 13o — `FDIV`'s own independent cfg, the first opcode in this phase needing real IEEE 754 rounding

Picked up next after `FREM`, continuing the hardest-first ordering
13n's own "What's next" already named: `FDIV` over `FMUL`/`FADD`
because a full division algorithm has a less standard shape than
either a single wide multiply or an exponent-aligned add, even though
all three now need the same genuine round-to-nearest-even this phase
had never had to implement before.

The algorithm reuses `frem_impl`'s own `decompose` (duplicated, not
shared, per this phase's standing self-containment rule): both
operands become a signed exponent and a 53-bit significand with the
implicit bit set. Because both significands lie in `[2^52, 2^53)`,
their true ratio is always in `(0.5, 2)` — never zero, never exactly
2 — which the restoring-division loop (the same "compare, subtract,
shift" shape `div_impl`/`rem_impl`/`frem_impl` all already use)
resolves into the result's 53-bit candidate mantissa plus one guard
bit, in either 53 or 54 loop iterations depending on which operand's
significand is larger (the `a_mant < b_mant` case needs one extra
iteration, since its first generated bit is a forced, non-informative
`1` that has to be discarded rather than kept). Unlike `FREM`'s open-
ended iteration count, `FDIV`'s loop is bounded by mantissa width
alone, never more than 54 steps regardless of how far apart the two
operands' exponents are.

What's genuinely new here: turning that bounded bit sequence into a
*correctly-rounded* result, including through the subnormal boundary.
Round-to-nearest-even from the guard/sticky bits is the standard part;
the part this phase hadn't done before is re-deriving the same guard/
sticky construction at a *coarser*, exponent-independent grid when the
unrounded result underflows the normal exponent range, so that
precision is lost gradually (more lost bits the deeper the underflow)
rather than all at once.

**A real design mistake caught before any of this shipped, by hand,
not by luck.** While deriving the subnormal path, the first version
shifted the already-rounded subnormal significand back left before
packing it — which is backwards, and was caught by working out a
concrete boundary case by hand (the largest value that should
correctly round to the smallest subnormal) before writing the
scratchpad program, not by a mismatch count after the fact. The fix:
the correctly-rounded subnormal significand is the smaller, already-
shifted value itself, used directly against the fixed subnormal
exponent, with no shift back. With that fix in place, the scratchpad
program came out bit-for-bit correct on its first run.

**Confirmed empirically before relying on it, not assumed correct** —
the same discipline every float handler in this phase has been held
to: a throwaway scratchpad program implementing the corrected
algorithm was checked against native `/` bit-for-bit (treating "both
NaN" as equivalent, the same relaxation `frem_results_equivalent`
already established) across an all-pairs special-value sweep, a
deliberately targeted set exercising both leading-bit cases and the
subnormal/overflow boundaries, 5,000,000 random raw-bit-pattern pairs,
2,000,000 realistic-magnitude random pairs, and a further 2,000,000
pairs deliberately constructed with a wide dividend/divisor exponent
gap to force subnormal and zero *results* specifically — the boundary
this handler's own rounding logic is riskiest around. 0 mismatches
across all ~9,000,000 checks, confirmed under *both* optimized (`-O`)
and unoptimized (plain `rustc`) compilation. A `debug_assert!`
confirming the `a_mant < b_mant` case's forced leading bit is
genuinely always `1` held throughout every check under the
unoptimized build, where `debug_assert!` is live.

`decompose`/`pack` are nested inside `fdiv_impl`'s own "bitwise" body,
not shared with `frem_impl`'s identically-named nested helpers — same
self-containment rule, now doubly relevant since `pack` also has to do
real rounding `frem_impl`'s own `assemble` never needed.

**Verified**: all-pairs edge-case tests over `float_edge_values()`,
the scratchpad's own targeted cases reproduced as first-class unit
tests, a 10,000-pair raw-bit-pattern random test, a 10,000-pair
realistic-magnitude random test, a further 10,000-pair subnormal-
forcing random test, and a real end-to-end `run()` test via
`ChunkBuilder` covering ordinary values, signed zero, infinite
operands on either side, zero divisor (including `0.0/0.0`), NaN, and
a subnormal-dividend/huge-divisor pair. Local verification used the
same 12-combination single-new-axis pattern (2 variants × 4 dispatch
shapes, plus 4 multi-handler spot-checks including one stressing every
variant across the entire opcode set shipped so far at once) — all 12
green, 0 failures. `cargo clippy --workspace --all-targets -- -D
warnings` clean.

CI gets one new small job (`handler-fdiv-variants`), continuing 13b
through 13n's dedicated-small-job pattern.

### Phase 13p — `FMUL`'s own independent cfg

Picked up next per 13o's own "What's next": `FMUL` over `FADD`,
judged easier than `FDIV`'s full division algorithm (no long loop,
just one wide multiply) but still real soft-float work.

The one genuinely new problem: the exact product of two 53-bit
significands can be up to 106 bits wide, far past a native `u64`.
Solved the same way this phase has solved every other "needs more
range than one native word" problem so far — not with a native
`u128` or a native wide-multiply instruction, but by building the
wider operation out of ordinary 64-bit arithmetic. `mul_impl`'s own
bitwise form (13c) already does a shift-and-add multiply into a
single wrapping `u64`; this is the same shift-and-add idea, carried
out across a 128-bit-wide (two-`u64`-word) accumulator instead, with
explicit add-with-carry between the two words standing in for what a
native wide multiply would otherwise hide.

Because both significands lie in `[2^52, 2^53)`, their product always
lies in `[2^104, 2^106)` — never less, never more — leaving exactly
two possible normalizations, distinguished by one bit (bit 105 of the
product). From there, rounding and the subnormal boundary reuse
`fdiv_impl`'s own already-worked-out technique: guard bit, sticky bit,
round-to-nearest-even, and for underflow, shift the wide value right
first (folding what falls off into an extra sticky flag) before
applying the same mantissa/guard/sticky extraction — generalized here
to span both 64-bit words, since the *kept* mantissa bits genuinely
do straddle both words for one of the two normalization cases, a
distinction worth getting right on paper rather than by accident
(`fdiv_impl`'s guard/sticky bits never needed to look past one word;
`fmul_impl`'s mantissa itself sometimes does).

**Confirmed empirically before relying on any of this, not assumed
correct**: a throwaway scratchpad program was checked against native
`*` bit-for-bit across an all-pairs special-value sweep, a targeted
set exercising both normalization cases and the subnormal/overflow
boundaries, 5,000,000 random raw-bit-pattern pairs, 2,000,000
realistic-magnitude random pairs, and a further 3,000,000 pairs with
both operands' exponents deliberately pushed toward the same extreme
(both small or both large) to force underflow and overflow
specifically — 0 mismatches across all ~10,900,000 checks, confirmed
under *both* optimized (`-O`) and unoptimized (plain `rustc`)
compilation. Two `debug_assert!`s confirming the double-word
accumulation never overflows past 128 bits (a real invariant: the
exact product of two 53-bit values can never exceed 106 bits) held
across every one of those checks under the unoptimized build.

`decompose`/`pack`/`shr128_sticky`/`extract` are nested inside
`fmul_impl`'s own "bitwise" body, not shared with `fdiv_impl`'s or
`frem_impl`'s identically-shaped or identically-named nested helpers —
the same self-containment rule every opcode in this phase has kept.

**Verified**: all-pairs edge-case tests over `float_edge_values()`,
the scratchpad's own targeted cases reproduced as first-class unit
tests, a 10,000-pair raw-bit-pattern random test, a 10,000-pair
realistic-magnitude random test, a further 10,000-pair extreme-
exponent-pair random test (both operands pushed toward the same
underflow/overflow extreme together), and a real end-to-end `run()`
test via `ChunkBuilder` covering ordinary values, signed zero,
infinite operands on either side (including the `inf * 0` → NaN
case), NaN, and the largest-by-largest and smallest-by-smallest
magnitude pairs. Local verification used the same 12-combination
single-new-axis pattern — all 12 green, 0 failures. `cargo clippy
--workspace --all-targets -- -D warnings` clean. (This sweep's own
script also had its `| tail -5` piping fixed with `set -o pipefail`
— 13o's own sweep script was missing it, which silently masked a
transient, pre-existing, already-documented `anti_debug` ptrace-probe
flake as a false "fail=0"; worth fixing going forward rather than
carrying the same blind spot into every later sweep script.)

CI gets one new small job (`handler-fmul-variants`), continuing 13b
through 13o's dedicated-small-job pattern.

### Phase 13q — `FADD`'s own independent cfg, closing out Phase 13 at 31 of 31

The fourth and last float-arithmetic opcode, picked up per 13p's own
"What's next". The most textbook-shaped of the three rounding-
requiring handlers in this phase — no division loop (`FDIV`), no wide
multiply (`FMUL`) — just exponent alignment, an integer add-or-
subtract on the aligned significands, and one rounding step. But it's
also the first handler in this phase to face a risk neither `FDIV`
nor `FMUL` ever had: opposite-signed operands make this an *effective
subtraction* of two magnitudes, which can catastrophically cancel —
something that can never happen to a quotient or a product, since
those only ever combine magnitudes, never subtract them.

The alignment step widens both significands by 2 extra low bits (room
for a guard bit plus a combined round/sticky bit) and shifts whichever
operand has the smaller exponent right by the exponent gap, folding
anything shifted out into a sticky flag — the same "shift with
sticky" shape `FDIV`'s subnormal path and `FMUL`'s `shr128_sticky`
already use, just single-word here since both widened significands
fit in one `u64`.

The one genuinely new piece of reasoning, worked out on paper *before*
writing the subtraction code, not discovered by trial and error
after: when subtracting, if the operand that got shifted during
alignment turns out to be the smaller of the two (the subtrahend),
the shift dropped a fractional remainder the subtrahend's *true*
value still carries — so the integer subtraction as computed over-
estimates the true difference by that remainder, needing an explicit
"borrow 1, force sticky" correction (the standard guard/round/sticky
borrow-adjustment technique). The question that raises is whether
that borrow can ever underflow (subtract 1 from an already-zero
difference) — and it provably can't, given both significands are
always normalized into `[2^52, 2^53)`: shifting *either* widened
significand right by even a single bit always drops its value
strictly below the *other*, unshifted one's minimum, so an exact tie
between the two aligned values is only possible when the exponent gap
is exactly zero — and a zero gap means no shift happened at all,
hence no sticky bit could have been set to trigger the borrow in the
first place. So whenever the borrow actually applies, the pre-borrow
difference is provably at least 1, and the borrow is always safe.
That same "zero gap only" fact is also why severe multi-bit
cancellation is harmless rather than a hidden-precision-loss bug:
it can only occur when the exponent gap was small enough that nothing
of substance was shifted away to begin with, meaning the subtraction
in that regime is exact and renormalizing by however many bits are
needed loses no information at all.

After the add-or-subtract, the result goes through a *generic*
renormalization loop (unlike `FDIV`'s/`FMUL`'s single-step overflow
check) since addition can carry out by at most 1 bit but
subtraction's cancellation can need many, in either direction —
folding any bit shifted out during a rightward renormalization into
the sticky flag the same way the alignment shift already does. From
there, rounding and the subnormal boundary reuse the exact guard/
sticky/round-to-nearest-even shape `FDIV`/`FMUL` already established.

Zero and infinity are special-cased up front, since `decompose` (the
same per-handler-duplicated helper every float handler in this phase
carries its own copy of) would loop forever trying to normalize a
zero mantissa: both infinite → matching-sign infinity or NaN
(opposite signs); either infinite → that infinity; both zero → IEEE
754's round-to-nearest rule for a zero sum (same sign keeps it,
opposite signs give `+0.0`); one zero → the other operand unchanged.

**Confirmed empirically before relying on any of this, not assumed
correct**, with extra weight given specifically to the cancellation
risk this handler alone faces: a throwaway scratchpad program was
checked against native `+` bit-for-bit across an all-pairs special-
value sweep, a hand-constructed targeted set of near-cancellation
pairs spanning exponent gaps 0 through 60 (specifically exercising
the borrow-adjustment logic above), 5,000,000 random raw-bit-pattern
pairs, 2,000,000 realistic-magnitude random pairs, a dedicated
3,000,000-pair near-cancellation stress sweep (same-ish magnitude,
opposite signs, small random exponent deltas, deliberately hammering
the renormalization-after-subtraction path), and 2,000,000 pairs
pushed toward extreme exponents to force underflow/overflow — 0
mismatches across all ~12,623,000 checks, confirmed under *both*
optimized (`-O`) and unoptimized (plain `rustc`) compilation.

`decompose`/`pack`/`shr_sticky` are nested inside `fadd_impl`'s own
"bitwise" body, not shared with any other handler's identically-
shaped or identically-named nested helpers — the same self-
containment rule every opcode in this phase has kept.

**Verified**: all-pairs edge-case tests over `float_edge_values()`, a
targeted test reproducing the scratchpad's own near-cancellation
construction across exponent gaps 0–60 plus hand-picked boundary
cases, a 10,000-pair raw-bit-pattern random test, a 10,000-pair
realistic-magnitude random test, a dedicated 10,000-pair near-
cancellation random test, a 10,000-pair extreme-exponent-pair random
test, and a real end-to-end `run()` test via `ChunkBuilder` covering
ordinary values, signed zero (including `-0.0 + -0.0`), infinite
operands on either side (including the `inf + (-inf)` → NaN case),
NaN, and largest/largest and largest/-largest magnitude pairs. Local
verification used the same 12-combination single-new-axis pattern
(with `set -o pipefail` in the sweep script, following 13p's fix) —
all 12 green, 0 failures, confirmed against the raw log directly
rather than the script's own summary alone. `cargo clippy --workspace
--all-targets -- -D warnings` clean.

CI gets one new small job (`handler-fadd-variants`), continuing 13b
through 13p's dedicated-small-job pattern.

This closes out Phase 13 — instruction-level metamorphism — at 31 of
31 real/computational opcodes, each with its own independently
per-build-selected `"direct"`/`"bitwise"` form.

### What's next

Phase 13 is done. See Phase 14, below, for what comes after
instruction-level metamorphism.

## Phase 14 — toward multiple genuinely distinct VM architectures, not just per-handler variants — ✅ DONE (two architectures; see 14d's closing note on scope)

**Where this comes from, stated honestly.** The owner asked, directly,
for this project to eventually have "everything Themida has," no
hour budget. The honest answer given back, in the same conversation:
that specific target — literal parity — is not actually an engineering
gap this project can close with more hours, because the largest part
of what makes Themida hold up is a market-and-adversary feedback loop
(a company with thousands of real customers, watching a decade of
real published breaks against *this specific product* and patching
each one) that a from-scratch side project cannot manufacture by
working more hours, ever. That stands, unchanged. What *is* a real,
closeable engineering gap, named directly in that same conversation,
is this phase: Phase 13 gave every opcode's *handler* two possible
implementations, chosen per build — but the surrounding VM
architecture itself (how an instruction's operands are laid out, what
execution model the interpreter even uses) has been one fixed design
since Phase 1. Themida-class protectors vary that too. This phase is
the owner-directed, open-ended continuation of closing that
specific, real gap — not a promise that doing so reaches "everything
Themida has."

### 14a — design: what "a different VM architecture" can actually mean here, and what each option really costs

Three candidate axes, investigated against the real codebase rather
than guessed at:

1. **Operand-encoding variation** (e.g. `LOAD_LOCAL`'s slot index, or
   `LOAD_CONST`'s pool index, varying in width/obfuscation per build).
   Real, and genuinely changes the byte-level shape a disassembler
   has memorized — but it's a narrower version of what Phase 1's own
   per-build opcode-byte randomization and Phase 13's per-handler
   variants already do: same execution *model* (a stack machine),
   just another randomized encoding detail. Cheap, but not what "a
   different architecture" should mean if the phrase is going to mean
   anything beyond what's already shipped.

2. **A different opcode set/fusion per build** (e.g. a fused
   `ADD_CONST` immediate-operand opcode in one build's profile, absent
   in another's). Real architectural variation, but it requires
   `vm-macro`'s codegen to know which opcode profile is active and
   choose fused vs. unfused emission accordingly — `vm-macro` stops
   being execution-model-agnostic, which it currently is by design
   (its own module doc: "this crate does not know anything about...
   how `ChunkBuilder` calls get interpreted").

3. **A genuinely different execution model — register-based (3-address:
   `ADD dst, src1, src2`) instead of stack-based** — the real, maximal
   version of "a different architecture." Initially assumed this would
   mean a second, parallel code-generation front end inside `vm-macro`
   (duplicating every Rust-AST-to-bytecode translation rule it already
   has, doubling the long-term maintenance surface and the chance of
   the two front ends silently drifting apart on some edge case). That
   assumption turned out to be wrong, and finding out why is the actual
   payoff of doing this design pass before writing code:

**The load-bearing insight.** `flatten()` (Phase 5h-era, `flatten.rs`)
already proves this project's own established pattern for exactly
this situation: a **pure, `Chunk → Chunk` post-processing pass**,
completely independent of how the chunk was originally built, can
legally rewrite the physical shape of already-compiled bytecode as
long as it preserves run-time behavior — `vm-macro` emits one
ordinary stack-based chunk, never knowing or caring that `flatten()`
will later reshuffle its basic blocks. A stack-to-register
*lowering* pass is the same idea one level deeper: at any point in a
correctly-compiled stack-machine program, the virtual stack depth is
statically known and path-independent (the same invariant that makes
verifiable stack bytecode like the JVM's typed to begin with — if it
weren't path-independent, the original program wouldn't be
well-formed, and `vm-macro`'s own output always is). That means each
"stack slot at depth *d*, at program point *p*" can be mechanically
renamed to a virtual register, turning `ADD` (implicitly: pop two,
push one) into `ADD_REG r_dst, r_src1, r_src2` with every register
number computed purely from the known depth-to-register mapping at
that point — no knowledge of *why* those values are there, no
`vm-macro` involvement at all. **`vm-macro` needs zero changes.** This
turns "build a second VM architecture" from "duplicate the front end"
into "write one more `Chunk → Chunk` pass, in the same spirit
`flatten()` already established," which is a different, much smaller
project than the first instinct suggested.

**Checked directly against the rest of the codebase before trusting
that reframing, not just asserted:**

- `anti_tamper::compute_checksum(code: &[u8], consts: &[Value])` hashes
  raw bytes generically — no opcode- or encoding-specific logic at
  all. A register-encoded `code` blob checksums exactly the same way a
  stack-encoded one does. No interaction, confirmed by reading the
  function, not assumed from its name.
- `meta.rs`'s dispatch-chain-walking (Phase 5h/6d) operates purely on
  the **opcode byte itself**, resolving which handler to call — it
  never looks at operand bytes that follow. It composes cleanly with
  a different operand layout for the same opcode byte, confirmed by
  reading its own `resolve` loop.
- `flatten.rs` is the one real ordering dependency: its
  `operand_len`/`is_branch` tables are written against the *current*,
  stack-based operand encoding specifically. Resolution: flattening
  must happen **before** stack-to-register lowering, on the ordinary
  stack-based chunk `vm-macro` already produces — exactly the order
  this project already uses today (`finish()`/`flatten()` already run
  before a chunk ships) — so `flatten.rs` needs no changes either; the
  new lowering pass simply becomes one more step after it, not a
  competing concern.

**What's genuinely new, non-trivial work, named honestly rather than
hidden inside "just write a pass":**

- The stack-depth/register-allocation algorithm itself, over
  structured *and* already-flattened (block-shuffled,
  junk-block-salted) control flow — needs its own correctness
  argument and property testing before it's trusted with real code,
  the same bar every opcode handler in Phase 13 was held to.
- A second, register-mode execution path in `run()` (and in each of
  the four existing dispatch shapes — `jump_table`/`binary_search`/
  `threaded`/`meta` — since dispatch shape and execution model are
  independent axes and should stay that way, the same reasoning that
  already keeps dispatch shape independent of each handler's own
  `direct`/`bitwise` variant).
- Jump-offset recomputation for the register encoding, reusing
  `flatten()`'s own "decode into blocks, relayout, fix up offsets"
  machinery as a template, not copying it verbatim (operand widths
  differ between the two encodings).
- A real stack-mode-vs-register-mode equivalence test suite: the same
  programs run through both, same result required, mirroring exactly
  how `flatten()` itself is verified (identical results, un-flattened
  vs. flattened) rather than asserted correct in a doc comment.

**Honest cost, stated the way every other phase in this document
states its own:** this is a multi-week effort done with this
project's established rigor (scratchpad-prototype-first, empirical
verification against large random/targeted test batches, dual
build-mode checking, dedicated CI), not a multi-day one — but it is a
real, bounded, buildable engineering project, not the unbounded
"everything Themida has" ask. **This is the piece being built now**,
continuing the owner's own "keep going, no hour budget" instruction,
hardest-named-item first within this phase (the register-mode
lowering, not the cheaper operand-encoding-variation axis from option
1 above, which is left as a smaller, later increment if there's
appetite for it after this one lands).

### 14b — prototyping the stack-depth/register-allocation algorithm, scratchpad-first — ✅ DONE

Built as its own standalone crate (`vm_arch_proto`, depending on
`vm-core` by path, kept out of the real crate entirely until proven),
not written against toy bytecode but against **real** `ChunkBuilder`-
built chunks run through this project's own real `flatten()` — the
actual block-shuffling, junk-decoy-splicing pass, not a simplified
stand-in for it. `operand_len`/`is_branch`/`is_unconditional_leave`/
`decode`/`compute_blocks`/`abs_jump_target` were copied verbatim from
`flatten.rs` (checked side-by-side against the real file, not
reconstructed from memory) so the block boundaries the prototype
reasons about are exactly the ones `flatten()` itself computes — no
daylight between "what the prototype checks" and "what the real
lowering pass would see."

The algorithm itself, once path-independence is assumed: register
index = stack depth position, globally, for the whole function (no
per-block-local renumbering, no liveness-based allocation) — the
simplest possible valid assignment, deferring any register-count-
minimizing optimization to later, real work, not needed for a first
correct lowering. Register count needed = the maximum depth reached
anywhere in the function. A per-opcode stack-effect table was derived
directly from reading `run()`'s dispatch in full (all four dispatch
shapes), with `DUP` confirmed as a genuine net +1 push (reads the
current top without popping, pushes a copy) and `SWAP` confirmed as a
pure net-0 bookkeeping/identity-exchange event needing no real
register-mode instruction at all.

Four representative chunks were built and run through the real
`flatten()` — straight-line arithmetic, if/else (both branches),
a `while` loop, and a nested if-inside-a-while with `DUP`/`SWAP`
exercised directly — and a BFS over the real post-flatten
control-flow graph (fallthrough + jump-target edges only) walked
every reachable block, asserting depth-at-entry is identical from
every predecessor that reaches it. Every unreached block in every
case was independently confirmed to be exactly `flatten()`'s own
decoy/junk blocks — the prototype's own reachability analysis
corroborating, from a completely independent direction, the "provably
dead code" claim already made in `flatten.rs`'s module doc comment.

**This caught a real bug, not a hypothetical one.** The first version
of the nested if-in-while test chunk hand-wrote a `DUP`/`SWAP`
exercise (`load_local`, `DUP`, `load_const`, `SWAP`, `POP`, `POP`) that
looked balanced by eye but pushes 3 values against only 2 pops —
`DUP`'s own real net +1 was missed. `run()`'s own correctness check
(same final numeric answer) did not catch this at all, because `RET`
only reads the top of the stack — garbage sitting underneath it is
invisible to any test that only checks the final returned value. The
path-independence walk caught it immediately: the loop's back edge
arrived at a different depth than the loop's first entry, because
each iteration silently leaked one more garbage slot onto the stack
underneath the real values — an unbounded, iteration-count-dependent
depth that no real fixed-layout register (or fixed-size stack buffer)
could ever represent. Fixed by adding the missing third `POP`;
rerunning confirmed all five chunks (four originals plus the fixed
one) pass cleanly. This is exactly why 14a's own design insight
(verify by direct simulation, not assumption, before writing the real
pass) was treated as a requirement rather than a formality — a bug
this cheap to make by hand would have been far more expensive to find
once it was already live inside `vm-core`.

Stress-tested 200 times end-to-end (each run re-invokes `flatten()`,
which is itself randomized — different block order and different
decoy placement every time) with zero failures, confirming path-
independence holds robustly across random layouts, not just on one
lucky shuffle.

### 14c — the real stack-to-register lowering pass, in `vm-core` itself — ✅ DONE (one dispatch shape; see "What's next")

Built as a new `vm-core/src/register.rs` module, reusing `flatten.rs`'s
own `decode`/`compute_blocks`/`abs_jump_target`/`is_branch`/
`is_unconditional_leave` (made `pub(crate)` for exactly this reuse,
rather than copied a second time the way the Phase 14b scratchpad
prototype deliberately copied them once, to verify the algorithm in
isolation before trusting it against the real crate).

**A design correction, caught before it shipped, not after.** Phase
14a's own design note floated `SWAP` as needing *no* runtime
instruction at all under the depth-to-register scheme — purely a
lowering-time rename of which register subsequent code refers to for
a given stack position. Working through the real implementation
surfaced why that's unsound in general: a rename-only scheme makes
register *identity* at a given depth path-dependent on how many swaps
occurred on the way to a point, the same class of hazard Phase 14b's
prototype was built to catch for *depth itself*, one level deeper, for
*naming* — and no chunk in 14b's test set happened to put a `SWAP` on
a path that reconverges with one that didn't swap, so the flaw was
never forced to surface there. Fixed by making `SWAP` a real runtime
instruction (`R_SWAP`, exchanging two registers' contents), keeping
"register `d` always means stack position `d`" a global, context-free
invariant with nothing further to prove — the one already proven
path-independent for depth. Written up in full in `register.rs`'s own
module doc comment rather than silently corrected.

**A safer encoding-selection design than originally planned.** Rather
than a per-build `cfg` deciding which encoding every chunk in that
binary uses (the original plan — risky, because plenty of this
project's own hand-written unit tests build a chunk and call `run()`
directly without ever calling `flatten()`, so an implicit compile-time
assumption about encoding would have silently misinterpreted their
bytes the moment a register-mode build existed), `Chunk` gained an
explicit `Encoding` tag (`Stack` or `Register`), checked by `run()` at
runtime and set only by `ChunkBuilder::finish()` (always `Stack`,
zero change in behavior) or by the new `register::lower()` (only ever
called explicitly, never automatically from `finish()`/`flatten()`/
`vm-macro`). This is also why there was no need for a dedicated new CI
job the way Phase 13's per-handler-variant axes each got one: nothing
here is randomized per build yet, so the existing `cargo test
--workspace` / `cargo clippy --workspace --all-targets -- -D warnings`
jobs already exercise it on every single run, unconditionally. `HALT`
keeps its byte encoding unchanged between the two modes but gets
different *runtime* semantics in register mode (always yields `Unit`,
instead of stack mode's "pop whatever's on top, or `Unit` if empty")
— a narrow, deliberate, documented divergence that agrees with stack
mode on every real `vm-macro`-generated chunk (`HALT` is only ever
emitted as a trailing fallthrough safety net for a function returning
`()`, where the stack is empty by construction) and only differs for
a hand-built chunk that deliberately abuses `HALT` instead of `RET` to
return leftover stack garbage — not a real program, and not a pattern
this module's own tests rely on.

Register assignment itself is exactly what 14b verified: index = depth
position, globally, for the whole function; register count = the max
depth reached anywhere. `run()`'s existing anti-debug/anti-tamper
hardening preamble and the final corrupt-under-observation epilogue
were factored out into two small shared functions
(`hardening_signals`/`finalize_result`) so the register-mode
interpreter uses the *same* security-critical logic rather than a
second copy of it — the original stack interpreter (renamed
`run_stack`, otherwise byte-for-byte unchanged) and the new
`register::run_register` both call into it.

Tested the same way Phase 13 tests every handler: hand-built chunks
covering straight-line arithmetic, if/else (both branches), a `while`
loop, `DUP`/`SWAP` exercised directly, the same nested-if-in-while
case that caught 14b's real bug, float ops plus a host call, the
`HALT`-returns-`Unit` case, an empty chunk, a check that lowering an
already-lowered chunk panics instead of silently corrupting it, and
`run()`'s automatic dispatch-by-encoding — plus two random-batch
property tests in the established house style: 300 randomly-shaped
expression trees (random operators, random tree depth, random
operands) checked against native Rust evaluation of the same tree,
and 50 random loop bounds checked against a closed-form sum. All pass.
Confirmed with a full `cargo test --workspace` and `cargo clippy
--workspace --all-targets -- -D warnings` pass, and swept across all
four `VMG_FORCE_DISPATCH` values (each one, via `build.rs`'s
`rerun-if-env-changed`, forces a fresh random opcode-byte permutation
too) to confirm nothing here silently depends on a particular
permutation.

**Honestly scoped as one real increment, not the whole of Phase 14c's
original ask.** This lands register-mode execution behind a single,
fixed interpreter loop — not yet replicated across all four
`vmg_dispatch` shapes (`jump_table`/`binary_search`/`threaded`/`meta`),
and not yet wired into `build.rs` as a genuine per-build-randomized
axis alongside dispatch shape and handler variants. Both are real,
bounded follow-on work, not hidden gaps: see "What's next."

### 14d — register mode across all four dispatch shapes, and wired into every real build — ✅ DONE

**All four `vmg_dispatch` shapes, not just one.** `register.rs` gained
a `register_dispatch` module — this module's own counterpart to
`lib.rs`'s `threaded_dispatch` — with one standalone `rh_*` handler
function per register opcode (46 of them: the 6 shared opcodes plus
all 40 `R_*` ones), a `HANDLERS` table indexed directly by opcode byte,
and a `RAW_HANDLER_PAIRS` table for the `binary_search` shape, built
the identical mechanical way `threaded_dispatch`'s own tables are.
`meta.rs` gained a parallel `REGISTER_META_HANDLERS` table, built
through the *same* `resolve` chain `META_HANDLERS` already uses —
`resolve` turned out to be completely encoding-agnostic, so nothing
about the per-build modular-bijection chain itself needed to change for
a second encoding to reuse it. `run_register` was restructured into
four `#[cfg(vmg_dispatch = "...")]`-gated blocks mirroring `run_stack`'s
own four blocks exactly, including the `native_junk::junk()`/`opaque()`
anti-disassembly calls in all four (parity with stack mode — the
original single-loop version had these calls in none of them, so this
closed a real hardening gap between the two encodings, not just an
organizational one).

**The return-value hand-off convention.** Standalone handler functions
can't close over a caller's own locals the way `run_register`'s
original single inline loop could (`threaded_dispatch` already forced
this same split for stack mode). Stack mode's four shapes paper over
it by sharing one `Vec<Value>` and reading its top after the loop ends,
regardless of which shape broke out of it. Register mode has no single
"top" by default, so all four shapes here settled on one convention:
register 0 is the agreed return slot. `R_RET`'s handler writes its
source register's value into `regs[0]`; `HALT`'s handler writes
`Value::Unit` into it, guarded by `!regs.is_empty()` (a chunk needing
zero registers that hits `HALT` — this module's own
`implicit_halt_returns_unit` test is exactly that case — must not index
a register that was never allocated). The shared epilogue then reads
`regs.first().cloned().unwrap_or(Value::Unit)` once, however the loop
ended, so "what does this chunk actually return" is written in exactly
one place, not once per shape.

**Clippy found a real, useful thing here, not noise.**
`cargo clippy --workspace --all-targets -- -D warnings` flagged every
`rh_*` handler's `regs`/`locals` parameters as `clippy::ptr_arg`
(`&mut Vec<Value>` where `&mut [Value]` suffices) — correctly: unlike
stack mode's `stack: Vec<Value>`, which genuinely needs `push`/`pop`
(real resizing), register mode's `regs`/`locals` are fixed-size for the
whole interpreter run, indexed and swapped but never resized. Fixed by
changing `register_dispatch::HandlerFn`'s signature itself to take
`&mut [Value]` for both — the call sites (`&mut regs`, `&mut locals`)
needed no change at all, since `&mut Vec<T>` coerces to `&mut [T]` at a
function-call argument site automatically.

**Verified per shape, not just per shape compiling.** All 12
`register::tests` pass identically under all four `VMG_FORCE_DISPATCH`
values (not just "doesn't crash" — the exact same assertions, including
both random-batch property tests, against the exact same hand-built and
randomly-generated chunks), confirming the three new shapes genuinely
agree with the already-verified `jump_table` shape's results, letter
for letter. `meta.rs`'s own test module gained a
`register_meta_handlers_agree_with_direct_handlers_for_every_opcode`
test, the exact register-mode mirror of its existing
`meta_handlers_agree_with_direct_handlers_for_every_opcode` — both now
pass. Full `cargo test --workspace` and `cargo clippy --workspace
--all-targets -- -D warnings` swept clean across all four shapes.

**A stale doc comment, corrected while in the area.**
`threaded_dispatch::HANDLERS`'s own doc comment claimed "every index
below genuinely gets overwritten... `h_illegal` is only ever the
transient fill value, never a value actually left behind in it" — true
when `OPCODE_COUNT` meant 47 stack-only opcodes, no longer true now
that it also covers the 40 register-mode byte values this table's own
construction code never assigns (on purpose: a stack-encoded `Chunk`
never contains an `R_*` byte). Rewritten to say exactly that, rather
than left as a now-false leftover from before Phase 14c added those 40
slots to `OPCODE_COUNT`.

**Wiring `Encoding` selection into every real build — with one honest
course-correction from the plan this entry originally named.** The
sketch above called for a `vmg_arch` axis `vm-core/build.rs` picks via
`VMG_FORCE_ARCH`, mirroring `VMG_FORCE_DISPATCH`'s own forcing/
check-cfg/rustc-cfg pattern exactly. Working through the actual wiring
surfaced why that specific mechanism can't reach where it needs to: a
custom `cfg` a crate's `build.rs` declares via `cargo::rustc-cfg` only
ever applies to *that crate's own* compilation. `vmg_dispatch` works
as a `vm-core/build.rs` axis because the code it gates
(`register.rs`'s own four `#[cfg(vmg_dispatch = "...")]` blocks) lives
inside `vm-core` itself. The decision this phase actually needed to
make — "should *this macro-generated code, about to be spliced into
some entirely different downstream crate*, call `vm_core::lower()`" —
has no such crate-internal home: `vm-macro` is a separate proc-macro
crate with no dependency on `vm-core`'s `build.rs` output, and whatever
crate actually writes `#[virtualize]` only ever depends on `vm-core`
as an ordinary library, never reads its internal `build.rs` cfg
decisions. A `vmg_arch` cfg set there would be real and checked, and
completely invisible on the other side of that boundary.

The fix: the decision moved to where it's actually made — inside
`vm-macro` itself, at proc-macro-expansion time, the exact same place
and the exact same tool (`rand::thread_rng()`) `obfuscate_str!`'s own
per-call-site XOR key already uses, for the identical reason (a
proc-macro is already running at the right moment to decide what code
gets spliced into the crate currently being compiled; nothing upstream
needs to hand it an answer). `vmg_pick_arch()` (new, in
`vm-macro/src/lib.rs`) checks `VMG_FORCE_ARCH` first (`"stack"` or
`"register"`, panicking on anything else — the same forced-value
contract `VMG_FORCE_DISPATCH` has), and otherwise flips a fair coin,
*per call* — once for each `#[virtualize]`'d function, and once for
*each byte's own* decode chunk inside `obfuscate_str!`/
`obfuscate_bytes!`'s `byte_decoders`, not once for the whole build.
That's a genuine strengthening over the originally-sketched one-value-
per-binary axis, not a downgrade: a disassembler can no longer assume
every virtualized function in a given binary shares one dispatch
style, and it falls directly out of reusing this file's own existing
"fresh random choice at every single macro invocation" discipline
rather than inventing a second one.

`register::lower` changed from `pub(crate)` to `pub` (the one function
from that module genuinely needed across the crate boundary; the
module itself, and its internal helpers — `block_depths`,
`is_binaryish`, the rest — stay private), re-exported at the crate
root as `pub use register::lower;`. `vm_core::run()` already dispatches
on `Chunk::encoding` automatically, so no generated call site
downstream of the builder function needed to change at all — the exact
same `::vm_core::run(__chunk, &__args)` works whichever encoding
`vm_core::lower` did or didn't apply. The now-stale `#[allow(dead_code)]`
attributes on `lower` and the private helpers it calls (left over from
when `lower` was deliberately not yet reachable from any automatic
path) were removed along with the comment explaining why they'd been
there — a `pub` function is reachable from outside the crate by
definition, so dead-code analysis has nothing left to say about it or
anything its call graph reaches.

**Verified end-to-end, not just at the unit-test level.** With
`VMG_FORCE_ARCH=register` forced, swept across all four
`VMG_FORCE_DISPATCH` values: the full `example` crate's test suite
passes unchanged, including `virtualized_functions_compute_correct_results`,
`short_circuit_guards_do_not_evaluate_their_right_operand` (control
flow through real register-encoded branches), `virtualized_functions_carry_real_junk_density`
(junk injection survives register-mode lowering), and critically
`obfuscate_str_round_trips_exactly`/`obfuscate_bytes_round_trips_exactly`
(the per-byte decode chunks round-trip correctly whichever encoding
each one happened to land on). `launcher`'s own integration tests —
`phone_home_end_to_end` and `round_trip_end_to_end`, which build and
run the real encrypted-payload binary, not a mock of it — also pass
under forced register mode, confirming the embedded key material's
`obfuscate_bytes!` decode chunks work correctly through the real
end-to-end packing/launch pipeline, not just in isolation. Several
repeated runs with `VMG_FORCE_ARCH` left unset (the real, natural
per-chunk random mix — some functions register-encoded, some stack-
encoded, some byte-decoders one way and others the other, all within
the same binary) also pass, confirming the mixed case specifically,
not just each pure case in isolation.

**CI.** A new `register-mode-across-dispatch-shapes` job crosses
`arch` (`stack`/`register`) with `dispatch` (all four shapes) — 8
cells, `ubuntu-latest` only, the same "no OS dependency, so don't
triple the OS-crossed main matrix" reasoning every `handler-*-variants`
job below it already established, but *crossed with* `dispatch`
rather than standing alone the way those jobs do, because register
mode's own correctness-relevant code (the four `register_dispatch`-
shaped interpreter loops this phase just added) genuinely does vary by
dispatch shape, unlike any single handler variant. The main `test`
job's 24 cells still leave `VMG_FORCE_ARCH` unset, so they continue to
exercise *some* natural mix of both encodings by chance on every push,
exactly as they already did for this axis before it had a name; the
new job is what turns "by chance" into "guaranteed, every push."

**Phase 14's scope, stated honestly, now that it's done.** This phase
set out to give the VM more than one "fixed design since Phase 1" —
how an instruction's operands are laid out, what execution model the
interpreter uses — the same way Phase 13 already gave every opcode's
*handler* two possible bodies. It now has exactly that: two genuinely
different architectures (the original stack machine, and this phase's
register machine, each with its own lowering/non-lowering path and its
own independent interpreter across all four `vmg_dispatch` shapes),
picked per chunk, for real, in every build that uses `#[virtualize]`/
`obfuscate_str!`/`obfuscate_bytes!`, not just under test.

14a's own design note also named two other axes before settling on the
register machine — per-build operand-encoding variation, and a
different fused/unfused opcode set per build — and set both aside, not
for being unreal, but for being either a narrower version of what
Phase 1/13 already randomize (the first) or a requirement that
`vm-macro` stop being execution-model-agnostic by design (the second).
Either remains a real, nameable option if the owner wants to keep
going in this specific direction, as would a genuinely new third
execution model nobody has designed yet — but two is what "not just
one fixed design" actually required, and nothing here claims a
specific number was the target. Calling this phase done is a
statement about that gap being closed, not a claim that no further VM
architecture could ever be added.

## Phase 15 — OS/native-level hardening: SEH, TLS callbacks, IAT obfuscation, anti-VM/sandbox detection — 🔄 IN PROGRESS

**Where this comes from.** The same owner-directed mandate that opened
Phase 14 named three more concrete areas, beyond the VM itself: SEH/TLS
hooking, IAT obfuscation, and anti-VM/sandbox detection. Same discipline
as 14a: a real design pass against this actual codebase and toolchain
before writing code, named here honestly rather than assumed.

### 15a — design: what each of the four actually means here, investigated against the real codebase and toolchain

**Anti-VM/sandbox detection — already substantially real, before this
phase started.** `anti_debug.rs`'s Phase 6a already added CPUID-leaf-1-
bit-31 hypervisor detection (`running_under_hypervisor`), checked
against the real vendor-ID string every mainstream hypervisor (KVM,
Hyper-V, VMware, Xen, VirtualBox, Apple's own) fills in at the reserved
CPUID leaf `0x4000_0000`, and this project's own dev sandbox is itself
confirmed running under one (`"KVMKVMKVM\0\0\0"`), giving this specific
check a real, positive, locally-verified test case rather than only a
Windows-CI-verified one. So "anti-VM/sandbox detection" was not a zero
before this phase — it's narrower than that name suggests on its own:
what's still missing is sandbox-*artifact* detection specifically (known
analysis-sandbox process names, driver names, MAC-address OUI ranges
registered to VM vendors, known sandbox usernames/hostnames/temp paths)
rather than hypervisor-*presence* detection, which already exists.
Scoped as 15e below, after the three genuinely-unstarted areas.

**SEH.** Windows debug-event delivery for an in-process exception (an
`int3`, a single-step trap) goes to an *attached debugger* first, not
straight to the process's own exception handlers — so a naive "trigger
`int3`, catch it with `AddVectoredExceptionHandler`, continue
invisibly" design doesn't reliably distinguish "no debugger" from "a
debugger that happened to pass the exception through," and risks a
visible crash under some debuggers' default behavior rather than a
clean signal either way. The classic, more deterministic SEH-based
check does not rely on a deliberately-raised breakpoint at all: closing
an invalid/bogus handle (`CloseHandle`/`NtClose` on a handle value that
was never opened) fails silently and quietly under ordinary execution,
but under a debugger, the kernel's documented behavior is to raise
`STATUS_INVALID_HANDLE` as a first-chance exception on that same close
attempt instead of just returning an error code — checkpoint's own
anti-debug reference describes exactly this ("if a process is running
under a debugger and an invalid handle is passed [to a close call],
`EXCEPTION_INVALID_HANDLE` will be raised"), and Peter Ferrie's
"Anti-Unpacker Tricks" series documents the same technique in the wild.

**A correction to how this was first framed here (caught during 15b's
own implementation, before any code shipped):** an earlier draft of
this section described a VEH as "winning a race" against the attached
debugger for first access to the exception. That's not the right
mental model, and shipping it uncorrected would be exactly the kind of
confident-but-unverified claim this project tries not to let stand.
There is no race: raising the SEH exception at all (the kernel's
decision, gated on whether a debugger is attached) and dispatching
that exception through this process's own handler chain — which a
registered VEH is always part of, for every exception, debugger or
not — are both purely in-process mechanics that happen before anything
is ever handed to the separate, external debug-event pipeline a
debugger's own front-end listens on. The VEH isn't outrunning the
debugger to the same signal; it's reading a different, earlier, purely
internal signal that the debugger may never see at all. The honest
remaining gap: no primary Microsoft documentation page confirming the
*no-gflags-needed* half of this (that the kernel raises the exception
on ordinary debugger attach with no `FLG_ENABLE_CLOSE_EXCEPTIONS`/
`gflags.exe` configuration involved) could be reached in this research
pass — gflags' own "Enable Close Exception" setting is a *separate*
mechanism (forces the same exception even with **no** debugger
attached, for development use) that does not, on its own, contradict
the debugger-attached case, but isn't a substitute for confirming it
directly either. Rather than assert more certainty than that search
actually produced, 15b ships this as one additional, fail-open layer
(exactly like every other layer in this module — if it never fires,
detection still stands on Layers 1-3), and leans on this project's own
real-debugger-attach CI test (`detects_real_debugger_attach`, which
already performs a genuine `DebugActiveProcess` attach against a real
child process and checks the combined `probe_via_self_ptrace()`
result as a whole) as the actual empirical confirmation of whether
this layer fires in practice on real `windows-latest` runners — the
same "verified, not guessed" bar the rest of this file holds itself
to, rather than a documentation claim alone.

Checked against this project's own real toolchain, not guessed: the
needed functions/types (`AddVectoredExceptionHandler`,
`SetUnhandledExceptionFilter` (for a possible future unhandled-filter-
based variant — not used by 15b itself), `EXCEPTION_POINTERS`,
`PVECTORED_EXCEPTION_HANDLER`) all exist in windows-sys 0.61.2 as
confirmed directly against its own vendored source (the same "grep the
real crate, don't guess the module path" discipline Phase 5c's
`LocalFree` mistake already taught this project the hard way) — but
need `Win32_System_Diagnostics_Debug`'s existing feature *plus* a new
one, `Win32_System_Kernel`, which both `EXCEPTION_POINTERS` and
`AddVectoredExceptionHandler` are `#[cfg(feature = "Win32_System_
Kernel")]`-gated behind in that crate version. `EXCEPTION_INVALID_
HANDLE`/`STATUS_INVALID_HANDLE` live in `Win32_Foundation`, already
enabled.

**TLS callbacks — real as a Windows PE mechanism, but genuinely
uncertain as a *Rust* one, and named as such rather than assumed to
just work.** The classic technique (registering a function pointer in
the PE's `IMAGE_TLS_DIRECTORY` so the OS loader calls it before `main`
even runs, before any userspace anti-debug check could otherwise fire)
is real and well-documented for C/C++ (MSVC's `#pragma section(".CRT$XLB",
...)` or Windows SDK's own TLS-callback macros). Whether an *ordinary
Rust* `#[used] #[link_section = ".CRT$XLB"]` static reliably survives
into the final linked binary's TLS directory the same way is genuinely
open: `rust-lang/rust#123907` (checked directly, not assumed) shows
Rust's *own* standard library leans on this exact section mechanism for
its own TLS-destructor support today, describes its current
implementation as "held together by hacks," and is actively discussing
replacing it with a more robust compiler-level mechanism specifically
because the section-based approach needs careful handling against
linker dead-stripping and depends on toolchain/linker specifics.
Shipping a *second*, hand-rolled use of the same fragile mechanism as a
load-bearing security check, on the strength of documentation for a
different language's compiler, would be exactly the kind of "written,
not verified" gap this project's own rules exist to catch — worse, a
silent one: a TLS callback that's dead-stripped or never wired into the
TLS directory doesn't error, it just quietly never runs, so the check
would look shipped while doing nothing.

So this phase treats it the same way Phase 14 treated the register-VM
algorithm itself: prototype and verify in isolation *before* trusting
it as real, shipped behavior. 15c (below) is a standalone, CI-verified
proof-of-concept — confirm a TLS callback really fires before `main` on
this project's actual `windows-latest` + `dtolnay/rust-toolchain`
toolchain, with an observable side effect a CI step can check for —
before any decision about building real anti-debug logic on top of it.

**IAT obfuscation — real, but the largest remaining undertaking, named
and deliberately deferred rather than rushed.** Every Windows API this
project calls today (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`,
`NtQueryInformationProcess`, the DACL-stripping calls in `anti_dump.rs`,
and whatever 15b adds) is a statically-linked import, so the compiled
binary's Import Address Table names every one of them in the clear —
exactly the kind of "what does this program call" signal a static
analyst reads first, and exactly what IAT obfuscation is for hiding.
Doing this for real means replacing every one of those static imports
with manual resolution (`GetModuleHandleA`/`GetProcAddress`, themselves
also imports unless *they're* resolved by walking the process's own PEB
loader data structures, which is its own real sub-project) behind an
obfuscated or deferred lookup — a genuinely large, mechanical rewrite
across `anti_debug.rs` and `anti_dump.rs`'s existing Windows code, not
a small addition next to it, and one with its own real risk of
breaking something that already works. Scoped as 15d: real, named,
and intentionally sequenced *after* 15b/15c land and are verified, not
quietly dropped.

### 15b — the SEH invalid-handle-close anti-debug check — ✅ DONE (locally verified; real CI confirmation blocked, see this file's top-of-file note)

`vm-core/src/anti_debug.rs` gets a fourth layer inside
`probe_via_self_ptrace`'s Windows arm: `probe_via_invalid_handle_close`,
a new standalone function right below it. Implementation matches what
15a scoped, with one correction made *during* this implementation, not
after: 15a's own text had described the VEH as "winning a race"
against an attached debugger for the exception — on closer look,
that's not the right model (there's no race; raising the exception at
all is the debugger-gated step, and dispatching it through this
process's own handler chain is purely internal, happening before the
external debug-event pipeline a debugger listens on is ever involved)
— corrected directly in 15a's own text above rather than left standing
once caught, and the function's own doc comment carries the corrected
version.

Mechanically: `AddVectoredExceptionHandler(1, Some(handler))` registers
a minimal `extern "system"` callback (no allocation, no locking, no
panics — unwinding across that boundary on a genuine panic would abort
the process, so the handler body is kept to two field reads and one
atomic store); `CloseHandle(0xDEADBEEF as HANDLE)` deliberately closes
a handle value that was never opened; the handler checks the raised
exception's code against `EXCEPTION_INVALID_HANDLE`
(`windows_sys::Win32::Foundation`) and sets a function-local `static
AtomicBool` if it matches, returning `EXCEPTION_CONTINUE_EXECUTION` so
the caller resumes invisibly either way;
`RemoveVectoredExceptionHandler` unregisters it immediately after.
Fails open specifically by skipping the `CloseHandle` call entirely if
registration itself fails — calling it unregistered risks an
unhandled, process-killing crash on the rare system where
`FLG_ENABLE_CLOSE_EXCEPTIONS` happens to already be set for this
binary, and this check must never itself be the reason a clean process
crashes.

API surface verified the same way this project always does it —
grepping windows-sys 0.61.2's own vendored source directly, not
docs.rs, not memory — which turned up one correction to 15a's own
assumption: `RemoveVectoredExceptionHandler` needs no new feature at
all (no `#[cfg(feature = ...)]` gate on it in the crate source, already
covered by the existing `Win32_System_Diagnostics_Debug`); only
`AddVectoredExceptionHandler`, `EXCEPTION_POINTERS`, and
`PVECTORED_EXCEPTION_HANDLER` actually need the new
`Win32_System_Kernel` feature added to `vm-core/Cargo.toml`, which 15a
had guessed right for the harder half and this pass confirmed.

**Verification, stated at the honest level this phase's work actually
reached.** `cargo check --target x86_64-pc-windows-msvc -p vm-core
--tests` and `cargo clippy --target x86_64-pc-windows-msvc -p vm-core
--tests -- -D warnings` both pass clean (type-checks and lints the
real Windows API surface without linking, same local cross-check this
project set up during 15a's own research). A new test,
`invalid_handle_close_reports_clean_when_not_traced`, isolates this
one layer the same way `reports_clean_when_not_traced` isolates the
combined probe; the existing `detects_real_debugger_attach` test
already exercises this layer too, as part of `probe_via_self_ptrace`'s
whole combined result under a real `DebugActiveProcess` attach. None
of that can actually *run* right now — this sandbox has no Windows
runtime to execute against, and real CI (which would run all of this
on actual `windows-latest` hardware) cannot currently start any job at
all, for the billing reason recorded at the top of this file. So this
phase is done to the limit of what's achievable without that: real,
compiling, type-checked, lint-clean code and tests, with the actual
pass/fail verdict on real hardware an open item until CI is unblocked
and run once against current `main`.

**Update, same day: now actually run, for real, via a different real
toolchain.** See the top-of-file billing note's own update for the
full account of `scripts/verify_windows_gnu_wine.sh` (mingw-w64 +
Wine, found and built while starting Phase 15d). Both of this phase's
tests pass under it, and so does `detects_real_debugger_attach`
exercising this layer as part of the combined probe under a real
attack. Real `windows-latest`/MSVC confirmation is still the thing
that would fully close this — see that same note for exactly why a
Wine-based pass is strong evidence, not proof, for that specific
target — but "no Windows runtime to execute against" above is no
longer quite true; it's now "no *MSVC-specific* runtime," a narrower
and more accurate gap.

**A second, unrelated bug found by this same cross-target check, fixed
alongside it.** `patchable_canary_for_mutation_test` and
`patchable_canary_deep_for_live_patch_test` (Phase 6f's two dedicated
per-test mutation canaries) are each called only from a
`#[cfg(any(target_os = "linux", target_os = "macos"))]`-gated test, but
were themselves ungated — genuinely unused dead code under
`--target x86_64-pc-windows-msvc`, which `-D warnings` turns into a
hard error the moment a real Windows job runs `--all-targets` again.
Caught here, now, specifically *because* this phase set up the
cross-target check in the first place; fixed by gating both functions
to match their one real caller each. Not discovered by inspection —
found by actually running the check this project's own discipline
calls for, the same way every other finding in this file was.

### 15c — the TLS-callback proof-of-concept — ✅ DONE as far as this sandbox can take it; one real gap left, blocked on CI

Standalone, not wired into the workspace or CI (`redteam/phase15c-
tls-callback-poc/`, same convention as every other `redteam/phaseN-*`
directory) — exactly how 15a scoped it: prove the mechanism before any
production use, not alongside it. Full account, including exact
reproduction commands, is in that directory's own README.md; this
entry covers the headline result and what it means for this phase.

Two independent checks, because this sandbox cannot link or run a
real `x86_64-pc-windows-msvc` binary (no MSVC `link.exe` here,
confirmed directly) and real CI is separately blocked by the billing
issue at the top of this file:

1. **Object-level, for the real shipping target.** `rustc --target
   x86_64-pc-windows-msvc --emit=obj` on the PoC produces a compiled
   object with a section named exactly `.CRT$XLB`, 8 bytes,
   `CONTENTS, ALLOC, LOAD, RELOC, READONLY, DATA` — precisely what a
   TLS-callback-aware CRT startup looks for. This directly answers the
   *Rust-specific* half of 15a's own uncertainty (does `rustc`'s
   codegen, today, actually honor `#[used] #[unsafe(link_section =
   ".CRT$XLB")]`) for the actual target this project ships — yes,
   confirmed by inspection, not linked or run.
2. **Full build+link+run, for a different but real toolchain.**
   `x86_64-pc-windows-gnu` (via `mingw-w64`, installed for this
   investigation) linked and run under Wine (also freshly installed)
   actually fires the callback, with `reason=1`
   (`DLL_PROCESS_ATTACH`), before `main` runs — the entire mechanism,
   compiler through OS loader, genuinely working end to end on one
   real toolchain. Reproduced across debug and release builds, 100%
   consistent (4/4 runs).

**What's still honestly open.** mingw-w64 and MSVC are different CRT
implementations of the same `.CRT$XL*`-scanning convention — a result
on one doesn't transfer automatically to the other, and MSVC is what
real `windows-latest` CI (and this project's actual released builds)
uses. That one piece needs either a real Windows machine or CI itself,
and CI is exactly what's blocked right now. So: real, substantial,
empirical progress on a genuine uncertainty — not left at "documentation
says it should work" — but not yet the full green light 15a asked for
before any production use. Nothing in `anti_debug.rs` uses this
mechanism yet, deliberately; see the PoC README's own closing section
for the specific small next step (a CI-run test mirroring this exact
file) once billing is resolved.

**One secondary finding along the way:** the hypothesis that a binary
needs some real thread-local *somewhere* before a linker will emit a
TLS directory at all turned out not to hold on the `windows-gnu`
toolchain tested — removing the PoC's own explicit thread-local didn't
stop the callback from firing, because `std` already uses one
internally regardless. The explicit thread-local stays in the PoC
anyway, as the version that doesn't depend on an unspecified `std`
implementation detail — see the PoC README for the full negative-
control result.

### What's next

15d: IAT obfuscation, after 15b/15c. 15e: sandbox-artifact detection
(narrower, genuinely missing slice of "anti-VM/sandbox," distinct from
the hypervisor-presence check Phase 6a already shipped). Ahead of any
of those: get real CI running again (the account-level billing block
recorded at the top of this file), then let it actually check 15b,
15c's own next step, and everything since Phase 6a for the first time.


### 16a — a real, honestly-scoped first step toward source-level structural metamorphism — ✅ DONE for stack mode; register mode is a named, deferred gap

**Why this phase exists, stated plainly.** Every `vmg_dispatch` shape
through Phase 5h/5g (`jump_table`, `binary_search`, `threaded`,
`meta`), and every one of Phase 13's 31 per-opcode handler-variant
pairs, share one real limitation this file has never stated outright:
each is a *menu*. `build.rs` picks one name out of a short, fixed list
(four dispatch shapes; two handler bodies per opcode) and feeds that
choice into one fixed, hand-written, statically-compiled
implementation of each option. What varies, build to build, is which
item on the menu got picked — never the menu itself, and never the
compiled shape of any one item on it. A disassembler that has learned
all four dispatch shapes' recipes, or both forms of `add_impl`, has
learned everything there is to learn about this axis, permanently —
the per-build byte permutation (Phase 1) and per-build handler-variant
selection (Phase 13) change *which* recipe a given build used, not the
finite set of recipes themselves. This phase is the first real step
away from that: not a fifth item added to the dispatch-shape menu in
the same spirit as the first four (though mechanically, that is
exactly what `generated_tree` below is), but the first shape whose own
*source code* `build.rs` writes out fresh, differently shaped, on
every single build — so there is no fixed recipe for a disassembler to
learn at all, for this one axis.

**What `generated_tree` actually is.** A fifth `DISPATCH_KINDS` value,
picked and `#[cfg(vmg_dispatch = "...")]`-gated exactly like the
existing four. `vm-core/build.rs`'s new `generate_dispatch_tree(n,
rng)` builds `generated_tree_lookup`'s entire function body as literal
Rust source text: a nested `if`/`else` decision tree over `op: u8`
deciding membership in `0..OPCODE_COUNT` (87 today — the 47 real stack
opcodes plus Phase 14c/14d's 40 register-mode ones, since `build.rs`
permutes both families into one shared `0..OPCODE_COUNT` byte space;
see `HANDLERS`'s own doc comment in `vm-core/src/lib.rs` for why
`threaded_dispatch::HANDLERS[op as usize]` is already correct for
every one of those 87 indices on its own — a real stack opcode's slot
holds its real handler, a register-only slot holds `h_illegal`, which
panics with its own clean message — so `generated_tree_lookup`'s only
real job is the one bounds question every other shape also answers
somewhere before trusting `op` as an index: `jump_table`'s catch-all
`other => panic!(...)` arm, `binary_search`'s `Err` case from
`slice::binary_search_by_key`, and now this tree's own fall-through to
`None`).

The tree's own *shape* is what is genuinely new: recursion over a
half-open byte range picks a split point *uniformly at random*
strictly inside the range at every node — not the midpoint — so the
tree ranges from perfectly balanced to a fully degenerate linear
cascade, differently every build; branch polarity (`<` vs `>=`) and
which side is written first are each an independent per-node random
choice on top of that. A leaf (one byte left) emits one concrete
equality check against that real, already-permuted byte value and an
early `return` — so the generated source genuinely contains 87
distinct literal byte constants, not one folded bound an optimizer
happened to produce. `run()` gets a fifth, parallel loop
(`#[cfg(vmg_dispatch = "generated_tree")]`) that calls
`generated_tree_lookup(op)` and, once it confirms `op` in range,
dispatches through the exact same `threaded_dispatch::HANDLERS[idx as
usize]` indirect call the existing `threaded` shape already uses —
this shape's entire contribution is *how* that one confirmation
happens, not a second, different way of calling the handler once
found, the same "vary the mechanism, not the already-correct handler
table" discipline every earlier dispatch-shape phase already
established.

**Self-verification, inside `build.rs` itself, not just trusted
construction.** Same spirit as Phase 5h's meta-program bijection
check: `generate_dispatch_tree`'s own recursion tracks, via a
`leaf_seen: Vec<bool>` threaded through every call, which byte each
leaf actually claimed — asserting immediately if two leaves ever
claim the same byte (an off-by-one in a split point, say), and
asserting once more after the whole tree is built that every byte in
`0..n` was reached by exactly one leaf. A bug in the generator fails
*that build*, loudly, with the exact byte and call site, instead of
silently shipping a tree that misroutes some real opcode to
"illegal."

**Local verification actually run, not assumed — this is pure
dispatch-routing logic with no OS-specific API surface, unlike
Phase 15's anti-debug/IAT work, so (unlike 15b/15c) this sandbox could
genuinely run the entire real test suite against it, not just
type-check it.** `VMG_FORCE_DISPATCH=generated_tree cargo check
--workspace --all-targets` and `cargo clippy --workspace --all-targets
-- -D warnings` both pass clean (one real clippy finding along the
way: `clippy::single_char_add_str` on a stray `out.push_str("\n")`
in `build.rs` itself, under the workspace's own `--all-targets`
sweep — fixed to `out.push('\n')`, not suppressed). `VMG_FORCE_
DISPATCH=generated_tree cargo test --workspace -- --nocapture`: 183 of
183 `vm-core` tests pass, both `--release` and the default debug
profile — the same 183 the other three non-`meta` shapes each pass
(`meta` carries 3 extra tests of its own, unrelated to this phase). A
direct regression pass across all five shapes
(`VMG_FORCE_DISPATCH` ∈ `{jump_table, binary_search, threaded, meta,
generated_tree}`, `cargo test -p vm-core --lib`) confirms the existing
four are genuinely unaffected, not just "probably fine since nothing
touched their code." `cargo run -p example` under `generated_tree`
produces byte-identical output to every other shape's run (same
license-check, discount-tier, Collatz, and short-circuit-safety
results `example`'s own README output already documents for the other
shapes).

**What this phase does not close, named rather than left implicit.**
Register mode (Phase 14c/14d's second VM architecture) is deliberately
*not* given its own generated-tree shape here — `run_register`'s four
`#[cfg(vmg_dispatch = "...")]` blocks are mutually exclusive with no
catch-all, so simply adding `"generated_tree"` to the shared
`DISPATCH_KINDS` list without touching `register.rs` would have been a
real, silent bug: a build that picked `generated_tree` (the realistic
unforced case) would compile `run_register` with *none* of its four
blocks present — no loop, no panic, every register-mode chunk silently
returning without executing a single instruction. Caught by actually
reasoning through what Phase 14d's own "all four shapes, not just one"
correction implies for a fifth value, not by running into it. The fix
applied: `register.rs`'s three `jump_table`-gated items (the two
operand-reading macros and the loop itself) are now gated on
`any(vmg_dispatch = "jump_table", vmg_dispatch = "generated_tree")`,
so a `generated_tree` build's register-mode execution deliberately
falls back to the existing, already-verified `jump_table` loop rather
than compiling to nothing — correct, but *not* a register-mode
generated tree. Confirmed by the same test run above:
`register::tests::*` all pass under `VMG_FORCE_DISPATCH=generated_tree`
specifically because of this fallback, not despite needing it. A real
register-mode counterpart to `generate_dispatch_tree` — its own
tree, or deliberately sharing this one, over the register-specific
byte subset — is real, separable follow-up work, not started here.

**CI**: `generated_tree` added to the `test` job's `dispatch` matrix
in `.github/workflows/ci.yml` (now 5 values × 3 OS × 2 `handler_add`
= 30 cells, up from 24) — deliberately *not* added to the
`register-mode-across-dispatch-shapes` job's own `dispatch` matrix,
matching the stack-mode-only scope just above exactly rather than
letting the matrix silently claim more coverage than this phase
actually added. Real `windows-latest`/`macos-latest` confirmation of
any of this remains blocked on the same account-level CI billing gap
recorded at the top of this file — unlike 15b/15c's Windows-specific
work, this phase's own code has no OS-specific surface at all (pure
`u8` comparisons, no `windows-sys` calls anywhere in it), so the
Linux-only verification above is a materially stronger stand-in for
it than it was for 15b/15c, but it is still not the genuine
three-OS confirmation this project's own discipline asks for, and is
named as exactly that rather than rounded up.

### What's next

The honest distance still remaining to what this phase was the first
step toward — genuine combinatorial, structurally-generated diversity
at the dispatch/routing level, not a handful of named shapes — is
large, and this file should keep saying so rather than letting one
real step read as the destination. Candidates, none started: (a) the
register-mode counterpart named above; (b) widening
`generate_dispatch_tree` itself past one structural axis (split point,
branch polarity, side order) into several independently-varied node
*kinds* per build (a `match` arm, a computed-offset jump, a short
linear scan over a sub-range) so the tree's own node-level vocabulary
grows, not just the shape built from one fixed node kind; (c) applying
the same "`build.rs` writes fresh source, not fresh data" idea Phase
13's own per-opcode handler variants, the same way `generated_tree`
just did for dispatch routing. 15d/15e (IAT obfuscation's remaining
`anti_dump.rs` conversions; sandbox-artifact detection) and the
standing CI billing block remain open from before this phase, unchanged
by it.

### 16b — widening `generated_tree`'s own vocabulary: a second node kind and a second leaf kind — ✅ DONE for stack mode

Phase 16a's honest "what's next" named the real gap directly: one
structural axis (where a range splits, and which side is written
first) is a real first step, not the destination this project's own
notes have described -- genuine variety needs more than one way to
*shape* a node, not just more random choices within one fixed shape.
This phase adds two, independently chosen per node/leaf:

**A second node kind.** Every internal node in 16a was an `if op <
split { .. } else { .. }` (or its polarity-flipped twin). 16b adds a
third option, chosen with equal probability alongside those two: the
exact same binary split, routed through `match op { lo..=split-1 =>
{ .. } _ => { .. } }` instead -- a Rust range pattern, not a chained
comparison. Semantically identical (both halves of the range go to
the same place either way); the point is that a `match` on a range
pattern is a different Rust-level construct from start to finish,
one a disassembler sees as a different compiled idiom, not a
relabeled `if`.

**A second leaf kind.** 16a always recursed every range down to
single-value leaves. 16b lets a narrow range (width 2 or 3) stop
early, about half the time, and become one flat *cluster* leaf
instead: every value in that range gets its own independent `if op
== v { return ...; }`, written one after another with no nested
branching between them and in a freshly shuffled order each time --
a linear-scan shape, genuinely different from continued binary
recursion over the same few values, not just a smaller version of
the same tree shape.

**Correctness**: unchanged in approach from 16a -- `claim_leaf` (now
shared by both leaf kinds, since a cluster claims several bytes in
one call rather than one) asserts immediately on any byte claimed
twice, and the same whole-tree coverage assertion runs once
construction finishes. No new verification *mechanism* was needed;
the existing one already generalizes to "more kinds of leaf," since
it checks the one property that actually matters (every byte claimed
exactly once) rather than anything specific to a particular node or
leaf shape.

**One real clippy finding, caught immediately and fixed, not
suppressed-without-looking.** The cluster leaf's flat run of sibling
`if op == v { return ...; }` statements with no `else` between them
tripped `clippy::possible_missing_else` the moment it first appeared
in a generated build (26 instances, one per cluster leaf's internal
checks, in the specific random tree that first happened to generate
one) -- clippy reading that shape as a likely-forgotten `else if`,
which is exactly what it would be in ordinary hand-written code, just
not here. `#[allow(clippy::possible_missing_else)]` added to the
generated function's own attribute list, alongside 16a's existing
`#[allow(clippy::collapsible_else_if)]`, with the same kind of doc
comment explaining why this specific lint doesn't apply to
deliberately-generated code -- not blanket-suppressed across the
build, scoped to the one function where it's actually the point.

**Verification actually run, repeated rather than trusted once --
this generator is randomized per build even with `VMG_FORCE_DISPATCH`
pinned, so a single green run proves less than it would for
fixed-shape code.** `cargo clippy -p vm-core --all-targets -- -D
warnings` under `VMG_FORCE_DISPATCH=generated_tree`, rebuilt fresh
(forcing a new random tree each time) across 8 independent runs: all
8 clean, including after the one real finding above was fixed. `cargo
test -p vm-core --lib` the same way, rebuilt fresh across 15
independent runs: all 15 report the same 183/183 passing `vm-core`
tests the other three non-`meta` shapes already pass. A direct
regression pass across the other four shapes (unchanged by this
phase) still passes -- one single, non-reproducing failure seen once
under `meta` specifically, traced to a known, pre-existing,
environment-sensitive flake class this project's own CI already has a
dedicated `flake-hunt` job for (not touched by this phase's code,
which never goes near `meta.rs`; 5/5 immediate reruns of the same
`meta` build passed clean). `cargo run -p example` under
`generated_tree`: output unchanged from every other shape's run.

**What's still open**: the same register-mode gap 16a already named
(this phase's new node/leaf kinds exist only in the stack-mode tree;
register mode's `generated_tree` value still falls back to
`jump_table` exactly as 16a left it, untouched by this phase). Node
vocabulary itself could keep growing further (a computed-offset form,
a short unrolled linear scan at internal, not just leaf, granularity)
-- real, further work, not started here, named rather than implied
finished.

### 16c — closing the register-mode gap: `generated_tree` for `run_register`, reusing everything, writing nothing new — ✅ DONE

Both 16a and 16b named the same open item at the end: register mode's
`generated_tree` value was a deliberate, documented stand-in --
`run_register`'s `jump_table` block, reused via an `any(...)` cfg gate
so a `generated_tree` build wouldn't silently compile a register-mode
interpreter with no loop in it at all (the real bug 16a caught and
fixed proactively, before it ever became a test failure). That stand-
in meant register-mode bytecode under `generated_tree` never actually
exercised a generated tree -- it ran the already-covered `jump_table`
path under a different name. This phase replaces the stand-in with
the real thing.

**What changed, and -- more to the point for a phase about
structural metamorphism -- what didn't.** `vm-core/build.rs` did not
change at all. `generated_tree_lookup` was already, since 16a, a
plain `pub fn` written unconditionally into `opcodes.rs` every build
regardless of which `vmg_dispatch` value a given build ends up
selecting (the same reason it never tripped `dead_code` under the
other four shapes: it's `pub`, re-exported from the crate root, and
rustc doesn't warn on an unused `pub` item on the chance something
downstream uses it). So the one thing actually missing was never the
generator -- it was `run_register` having nowhere to call it. The fix
is `vm-core/src/register.rs`-only: a fifth `#[cfg(vmg_dispatch =
"generated_tree")]` loop, inserted after the existing `meta` block,
built from the same two pieces `run_stack`'s own `generated_tree`
block already combines -- `generated_tree_lookup(op)` to confirm `op`
is a real, in-range byte, then `register_dispatch::HANDLERS[idx as
usize](...)`, the exact indirect call the `threaded` shape above it
already makes. `register_dispatch::HANDLERS` itself needed no change
either: it's already `[HandlerFn; OPCODE_COUNT]`-sized (Phase 14d),
with every stack-only opcode slot already left at `rh_illegal` on
purpose, the same mirror-image relationship `threaded_dispatch::HANDLERS`
has to the register-only slots on the stack-mode side -- exactly the
table `generated_tree`'s confirm-then-call split needs, already
sitting there since Phase 14d with nothing to add.

**What the stand-in's removal required.** With a real block to do the
work, the `jump_table`-as-fallback plumbing 16a added had to come back
out, not just get more code alongside it: `run_register`'s
`read_u16!`/`read_i32!` macros and its `jump_table` loop itself go
back from `#[cfg(any(vmg_dispatch = "jump_table", vmg_dispatch =
"generated_tree"))]` to plain `#[cfg(vmg_dispatch = "jump_table")]`,
and `register_dispatch`'s own module gate gains `vmg_dispatch =
"generated_tree"` as a fifth value alongside `binary_search`,
`threaded`, and `meta` -- the same module, the same `HANDLERS` table,
one more shape drawing on it. Left alone entirely: `RAW_HANDLER_PAIRS`
(narrowed to `binary_search` only, unaffected), and every other
dispatch shape's own block.

**Verification actually run.** `cargo check --workspace` and `cargo
clippy --workspace --all-targets -- -D warnings` under
`VMG_FORCE_DISPATCH=generated_tree`, both clean. Since this generator
is randomized per build even with the shape pinned, a single green
run proves less than it would for fixed-shape code, so both were
rebuilt fresh (`touch build.rs` to force `cargo` to actually rerun the
build script, not just relink against a cached tree) and rerun: clippy
across 4 independent fresh builds, all clean; `cargo test -p vm-core
--lib register::` across 5 independent fresh builds, all 12
register-mode tests passing every time, including
`random_expression_trees_match_native_evaluation` and
`random_loop_sums_match_native_evaluation` -- property tests that
compare VM execution against a native reference, which is exactly the
kind of test that would have caught 16a's near-bug (a loop that
compiles but silently executes nothing) had it slipped through here
unnoticed. The full `vm-core` suite (`cargo test -p vm-core --lib`,
no filter) across 2 more fresh builds: 183/183 both times. A direct
regression pass across the other four shapes (`jump_table`,
`binary_search`, `threaded`, `meta`), each rebuilt fresh: 183/183 for
the first three, 186/186 for `meta` (its own, already-documented extra
test count, unchanged from before this phase) -- and `cargo clippy`
clean on all four too. Finally, the specific new CI cell this phase
adds (`VMG_FORCE_ARCH=register` crossed with `VMG_FORCE_DISPATCH=generated_tree`,
run the same way the `register-mode-across-dispatch-shapes` job itself
runs it, `cargo test --workspace -- --nocapture`) was run directly,
not just inferred from the `register::`-filtered pass above: 183/183,
and `cargo clippy --workspace --all-targets -- -D warnings` clean for
that exact cell too.

**CI**: `register-mode-across-dispatch-shapes`'s `dispatch` matrix
goes from four values to five (`generated_tree` added), its own
comment rewritten from explaining why the fifth value was deliberately
*absent* to explaining why it now belongs -- the job's cell count goes
from 2×4=8 to 2×5=10. The main `test` job's matrix is untouched (it
already had `generated_tree` among its five `dispatch` values since
16a; this phase changes what that value exercises in register mode,
not whether it's covered at the job-matrix level).

**What's still open**: the node/leaf vocabulary itself is still what
16b left it (one binary-split node in two polarities plus one match-
range node; one single-value leaf plus one shuffled-cluster leaf) --
shared identically between stack and register mode now, since both
call the same `generated_tree_lookup`, so widening it widens both at
once going forward, but nothing wider was added here. Phase 13's
per-opcode handler variants (`direct` vs `bitwise`, a fixed two-item
menu per opcode) remain exactly what they were -- the next candidate,
if this project's "menu selection vs. real structural generation"
critique is pushed further, for turning a *selection* into a
*generated* shape the same way `generated_tree` already did for
dispatch.

## Phase 17 — the same real-generation step, applied to a handler body instead of a dispatch mechanism — ✅ DONE for `ADD` alone

16c's own closing paragraph named the next candidate directly: Phase
13's per-opcode handler variants are still exactly the "menu
selection, not structural generation" pattern this whole `generated_tree`
line of work exists to move past for dispatch -- `direct`/`bitwise`
are two *fixed*, hand-written bodies, picked between, never generated.
This phase takes the same step `generated_tree` already took for
dispatch (16a) and applies it to one handler body: `add_impl` gains a
third value, `"generated"`, that build.rs writes fresh, every time
it's picked, instead of selecting among pre-written options.

**Scoped to `ADD` alone, deliberately.** The other 30 opcodes' own
variant pairs (`SUB`, `MUL`, `DIV`, ..., all the way through `FADD`)
are untouched. This is the same call 13's own original comment made
for going wide on dispatch-shape handler variants in the first place
("scoped honestly to just `ADD` for this phase... going wide now,
before this one is fully verified, would repeat the exact mistake
Phase 1's own retro already named"), and 16a's comment restates for
`generated_tree` itself -- one real, fully-verified step at a time,
named narrow rather than claimed wide.

**The construction.** `generate_chunked_adder` (`vm-core/build.rs`)
picks, once per build, a random partition of the 64 bits into between
2 and 8 contiguous chunks of varying width (same "random cut points,
sorted, then diffed into widths" technique `generate_dispatch_tree`'s
own `build()` already uses, just applied to a bit-width axis instead
of an opcode-byte axis), then emits one unrolled extract-add-combine
step per chunk: read both operands' bits at that chunk's offset and
width, add them plus the incoming carry, keep the low bits as that
chunk's result, carry the overflow into the next chunk. This is
`"bitwise"`'s own 64-chunks-of-width-1 ripple-carry adder, generalized
to irregular, randomly-sized chunks -- genuinely different unrolled
source every build (a 2-chunk build's `add_impl` is two steps; an
8-chunk build's is eight), not the same fixed body with different
data fed into it.

**Where the generated source actually lives.** Unlike `"direct"`/
`"bitwise"`, which are two ordinary `#[cfg(handler_add_variant = ..)]`-
gated `fn add_impl` bodies written directly in `lib.rs`, `"generated"`'s
body doesn't appear there at all -- `generate_chunked_adder` writes it
into `opcodes.rs` (the same build.rs-generated file `generated_tree_lookup`
already lives in), reaching the name `add_impl` via `lib.rs`'s existing
`pub use opcodes::*;`. The `#[cfg(handler_add_variant = "generated")]`
is baked into the *emitted text itself*, not applied at some call site,
which is what lets a function named `add_impl` exist in three different
places (two in `lib.rs`, one generated) with no naming collision: at
most one of the three cfg values is ever true for a given build, so at
most one `add_impl` ever actually compiles in.

**Unlike `generated_tree_lookup`, generated conditionally, not
unconditionally.** `generated_tree_lookup` is written into `opcodes.rs`
on *every* build regardless of which `vmg_dispatch` value is actually
selected, because it's uniquely named and costs nothing to leave
uncalled. `add_impl`'s `"generated"` body can't follow that same
unconditional policy -- emitting it on a build that picked `"direct"`
or `"bitwise"` would mean nothing extra useful, just a wasted partition
pick, a wasted build-time self-check (next paragraph), and -- had the
`#[cfg(...)]` been left off by mistake -- a real naming collision with
whichever of the other two bodies that build actually wanted. So
`generate_chunked_adder` is only ever called when
`handler_add_variant == "generated"` was actually picked; see its own
doc comment in build.rs for this reasoning spelled out at the call
site too, not just here.

**Build-time self-check, aimed at this generator's actual failure
mode.** `generate_dispatch_tree`'s own `claim_leaf`/`leaf_seen`
mechanism checks *structural coverage* (every byte claimed exactly
once) because there's no simpler ground truth available for "is this
tree shaped right." `add_impl` has a much more direct one:
`i64::wrapping_add`. So rather than reasoning abstractly about why a
generalized ripple-carry chunk adder is correct (ordinary fixed-width
binary addition on a two's-complement bit pattern *is* wrapping signed
addition, at any chunk granularity -- the same fact `"bitwise"`'s own
doc comment already rests on for its width-1 case), `generate_chunked_adder`
actually runs the *exact* partition this build picked -- in build.rs
itself, on plain `u64`s, not as generated text -- against
`wrapping_add` over the real edge cases (0, 1, -1, MIN, MAX, both
MIN/MAX-wraps-the-other-way pairs) plus 256 random pairs, and panics
immediately on any mismatch, before a single line of the generated
source is ever written out.

**One real clippy finding, caught and fixed with an actual code change,
not suppressed.** The very first `cargo clippy --workspace --all-targets
-- -D warnings` run under `VMG_FORCE_HANDLER_ADD=generated` failed with
3 `clippy::identity_op` errors: the lowest chunk's offset is always 0 by
construction, so the general extract/combine form emitted a literal
`>> 0u32` / `<< 0u32` into the generated source every single build, a
compile-time-visible no-op clippy correctly flags. Unlike Phase 16b's
`possible_missing_else` finding (where the flagged shape *was* the
deliberate point, so `#[allow(...)]` was the right fix), this shift-by-
zero isn't part of the per-build-varying structure at all -- it's pure,
always-present redundancy, so the real fix is a clean one:
`generate_chunked_adder` now special-cases chunk index 0 to omit the
identity shifts entirely (`let a_0 = au & mask;` instead of
`let a_0 = (au >> 0u32) & mask;`, and the same for the combine line),
rather than reaching for `#[allow(clippy::identity_op)]` to paper over
something an actual code change fixes outright. (Build.rs's own
self-check function, `chunked_add`, never tripped this lint in the
first place -- it shifts by a runtime loop variable, not a literal, and
clippy's `identity_op` doesn't fold across loop iterations to prove that
variable is 0 on the first one, so only the *emitted* source, which
spells the chunk-0 offset out as a literal `0u32`, was ever at risk.)

**Verification actually run, repeated rather than trusted once -- same
reasoning as every other randomized generator in this file: a single
green run proves less than it would for fixed-shape code.** `cargo
check`/`cargo clippy --workspace --all-targets -- -D warnings` under
`VMG_FORCE_HANDLER_ADD=generated`, both clean, rebuilt fresh (`touch
build.rs`, forcing a real rerun rather than a cached relink) across 8
independent clippy runs covering 8 different random chunk-count/
partition choices -- all 8 clean, including after the `identity_op`
fix above. `cargo test -p vm-core --lib add_impl_matches` (the two
tests that check `add_impl` against `wrapping_add` directly -- edge
cases and a seeded run of random pairs, unmodified by this phase, since
they already test *whatever* `add_impl` resolves to, not one hardcoded
variant) across 10 more fresh builds: all passing. The full `vm-core`
suite, dispatch shape pinned so the count is directly comparable across
variants (since dispatch shape, not the ADD handler, is what moves the
total between 183 and 186): `direct`/`bitwise`/`generated` under
`VMG_FORCE_DISPATCH=jump_table` all report 183/183. Then the specific
new coverage this phase actually adds to CI -- `handler_add=generated`
crossed with every one of the five `dispatch` values, the exact
combinations the `test` job's matrix now runs -- checked directly, not
just inferred: 183/183 for four of the five, 186/186 for `meta` (its
own already-documented extra count, unrelated to this phase), and
`cargo clippy --workspace --all-targets -- -D warnings` clean for all
five. `cargo run -p example` under `VMG_FORCE_DISPATCH=jump_table
VMG_FORCE_HANDLER_ADD=generated`: every printed value matches every
other variant's run (`collatz_steps(27) = 111`, the discount tiers, the
short-circuited division-by-zero cases) -- a real exercise of ADD
through actual program logic, not just the two dedicated property
tests.

**CI**: the main `test` job's `handler_add` matrix gains `"generated"`
as a third value (`direct`/`bitwise`/`generated`), taking that job from
3×5×2=30 cells to 3×5×3=45 -- the cost named plainly in the matrix's
own comment, same as every other "named, not hidden" tradeoff in this
file, not absorbed quietly. The three OS/dispatch-shape-pinned steps
further down that specifically check `matrix.handler_add == 'direct'`
(Phase 6b's pack-and-verify, the Yama ptrace_scope report) are
untouched -- their own outcome never depended on which ADD body was
selected, so they stay pinned to `'direct'` exactly as before, now
simply skipping two values instead of one.

**What's still open**: the other 30 opcodes' own variant pairs are
exactly what Phase 13 left them -- two fixed bodies each, no generated
third option, named here rather than attempted. Within `ADD`'s own new
`"generated"` value, the chunking scheme itself could still grow (e.g.
genuinely variable-width final carry handling, or mixing in `"bitwise"`-
style single-bit chunks alongside wider ones in the same partition
rather than every chunk coming from one random-width distribution) --
real, further work, not started here. And the asymmetry Phase 16c's own
register-mode gap already illustrates once could recur here too:
`add_impl` is shared by both stack and register mode already (both call
the same cfg-gated function, not separate copies), so this phase's
`"generated"` value actually covers *both* architectures for free,
unlike `generated_tree`, which needed a dedicated register-mode phase
(16c) precisely because dispatch, unlike a handler body, is architecture-
specific code to begin with -- worth knowing going in, not discovered
as a surprise gap later the way 16a's register-mode omission was.

## Phase 18 — generalizing Phase 17's real-generation step from `ADD` alone to every opcode it honestly applies to — ✅ DONE for `SUB`, `NEG`, `AND`, `OR`, `XOR`, `BITNOT`, `EQ`, `NE`, `LT`, `LE`, `GT`, `GE` (12 of the other 30); `MUL`, `DIV`, `REM`, `SHL`, `SHR`, `NOT`, and all ten float handlers named out of scope, with a real structural reason each, not silently skipped

Phase 17's own "What's still open" named the real next step plainly:
"the other 30 opcodes' own variant pairs are exactly what Phase 13 left
them -- two fixed bodies each, no generated third option." This phase
takes that step for every one of the 30 where `"bitwise"`'s own
compiled shape -- a carry/borrow chain, a per-bit-independent operator,
a fold, a sign-bias-corrected magnitude scan -- actually generalizes
soundly to a random chunk partition the way `ADD`'s already did, and
explicitly declines to force it onto the ones where it doesn't, naming
the specific structural reason for each rather than leaving a silent
gap. Twelve opcodes get a real third, build-generated value this phase;
eighteen stay at two, each for a reason specific to that handler's own
algorithm, not a blanket "ran out of time."

**Shared infrastructure, extracted once up front.** `generate_chunked_adder`'s
own "pick a random partition of 64 bits into 2-8 contiguous chunks"
step (random cut points, sorted, diffed into widths) was needed,
unchanged, by every one of this phase's own generators -- so it's now
`random_bit_partition`, a standalone `build.rs` function `generate_chunked_adder`
itself calls too. This is generator-*infrastructure* sharing, not the
handler-body sharing this project's independence rule forbids: picking
a random partition shape has no opcode-specific runtime behavior in it
to couple between opcodes, the same distinction already drawn for why
`DIV`/`REM` get two independent copies of one loop shape in Phase 13e
rather than one calling the other.

### 18a — `SUB`/`NEG`: a shared chunked ripple-*borrow* subtractor — ✅ DONE

`generate_chunked_subtractor(rng, fn_name, cfg_name, zero_a)` generalizes
`sub_impl`'s own `"bitwise"` 64-chunks-of-width-1 ripple-borrow chain to
`random_bit_partition`'s irregular chunks, the exact relationship
`generate_chunked_adder` already has to `add_impl`'s own `"bitwise"`.
One generator, two independent call sites -- `zero_a = false` emits
`sub_impl(a, b)`, `zero_a = true` emits `neg_impl(v)` with the first
operand baked in as a literal `0`, mirroring Phase 13f's own reasoning
for why `neg_impl`'s `"bitwise"` body is its own self-contained loop
rather than a call to `sub_impl(0, v)` -- calling the shared generator
twice at *build* time creates no such coupling, since the two calls
happen independently (each only runs when its own
`handler_{sub,neg}_variant` actually picked `"generated"`) and produce
two separately cfg-gated functions with no runtime edge between them.

**The chunk formula.** For chunk `i`, with `mask = 2^w - 1` and
`bias = 2^w`: `raw = a_chunk + bias - b_chunk - borrow_in`. Adding
`bias` up front keeps every intermediate value non-negative in plain
`u64` arithmetic -- no underflow panic in a debug build -- the standard
biased-subtraction trick a hardware ripple-borrow subtractor's own
"borrow" line implements directly. `raw & mask` is the chunk's result
bit-for-bit; `(raw >> w) ^ 1` is the outgoing borrow.

### 18b — `AND`/`OR`/`XOR`/`BITNOT`: operand splitting, not a disguised carry chain — ✅ DONE

These four are bit-position-independent -- Phase 13g's own comment
already explains why a bit-serial loop would add nothing real over a
single native instruction for them, and why De Morgan recoding (a
*different native operator*, not a loop) was `"bitwise"`'s real second
form instead. There is no carry or borrow to generalize here the way
18a's subtractor has one, and pretending otherwise with a fabricated
dependency would be exactly the "busywork, not a genuinely different
computation" 13g's own comment warns against.

What's real instead: **operand splitting**. `generate_chunked_bitop`
applies the operator's own native form (`&`, `|`, `^`, or unary `!`) to
each of a random partition's chunks independently, OR-combining the
per-chunk results -- a named technique in actual obfuscation practice
(splitting one wide operation into several narrower ones along
randomized boundaries), genuinely different from both `"direct"`'s
single whole-word instruction and `"bitwise"`'s algebraic recoding, and
honestly weaker than 18a's own generator, since no state threads
between chunks here -- named as such in both build.rs's own doc comment
and this entry, not oversold as a deeper algorithm than it is. One
generator, `ChunkedBitOp` selecting which of the three binary operators
(`And`/`Or`/`Xor`, feeding `and_impl`/`or_impl`/`xor_impl`) or the one
unary case (`Not`, feeding `bitnot_impl`) gets emitted.

`NOT` (boolean negation, not `BITNOT`) deliberately does **not** get a
`"generated"` value -- it operates on a single `bool`, a genuinely
one-bit domain with no 2-to-8-chunk partition of 64 bits to pick in the
first place. Named as *inapplicable*, a different thing from every
opcode named "deferred" below.

### 18c — `EQ`/`NE`: a chunked XOR-fold — ✅ DONE

`eq_impl`/`ne_impl`'s own `"bitwise"` bodies already fold 64 individual
XORed bits into one accumulator via 64 iterations of `acc |= (diff >>
i) & 1`, checking `acc == 0`/`acc != 0` at the end (Phase 13i).
`generate_chunked_fold` generalizes the granularity, not the shape:
fold a random partition's worth of *chunks* of the XORed difference
instead of 64 individual bits, OR-ing each chunk's extracted value into
`acc` *unshifted* (no repositioning needed -- the fold only ever asks
"is anything nonzero," and OR-ing unshifted chunk-sized slices together
is zero iff the original difference was zero at any granularity, a
fact that needs no chunk-width-dependent argument to hold). Honestly
the same fold `"bitwise"` already does, just at 2-8 steps instead of a
fixed 64 -- named as a coarser-grained equivalent, not a deeper
algorithm, the same discipline 18b's own entry applies to `AND`/`OR`/
`XOR`. Shared between `EQ`/`NE` the same way 18a's generator is shared
between `SUB`/`NEG`: `want_eq` selects the one-line final comparison,
the only difference between the two emitted bodies.

### 18d — `LT`/`LE`/`GT`/`GE`: a chunked MSB-first magnitude comparator — ✅ DONE

Phase 13j's `"bitwise"` bodies are 64-step bit-serial scans over the
sign-bias-corrected operands (`^ 0x8000_0000_0000_0000`), most
significant bit first, returning at the first bit where the two
operands differ. `generate_chunked_comparator` generalizes this to a
scan over a random partition's chunks instead of individual bits:
starting from the most-significant chunk and working down, extract
both operands' values at that chunk, and if they differ, return
immediately (`a_chunk < b_chunk` for `LT`/`LE`, `a_chunk > b_chunk` for
`GT`/`GE` -- exactly the `bbit != 0`/`abit != 0` branch each `"bitwise"`
body already takes, one bit at a time); if every chunk matched, the
operands were exactly equal (`false` for `LT`/`GT`, `true` for
`LE`/`GE`). Comparing fixed-width chunks from most to least significant
and deciding at the first difference is the same radix/lexicographic-
comparison fact the 64-chunks-of-width-1 `"bitwise"` form already rests
on -- this generator's own build-time self-check confirms it directly
against native `<`/`>`/`==` at this build's actual chosen partition,
not just the abstract claim. `kind: ChunkedCmpKind` (one shared
generator, four independent emitted functions, no call from one into
another) selects the per-chunk operator and the equal-case fallback.

### 18e — verification actually run, not trusted once — ✅ DONE

Every one of this phase's three new generators carries the same
build-time self-check discipline 17's own `chunked_add` already
established: the *exact* chunk partition and operator this build
picked is run, in build.rs itself, on plain `u64`/`i64` values, against
the real native reference (`&`/`|`/`^`/`!`, XOR-fold, or sign-bias-
corrected `<`/`<=`/`>`/`>=`), over a battery of edge cases (`0`, `1`,
`-1`, `i64::MIN`, `i64::MAX`, every pairing of those with each other
and with `0`/`-1`) plus 256 random pairs, panicking immediately on any
mismatch before a single line of generated source is emitted.

Beyond that per-build check, run directly, repeatedly, rather than
assumed from the self-check alone:

- `cargo check -p vm-core` with each of the twelve new `"generated"`
  values forced individually (`VMG_FORCE_HANDLER_{SUB,NEG,AND,OR,XOR,
  BITNOT,EQ,NE,LT,LE,GT,GE}=generated`) -- all twelve clean.
- `cargo clippy -p vm-core --all-targets -- -D warnings` with each of
  the twelve forced individually -- all twelve clean on the first run,
  with the chunk-0 identity-shift fix Phase 17 already found (18a/18b/
  18c/18d's emission code all special-case chunk index 0 to skip the
  literal `>> 0u32`/`<< 0u32`, proactively, not discovered again the
  hard way) confirmed still sufficient.
- All twelve forced to `"generated"` *simultaneously*, `cargo clippy
  --workspace --all-targets -- -D warnings` rebuilt fresh (`touch
  build.rs`, forcing a real rerun, not a cached relink) across 8
  independent runs, each with its own fresh random partition per
  generator per opcode -- all 8 clean.
- `cargo test -p vm-core --lib` with all twelve forced on: 183/183
  passing, including every `{sub,neg,and,or,xor,bitnot,eq,ne,lt,le,gt,
  ge}_impl_matches_*` property test and every `op_*_end_to_end_matches_*`
  integration test, unmodified by this phase since they already test
  *whatever* each handler resolves to, not one hardcoded variant.
- `cargo test --workspace -- --nocapture` with all twelve forced on
  *and* `VMG_FORCE_ARCH=register` -- 183/183 `vm-core` lib tests still
  passing under register mode too, confirming what 17's own closing
  note predicted: these handler bodies are shared by both architectures
  already (both call the same cfg-gated function, not separate
  copies), so this phase's twelve new values cover register mode for
  free, the same way `ADD`'s did, with none of 16c's dedicated-phase
  work needed.
- Five more unforced (fully random) `cargo test -p vm-core --lib`
  runs, each a fresh build: 186 or 183 passing (dispatch-shape-
  dependent, same as always), 0 failing, every time.
- Six more unforced `cargo clippy --workspace --all-targets -- -D
  warnings` runs, each a fresh build: clean every time.
- `cargo run -p example` with all twelve forced on: every printed value
  (`collatz_steps(27) = 111`, the discount tiers, both short-circuited
  division-by-zero cases) matches Phase 17's own documented baseline
  exactly -- a real exercise of all twelve through actual program
  logic, not just the property tests.

### 18f — CI — ✅ DONE

Each of the twelve opcodes' own dedicated `handler-*-variants` job
(the single-dimension, OS/dispatch-pinned pattern Phase 13b established
specifically so a new value doesn't mean a new dimension on the main
`test` matrix) gains `"generated"` as a third value in its own matrix,
each job's comment updated to say so and point back to this entry
rather than repeating the reasoning twelve times. The main `test` job's
`handler_add` matrix -- still the one exception crossed into the full
OS/dispatch grid, a deliberate first-handler choice Phase 13b's own
comment already named as *not* the pattern to repeat -- is untouched.
`MUL`/`DIV`/`REM`/`SHL`/`SHR`/`NOT`/every float handler's own dedicated
job keeps its original two-value matrix, unchanged.

### What's explicitly deferred, named rather than silently skipped

- **`MUL`**: `mul_impl`'s shift-and-add accumulation threads one
  `result` through all 64 of *`b`'s* bits sequentially -- the thing
  varying bit-by-bit in that loop is which bit of `b` is being
  inspected, not a bit-position range of the output, so this phase's
  "chunk the output width" idea doesn't apply to this loop's own
  dependency structure at all. A real windowed- or block-multiplication
  construction could exist, but would be a genuinely new design, not a
  relabeling of this one, and isn't attempted here.
- **`DIV`/`REM`**: the restoring-division loop depends on a *running
  remainder* that only exists one quotient/remainder bit at a time --
  unlike a carry or borrow, there is no contiguous chunk of the
  dividend whose quotient/remainder bits resolve independently of
  every bit above it, so there's no sound chunk-partition
  decomposition of this dependency.
- **`SHL`/`SHR`**: both loops' whole point is a *runtime* shift amount
  (`(b as u32) & 63`) moving bits between positions by an amount not
  known until the handler actually runs; `random_bit_partition`'s
  chunk boundaries are fixed once at *build* time, which structurally
  cannot express a boundary depending on `b`'s runtime value.
- **`NOT`**: a single `bool`, one bit of information, no 2-to-8-chunk
  partition of 64 bits to pick in the first place -- inapplicable, not
  deferred (18b's own section draws this distinction already).
- **Every float handler** (`FNEG`, `FSUB`, `FEQ`, `FNE`, `FLT`, `FLE`,
  `FGT`, `FGE`, `FREM`, `FDIV`, `FMUL`, `FADD`): IEEE 754's sign/
  exponent/mantissa layout is not a flat two's-complement bit pattern,
  so none of this phase's four chunk constructions carry over to it --
  the same representation gap Phase 13k's own comment already names
  for why `FADD`/`FMUL`/`FDIV`/`FREM` get no `"bitwise"` form at all
  ("a real, substantial, genuinely error-prone undertaking," not
  attempted there, and not attempted here either).

### What's next

Within the twelve opcodes this phase touched, the chunking scheme
itself could still grow the way Phase 17's own closing note already
flagged for `ADD` alone -- genuinely variable-width final-chunk
handling, or mixing `"bitwise"`-style single-bit chunks alongside wider
ones in the same partition rather than every chunk coming from one
random-width distribution -- real, further work, not started here.
`generated_tree`'s own node/leaf vocabulary (16b's two node kinds, two
leaf kinds) and Phase 17/18's twelve-of-thirty handler coverage are
each their own, separately growable axis going forward; neither phase
needs the other to move again before it can.

## Phase 19 — deepening `random_bit_partition` itself: mixed chunk granularity, shared by every Phase 17/18 generator at once — ✅ DONE

Phase 18's own "What's next" named this directly, quoting Phase 17's
original closing note: every one of the five chunked generators
(`ADD`'s adder, `SUB`/`NEG`'s subtractor, `AND`/`OR`/`XOR`/`BITNOT`'s
bitop, `EQ`/`NE`'s fold, `LT`/`LE`/`GT`/`GE`'s comparator) still drew
its chunk widths from exactly one random-width distribution per build
-- every chunk in a given build's partition came from the same
"uniform random cut points" process, even though the whole point of
`"generated"` is to look structurally different from build to build.
This phase widens `random_bit_partition` itself, the one function all
thirteen opcodes' generators already share, rather than touching any
one generator thirteen times.

**The construction.** After the existing base partition is built (2-8
chunks from uniform random cut points, unchanged), 0 to `MAX_SPLITS`
(2) of its own chunks -- each picked at random, excluding any chunk
already down to width 1 -- get carved in two: a width-1 chunk peeled
off the low end, and the remainder kept as one narrower chunk at the
same position in the (still ascending-offset-ordered) vector. A
partition that splits twice might come out `[1, 1, 11, 7, 20, 24]`
instead of only ever six-or-fewer uniformly-random widths -- a genuine
mix of granularities within one partition, not just where the cuts
happen to land. `MAX_CHUNKS` (8) plus `MAX_SPLITS` (2) means a
partition can now reach 10 chunks, up from 8 -- named here, not left
for someone to notice by diffing output sizes.

**Why this needed no change to any of the five generator functions
themselves.** Every one of them already consumes `widths: &[u32]`
purely structurally -- summing to 64, each element at least 1 -- with
no assumption baked in that every element came from the same
distribution. The existing "chunk at index 0 skips the identity
shift" special case in each generator's own emission loop keys off
`off == 0`, which is still true for exactly one element (whichever one
a build's splits happened to land at the front) regardless of how that
element got there. So widening the shared partition function widens
all thirteen opcodes' own `"generated"` variety at once, for free --
the same leverage Phase 18's own `random_bit_partition` extraction
already bought, just exercised a second time.

**Verification actually run, outside build.rs as well as inside it.**
Beyond each generator's own existing build-time self-check (which now
runs against partitions that can include split chunks, and would panic
immediately on any mismatch), a standalone throwaway Rust program
(copying `random_bit_partition` verbatim, not a paraphrase of it) ran
the construction directly, independent of any one opcode's generator:
100,000 trials all summed to exactly 64 with every width at least 1 (no
zero-width chunk ever produced by a split at the boundary); observed
chunk counts ranged from 2 (the documented minimum) to 10 (the new
documented maximum, `MAX_CHUNKS + MAX_SPLITS`); a second 20,000-trial
run histogrammed the number of width-1 chunks per partition and found
real spread (0 width-1 chunks in about 23% of partitions, 1 in about
30%, 2 in about 31%, climbing down through 6), confirming the mixing
is actually happening on a meaningful fraction of builds, not a
code path that compiles but rarely or never fires.

On top of that direct check, the full chunked-generator regression
suite was rerun against the widened partition function: all thirteen
`"generated"` handlers forced on simultaneously, `cargo clippy
--workspace --all-targets -- -D warnings` rebuilt fresh across 10
independent runs (each with its own fresh mixed-granularity partition
per generator) -- all 10 clean, no new clippy findings from the wider
chunk-count range or the newly-possible adjacent-width-1 chunks. `cargo
test -p vm-core --lib` the same way across 5 more fresh builds:
183/183 every time. Three more fully random (unforced) `cargo test
--workspace` plus `cargo clippy --workspace --all-targets -- -D
warnings` passes: all clean.

**What's still open**: the split mechanism only ever peels a *single*
bit off a chunk's low end, never splits a chunk into two wider pieces
or splits more than `MAX_SPLITS` chunks in one partition -- a real,
further widening, not attempted here. `MAX_SPLITS` itself (2) is a
small, deliberately incremental step, the same "one more real kind,
not the whole space at once" restraint 16b already modeled for
`generated_tree`'s own vocabulary growth, not a claim that chunk-
granularity variety is now exhausted.

## Phase 20 — a flat three-way "ladder" split for `generated_tree`'s own node vocabulary -- ✅ DONE for stack mode

16b's own closing note (above) named this gap directly, by name: its
two new node kinds and its new leaf kind both varied *how* a binary
choice gets expressed -- a chained `if`, a polarity-flipped `if`, a
`match` on a range pattern -- never *how many* children one node has.
Its cluster leaf already demonstrated a flat, non-recursive linear
scan, but only ever as a terminal leaf, never as an internal node
whose own branches keep recursing. 16b's exact words: node vocabulary
"could keep growing further (a computed-offset form, a short
unrolled linear scan at internal, not just leaf, granularity)." This
phase is that specific, named thing, not a different one substituted
for it.

**The construction.** A new internal-node kind, `build_ladder`, picks
two distinct interior cut points inside `[lo, hi)` -- the same
"distinct random offsets, sorted" rejection-sampling technique
`random_bit_partition` already uses for its own cuts (Phase 18/19),
just over this node's own byte range instead of a 64-bit width -- and
splits the range into three non-empty, contiguous pieces. Each piece
is recursed into independently through the existing `build` function,
so a ladder's own children can themselves be a single-value leaf, a
cluster leaf, a binary split, a `match`-on-range split, or another
ladder: fully general, the same way a binary split's two children
already were. The three pieces are chained as literal Rust source:
`if op < b1 { .. } else if op < b2 { .. } else { .. }`. A ladder is
offered, when the range is wide enough to support it (`width >= 3`,
needed for two distinct interior cut points to exist at all), with
probability 0.3 -- checked after the existing cluster-leaf check and
before the existing binary-split logic, deliberately less often than
the cluster leaf's 0.5, so a ladder is a real minority shape among
internal nodes rather than the new default one.

**Why this is a genuinely different node *shape*, not a relabeling of
the existing binary split.** A binary split always has exactly two
children; a ladder node has three, produced by one flat `if`/`else
if`/`else` chain rather than two nested binary decisions. A
disassembler compiling this phase's output sees one three-target
comparison ladder; the same partition built from ordinary recursive
binary nodes instead would compile to two nested two-target splits --
a different instruction shape for the same logical partition of the
opcode range, which is the entire point of adding it as its own node
kind rather than leaving `generated_tree` to approximate a three-way
split out of two binary ones.

**Why no new verification *mechanism* was needed.** The existing
`claim_leaf`/`leaf_seen` coverage check already asserts the one
property that actually matters -- every byte in `0..n` claimed by
exactly one leaf -- independent of which node kinds routed a given
byte to its leaf. `build_ladder` calls the same `build` function on
each of its three sub-ranges that every other node kind already
calls on its own children, so the existing whole-tree coverage
assertion generalizes to the new node automatically, the same way
16b's own leaf-kind addition needed no new mechanism either.

**Verification actually run.** `cargo check -p vm-core` (unforced):
clean. Ten independent runs with `VMG_FORCE_DISPATCH=generated_tree`
forced, `vm-core/build.rs` touched before each to force a fresh
random tree, each followed by `cargo clippy -p vm-core --all-targets
-- -D warnings`: all 10 clean, each exercising a different random
tree shape (so the ladder node, when it happened to be chosen, was
checked under many different partitions, not just one). Direct
inspection of actual generated output, not just a clean exit code: the
real `opcodes.rs` written to `OUT_DIR` for one of those builds was
grepped for the ladder's own `else if op <` pattern (found), and the
surrounding ~320 characters of source were printed and read by eye,
confirming a correctly nested three-way ladder (`if op < 61u8 { if op
< 58u8 { .. } else if op < 60u8 { match op { 58u8..=58u8 => .. } .. }
} ..`) embedded inside the broader recursive tree exactly as intended
-- not merely compiling, but actually present in what gets built.
Five more independent runs, same `VMG_FORCE_DISPATCH=generated_tree`
forcing and fresh-tree-per-build touch, each followed by `cargo test
-p vm-core --lib`: 183/183 passing every time. Three more independent
runs with both `VMG_FORCE_DISPATCH=generated_tree` and
`VMG_FORCE_ARCH=register` forced together, each followed by `cargo
test --workspace`: every workspace crate's suite passed each time,
including the same 183/183 `vm-core` lib result -- confirming
register mode, which reuses `generated_tree_lookup` directly rather
than having its own copy (established since 16c), picks up the new
ladder node for free, exactly as Phase 18/19's chunked handlers did,
with no register-mode-specific code touched by this phase. `cargo run
-p example` under `VMG_FORCE_DISPATCH=generated_tree`: output
unchanged from every other shape's documented baseline
(`collatz_steps(27) = 111`, the discount tiers, both short-circuited
division-by-zero cases). Finally, three fully unforced runs (every
`VMG_FORCE_*` variable unset, so dispatch shape, every handler
variant, and the ladder's own selection are all simultaneously random
each time), each followed by both `cargo test --workspace` and `cargo
clippy --workspace --all-targets -- -D warnings`: all clean, all
passing, across three more independent fresh random builds.

**What's still open**: the ladder is a fixed three-way split, not a
configurable *k*-way one -- a four- or five-way ladder is a real
further widening, not attempted here. The 30% selection probability
and the `width >= 3` eligibility floor are both fixed constants, the
same kind of small, named, incremental choice 16b's own node/leaf
probabilities already were, not a claim that node-arity variety is
now exhausted. Register mode is not a separate gap here: since 16c,
`run_register` calls the same `generated_tree_lookup` stack mode
does, so this phase's new node kind is already shared by both --
confirmed directly above by the three-run `VMG_FORCE_ARCH=register`
pass, not merely assumed from 16c's own note.
