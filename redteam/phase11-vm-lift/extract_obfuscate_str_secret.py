#!/usr/bin/env python3
"""Phase 11 attacker-role tool: read an `obfuscate_str!`/`obfuscate_bytes!`
secret straight off the disassembly, with zero execution of the target
binary and zero involvement of `vm_core::run`, `is_being_traced`,
`chunk_was_tampered`, `control_tables_were_tampered`, or `code_watch`.

**Why this exists, stated plainly rather than left for the reader to
notice on their own:** `obfuscate_str!`/`obfuscate_bytes!` (vm-macro's
per-byte string/byte-array hiding macro, used for every embedded secret
in this project including, as of Phase 8c, `KEY_MATERIAL`/
`LICENSE_SERVER_URL`) decodes each byte by building a tiny, throwaway
`Chunk` at compile-time-generated call sites: `load_const(cipher_byte)`,
`load_const(key_byte)`, `op(OP_XOR)`, `op(OP_RET)`, then
`vm_core::run(&chunk, &[])`. The *idea* is that the real byte values are
hidden inside VM bytecode rather than sitting in `.rodata` as a plain
array -- and that part is true, there is no plain array. But the
cipher byte and key byte are not read from a data blob at decode time;
they are Rust integer literals *at the macro-expansion site*, so they
get compiled into the generating function's own native code as plain
immediate operands -- directly visible in `objdump`, no different from
any other compile-time constant. None of this project's anti-debug or
anti-tamper machinery is anywhere near this: those checks only fire
from *inside* `vm_core::run`'s own call graph, and recovering these two
immediates needs that function to never actually run.

**What this script actually tracks, and why a naive "read the next
line" heuristic undercounts.** A real `load_const` call always passes
its argument as a pointer to a 2-word `{tag, value}` pair built on the
stack: a `Value::I64` discriminant pattern (a single fixed 64-bit
constant, `0x8000000000000000`, loaded into a register once near the
top of the function and reused everywhere -- confirmed directly, not
assumed, by grepping this project's own compiled output for `movabs`)
and the literal byte itself. When the compiler needs the *same* literal
value at two different macro-expansion sites -- expected on general
principle (two independently-random bytes colliding in value out of
256 possibilities is likely, by the birthday bound, well before 37
draws), and observed directly in this project's own real binary --
LLVM's constant/CSE optimization passes can share one materialization
and have a *second* call site simply point its argument at the
*already-prepared* stack slot from far earlier in the function, with no
adjacent literal write of its own to find. A plain "literal line
immediately followed by a tag line" scan (tried first, see
ROADMAP.md's Phase 11 entry for the exact numbers) misses exactly these
reused sites and nothing else -- it decoded 31 of 37 real secret bytes
with zero errors on the bytes it did find, which is itself already
enough to prove the mechanism, but 31/37 leaves gaps a human reader
would simply guess shut, which is a weaker claim than actually reading
every byte off the disassembly with no guessing anywhere.

This script instead runs a small linear data-flow pass over the
function: it tracks what literal (if any) currently lives in each
`[rsp+N]` stack slot and each general-purpose register as it walks the
instructions in order, propagating values through plain `mov` copies
exactly the way the CPU would, and resolves *every* `lea rsi,[rsp+N];
call <load_const>` site this way -- whether that slot was just written
fresh or was prepared many instructions earlier for a different byte
entirely. This needs no execution of the target binary either: it is
still just reading and symbolically replaying `mov`/`lea` operand text,
the same category of work as the simpler scan, just carried
through copies instead of stopping at the first one.

**Verified empirically at each step, not assumed:** the simpler
adjacent-line scan was first run, unmodified, against an isolated test
crate built solely to call `obfuscate_str!("HELLO")` -- chosen only to
make manual cross-checking trivial -- and recovered "HELLO" exactly.
Pointed at the real `example` binary's real embedded
`sk_live_vm_guard_demo_key_do_not_ship`, it recovered 31 of 37 bytes
with zero errors and left the rest as explicit unknowns rather than
guessing; manually tracing one of those gaps by hand found the exact
mechanism described above, which is what this fuller version
automates. See ROADMAP.md's Phase 11 entry for both runs' full output.

Usage:
    python3 extract_obfuscate_str_secret.py BINARY FUNCTION_NAME_SUBSTR [--expect-len N]
"""
import argparse
import re
import subprocess
import sys
from collections import Counter

TAG_CONST = 0x8000000000000000

# Canonicalizes a register name to its 64-bit form (eax -> rax, r13d ->
# r13, ...) so a 32-bit write/read of the same physical register is
# tracked as the same slot -- real `mov esi,IMM` writes to the full
# 64-bit rsi (the upper bits are zeroed by the CPU), so treating "esi"
# and "rsi" as different registers would silently break the trace.
_R32_TO_R64 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
               "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp"}


def normalize_reg(name: str) -> str:
    if name in _R32_TO_R64:
        return _R32_TO_R64[name]
    m = re.match(r"^r(\d+)d$", name)
    if m:
        return "r" + m.group(1)
    return name


def find_function_range(disasm_lines: list[str], name_substr: str) -> tuple[int, int, str]:
    """Returns (start_addr, end_addr, symbol_name) for the first symbol
    whose (demangled-ish, still-mangled-is-fine) label contains
    `name_substr` -- the next symbol's address is the end, matching
    how objdump lays out one function per label."""
    start = None
    start_name = None
    for line in disasm_lines:
        m = re.match(r"^([0-9a-f]+) <(\S+)>:$", line)
        if not m:
            continue
        addr, name = int(m.group(1), 16), m.group(2)
        if start is None and name_substr in name:
            start, start_name = addr, name
            continue
        if start is not None:
            return start, addr, start_name
    if start is not None:
        return start, 2**64 - 1, start_name
    raise RuntimeError(f"no symbol containing {name_substr!r} found -- symbols may be stripped")


# Bootstrap-only: a handful of *obviously* real load_const sites (fresh
# literal, then the tag written as a bare register on the very next
# line) are used only to learn two build-specific facts automatically
# -- the dominant tag register and the call target `load_const` itself
# resolves to -- without hardcoding either. The full pass below does
# not depend on adjacency and finds every site, including the ones this
# bootstrap would miss.
_BOOT_IMM = re.compile(r"^\s*([0-9a-f]+):\s*mov\s+QWORD PTR \[rsp\+0x[0-9a-f]+\],(0x[0-9a-f]{1,2})\s*$")
_BOOT_TAG = re.compile(r"^\s*[0-9a-f]+:\s*mov\s+QWORD PTR \[rsp\+0x[0-9a-f]+\],(r\w+|e\w+)\s*$")
_CALL_TARGET_NEARBY = re.compile(r"^\s*[0-9a-f]+:\s*call\s+QWORD PTR \[rip\+0x[0-9a-f]+\]\s*#\s*([0-9a-f]+)")


def learn_dominant_tag_reg_and_target(lines: list[str], lo: int, hi: int) -> tuple[str, int]:
    tag_regs = []
    targets = []
    i = 0
    n = len(lines)
    while i < n:
        m = re.match(r"^\s*([0-9a-f]+):", lines[i])
        if not m:
            i += 1
            continue
        addr = int(m.group(1), 16)
        if addr < lo:
            i += 1
            continue
        if addr >= hi:
            break
        imm_m = _BOOT_IMM.match(lines[i])
        tag_m = _BOOT_TAG.match(lines[i + 1]) if imm_m and i + 1 < n else None
        if imm_m and tag_m:
            tag_regs.append(normalize_reg(tag_m.group(1)))
            for j in range(i + 2, min(i + 8, n)):
                cm = _CALL_TARGET_NEARBY.match(lines[j])
                if cm:
                    targets.append(cm.group(1))
                    break
            i += 2
            continue
        i += 1
    if not tag_regs or not targets:
        raise RuntimeError("bootstrap pass found no high-confidence load_const site at all -- "
                            "this binary may not use obfuscate_str!/obfuscate_bytes!, or the "
                            "codegen shape has changed enough that this script needs updating")
    [(dom_reg, _)] = Counter(tag_regs).most_common(1)
    [(dom_target, _)] = Counter(targets).most_common(1)
    return dom_reg, int(dom_target, 16)


LINE_ADDR = re.compile(r"^\s*([0-9a-f]+):\s*(.*)$")
SLOT_ASSIGN = re.compile(r"^mov\s+QWORD PTR \[rsp\+(0x[0-9a-f]+)\],(\S+)$")
REG_FROM_SLOT = re.compile(r"^mov\s+(\w+),QWORD PTR \[rsp\+(0x[0-9a-f]+)\]$")
REG_FROM_LIT = re.compile(r"^mov(?:abs)?\s+(\w+),(0x[0-9a-f]+)$")
LEA_RSI = re.compile(r"^lea\s+rsi,\[rsp\+(0x[0-9a-f]+)\]$")
CALL = re.compile(r"^call\s+QWORD PTR \[rip\+0x[0-9a-f]+\]\s*#\s*([0-9a-f]+)")

# A `{tag, value}` pair sometimes gets relocated with ONE 16-byte SSE
# move instead of two scalar 8-byte ones -- e.g. `movapd
# XMMWORD PTR [rsp+0xd0],xmm0` after `movupd xmm0,XMMWORD PTR
# [rsp+0x150]` moves both halves of the pair at once. Found directly
# against this project's own real binary (see ROADMAP.md's Phase 11
# entry): a scalar-only tracker leaves the destination slot pair stale
# and silently re-reads whatever was there before, rather than failing
# loudly -- exactly the kind of wrong-not-missing answer this project's
# own red-team work elsewhere treats as worse than an honest gap. These
# two patterns propagate both 8-byte halves through a tracked XMM
# register the same way the scalar rules do through a GP register.
XMM_FROM_SLOT = re.compile(r"^mov(?:upd|ups|aps|apd|dqu|dqa)\s+(xmm\d+),XMMWORD PTR \[rsp\+(0x[0-9a-f]+)\]$")
SLOT_FROM_XMM = re.compile(r"^mov(?:upd|ups|aps|apd|dqu|dqa)\s+XMMWORD PTR \[rsp\+(0x[0-9a-f]+)\],(xmm\d+)$")


def trace_load_const_calls(lines: list[str], lo: int, hi: int,
                            tag_reg: str, load_const_target: int) -> list[tuple[int, int]]:
    """Walks [lo, hi) as a tiny linear data-flow pass over `[rsp+N]`
    slots and general registers, resolving the literal argument of
    *every* `lea rsi,[rsp+N]; call load_const_target` site in address
    order -- including ones fed by a value prepared much earlier for a
    different (coincidentally identical) byte. Returns (addr, value)
    for each resolved call; a call this can't resolve is reported to
    stderr rather than silently skipped or guessed."""
    slot: dict[int, int] = {}       # offset -> literal value currently stored there
    reg: dict[str, int] = {}        # register -> literal value currently held
    xmm: dict[str, tuple] = {}      # xmm register -> (value_at_low8, value_at_high8)
    pending_rsi = None
    out = []
    for raw in lines:
        m = LINE_ADDR.match(raw)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if addr < lo:
            continue
        if addr >= hi:
            break
        text = m.group(2).strip()
        text = re.sub(r"\s+", " ", text)

        sa = SLOT_ASSIGN.match(text)
        if sa:
            off = int(sa.group(1), 16)
            rhs = sa.group(2)
            if rhs.startswith("0x"):
                slot[off] = int(rhs, 16)
            else:
                r = normalize_reg(rhs)
                if r in reg:
                    slot[off] = reg[r]
                elif r == tag_reg:
                    slot[off] = TAG_CONST
                else:
                    slot.pop(off, None)
            continue

        rfs = REG_FROM_SLOT.match(text)
        if rfs:
            r, off = normalize_reg(rfs.group(1)), int(rfs.group(2), 16)
            if off in slot:
                reg[r] = slot[off]
            else:
                reg.pop(r, None)
            continue

        rfl = REG_FROM_LIT.match(text)
        if rfl:
            reg[normalize_reg(rfl.group(1))] = int(rfl.group(2), 16)
            continue

        xfs = XMM_FROM_SLOT.match(text)
        if xfs:
            xr, off = xfs.group(1), int(xfs.group(2), 16)
            xmm[xr] = (slot.get(off), slot.get(off + 8))
            continue

        sfx = SLOT_FROM_XMM.match(text)
        if sfx:
            off, xr = int(sfx.group(1), 16), sfx.group(2)
            lo8, hi8 = xmm.get(xr, (None, None))
            if lo8 is not None:
                slot[off] = lo8
            else:
                slot.pop(off, None)
            if hi8 is not None:
                slot[off + 8] = hi8
            else:
                slot.pop(off + 8, None)
            continue

        lr = LEA_RSI.match(text)
        if lr:
            pending_rsi = int(lr.group(1), 16)
            continue

        cm = CALL.match(text)
        if cm:
            target = int(cm.group(1), 16)
            if pending_rsi is not None and target == load_const_target:
                off = pending_rsi
                v0, v1 = slot.get(off), slot.get(off + 8)
                candidates = [v for v in (v0, v1) if v is not None and v != TAG_CONST]
                if len(candidates) == 1:
                    out.append((addr, candidates[0]))
                else:
                    print(f"  (could not resolve load_const call at {addr:#x}: "
                          f"slot[{off:#x}]={v0!r} slot[{off+8:#x}]={v1!r} -- skipped, not guessed)",
                          file=sys.stderr)
            pending_rsi = None
            reg.clear()  # a call may clobber any caller-saved register; stack slots survive
            xmm.clear()
            continue

    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary")
    ap.add_argument("function_name_substr")
    ap.add_argument("--expect-len", type=int, default=None,
                     help="if given, also slice out exactly this many leading decoded bytes as "
                          "'the secret' and print them on their own")
    args = ap.parse_args()

    disasm = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", "-M", "intel", args.binary],
        capture_output=True, text=True,
    ).stdout
    lines = disasm.splitlines()

    lo, hi, symbol = find_function_range(lines, args.function_name_substr)
    print(f"{symbol}: {lo:#x} .. {hi:#x}")

    tag_reg, load_const_target = learn_dominant_tag_reg_and_target(lines, lo, hi)
    print(f"learned (not hardcoded): tag register = {tag_reg!r}, "
          f"load_const call target = {load_const_target:#x}")

    calls = trace_load_const_calls(lines, lo, hi, tag_reg, load_const_target)
    print(f"resolved {len(calls)} load_const call(s) ({len(calls) // 2} cipher/key pair(s))")
    if len(calls) % 2 != 0:
        print("WARNING: odd count -- trimming the last one")
        calls = calls[:-1]

    values = [v for _, v in calls]
    decoded = bytes((c ^ k) & 0xFF for c, k in zip(values[0::2], values[1::2]))
    printable = sum(1 for b in decoded if 0x20 <= b <= 0x7E)
    print(f"full decoded sequence ({len(decoded)} bytes, "
          f"{printable}/{len(decoded)} printable-ASCII): {decoded!r}")
    print("(no brute force above this line, no execution of the target binary, "
          "no vm_core::run call -- just replaying mov/lea operands off an ordinary disassembly)")

    if args.expect_len is not None:
        secret = decoded[: args.expect_len]
        print(f"\nfirst --expect-len={args.expect_len} bytes, as the claimed secret: {secret!r}")
        if len(secret) == args.expect_len and all(0x20 <= b <= 0x7E for b in secret):
            print("*** SUCCESS *** decoded text is fully printable ASCII of the expected length")


if __name__ == "__main__":
    main()
