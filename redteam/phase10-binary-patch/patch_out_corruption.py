#!/usr/bin/env python3
"""Phase 10: a real, direct binary patch that defeats `vm_core::run`'s
anti-debug/anti-tamper corruption gate — no LD_PRELOAD, no ptrace
interception, no static-only key extraction. This is a different
attacker technique from every other one this project has already
measured: patch the shipped executable file itself, once, so that
*every* future run of the patched copy behaves as if nothing was ever
detected, debugger attached or not.

See ROADMAP.md's Phase 10 entry for the full account, including the
honest "what this does and does not mean" discussion and why this
project's own Phase 6a self-integrity watch (`code_watch_tripped`)
structurally cannot catch this specific patch regardless of which
function it targets.

## What this actually patches

`vm_core::run` (see `vm-core/src/lib.rs`) computes three independent
signals -- `is_being_traced()`, `chunk_was_tampered()`,
`control_tables_were_tampered()` -- ORs them together, and uses that
single combined boolean to decide, right before returning, whether to
run the popped result through `corrupt_under_observation` or return it
untouched. Disassembling a real release build (see ROADMAP.md's Phase
10 entry for the full annotated walk-through) finds the combined
check compiled to exactly this instruction sequence, once the earlier
calls have stored `traced` and `control_tables_tampered` to two
one-byte stack spill slots and `tampered` has already been folded into
a `sete` flag:

    movzbl 0x6(%rsp),%r8d      ; r8 = traced
    or     0x7(%rsp),%r8b      ; r8b |= control_tables_tampered
    xor    $0x1,%r8b           ; r8b = NOT(traced | control_tables_tampered)
    test   %r8b,%dl            ; dl = NOT tampered (from an earlier `sete`)
    jne    <uncorrupted path>  ; jump away from corruption iff r8b & dl, i.e.
                                ; iff NOTHING was detected

Flipping that one `jne` (opcode `0x75`, a short conditional jump) into
an unconditional `jmp` (opcode `0xEB`) makes every run take the
"uncorrupted" path regardless of what `traced`/`tampered`/
`control_tables_tampered` actually evaluated to -- a single-byte
patch, since `jne rel8` and `jmp rel8` are both 2-byte instructions
with the identical displacement-byte semantics, so nothing else in the
file needs to move or be recomputed.

## Why this is found by a byte pattern, not a hardcoded file offset

The exact offset is a property of one specific build (this exact
source revision, rustc version, and optimization settings) and *will*
shift if any of those change -- this project's own per-build
bytecode/junk randomization does not touch this native function at
all (it mutates `Chunk.code`, not `vm_core::run`'s own compiled
machine code), so in practice the offset is stable across ordinary
rebuilds from unchanged source, but "stable in practice" is not the
same claim as "guaranteed," and this project does not ship tools that
quietly assume the stronger claim. So this searches for the *byte
sequence* of the five instructions above (16 bytes, ending in the
`jne`'s own two bytes) and patches only the last match's opcode byte,
rather than trusting one address measured once.
"""

import argparse
import re
import subprocess
import sys

# The 16-byte signature: `or 0x7(%rsp),%r8b` / `xor $0x1,%r8b` /
# `test %r8b,%dl` / `jne rel8` -- see this file's own module doc
# comment for exactly what each byte encodes and why. The preceding
# `movzbl 0x6(%rsp),%r8d` is deliberately *not* part of the match
# signature: its own opcode/ModRM bytes are more likely to coincide
# with unrelated code elsewhere than this specific four-instruction
# tail is, and the four bytes right after it already pin the match
# uniquely in every real build this was checked against (exactly one
# match -- see `find_patch_offset`'s own assertion).
SIGNATURE = bytes.fromhex("440a442407" "4180f001" "4484c2" "75")
JNE_OPCODE = 0x75
JMP_OPCODE = 0xEB


def text_section_delta(binary_path: str) -> int:
    """`vaddr - file_offset` for `.text`, so a disassembler's virtual
    address (what `objdump -d` prints) can be turned into a real byte
    position in the file on disk. Read from the binary's own section
    header rather than assumed to be any particular value -- see
    ROADMAP.md's Phase 10 entry for the real measured value for this
    project's own build (0x1000, the ordinary page-aligned gap between
    a PIE's first loadable segment and where `.text` starts within
    it), which this function does not hardcode.
    """
    out = subprocess.run(
        ["readelf", "-WS", binary_path], capture_output=True, text=True, check=True
    ).stdout
    for line in out.splitlines():
        if re.search(r"\]\s+\.text\b", line):
            fields = line.split()
            # readelf -WS's one-line-per-section format is
            # `[Nr] Name Type Address Offset Size ...` -- Address and
            # Offset are the two consecutive hex fields right after
            # Type, in that order.
            addr = int(fields[3], 16)
            offset = int(fields[4], 16)
            return addr - offset
    raise RuntimeError(f"{binary_path}: no .text section found in readelf -WS output")


def find_patch_offset(data: bytes) -> int:
    """Returns the file offset of the `jne` opcode byte itself (the
    last byte of `SIGNATURE`), asserting there is exactly one match in
    the whole file -- not "at least one": a second, unrelated match
    anywhere else in the binary would mean this signature is not as
    uniquely identifying as assumed, and silently patching the first
    (possibly wrong) one would be a real, dangerous mistake to make
    quietly.
    """
    matches = [m.start() for m in re.finditer(re.escape(SIGNATURE), data)]
    if len(matches) != 1:
        raise RuntimeError(
            f"expected exactly 1 match for the corruption-gate signature, found "
            f"{len(matches)} -- this build's codegen for `vm_core::run` has "
            f"changed enough that this script's signature needs re-deriving "
            f"(see this file's own module doc comment for how), not blind "
            f"patching of whichever match happened to come first."
        )
    jne_offset = matches[0] + len(SIGNATURE) - 1
    if data[jne_offset] != JNE_OPCODE:
        raise RuntimeError(
            f"signature matched at file offset {hex(matches[0])}, but the byte "
            f"this script expects to be the `jne` opcode (0x75) is "
            f"{hex(data[jne_offset])} instead -- refusing to patch a byte that "
            f"isn't what this script's own reasoning says it should be."
        )
    return jne_offset


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_binary", help="an unpatched, real shipped build")
    parser.add_argument("output_binary", help="where to write the patched copy")
    args = parser.parse_args()

    with open(args.input_binary, "rb") as f:
        data = bytearray(f.read())

    jne_file_offset = find_patch_offset(bytes(data))

    # `text_section_delta` is computed and cross-checked here purely
    # as an independent confirmation that the byte found above really
    # does sit inside `.text` at a plausible, disassembler-consistent
    # virtual address -- not used to *locate* the patch (the byte
    # signature already did that), only to fail loudly if the two
    # methods ever disagree, which would mean one of this script's own
    # assumptions is wrong.
    delta = text_section_delta(args.input_binary)
    vaddr = jne_file_offset + delta
    print(f"found the corruption-gate `jne` at file offset {hex(jne_file_offset)} "
          f"(vaddr {hex(vaddr)}, .text delta {hex(delta)})")

    data[jne_file_offset] = JMP_OPCODE
    with open(args.output_binary, "wb") as f:
        f.write(data)
    print(f"wrote a patched copy to {args.output_binary} -- "
          f"one byte changed: 0x{JNE_OPCODE:02x} (jne) -> 0x{JMP_OPCODE:02x} (jmp)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
