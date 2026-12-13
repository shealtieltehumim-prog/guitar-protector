#!/usr/bin/env python3
"""Phase 8/8a attacker-role tool: run a real shipped phone-home
`launcher` binary under gdb (with `fake_ptrace.so` preloaded to defeat
the one `anti_debug` layer that actually guards this call site -- see
that file's own comment and ROADMAP.md's Phase 8/8a writeup) and dump
the 32-byte buffer sitting at a given stack offset at a given
breakpoint, which this project's own `run_embedded_payload` fills with
the already-HKDF-derived final AEAD key just before its one ChaCha20
Poly1305 decrypt call.

This is a *driver* script invoked as the gdb `-x` script, not run
directly with `python3`. Usage:

    gcc -shared -fPIC -o fake_ptrace.so fake_ptrace.c
    LD_PRELOAD=$PWD/fake_ptrace.so \\
        BREAK_OFFSET=0xeb8 DUMP_RSP_OFFSET=0x90 OUT_FILE=key.bin \\
        gdb -q -batch -x extract_key_via_gdb.py ./shipped_launcher

BREAK_OFFSET is the byte offset of the breakpoint *within*
`launcher::run_embedded_payload`, found once per binary via:

    objdump -d --no-show-raw-insn shipped_launcher | \\
        grep -A2000 'run_embedded_payload>:' | \\
        grep -B2 'call.*[Aa]ead.*decrypt'

(the `call` line right after the `mov $<ciphertext_len>,%r8d` setup is
the real decrypt call; BREAK_OFFSET is that call instruction's address
minus `run_embedded_payload`'s own start address). DUMP_RSP_OFFSET is
the stack offset the key buffer sits at relative to $rsp at that exact
breakpoint -- re-derive it per build the same way ROADMAP.md's Phase
8/8a section did, by reading the HKDF `expand_multi_info` call's own
`rcx` (output-buffer) argument a few instructions earlier, since stack
layout can shift between compiler/dependency versions.
"""
import os

import gdb

break_offset = os.environ["BREAK_OFFSET"]
dump_off = int(os.environ["DUMP_RSP_OFFSET"], 16)
out_file = os.environ.get("OUT_FILE", "key_candidate.bin")

gdb.execute(
    f"break *_RNvCseEAN2x70CV8_8launcher20run_embedded_payload+{break_offset}"
)
gdb.execute("run")

rsp = int(gdb.parse_and_eval("$rsp"))
print(f"RSP = {hex(rsp)}")

inferior = gdb.selected_inferior()
data = inferior.read_memory(rsp + dump_off, 32).tobytes()
print(f"candidate key @ rsp+{hex(dump_off)}: {data.hex()}")

for reg in ("rdi", "rsi", "rdx", "rcx", "r8", "r9"):
    print(f"{reg} = {hex(int(gdb.parse_and_eval('$' + reg)))}")

with open(out_file, "wb") as f:
    f.write(data)
print(f"wrote {out_file}")

gdb.execute("quit", to_string=True)
