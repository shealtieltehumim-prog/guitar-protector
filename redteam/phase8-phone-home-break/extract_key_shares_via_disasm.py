#!/usr/bin/env python3
"""Phase 8b attacker-role tool: the real, practical way Phase 8b's
KEY_MATERIAL_ENC/KEY_PAD XOR split (see ROADMAP.md) actually gets
broken -- not a brute force at all, just reading two addresses off an
ordinary disassembly.

**Why this exists, stated plainly rather than left for the reader to
notice on their own**: this project first tried to measure whether the
XOR split survives a *blind* attacker -- one who only dumps raw bytes
from `.rodata`/`.data.rel.ro`/`.data` and never disassembles any code.
Phase 8a's own exhaustive single-array scan (`brute_force_key_material`
in `locate_payload_sections.py`) is exactly that attacker, and the
split does defeat it -- verified directly, 457,379 offsets x 2 length
candidates x 2 nonce orientations, zero matches. Two different attempts
at a *pairwise* version of the same blind attacker -- filtering 32-byte
windows down to a small candidate set first, by "every byte non-boring"
and then by per-window entropy -- were both tried here and both failed
for a real, structural reason, not a bug worth hiding: 32 bytes is too
small a sample for either statistic to usefully separate genuine
randomness from ordinary compiled data. The "non-boring" filter is
actively wrong (it excludes real random data about as often as it
excludes anything else -- a real 32-byte random array has, on average,
about 12-13 bytes in the "boring" range by pure chance, so requiring
*zero* threw away the real answer). The entropy filter is too weak to
be selective at this sample size (over 80% of all windows pass it on
this project's real binary) to ever be computationally tractable as a
pairwise brute force. Neither version is shipped here as a result --
shipping a "security test" that silently can't work would be worse
than not having one.

What *does* work, trivially: `run_embedded_payload`'s disassembly
contains exactly two pairs of 16-byte vector loads (`movups` or
equivalent) from two nearby `.rodata` addresses -- that is what
`local_key_half()`'s XOR reconstruction (`src/lib.rs`) compiles down
to. Finding them needs no brute force, no statistics, and no execution
of the target binary at all: just `objdump -d` and noticing two pairs
of rip-relative loads 0x10 bytes apart, sitting together inside one
function. This script automates exactly that, then (optionally, given
--server-url) proves it by actually decrypting the embedded payload
with the result.

**Phase 8c update, re-run against the real fix rather than assumed
fixed:** `local_key_half()` no longer reconstructs anything from two
embedded XOR shares at all (see ROADMAP.md's Phase 8c entry and
`launcher/src/lib.rs`) -- there is no `KEY_MATERIAL_ENC`/`KEY_PAD` pair
of 16-byte vector loads left in `run_embedded_payload`'s disassembly to
find, because there is no longer a plain `const [u8; 32]` holding this
value in any form. Re-run against a real rebuilt Phase 8c fixture
unmodified: finds 3 32-byte-shaped load sites total, all 3 excluded as
readable compiled-in strings, 0 non-text candidates left -- correctly
reports "this binary may not be a Phase 8b build" rather than silently
returning a wrong answer, which is exactly the graceful-failure
behavior this script's own `main()` was already written to produce for
a build that doesn't match its assumptions, not a change made for this
phase.

Usage:
    python3 extract_key_shares_via_disasm.py BINARY PLAINTEXT_LEN [--server-url URL]
"""
import argparse
import re
import subprocess
import sys
import tempfile
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import locate_payload_sections as lp  # noqa: E402  (reuses extract_section/find_ciphertext_plateau/fetch_server_half)


def section_file_offset(binary: str, section: str) -> tuple[int, int]:
    """Returns (sh_addr, sh_offset) for `section` via `readelf -S`."""
    out = subprocess.run(["readelf", "-WS", binary], capture_output=True, text=True).stdout
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if f"] {section} " in line or line.strip().startswith(f"{section} "):
            # name/type/addr/off are on this line for `-W` (wide) format
            m = re.search(r"\]\s+\S+\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
            if m:
                return int(m.group(1), 16), int(m.group(2), 16)
    raise RuntimeError(f"could not find section {section} via readelf -WS")


def find_run_embedded_payload_range(disasm_lines: list[str]) -> tuple[int, int]:
    """Returns (start_addr, end_addr) of the function whose mangled
    name contains `run_embedded_payload` -- the next symbol's address
    is the end, matching how objdump lays out one function per label.
    """
    start = None
    start_idx = None
    for i, line in enumerate(disasm_lines):
        m = re.match(r"^([0-9a-f]+) <(\S+)>:$", line)
        if not m:
            continue
        addr, name = int(m.group(1), 16), m.group(2)
        if start is None and "run_embedded_payload" in name:
            start, start_idx = addr, i
            continue
        if start is not None:
            return start, addr
    if start is not None:
        return start, 2**64 - 1
    raise RuntimeError("run_embedded_payload not found in this disassembly -- symbols may be stripped")


def find_vector_load_pairs(disasm_lines: list[str], lo: int, hi: int) -> list[int]:
    """Within [lo, hi), finds every rip-relative 16-byte vector load
    (movups/movdqu/similar) and returns the *base* address of each
    pair of loads that are exactly 0x10 bytes apart -- i.e. the two
    halves of one 32-byte array, found independent of instruction
    order (the second half is sometimes emitted first)."""
    addrs = []
    pat = re.compile(r"^\s*([0-9a-f]+):.*\bmov(?:ups|dqu|aps)\b.*#\s*([0-9a-f]+)")
    for line in disasm_lines:
        m = pat.match(line)
        if not m:
            continue
        insn_addr = int(m.group(1), 16)
        if lo <= insn_addr < hi:
            addrs.append(int(m.group(2), 16))
    addrs = sorted(set(addrs))
    bases = []
    seen = set()
    for a in addrs:
        if a in seen:
            continue
        if (a + 0x10) in addrs:
            bases.append(a)
            seen.update({a, a + 0x10})
        elif (a - 0x10) in addrs and (a - 0x10) not in seen:
            bases.append(a - 0x10)
            seen.update({a, a - 0x10})
    return bases


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary")
    ap.add_argument("plaintext_len", type=int)
    ap.add_argument("--server-url")
    args = ap.parse_args()

    disasm = subprocess.run(["objdump", "-d", args.binary], capture_output=True, text=True).stdout
    lines = disasm.splitlines()

    lo, hi = find_run_embedded_payload_range(lines)
    print(f"run_embedded_payload: {lo:#x} .. {hi:#x}")

    all_bases = find_vector_load_pairs(lines, lo, hi)
    rodata_addr, rodata_off = section_file_offset(args.binary, ".rodata")
    with open(args.binary, "rb") as f:
        filedata = f.read()

    def read_32(vaddr: int) -> bytes:
        file_pos = rodata_off + (vaddr - rodata_addr)
        return filedata[file_pos : file_pos + 32]

    def looks_like_text(chunk: bytes) -> bool:
        # Error-message strings get vectorized into 16-byte loads too
        # (e.g. "decoded to the wrong number of b..." below) -- this
        # project's own compiled code, not a hidden secret, and
        # trivially told apart from it by eye or by this one-line
        # check, so it's filtered out rather than mistaken for one.
        printable = sum(1 for b in chunk if 0x20 <= b <= 0x7E)
        return printable / len(chunk) > 0.6

    print(f"found {len(all_bases)} 32-byte-array-shaped load site(s) in this function: {[hex(b) for b in all_bases]}")
    bases = [b for b in all_bases if not looks_like_text(read_32(b))]
    if len(all_bases) != len(bases):
        print(f"  ({len(all_bases) - len(bases)} of those decode as readable text -- compiled-in strings, "
              f"not candidates -- excluded)")
    print(f"non-text candidates: {[hex(b) for b in bases]}")
    if len(bases) != 2:
        print("expected exactly 2 (KEY_MATERIAL_ENC and KEY_PAD) after excluding readable text -- this binary "
              "may not be a Phase 8b build, or may need manual inspection.")
        if len(bases) < 2:
            return

    shares = [read_32(b) for b in bases[:2]]
    for b, s in zip(bases, shares):
        print(f"  share @ {b:#x}: {s.hex()}")

    if len(shares) == 2:
        local_half = bytes(a ^ b for a, b in zip(shares[0], shares[1]))
        print(f"XOR of both shares (candidate local key half): {local_half.hex()}")
        print("(no brute force above this line -- two disassembly addresses and one XOR)")

        if args.server_url:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "rodata.bin")
                lp.extract_section(args.binary, ".rodata", out)
                with open(out, "rb") as f:
                    rodata = f.read()
            result = lp.find_ciphertext_plateau(rodata, args.plaintext_len + 16)
            server_half = lp.fetch_server_half(args.server_url)

            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

            hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=lp.HKDF_INFO)
            key = hkdf.derive(local_half + server_half)

            # `find_ciphertext_plateau`'s edge refinement is a heuristic
            # (see its own doc comment) and can land a byte or two off
            # the true boundary depending on the specific random bytes
            # right at the edge -- observed directly on this project's
            # own fixture, off by exactly 1 byte, not hypothetical.
            # Jittering a few bytes either way costs nothing and is
            # exactly what a real attacker would try next rather than
            # conclude the one-byte-off window means the key is wrong.
            jitter = range(-4, 5)
            for start, end in result["length_candidates"]:
                for ds in jitter:
                    for de in jitter:
                        s, e = start + ds, end + de
                        ct = rodata[s:e]
                        for label, nonce in (("before", rodata[s - 12 : s]), ("after", rodata[e : e + 12])):
                            try:
                                pt = ChaCha20Poly1305(key).decrypt(nonce, ct, None)
                            except Exception:
                                continue
                            print(f"*** SUCCESS (nonce {label}, window jitter ds={ds} de={de}) *** "
                                  f"decrypted {len(pt)} bytes -- the XOR split did not stop this, it only "
                                  f"stopped a blind data-only scan")
                            return
            print("fetched server half and derived a key, but no (start,end,nonce) combination decrypted even "
                  "with a +/-4 byte window jitter -- see locate_payload_sections.py's own ciphertext-location "
                  "step for troubleshooting")


if __name__ == "__main__":
    main()
