#!/usr/bin/env python3
"""Phase 8/8a attacker-role tool: locate `CIPHERTEXT` inside a shipped
`launcher` binary's `.rodata` by statistics alone, and (optionally)
exhaustively search for `KEY_MATERIAL` (the local half) as a
contiguous byte array anywhere in its data sections.

See ROADMAP.md's "Phase 8 — ... demonstrating Phase 7c's own
limitations for real" section for the full writeup this script
implements, including two earlier, documented false starts this
final version already corrects for (a miscalibrated fixed entropy
threshold, and a "rank highest" test that latches onto unrelated
high-local-entropy library data instead of the real ciphertext).

Usage:
    python3 locate_payload_sections.py BINARY PLAINTEXT_LEN [--server-url URL]

BINARY is the path to a real shipped `launcher` executable.
PLAINTEXT_LEN is the known length of the embedded `example` payload
before encryption (ciphertext is exactly that length + 16 bytes for
the Poly1305 tag). An attacker without this number can still locate
the ciphertext by eye from this script's entropy-plateau printout
--- it's only needed here to automate picking the right-length
plateau and to auto-locate the adjacent NONCE precisely.

Requires: objcopy, readelf (binutils), and the `cryptography` package
(only for the optional --try-key-material brute force).
"""
import argparse
import math
import os
import subprocess
import sys
import tempfile
import urllib.request
import json
from collections import Counter

HKDF_INFO = b"vm-guard-rs launcher payload key v1"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_section(binary: str, section: str, out_path: str) -> bool:
    result = subprocess.run(
        ["objcopy", "-O", "binary", f"--only-section={section}", binary, out_path],
        capture_output=True,
    )
    return result.returncode == 0 and os.path.exists(out_path) and os.path.getsize(out_path) > 0


def find_ciphertext_plateau(data: bytes, expect_len: int, block: int = 512):
    """Find the longest run of consecutive `block`-byte windows whose
    entropy stays close to a true-random control computed fresh right
    now (not a hardcoded threshold -- see the module doc comment for
    why a fixed number doesn't transfer across block sizes)."""
    rand_samples = [entropy(os.urandom(block)) for _ in range(50)]
    floor = min(rand_samples) - 0.05

    n = len(data)
    blocks = [(off, entropy(data[off : off + block])) for off in range(0, n, block)]

    runs, cur = [], []
    for off, e in blocks:
        if e >= floor:
            cur.append((off, e))
        else:
            if cur:
                runs.append(cur)
            cur = []
    if cur:
        runs.append(cur)
    runs.sort(key=lambda r: -len(r))

    if not runs:
        return None
    best = runs[0]
    start, end = best[0][0], best[-1][0] + block

    def is_boring(b):
        return b == 0 or 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)

    def refine_left(p):
        while p > 0 and not (len(data[max(0, p - 24) : p]) == 24 and all(is_boring(b) for b in data[max(0, p - 24) : p])):
            p -= 1
        return p

    def refine_right(p):
        while p < n and not (len(data[p : p + 24]) == 24 and all(is_boring(b) for b in data[p : p + 24])):
            p += 1
        return p

    real_start, real_end = refine_left(start), refine_right(end)

    # The refined window usually includes a little slop on one or both
    # sides (an unrelated small random-looking constant sitting right
    # next to the real data with no "boring" separator in between --
    # see ROADMAP's writeup of exactly this happening with NONCE sitting
    # immediately *before* CIPHERTEXT, not after). Once the expected
    # exact length is known, prefer anchoring on whichever edge the
    # plateau test found with a tighter margin and slide the fixed-
    # length window from there, checking both "nonce-before" and
    # "nonce-after" placements.
    candidates = []
    if expect_len and real_end - real_start >= expect_len:
        # anchor on the right edge (nonce-before-ciphertext case)
        candidates.append((real_end - expect_len, real_end))
        # anchor on the left edge (nonce-after-ciphertext case)
        candidates.append((real_start, real_start + expect_len))
    return {
        "plateau": (real_start, real_end),
        "avg_entropy": sum(e for _, e in best) / len(best),
        "control_avg": sum(rand_samples) / len(rand_samples),
        "length_candidates": candidates,
    }


def fetch_server_half(url: str) -> bytes:
    with urllib.request.urlopen(f"{url}/v1/key-half", timeout=5) as resp:
        body = resp.read().decode()
    return bytes.fromhex(json.loads(body)["half_hex"])


def brute_force_key_material(sections: dict, server_half: bytes, nonce: bytes, ciphertext: bytes, exclude):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    def combine(local_half: bytes) -> bytes:
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO)
        return hkdf.derive(local_half + server_half)

    tried = 0
    for name, data in sections.items():
        excl = exclude.get(name, [])
        for off in range(0, len(data) - 32 + 1):
            if any(lo <= off < hi for lo, hi in excl):
                continue
            tried += 1
            key = combine(data[off : off + 32])
            try:
                pt = ChaCha20Poly1305(key).decrypt(nonce, ciphertext, None)
            except Exception:
                continue
            return tried, name, off, key, pt
    return tried, None, None, None, None


## A Phase 8b pairwise-brute-force addition was tried here and
## deliberately *not* kept -- see ROADMAP.md's Phase 8b entry and
## extract_key_shares_via_disasm.py's own module doc comment for the
## full account. Short version: Phase 8b splits KEY_MATERIAL into two
## XOR shares, and the obvious next attacker-role step is "narrow
## .rodata down to a handful of 32-byte windows that look like real
## random shares, then brute-force every pair." Measured, not assumed,
## that this does not work at this window size with either of the two
## obvious cheap statistics: requiring every byte to be non-ASCII/non-
## padding ("boring") throws out genuine random data about as often as
## anything else (a real random 32-byte array has ~12-13 "boring"
## bytes on average, so a filter demanding zero is wrong, not just
## strict); and per-window Shannon entropy is too weak a statistic at
## only 32 samples to be selective at all (over 80% of this project's
## own real `.rodata` passes a from-a-fresh-random-control floor,
## which is not a usable candidate set to pair up). Neither version is
## shipped here, on the same principle this project applies everywhere
## else: a "security test" that can't actually distinguish anything is
## worse than no test, because it looks like coverage that isn't
## there. The real, practical way this split gets broken is
## disassembly, not blind statistics -- see
## extract_key_shares_via_disasm.py.


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("plaintext_len", type=int)
    ap.add_argument("--server-url", help="e.g. http://127.0.0.1:18900 -- recover this first via `strings -a BINARY`")
    ap.add_argument("--try-key-material", action="store_true", help="also run the exhaustive KEY_MATERIAL brute force (slow, ~minutes) -- see ROADMAP.md's Phase 8b entry: against a Phase 8b build this now correctly reports no match, not a bug -- use extract_key_shares_via_disasm.py for that case instead")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        sections = {}
        for sec in (".rodata", ".data.rel.ro", ".data"):
            out = os.path.join(tmp, sec.replace(".", "_").replace("/", "_") + ".bin")
            if extract_section(args.binary, sec, out):
                with open(out, "rb") as f:
                    sections[sec] = f.read()
                print(f"{sec}: {len(sections[sec])} bytes")

        rodata = sections.get(".rodata", b"")
        expect_ct_len = args.plaintext_len + 16
        result = find_ciphertext_plateau(rodata, expect_ct_len)
        if not result:
            print("No high-entropy plateau found at all -- unexpected.")
            return
        print(f"\nPlateau avg entropy {result['avg_entropy']:.4f} vs control {result['control_avg']:.4f}")

        for start, end in result["length_candidates"]:
            print(f"\nTrying length-exact window [{start:#x}, {end:#x})")
            nonce_before = rodata[start - 12 : start]
            nonce_after = rodata[end : end + 12]
            ct = rodata[start:end]
            print(f"  if NONCE precedes: {nonce_before.hex()}")
            print(f"  if NONCE follows:  {nonce_after.hex()}")
            print(f"  (bytes right after window: {rodata[end:end+16]!r})")

            if args.server_url and args.try_key_material:
                server_half = fetch_server_half(args.server_url)
                print(f"  fetched server half: {server_half.hex()}")
                for label, nonce in (("before", nonce_before), ("after", nonce_after)):
                    exclude = {".rodata": [(start - 12, end + 12)]}
                    tried, name, off, key, pt = brute_force_key_material(sections, server_half, nonce, ct, exclude)
                    if name is not None:
                        print(f"  *** SUCCESS (nonce {label}) *** section={name} offset={off:#x} key={key.hex()}")
                        print(f"  decrypted {len(pt)} bytes after {tried} attempts")
                        out_path = os.path.join(os.getcwd(), "recovered_payload.bin")
                        with open(out_path, "wb") as f:
                            f.write(pt)
                        print(f"  wrote {out_path}")
                        return
                    print(f"  no match (nonce {label}): not found as contiguous data ({tried} offsets tried)")


if __name__ == "__main__":
    main()
