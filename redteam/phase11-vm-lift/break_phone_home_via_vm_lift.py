#!/usr/bin/env python3
"""Phase 11's full end-to-end attack against a real Phase 7c/8c
phone-home `launcher` build: recovers BOTH `KEY_MATERIAL` (the local
half, `payload::local_half()`, hidden via `obfuscate_bytes!`) and
`LICENSE_SERVER_URL` (`payload::license_server_url()`, hidden via
`obfuscate_str!`) by disassembly alone -- via
`extract_obfuscate_str_secret.py`'s linear data-flow trace, see that
script's own doc comment for the full mechanism -- then actually
decrypts the real embedded payload with the result, which is the only
fully conclusive check: a wrong local half fails AEAD authentication
outright, so a successful decrypt is proof, not a heuristic match.

**Why this is the highest-stakes target in the whole project to check
this against.** `obfuscate_str!`/`obfuscate_bytes!` is this project's
own real fix (Phase 8c) for Phase 8a/8b's plain-`.rodata`-array key
material -- the thing every later phase has been citing as closed.
Phase 11's disassembly-tracing script was first proven on an isolated
"HELLO" test, then on `example`'s own unrelated demo secret, before
ever being pointed here. This script is that final, real-stakes step.

**What this still needs that a fully static attacker wouldn't have:**
one ordinary, unauthenticated `GET /v1/key-half` against whatever
`VMG_LICENSE_SERVER_URL` was -- by this project's own Phase 7c design,
that is public information the server hands out to any caller, same as
the real launcher does when it runs; see ROADMAP.md's Phase 7c entry
for why that was always the intended split (one half kept secret
*only* by being off the shipped disk, never by network auth). Nothing
else here touches the network, runs the launcher, or executes
`vm_core::run`.

Usage:
    python3 break_phone_home_via_vm_lift.py LAUNCHER_BINARY ORIGINAL_PAYLOAD_LEN --server-url URL
"""
import argparse
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_obfuscate_str_secret as ex
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "phase8-phone-home-break"))
import locate_payload_sections as lp  # noqa: E402


def recover_via_disasm(binary: str, function_name_substr: str, expect_len: int | None) -> bytes:
    disasm = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", "-M", "intel", binary],
        capture_output=True, text=True,
    ).stdout
    lines = disasm.splitlines()
    lo, hi, symbol = ex.find_function_range(lines, function_name_substr)
    tag_reg, target = ex.learn_dominant_tag_reg_and_target(lines, lo, hi)
    calls = ex.trace_load_const_calls(lines, lo, hi, tag_reg, target)
    if len(calls) % 2 != 0:
        calls = calls[:-1]
    values = [v for _, v in calls]
    decoded = bytes((c ^ k) & 0xFF for c, k in zip(values[0::2], values[1::2]))
    print(f"  {symbol}: resolved {len(calls)} load_const calls -> {len(decoded)} bytes")
    return decoded[:expect_len] if expect_len is not None else decoded


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary")
    ap.add_argument("plaintext_len", type=int)
    ap.add_argument("--server-url", required=True)
    ap.add_argument("--out", default=os.path.join(tempfile.gettempdir(), "recovered_payload.bin"),
                     help="where to write the decrypted payload on success "
                          "(default: a temp-dir path, portable across machines/sessions)")
    args = ap.parse_args()

    print("--- recovering LICENSE_SERVER_URL via disassembly (no execution, no network) ---")
    url_bytes = recover_via_disasm(args.binary, "payload18license_server_url", None)
    recovered_url = url_bytes.decode("utf-8", errors="replace")
    print(f"  recovered: {recovered_url!r}")

    print("--- recovering KEY_MATERIAL (local_half, 32 bytes) via disassembly ---")
    local_half = recover_via_disasm(args.binary, "payload10local_half", 32)
    print(f"  recovered: {local_half.hex()}")

    print(f"--- fetching server half from {args.server_url} (the one legitimately-public half) ---")
    server_half = lp.fetch_server_half(args.server_url)
    print(f"  server half: {server_half.hex()}")

    print("--- deriving the real payload key via HKDF-SHA256, exactly as combine_key_halves() does ---")
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    ikm = local_half + server_half
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=lp.HKDF_INFO)
    key = hkdf.derive(ikm)
    print(f"  derived key: {key.hex()}")

    print(f"--- locating the embedded ciphertext (expected plaintext length {args.plaintext_len}) ---")
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "rodata.bin")
        lp.extract_section(args.binary, ".rodata", out)
        with open(out, "rb") as f:
            rodata = f.read()
    result = lp.find_ciphertext_plateau(rodata, args.plaintext_len + 16)

    jitter = range(-4, 5)
    for start, end in result["length_candidates"]:
        for ds in jitter:
            for de in jitter:
                s, e = start + ds, end + de
                ct = rodata[s:e]
                for label, nonce in (("before", rodata[s - 12: s]), ("after", rodata[e: e + 12])):
                    try:
                        pt = ChaCha20Poly1305(key).decrypt(nonce, ct, None)
                    except Exception:
                        continue
                    print(f"\n*** SUCCESS (nonce {label}, window jitter ds={ds} de={de}) *** "
                          f"decrypted {len(pt)} bytes using the DISASSEMBLY-RECOVERED key material -- "
                          f"obfuscate_bytes!/obfuscate_str! did not stop this, only an ordinary public "
                          f"HTTP GET for the server half was needed on top of pure static analysis")
                    with open(args.out, "wb") as out_f:
                        out_f.write(pt)
                    print(f"  wrote decrypted payload to {args.out}")
                    return
    print("no (start,end,nonce) combination decrypted -- either the recovered local_half/url is wrong, "
          "or the ciphertext window needs a wider jitter")
    sys.exit(1)


if __name__ == "__main__":
    main()
