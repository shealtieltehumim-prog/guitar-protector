// build.rs -- Phase 6b, extended Phase 7c. Encrypts an already-built
// binary (named by the VMG_PAYLOAD_PATH env var) with a key generated
// fresh, right here, every build -- the same "build.rs owns the
// randomness" idiom vm-core/build.rs already established for its
// opcode permutation and the Phase 5h meta-program. See ROADMAP.md's
// Phase 6b entry for the full design and why it looks like this
// instead of true in-memory code decryption (short version: a real CI
// run already proved macOS refuses to re-protect an existing code page
// RWX -- see Phase 6a's own entry -- and *any* self-modifying-code
// trick carries a real, industry-wide AV/Defender false-positive risk
// on top of that; this crate's shape was an explicit, informed choice
// between those trade-offs, made with the project owner, not an
// oversight).
//
// When VMG_PAYLOAD_PATH is unset -- every ordinary `cargo build
// --workspace` / `clippy --workspace --all-targets` / `test --workspace`
// run, exactly like VMG_FORCE_DISPATCH's own default-unset case in
// vm-core/build.rs -- this encrypts a small built-in placeholder
// instead of failing the build. Nothing here ships with a real payload
// embedded unless VMG_PAYLOAD_PATH was deliberately set for that build
// (see scripts/pack_and_verify.sh for the real invocation).
//
// **Phase 7c addition**: Phase 6g found that the single key this used
// to embed directly is fully recoverable by pure static analysis --
// it is small enough that the compiler often synthesizes it as
// instruction immediates rather than a `.rodata` blob, and either way
// it has to be *somewhere* in the binary for the binary to decrypt
// itself with no external input at all. See ROADMAP.md's Phase 7c
// entry for the full design and its own honest account of what this
// does and does not close.
//
// **Phase 12 rewrite, superseding 7c/8b/8c's own split-and-combine
// design rather than layering on top of it**: Phase 11 measured that
// the *embedded half* of this scheme bought nothing real any more --
// it is always statically recoverable in the end (a value fixed at
// compile time by information already in the binary cannot not be,
// per the same Wurster/van Oorschot-style limit Phase 10d already
// named), and a phone-home build already refuses to run at all
// without the network, so there was never an offline-availability
// case left for a local half to protect. Phase 11's own "What's next"
// named shrinking or eliminating it as "a real, available option that
// costs nothing against this design's own already-accepted
// constraints" and left it for the owner to decide; the owner decided
// (session of 2026-10-25) to take it. So: when VMG_FULL_KEY_HEX and
// VMG_LICENSE_SERVER_URL are *both* set, the real encryption key is
// exactly the 32 bytes decoded from VMG_FULL_KEY_HEX -- generated once
// by whoever is cutting this release (`openssl rand -hex 32`, same as
// 7c's own instructions) and never embedded anywhere -- and *nothing*
// local gets embedded in its place: no fresh-per-build half, no HKDF
// combine, no `embedded_key()` function at all (see this file's own
// `phone_home` cfg wiring below and `src/lib.rs`'s matching
// cfg-gated functions). A purely static look at a phone-home build
// now finds no key material of any shape, hidden or not, because
// there genuinely is none to find -- not a disguise Phase 8c's own
// `obfuscate_bytes!` trick could still be read through given enough
// patience (which is exactly what Phase 11 demonstrated against the
// old scheme), but an actual absence. When either (or both) of
// VMG_FULL_KEY_HEX/VMG_LICENSE_SERVER_URL is unset -- every ordinary
// build, exactly like VMG_PAYLOAD_PATH's own unset case above -- this
// still falls back to the original Phase 6b behavior unchanged: one
// key, generated fresh right here, embedded (behind `obfuscate_bytes!`
// since Phase 8c) directly, no network dependency introduced for the
// ordinary dev/test/CI workflow. See ROADMAP.md's Phase 12 entry for
// the full account, including what this means for Phase 8/11's own
// red-team tooling (it now correctly finds nothing against a Phase 12
// build -- not because the hiding improved, but because the thing it
// was built to find is no longer embedded at all) and for
// `license-server`, whose `/v1/key-half` route and
// `VMG_SERVER_KEY_HALF_HEX` env var this phase renames to
// `/v1/payload-key` and `VMG_FULL_KEY_HEX` to match what each side now
// actually carries -- a full key, not a half.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::StdRng;
use rand::RngCore;
use rand::SeedableRng;
use std::env;
use std::fs;
use std::path::Path;

/// Decodes `VMG_FULL_KEY_HEX` into its 32 raw bytes -- the exact same
/// validation `license-server/src/main.rs`'s own
/// `read_full_key_hex_from_env` applies to the *same* env var on the
/// server side, checked here too rather than assumed consistent,
/// because a build-time typo in this one value would otherwise only
/// surface later as a confusing runtime decryption failure on every
/// copy of this release, with no indication of why.
///
/// Phase 12: renamed from `decode_server_key_half_hex` -- same
/// validation, same shape, but this is no longer one of two halves
/// combined via HKDF; it is decoded and used directly as the real,
/// whole encryption key (see this file's own top doc comment).
fn decode_full_key_hex(hex_str: &str) -> [u8; 32] {
    assert_eq!(
        hex_str.len(),
        64,
        "VMG_FULL_KEY_HEX must be exactly 64 hex characters (32 bytes) -- got {} characters",
        hex_str.len()
    );
    let bytes = hex::decode(hex_str)
        .unwrap_or_else(|e| panic!("VMG_FULL_KEY_HEX is not valid hex: {e}"));
    bytes.try_into().expect("checked length above is exactly 32 bytes")
}

const PLACEHOLDER_PAYLOAD: &[u8] = b"vm-guard-rs launcher: no real payload configured for \
this build (VMG_PAYLOAD_PATH was unset) -- this is the ordinary-build placeholder, not a \
shipped product. See scripts/pack_and_verify.sh.";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=VMG_PAYLOAD_PATH");
    // Only the env var *names* are told to Cargo here, never their
    // values -- `rerun-if-env-changed` just means "re-run build.rs the
    // next time either of these differs from last time," the same
    // mechanism VMG_PAYLOAD_PATH already uses above.
    //
    // Phase 12: `VMG_SERVER_KEY_HALF_HEX` renamed to `VMG_FULL_KEY_HEX`
    // (see this file's own top doc comment for why).
    println!("cargo:rerun-if-env-changed=VMG_FULL_KEY_HEX");
    println!("cargo:rerun-if-env-changed=VMG_LICENSE_SERVER_URL");
    // Declares the custom `phone_home` cfg flag to rustc's own
    // `unexpected_cfgs` lint (stable since well before this project's
    // `rustc 1.97`) -- without this, `cargo clippy --workspace
    // --all-targets -- -D warnings` would fail on `src/lib.rs`'s
    // `#[cfg(phone_home)]`/`#[cfg(not(phone_home))]` gates below as an
    // "unexpected cfg," the same false-positive category Cargo
    // documents this exact directive for. Declared unconditionally,
    // registering the flag's *existence* regardless of which build
    // this particular invocation turns out to be -- only the
    // conditional `cargo::rustc-cfg=phone_home` emission below actually
    // turns it on.
    println!("cargo::rustc-check-cfg=cfg(phone_home)");

    let (payload, has_real_payload): (Vec<u8>, bool) = match env::var("VMG_PAYLOAD_PATH") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            let bytes = fs::read(&path)
                .unwrap_or_else(|e| panic!("VMG_PAYLOAD_PATH={path:?} could not be read: {e}"));
            assert!(
                !bytes.is_empty(),
                "VMG_PAYLOAD_PATH={path:?} read as an empty file -- refusing to pack an empty payload"
            );
            (bytes, true)
        }
        Err(_) => (PLACEHOLDER_PAYLOAD.to_vec(), false),
    };

    // A fresh nonce every build, same non-reproducible-on-purpose
    // reasoning vm-core/build.rs already documents for its opcode
    // permutation. This key+nonce pair encrypts *exactly one* message,
    // ever (the payload above) -- which is what makes generating a
    // fresh nonce alongside a fresh key safe for ChaCha20-Poly1305:
    // nonce reuse is only a hazard across *multiple* messages under the
    // same key, and this pair is never used a second time to encrypt
    // anything else.
    let mut rng = StdRng::from_entropy();
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);

    let full_key_hex_env = env::var("VMG_FULL_KEY_HEX").ok();
    let license_server_url_env = env::var("VMG_LICENSE_SERVER_URL").ok();

    // Both set -> a real phone-home release build: the real encryption
    // key is exactly the 32 bytes of VMG_FULL_KEY_HEX, decoded once
    // here and never embedded anywhere (see this file's own top doc
    // comment for Phase 12's rewrite of this from a split-and-combine
    // scheme into this direct one). Both unset -> the original Phase 6b
    // build: a fresh 32 random bytes, generated right here, **is** the
    // entire real key, embedded (see below). Exactly one set is treated
    // as a misconfiguration and refused outright, loudly, at build time
    // -- consistent with this project's standing "fail loud on
    // foundational misconfiguration" rule (see e.g. VMG_PAYLOAD_PATH's
    // own empty-file check above) -- rather than silently shipping a
    // build that names a server with no real key to fetch (first case)
    // or has a real key but nowhere to serve it back from at runtime
    // (second case), either of which would brick every copy of that
    // build in a way that is confusing to debug after the fact.
    let (has_phone_home, encryption_key, license_server_url): (bool, [u8; 32], String) =
        match (full_key_hex_env, license_server_url_env) {
            (Some(hex_str), Some(url)) => (true, decode_full_key_hex(&hex_str), url),
            (None, None) => {
                let mut local_key = [0u8; 32];
                rng.fill_bytes(&mut local_key);
                (false, local_key, String::new())
            }
            (Some(_), None) => panic!(
                "VMG_FULL_KEY_HEX is set but VMG_LICENSE_SERVER_URL is not -- both or neither \
                 must be set. A real key with no URL to serve it back from at runtime would \
                 brick every copy of this build."
            ),
            (None, Some(_)) => panic!(
                "VMG_LICENSE_SERVER_URL is set but VMG_FULL_KEY_HEX is not -- both or neither \
                 must be set. A URL with no real key means this build would be encrypted with \
                 an ordinary locally-generated key, which is not what the real license-server \
                 at that URL will ever actually serve back."
            ),
        };

    // Turns on `#[cfg(phone_home)]` in `src/lib.rs` for exactly the
    // builds that need it -- the one place this project decides, for
    // real, which of the two mutually exclusive code paths a given
    // compiled `launcher` binary gets. Unlike the old `HAS_PHONE_HOME`
    // *runtime* const this replaces for this specific purpose (which
    // still exists below, for introspection -- see its own comment),
    // a `#[cfg]` gate means the *other* branch's source is not
    // compiled into this binary at all: a non-phone-home build has
    // zero bytes anywhere resembling network-key-fetch code, and a
    // phone-home build has zero bytes anywhere resembling embedded key
    // material, obfuscated or not, because there is no
    // `embedded_key()` function for it to call in the first place (see
    // this file's own top doc comment, and `src/lib.rs`'s matching
    // `#[cfg(not(phone_home))] fn embedded_key()`).
    if has_phone_home {
        println!("cargo::rustc-cfg=phone_home");
    }

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&encryption_key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, payload.as_slice())
        .expect("ChaCha20-Poly1305 encryption of the payload failed");

    let out_dir = env::var("OUT_DIR").unwrap();

    // The ciphertext is embedded via `include_bytes!` from a sibling
    // file in OUT_DIR, not inlined as a textual `&[u8]` array literal
    // in generated Rust source -- a real wrapped binary can be
    // megabytes, and a textual byte-array literal that size would bloat
    // compile time and memory for no benefit over a direct file
    // inclusion. `NONCE` is tiny and stays a literal; the URL is also
    // tiny but, as of Phase 8c, is no longer a plain literal -- see
    // `license_server_url`'s own emission below for why.
    let payload_bin_path = Path::new(&out_dir).join("payload.bin.enc");
    fs::write(&payload_bin_path, &ciphertext).expect("failed to write encrypted payload blob");

    let mut out = String::new();
    out.push_str("// @generated by build.rs — DO NOT EDIT, DO NOT COMMIT.\n");
    out.push_str(&format!(
        "pub(crate) const HAS_REAL_PAYLOAD: bool = {has_real_payload};\n"
    ));
    // Kept as a plain runtime const (not folded entirely into the
    // `phone_home` cfg flag above) because `has_phone_home()` in
    // `src/lib.rs` -- used by the integration test to tell the two
    // build modes apart without guessing from behavior -- reads it at
    // runtime; a `#[cfg]` value is not otherwise observable that way
    // without its own small wrapper function per mode, which this
    // single const already gives for free. Carries no secret of its
    // own either way, so embedding it as a plain literal (not behind
    // `obfuscate_str!`/`obfuscate_bytes!`) costs nothing.
    out.push_str(&format!(
        "pub(crate) const HAS_PHONE_HOME: bool = {has_phone_home};\n"
    ));
    // `embedded_key()` is emitted **only** for a non-phone-home build --
    // see this file's own top doc comment for Phase 12's rewrite, and
    // `src/lib.rs`'s matching `#[cfg(not(phone_home))]` gate, which is
    // the only place that ever calls it. A phone-home build's generated
    // payload.rs has no such function at all, not an unused or
    // zeroed-out one: there is nothing local left to hide.
    //
    // Embedded via `obfuscate_bytes!` (Phase 8c) rather than a plain
    // `const [u8; 32]`: Phase 7c originally embedded this value
    // directly as a field this project then called `KEY_MATERIAL`;
    // Phase 8a found it sitting in `.rodata` as one plain,
    // brute-forceable 32-byte array, no debugger needed. Phase 8b's fix
    // (splitting it into two independently-generated, `black_box`-
    // guarded XOR shares) honestly scoped itself at the time as
    // narrower than it might sound: it closed Phase 8a's own
    // single-array scan, but anyone who actually disassembled the
    // function reading it back still read both shares' addresses
    // directly off two adjacent pairs of 16-byte vector loads, no
    // search required (see redteam/phase8-phone-home-break/
    // extract_key_shares_via_disasm.py). The root cause of both breaks
    // was the same: *any* plain `const` byte array, XOR-split or not,
    // is still a contiguous, statically-readable sequence of bytes
    // somewhere in the binary's data -- splitting it in two multiplies
    // an attacker's reads by two, not by anything harder than "two" to
    // automate. `obfuscate_bytes!` removes that root cause instead of
    // multiplying it (see vm-macro/src/lib.rs's own doc comment) -- and
    // Phase 11 then measured exactly how much that alone is actually
    // worth (real, non-zero, but not categorical -- see ROADMAP.md's
    // Phase 11 entry), which is what motivated this phase's decision to
    // stop embedding this value at all for a phone-home build rather
    // than reach for a fourth hiding technique on the same root value.
    if !has_phone_home {
        out.push_str(&format!(
            "pub(crate) fn embedded_key() -> [u8; 32] {{ ::vm_macro::obfuscate_bytes!({encryption_key:?}) }}\n"
        ));
    }
    out.push_str(&format!(
        "pub(crate) const NONCE: [u8; 12] = {nonce_bytes:?};\n"
    ));
    // Emitted **only** for a phone-home build, same reasoning and the
    // same `if` this file's own `embedded_key()` emission above uses:
    // the only caller is `src/lib.rs`'s `#[cfg(phone_home)] fn
    // resolve_decryption_key`, so a non-phone-home build has no use for
    // this at all. Before Phase 12, this was emitted unconditionally
    // (an empty string for a non-phone-home build) to keep this
    // generated file's shape uniform across both build modes -- but
    // that was only ever load-bearing while `src/lib.rs` called it from
    // a single, always-compiled function with a runtime branch inside
    // it; now that the branch is a real `#[cfg]` split, the
    // non-phone-home half of that function no longer textually
    // mentions `license_server_url` at all, so there is nothing left
    // for a uniformly-emitted-but-unused copy to serve, and emitting it
    // anyway would just be dead code. Embedded via `obfuscate_str!`
    // (Phase 8c) rather than a plain `const &str`, closing the same
    // kind of static-readability gap for this field that affected the
    // embedded key before Phase 8c.
    if has_phone_home {
        out.push_str(&format!(
            "pub(crate) fn license_server_url() -> ::std::string::String {{ ::vm_macro::obfuscate_str!({license_server_url:?}) }}\n"
        ));
    }
    // Absolute path built from env!("OUT_DIR") at the use site, exactly
    // the same trick vm-core/src/lib.rs already relies on for its own
    // generated opcodes.rs -- sidesteps any question about which
    // directory a *relative* include_bytes! path would be resolved
    // against once this generated file is itself textually spliced
    // into src/lib.rs via `include!`.
    out.push_str(
        "pub(crate) const CIPHERTEXT: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/payload.bin.enc\"));\n",
    );

    let dest = Path::new(&out_dir).join("payload.rs");
    fs::write(&dest, out).expect("failed to write generated payload.rs");
}
