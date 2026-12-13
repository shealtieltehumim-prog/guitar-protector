//! launcher: Phase 6b.
//!
//! This binary embeds another, already-built program's bytes, encrypted
//! at build time with a key generated fresh for that build and never
//! written down anywhere else (see build.rs). At startup it decrypts
//! that payload into memory, writes it to a freshly created, randomly
//! named, owner-only-readable temp file, runs it as an ordinary child
//! process with inherited stdio, waits for it to finish, deletes the
//! temp file again, and exits with whatever exit code the real program
//! produced.
//!
//! What this *does* raise the bar against: a static look at the
//! distributed launcher file -- `strings`, `objdump -d`, opening it in
//! a disassembler without ever running it -- sees only ciphertext and
//! this one small, generic stub, not the real program every earlier
//! phase in this project hardened.
//!
//! **Phase 6g update, after this exact weakness was found and measured
//! for real, not just reasoned about**: this doc comment used to accept,
//! as a permanent trade-off, that "for the short window while it
//! actually runs, a decrypted copy of the real program does sit on disk
//! as an ordinary file, and an attacker who is actively watching the
//! filesystem... can recover it." A real red-team pass against this
//! exact binary (see ROADMAP.md's Phase 6g entry) measured that window
//! with a plain, unprivileged, no-special-tools polling loop and caught
//! the full decrypted payload, byte-for-byte, in **20 out of 20**
//! attempts, every single time in under 10 milliseconds -- not a narrow
//! race at all, in practice. On Linux, `run_embedded_payload` below now
//! closes this by construction rather than by shrinking the window:
//! it decrypts straight into an anonymous `memfd_create` file descriptor
//! that never has a filesystem path *at all* (not even briefly) and
//! execs it via the `/proc/self/fd/<n>` magic symlink, falling back to
//! the temp-file approach below only if the `memfd` attempt itself
//! fails for any reason (an old pre-3.17 kernel, a hardened
//! `vm.memfd_noexec` sysctl, anything else). macOS and Windows still
//! use the temp-file approach unconditionally -- `memfd_create` is
//! Linux-only -- so the limitation below still fully applies there; see
//! `memfd_exec`'s own doc comment for the Linux mechanism.
//!
//! What this does **not** protect against, stated plainly rather than
//! left for someone to discover the hard way: on platforms still using
//! the temp-file path (macOS, Windows, or a Linux `memfd` fallback), for
//! the short window while it actually runs, a decrypted copy of the real
//! program does sit on disk as an ordinary file, and an attacker who is
//! actively watching the filesystem (or just reads `/proc/<pid>/exe` on
//! Linux at the right moment) can recover it. This is not
//! memory-dump-proof; it is static-analysis-of-the-shipped-file-proof.
//! And every local, no-phone-home self-decrypting packer -- commercial
//! ones included -- shares one more inherent property with this one:
//! the decryption key has to be embedded *somewhere* for the program to
//! decrypt itself with no external input at all, so a determined
//! analyst who pulls the key out of *this* binary can decrypt the
//! payload by hand, offline, without ever running anything. That is
//! that is why `run_embedded_payload` below calls into
//! `vm_core::anti_debug`/`vm_core::anti_dump` before it ever touches the
//! key, rather than the launcher being a soft, unprotected front door
//! bolted onto an otherwise-hardened building.
//!
//! **Phase 6g correction**: that paragraph originally claimed defeating
//! this launcher "now also requires defeating that layer first," full
//! stop. A real attack against this exact binary (see ROADMAP.md's
//! Phase 6g entry) showed that claim is only true for a *dynamic*
//! attack -- one that actually runs the program, attaches a debugger,
//! or dumps its live memory, which is exactly what `anti_debug`/
//! `anti_dump` watch for. It is not true for a purely *static* one:
//! `KEY`/`NONCE` are small enough that the compiler often does not place
//! them in `.rodata` as a data blob at all, but synthesizes them as a
//! run of immediate-operand `mov`/`movb` instructions writing into a
//! stack buffer, inside the same function `anti_debug`/`anti_dump`
//! protect -- and that function's own disassembly is sitting right
//! there in the shipped file whether or not anyone ever executes it.
//! Phase 6g recovered the real key/nonce this way with a short,
//! symbol-free regex over `objdump -d` output and zero execution, so
//! zero chances for the anti-debug/anti-dump layer to ever fire. Static
//! analysis bypasses that layer by never triggering it, not by
//! defeating it.
//!
//! One more trade-off, accepted deliberately rather than overlooked: a
//! program that decrypts a second program to a temp file and runs it is
//! a classic "dropper" shape, and it is a real, well-known trigger for
//! antivirus/Defender heuristics -- commercial packers like
//! VMProtect/Themida are routinely flagged this way, protected-and-
//! legitimate or not. See ROADMAP.md's Phase 6b entry for the fuller
//! version of this trade-off and the (safer, narrower) alternative that
//! was *not* chosen.
//!
//! **Phase 7c addition**: the previous paragraph's "the decryption key
//! has to be embedded *somewhere*" was, until now, completely true --
//! Phase 6g's own red-team pass proved it by pulling the real key out
//! of a shipped binary with zero execution. It is now only
//! *conditionally* true. When `build.rs` was run with
//! `VMG_SERVER_KEY_HALF_HEX` and `VMG_LICENSE_SERVER_URL` both set, the
//! real key was never embedded at all -- only one half of it was, and
//! `resolve_decryption_key` below fetches the other half from that URL
//! at startup and combines the two via HKDF, the same way `build.rs`
//! combined them to encrypt in the first place. When either or both of
//! those env vars were unset at build time -- every ordinary build --
//! none of this applies: `local_key_half()` already reconstructs the
//! whole real key, exactly as it always was, and `resolve_decryption_key`
//! returns it unchanged with no network access attempted at all.
//!
//! **Phase 7c's own original claim here was wrong, corrected by Phase
//! 8, stated plainly rather than left standing**: this paragraph used
//! to say a purely static look at a phone-home build, with no network
//! access at all, "can recover at most half of what it needs -- useless
//! alone." Phase 8a's red-team pass found that false: the embedded
//! local half (then a field called `KEY_MATERIAL`) was itself fully
//! recoverable by pure static analysis, no network and no debugger
//! needed, because referencing it forced rustc to place it as one
//! plain, brute-forceable `.rodata` array. Phase 8b (see
//! `local_key_half()` below and ROADMAP.md) splits it into two XOR
//! shares recombined only at runtime, which closes exactly that
//! *single-array blind scan* -- measured, not assumed, against a real
//! build -- and, stated with the same honesty as the rest of this
//! comment, nothing more: it does not survive actual disassembly,
//! which reads both shares' addresses straight off two adjacent pairs
//! of vector-load instructions with no search at all. See
//! `local_key_half()`'s own doc comment for exactly where that line is
//! drawn, including two different blind pairwise-scan attempts that
//! were tried and found not to work. Either way, see ROADMAP.md's Phase 7c
//! entry for the server-half half of this design and its own honest
//! account of what *that* does and does not close (short version: it
//! closes exactly the gap Phase 6g measured for a fully offline
//! attacker; it does not, and structurally cannot, survive a single
//! successful network capture of the server's half, because this
//! project's own Phase 7c decision was one identical server half for
//! every build rather than building real per-customer licensing
//! infrastructure -- an explicit, informed trade-off, not an
//! oversight).
//!
//! **Phase 8c addition**: the previous paragraph's "it does not survive
//! actual disassembly" line is now a fact about this comment's own
//! history, not about the current build. `local_key_half()` no longer
//! reconstructs anything from two embedded XOR shares -- it reads the
//! whole decoded value back from `payload::local_half()`, which
//! build.rs now generates as a call to `obfuscate_bytes!`: the same
//! per-byte VM-interpreter scatter `obfuscate_str!` already gave every
//! other embedded secret in this project, extended to a raw byte array.
//! There is no plain `const [u8; 32]` holding this value anywhere in
//! the binary any more, split or not. The same change applies to
//! `LICENSE_SERVER_URL` below, via `obfuscate_str!` directly (it was
//! already exactly the right shape for an arbitrary-length string, so
//! no new macro was needed for that half of this fix). See
//! `local_key_half()`'s own doc comment, vm-macro/src/lib.rs's doc
//! comment on `obfuscate_bytes!`, and ROADMAP.md's Phase 8c entry for
//! the full account, including the measured red-team re-check against
//! a real build that confirms this rather than assumes it.
//!
//! **Phase 12 rewrite, superseding 7c/8b/8c's whole split-and-combine
//! design for the embedded half rather than hiding it a fourth way**:
//! Phase 11 (see its own ROADMAP.md entry) measured that no amount of
//! hiding *inside* the binary changes that an embedded value fixed at
//! compile time by information already in the shipped artifact is, by
//! construction, always recoverable from that artifact by a patient
//! enough reader -- and separately noticed that this project's own
//! "refuse to run if the license server is unreachable" rule (see
//! `run_embedded_payload` below) already means a phone-home build has
//! no offline-availability case left for a local half to protect in
//! the first place. So a phone-home build no longer embeds *any* local
//! key material, hidden or not: `resolve_decryption_key` below fetches
//! the real, whole key directly from `VMG_LICENSE_SERVER_URL`
//! (`license-server`'s `/v1/payload-key`, renamed from `/v1/key-half`
//! to match what it now actually serves -- a full key, not a half),
//! and there is no HKDF combination step left to perform at all. This
//! is implemented as a genuine `#[cfg(phone_home)]`/
//! `#[cfg(not(phone_home))]` split (see build.rs's own matching
//! `cargo::rustc-cfg=phone_home` emission), not a runtime branch: a
//! phone-home build's compiled code has no `embedded_key()` function
//! to call in the first place, and a non-phone-home build has no
//! network-fetch code compiled in either. See ROADMAP.md's Phase 12
//! entry for the full account, including what this means for Phase
//! 8/11's own red-team tooling against a build made this way (it
//! correctly finds nothing -- not because the hiding improved, but
//! because the thing it was built to find is no longer embedded at
//! all).

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::distributions::Alphanumeric;
use rand::Rng;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
#[cfg(phone_home)]
use std::time::Duration;

mod payload {
    include!(concat!(env!("OUT_DIR"), "/payload.rs"));
}

/// Recognizable prefix every temp file this crate ever creates is
/// named with -- exposed so a test (or a curious human) can check for
/// this launcher's own leftovers in the system temp directory without
/// having to diff the whole directory against unrelated noise.
pub const TEMP_FILE_PREFIX: &str = "vmg-run-";

/// `true` for a build that actually packed something real
/// (`VMG_PAYLOAD_PATH` was set at build time); `false` for the
/// ordinary-build placeholder. Exposed so a caller can tell the two
/// apart instead of guessing from behavior.
pub fn has_real_payload() -> bool {
    payload::HAS_REAL_PAYLOAD
}

/// `true` for a build configured at build time with a license server
/// to phone home to (`VMG_FULL_KEY_HEX` and `VMG_LICENSE_SERVER_URL`
/// were both set -- see build.rs); `false` for the original,
/// single-embedded-key Phase 6b behavior. Exposed for the same reason
/// as `has_real_payload` above: so a caller (chiefly the integration
/// test) can tell the two build modes apart instead of guessing from
/// behavior. Phase 12 renamed the build-time env var this reads the
/// outcome of (`VMG_SERVER_KEY_HALF_HEX` -> `VMG_FULL_KEY_HEX`, see
/// build.rs) but kept this runtime const and accessor unchanged -- see
/// `resolve_decryption_key`'s own doc comment for what *does* change
/// between the two build modes as of Phase 12.
pub fn has_phone_home() -> bool {
    payload::HAS_PHONE_HOME
}

/// How long `fetch_full_key` will wait for the *entire* request --
/// confirmed directly against `ureq`'s own doc comment for
/// `timeout_global`, which states it covers everything from DNS lookup
/// through finishing reading the response body, and defaults to no
/// timeout at all if never set. Deliberately short: this project's own
/// Phase 7c decision is "refuse to run if the license server is
/// unreachable" (see ROADMAP.md's Phase 7c entry), and a real user
/// running a real program should see that refusal within a few seconds,
/// not be left wondering whether the launcher has simply hung.
///
/// `#[cfg(phone_home)]`, along with every other item down to
/// `fetch_full_key` below: these exist, as compiled code, in a
/// phone-home build only -- see this file's own top doc comment and
/// build.rs's matching `cargo::rustc-cfg=phone_home` emission. A
/// genuinely useful side effect worth naming plainly: the unit tests
/// for `decode_hex_32`/`parse_key_hex_from_json` just below are
/// `#[cfg(phone_home)]` too, which means an ordinary `cargo test
/// --workspace` (this project's default CI matrix, whose ambient env
/// never sets `VMG_FULL_KEY_HEX`/`VMG_LICENSE_SERVER_URL`) does not
/// compile or run them -- a real, honest trade-off of this design, not
/// an oversight: the end-to-end `phone_home_end_to_end` integration
/// test (`launcher/tests/phone_home.rs`) still exercises this exact
/// code, over real sockets, in both its success and its two failure
/// shapes, via its own nested `cargo build` with those env vars
/// genuinely set (confirmed directly: that nested build, not the
/// top-level one, is what actually compiles this `#[cfg(phone_home)]`
/// branch in CI today). The pure-function-level tests below can still
/// be run and verified directly, deliberately, with `VMG_FULL_KEY_HEX`
/// and `VMG_LICENSE_SERVER_URL` set to any well-formed placeholder
/// values before invoking `cargo test -p launcher --lib` -- confirmed
/// directly, not assumed, when this phase was written.
#[cfg(phone_home)]
const LICENSE_SERVER_TIMEOUT: Duration = Duration::from_secs(10);

/// Decodes a 64-character hex string into its 32 raw bytes, reusing the
/// already-vetted `hex` crate rather than hand-rolling nibble parsing.
/// Returns a plain `Result` rather than panicking -- unlike build.rs's
/// `decode_full_key_hex`, which panics on a bad `VMG_FULL_KEY_HEX` (an
/// operator typo, caught once, loudly, before anything ships), this
/// validates a string that came back over the network from whatever is
/// answering at `VMG_LICENSE_SERVER_URL` -- exactly the kind of
/// externally-observable failure this crate's standing rule says to
/// fail on quietly (see `run_embedded_payload`'s own doc comment)
/// rather than panic on.
#[cfg(phone_home)]
fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 {
        return Err(format!(
            "expected 64 hex characters (32 bytes), got {}",
            hex_str.len()
        ));
    }
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "decoded to the wrong number of bytes".to_string())
}

/// Pulls the `key_hex` field's value out of `body`, which is expected
/// to be exactly the one fixed shape `license-server/src/main.rs`'s own
/// `handle_request` ever emits for `GET /v1/payload-key`:
/// `{"key_hex":"<64 lowercase hex characters>"}`. Hand-parsed rather
/// than pulling in a full JSON crate for one fixed field this project
/// fully controls on both ends -- see the tests below for this parser's
/// actual behavior on a few representative malformed inputs, rather
/// than just assuming it degrades safely.
///
/// Phase 12: renamed from `parse_half_hex_from_json`/`half_hex`, to
/// match `license-server`'s own rename of the field it serves (see
/// that crate's `src/main.rs` and this file's own top doc comment for
/// why: it is the whole key now, not half of one).
#[cfg(phone_home)]
fn parse_key_hex_from_json(body: &str) -> Option<&str> {
    let marker = "\"key_hex\":\"";
    let start = body.find(marker)? + marker.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Fetches the real, whole decryption key over HTTP(S) from
/// `{base_url}/v1/payload-key` -- the one fixed path
/// `license-server/src/main.rs` actually serves. Bounds the whole
/// request to `LICENSE_SERVER_TIMEOUT` and treats *any* failure --
/// an unreachable host, a timeout, a non-2xx status (ureq's own
/// default, confirmed directly against its source: a 4xx/5xx response
/// becomes `Err(Error::StatusCode(_))` on `.call()` itself, not an `Ok`
/// response this function would have to remember to check), a response
/// body missing the expected field, or a key_hex that isn't valid
/// 32-byte hex -- uniformly as an `Err`. Not distinguished further up
/// the call chain: this project's standing answer to "the license
/// server didn't give me a valid key" is the same regardless of which
/// of these specific things went wrong -- refuse to run (see
/// `run_embedded_payload`).
///
/// Phase 12: renamed from `fetch_server_key_half`, and this is now the
/// *entire* `resolve_decryption_key` for a phone-home build -- see this
/// file's own top doc comment for why there is no local half left to
/// combine this with.
#[cfg(phone_home)]
fn fetch_full_key(base_url: &str) -> io::Result<[u8; 32]> {
    let url = format!("{}/v1/payload-key", base_url.trim_end_matches('/'));

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(LICENSE_SERVER_TIMEOUT))
        .build()
        .into();

    let mut response = agent.get(&url).call().map_err(|e| {
        io::Error::other(format!("request to license server ({url}) failed: {e}"))
    })?;

    let body = response.body_mut().read_to_string().map_err(|e| {
        io::Error::other(format!(
            "could not read license server response body ({url}): {e}"
        ))
    })?;

    let key_hex = parse_key_hex_from_json(&body).ok_or_else(|| {
        io::Error::other(format!(
            "license server response ({url}) did not contain the expected key_hex field"
        ))
    })?;

    decode_hex_32(key_hex).map_err(|e| {
        io::Error::other(format!(
            "license server ({url}) returned an invalid key_hex: {e}"
        ))
    })
}

/// Returns the real embedded key, decoded by `payload::embedded_key()`
/// -- a build.rs-generated function, present **only** in a
/// non-phone-home build's generated `payload.rs` (see build.rs's own
/// doc comment), that hides it behind the same per-byte VM-interpreter
/// scatter (`obfuscate_bytes!`, see vm-macro/src/lib.rs's own doc
/// comment) every other embedded secret in this project already gets.
/// `#[cfg(not(phone_home))]` because a phone-home build's generated
/// `payload.rs` has no `embedded_key()` function to call at all --
/// this function (and every call site below) simply does not exist in
/// that build's compiled code.
///
/// This used to be named `local_key_half()`, and before Phase 12, was
/// only ever *one half* of the real key for a phone-home build,
/// combined at runtime with a server-fetched other half via HKDF. See
/// this file's own top doc comment for why Phase 12 removed that
/// combination step entirely rather than finding a fourth way to hide
/// the half being combined: two plain `const [u8; 32]` XOR shares
/// (`payload::KEY_MATERIAL_ENC`/`payload::KEY_PAD`) reconstructed
/// behind `std::hint::black_box`, per Phase 8b -- and before that, one
/// plain `const [u8; 32]` field this project called `KEY_MATERIAL`,
/// per Phase 7c -- were each real, measured, narrower-than-they-sounded
/// fixes in their own time (Phase 8a found the original field sitting
/// in `.rodata` as one plain, brute-forceable array; Phase 8b's split
/// closed that exact scan but was then itself broken by a direct
/// disassembly read of two adjacent 16-byte vector loads -- see
/// `redteam/phase8-phone-home-break/extract_key_shares_via_disasm.py`).
/// Phase 8c's `obfuscate_bytes!` rewrite removed the root cause both of
/// those shared -- *any* plain `const` byte array is a contiguous,
/// statically-readable sequence of bytes, XOR-split or not -- and
/// Phase 11 then measured just how much that alone was actually worth
/// against real disassembly (real, non-zero, but not categorical --
/// see ROADMAP.md's Phase 11 entry), which is what led to Phase 12
/// removing the embedded half from a phone-home build altogether
/// rather than reaching for a fifth hiding technique on the same root
/// value this function used to protect.
#[cfg(not(phone_home))]
fn embedded_key() -> [u8; 32] {
    payload::embedded_key()
}

/// Resolves the real 32-byte decryption key for this specific build.
///
/// Phase 12 rewrite: this is now a genuine `#[cfg]`-gated pair of
/// functions, not one function with a runtime branch inside it (see
/// this file's own top doc comment, and build.rs's matching `cargo
/// ::rustc-cfg=phone_home` emission, for why) -- a phone-home build
/// fetches the real, whole key over the network (see `fetch_full_key`)
/// and a non-phone-home build returns the embedded key unchanged (see
/// `embedded_key`), with no HKDF combination step anywhere any more.
/// The only way the phone-home variant returns `Err` is a
/// `VMG_LICENSE_SERVER_URL` that could not be reached or gave back
/// something invalid -- see `fetch_full_key`. `payload::license_server
/// _url()` decodes that URL the same VM-scattered way the embedded key
/// is decoded in a non-phone-home build, rather than reading it off a
/// plain `const &str` (Phase 8c) -- it returns an owned `String`, not
/// a `&'static str`, which is why this borrows from it rather than
/// passing it directly.
#[cfg(phone_home)]
fn resolve_decryption_key() -> io::Result<[u8; 32]> {
    fetch_full_key(&payload::license_server_url())
}

#[cfg(not(phone_home))]
fn resolve_decryption_key() -> io::Result<[u8; 32]> {
    Ok(embedded_key())
}

/// Decrypts the embedded payload. Fails with a plain `Err` (not a
/// panic) in exactly two cases: this is a phone-home build and
/// `resolve_decryption_key` could not reach or trust the license
/// server, or the AEAD tag fails to verify (a corrupted or tampered
/// build -- there is no "wrong key" case beyond that, since every key
/// this ever uses, whole or combined, was generated and used exactly
/// once, together, at build time; see build.rs).
///
/// **Phase 7c change**: this used to be infallible, panicking via
/// `.expect(...)` on the one failure case that then existed (AEAD
/// authentication). It gained a second, now much more ordinary failure
/// case -- an unreachable or misbehaving license server -- that is not
/// a corrupted build at all, just a network hiccup or a server that is
/// (deliberately, per this project's own Phase 7c design) not running
/// right now, so it switched to returning a plain `io::Result` instead
/// of panicking, letting `run_embedded_payload` propagate it the same
/// uninformative way it already handles a detected debugger.
fn decrypt_embedded_payload() -> io::Result<Vec<u8>> {
    let key = resolve_decryption_key()?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let nonce = Nonce::from_slice(&payload::NONCE);
    cipher.decrypt(nonce, payload::CIPHERTEXT).map_err(|_| {
        io::Error::other(
            "embedded payload failed to authenticate -- this build is corrupted or was tampered with",
        )
    })
}

/// Picks a fresh, unpredictable path under the system temp directory
/// that does not already exist, named with `TEMP_FILE_PREFIX` plus 16
/// random alphanumeric characters -- enough that guessing it in advance
/// (to race a symlink into place, say) isn't practical, on top of
/// `write_executable_temp_file`'s own `create_new` guard against that
/// exact race.
fn random_temp_path() -> PathBuf {
    let suffix: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();
    let name = if cfg!(windows) {
        format!("{TEMP_FILE_PREFIX}{suffix}.exe")
    } else {
        format!("{TEMP_FILE_PREFIX}{suffix}")
    };
    std::env::temp_dir().join(name)
}

/// Writes `bytes` to a brand-new file at `path` and marks it
/// executable. Uses `create_new` rather than `create` -- refusing to
/// write through anything already at that path -- which closes off the
/// classic TOCTOU/symlink-planting race of "check nothing's there, then
/// write" by making the OS perform both steps atomically instead. On
/// Unix that also sets an explicit `0o700` (owner read/write/execute
/// only, so nobody else on a shared machine can even read the decrypted
/// bytes while they briefly sit there); on Windows there is no separate
/// execute bit -- the `.exe` extension `random_temp_path` already gave
/// the name is what makes it runnable there.
fn write_executable_temp_file(path: &PathBuf, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o700);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

/// RAII guard: best-effort delete of the temp file on every exit path
/// this process controls -- the ordinary successful path, an early `?`
/// -propagated error, or a panic that unwinds -- alike. Not a
/// guarantee: a hard kill (SIGKILL, a crash, a power loss) skips
/// destructors entirely on every OS, and no userspace mechanism can
/// intercept that. This narrows the leftover window to "never happens
/// on any path this process controls," nothing stronger -- stated
/// plainly rather than implied to be more than it is.
struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The testable primitive underneath `run_embedded_payload`: given
/// arbitrary already-decrypted bytes for a real native executable,
/// write them to a one-time temp file, run it with inherited stdio
/// (and `extra_env` added on top of this process's own inherited
/// environment -- empty in every real call site; the packaged
/// integration test is the only caller that passes anything here, to
/// mark the child it spawns as its own self-test instance rather than
/// a second real launcher), wait for it, clean up, and return its exit
/// status.
pub fn run_bytes_as_child(
    bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> io::Result<ExitStatus> {
    let path = random_temp_path();
    write_executable_temp_file(&path, bytes)?;
    let _guard = TempFileGuard(path.clone());

    let mut command = Command::new(&path);
    command
        .envs(extra_env.iter().copied())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let mut child = command.spawn()?;
    child.wait()
    // `_guard` drops at the end of this scope, deleting the temp file
    // -- after `wait()` has already returned, so the child has exited
    // and released whatever hold it had on the file, on every OS this
    // targets.
}

/// Phase 6g. Linux-only: runs `bytes` as a child process without ever
/// giving it a filesystem path, via `memfd_create` plus exec through
/// the `/proc/self/fd/<n>` magic symlink the kernel resolves specially
/// for a memfd even though it sits on no real directory. This closes,
/// by construction, the exact on-disk race window a real red-team pass
/// measured as 20-for-20 catchable in under 10ms each against the
/// ordinary temp-file approach (`run_bytes_as_child`) -- see
/// ROADMAP.md's Phase 6g entry for the measurement that motivated this
/// module, and `lib.rs`'s own crate-level doc comment for the summary.
#[cfg(target_os = "linux")]
mod memfd_exec {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::io::FromRawFd;
    use std::process::{Command, ExitStatus, Stdio};

    // Stable kernel UAPI values from `include/uapi/linux/memfd.h`, not
    // something this project controls or expects to change. Defined
    // locally rather than used from the `libc` crate because, checked
    // directly against that crate's own source for this exact version:
    // it exposes the `memfd_create` *function* for the plain
    // linux-gnu target this project builds for, but only defines these
    // *flag constants* for its android/l4re/freebsd/fuchsia target
    // modules -- an asymmetry worth not assuming away.
    const MFD_EXEC: libc::c_uint = 0x0010;

    /// Wraps the raw `memfd_create` syscall, preferring an explicitly
    /// *executable* memfd (`MFD_EXEC`) so this still works under a
    /// kernel with `vm.memfd_noexec` set to its hardened, non-default
    /// value (see `Documentation/admin-guide/sysctl/vm.rst`) -- and,
    /// since that flag did not exist before Linux 6.3, falling back to
    /// plain `0` on `EINVAL` from an older kernel that has never heard
    /// of it, which is exactly this same sandbox's own kernel's
    /// behavior (confirmed directly: `memfd_noexec` here reads back as
    /// `0`, "always allow exec", the universal pre-6.3 default too).
    fn memfd_create_exec(name: &CString) -> io::Result<i32> {
        let fd = unsafe { libc::memfd_create(name.as_ptr(), MFD_EXEC) };
        if fd >= 0 {
            return Ok(fd);
        }
        let first_err = io::Error::last_os_error();
        if first_err.raw_os_error() != Some(libc::EINVAL) {
            return Err(first_err);
        }
        let fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Writes `bytes` into a brand-new memfd and execs it, with
    /// inherited stdio and `extra_env` layered on top of this
    /// process's own environment -- the same signature and the same
    /// test hook support as `run_bytes_as_child`, so the integration
    /// test can exercise this exact path the same way.
    pub(crate) fn try_run_via_memfd(
        bytes: &[u8],
        extra_env: &[(&str, &str)],
    ) -> io::Result<ExitStatus> {
        use std::io::Write;
        let name = CString::new("vmg-payload").expect("no interior NUL in a string literal");
        let fd = memfd_create_exec(&name)?;
        // SAFETY: `fd` was just returned, freshly owned, by
        // `memfd_create` above; nothing else holds or will touch it.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(bytes)?;
        file.flush()?;

        let exec_path = format!("/proc/self/fd/{fd}");
        let mut command = Command::new(&exec_path);
        command
            .envs(extra_env.iter().copied())
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        // `file` (and so `fd`) must still be open when `spawn` forks,
        // since the child resolves `exec_path` as *itself* at that
        // same fd number fork always preserves -- which is why it is
        // dropped (closing only this process's own copy of `fd`) only
        // after `spawn` has already returned. `std` only returns from
        // `spawn` once the child has reported back over its internal
        // exec-error pipe, so by then the child has already either
        // succeeded or failed its own independent `execve` of that
        // path, and the parent's copy is no longer needed either way.
        let spawn_result = command.spawn();
        drop(file);
        let mut child = spawn_result?;
        child.wait()
    }

    // No inline unit test here, deliberately: a real end-to-end check
    // needs this crate's own already-built `launcher` binary as the
    // thing to exec, and Cargo only sets `CARGO_BIN_EXE_launcher` for
    // *integration* tests (under `tests/`), not for the library's own
    // inline `#[cfg(test)]` modules (confirmed directly: a first
    // attempt at an inline version here failed to even compile, with
    // cargo/clippy saying exactly this) -- so this is covered instead
    // by `tests/round_trip.rs`, alongside `run_bytes_as_child`'s own
    // equivalent tests, which already established that same pattern.
}

/// Runs the decrypted payload `bytes`, preferring the no-filesystem-path
/// `memfd` approach on Linux (see `memfd_exec`) and falling back to
/// `run_bytes_as_child`'s ordinary one-time temp file everywhere else,
/// or if the `memfd` attempt itself fails for any reason -- so adding
/// the new path can only ever improve on the old one, never regress a
/// build that would otherwise have worked. `pub` (rather than private)
/// specifically so the integration test can exercise this exact
/// dispatcher -- the same one `run_embedded_payload` below actually
/// calls -- rather than only its inner pieces in isolation.
pub fn run_decrypted_payload(
    bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> io::Result<ExitStatus> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = memfd_exec::try_run_via_memfd(bytes, extra_env) {
            return Ok(status);
        }
        // Falls through to the temp-file path below. Not logged: the
        // same "don't hand an attacker a map of exactly what tripped"
        // reasoning `run_embedded_payload`'s own comment states below
        // applies equally to revealing *which* layer just failed.
    }
    run_bytes_as_child(bytes, extra_env)
}

/// The real entry point `main.rs` calls. Checks for an attached
/// debugger and applies Phase 5c's anti-dump hardening *before* the
/// embedded key is ever touched (see this module's own doc comment for
/// why that ordering matters), then decrypts and runs the embedded
/// payload via `run_decrypted_payload`.
///
/// **Phase 7c addition**: for a phone-home build, decryption now also
/// means a network round trip (see `resolve_decryption_key`), and that
/// round trip can fail -- an unreachable license server, a timeout, an
/// invalid response. This project's deliberate answer, the same one
/// already applied to a detected debugger just above, is to refuse to
/// run rather than fall back to anything: there is no "fall back to
/// the embedded half alone" option, because that half was never a
/// usable key by itself (see build.rs). The `?` below propagates that
/// refusal exactly like every other failure this function can return.
pub fn run_embedded_payload() -> io::Result<ExitStatus> {
    vm_core::anti_dump::harden_once();
    if vm_core::anti_debug::is_being_traced() {
        // Deliberately uninformative: this is the one place in the
        // whole launcher where saying *why* would hand an attacker a
        // map of exactly what tripped. See vm_core::run's own doc
        // comment for the same "fail loud on an internal bug, fail
        // quiet on an externally-observable attack signal" distinction
        // this project has applied consistently since Phase 4.
        return Err(io::Error::other("cannot continue"));
    }

    let plaintext = decrypt_embedded_payload()?;
    run_decrypted_payload(&plaintext, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure algorithm-level round trip: encrypts a known message the
    /// same way build.rs does (fresh random key+nonce, used once) and
    /// confirms `decrypt_embedded_payload`'s own cipher setup correctly
    /// inverts it. This does not touch the real build-time-generated
    /// `payload` module at all -- it exists to catch a bug in *this*
    /// crate's own encrypt/decrypt parameter handling (wrong key size,
    /// wrong nonce size, swapped arguments) independently of whatever
    /// this particular build happened to embed.
    #[test]
    fn chacha20poly1305_round_trips_through_this_crate_s_own_parameter_handling() {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut key_bytes = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut key_bytes);
        rng.fill_bytes(&mut nonce_bytes);

        let message = b"the quick brown fox jumps over the lazy dog -- \xf0\x9f\x94\x92";
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, message.as_ref()).unwrap();
        assert_ne!(
            ciphertext, message,
            "ciphertext must not equal the plaintext it was derived from"
        );

        let cipher2 = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let decrypted = cipher2.decrypt(nonce, ciphertext.as_slice()).unwrap();
        assert_eq!(decrypted, message);
    }

    /// A tampered ciphertext must fail AEAD authentication rather than
    /// silently decrypting to garbage -- the property that makes
    /// `decrypt_embedded_payload`'s `.expect(...)` a reasonable choice
    /// instead of a landmine: a corrupted build is meant to refuse to
    /// run at all, loudly, not limp along executing scrambled bytes.
    #[test]
    fn a_flipped_ciphertext_byte_fails_authentication_instead_of_decrypting_to_garbage() {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut key_bytes = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut key_bytes);
        rng.fill_bytes(&mut nonce_bytes);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut ciphertext = cipher.encrypt(nonce, b"payload".as_ref()).unwrap();
        ciphertext[0] ^= 0xFF;

        let cipher2 = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        assert!(
            cipher2.decrypt(nonce, ciphertext.as_slice()).is_err(),
            "a tampered ciphertext must not successfully authenticate"
        );
    }

    /// `random_temp_path` must actually land inside the real system
    /// temp directory and carry the documented, greppable prefix -- the
    /// two properties `write_executable_temp_file`'s safety reasoning
    /// and the integration test's cleanup check both depend on.
    #[test]
    fn random_temp_path_lands_in_the_system_temp_dir_with_the_documented_prefix() {
        let path = random_temp_path();
        assert_eq!(path.parent(), Some(std::env::temp_dir().as_path()));
        let file_name = path.file_name().unwrap().to_str().unwrap();
        assert!(
            file_name.starts_with(TEMP_FILE_PREFIX),
            "expected {file_name:?} to start with {TEMP_FILE_PREFIX:?}"
        );
    }

    /// Two independent calls must not collide -- the whole point of
    /// including 16 random characters rather than, say, just the
    /// process id (which `run_bytes_as_child` could plausibly be
    /// called more than once within, in principle, even though every
    /// real call site today only ever calls it once per process).
    #[test]
    fn random_temp_path_is_different_on_each_call() {
        assert_ne!(random_temp_path(), random_temp_path());
    }

    // The four tests below exercise `decode_hex_32`/`parse_key_hex_from_json`,
    // which are `#[cfg(phone_home)]` (see that cfg's own doc comment on
    // `LICENSE_SERVER_TIMEOUT` above for why) -- so these four are too,
    // and an ordinary `cargo test --workspace` does not compile or run
    // them. Run them directly with, e.g., `VMG_FULL_KEY_HEX=$(printf
    // '%064d' 0) VMG_LICENSE_SERVER_URL=http://127.0.0.1:1 cargo test -p
    // launcher --lib` -- any well-formed placeholder values work, since
    // nothing here makes a real network call.
    #[cfg(phone_home)]
    #[test]
    fn decode_hex_32_accepts_a_valid_64_character_lowercase_hex_string() {
        let hex_str = "ab".repeat(32);
        let decoded = decode_hex_32(&hex_str).expect("64 valid hex characters must decode");
        assert_eq!(decoded, [0xabu8; 32]);
    }

    #[cfg(phone_home)]
    #[test]
    fn decode_hex_32_accepts_uppercase_hex_too() {
        // `license-server` always lowercases before serving (see its
        // own `read_full_key_hex_from_env`), but this function doesn't
        // depend on that -- the `hex` crate it delegates to accepts
        // either case, so this is checked rather than assumed.
        let hex_str = "AB".repeat(32);
        let decoded = decode_hex_32(&hex_str).expect("uppercase hex must still decode");
        assert_eq!(decoded, [0xabu8; 32]);
    }

    #[cfg(phone_home)]
    #[test]
    fn decode_hex_32_rejects_the_wrong_length() {
        assert!(decode_hex_32(&"ab".repeat(31)).is_err(), "63 characters, too short");
        assert!(decode_hex_32(&"ab".repeat(33)).is_err(), "66 characters, too long");
        assert!(decode_hex_32("").is_err(), "empty");
    }

    #[cfg(phone_home)]
    #[test]
    fn decode_hex_32_rejects_a_non_hex_character() {
        let mut hex_str = "ab".repeat(32);
        hex_str.replace_range(0..1, "z");
        assert!(decode_hex_32(&hex_str).is_err());
    }

    #[cfg(phone_home)]
    #[test]
    fn parse_key_hex_from_json_extracts_the_field_from_the_real_server_shape() {
        let hex_str = "cd".repeat(32);
        let body = format!("{{\"key_hex\":\"{hex_str}\"}}");
        assert_eq!(parse_key_hex_from_json(&body), Some(hex_str.as_str()));
    }

    #[cfg(phone_home)]
    #[test]
    fn parse_key_hex_from_json_returns_none_on_a_few_representative_malformed_bodies() {
        for bad in [
            "",
            "not json at all",
            "{}",
            "{\"key_hex\":",
            "{\"key_hex\":\"unterminated",
            "{\"other_field\":\"abc\"}",
        ] {
            assert_eq!(
                parse_key_hex_from_json(bad),
                None,
                "expected None for malformed body {bad:?}, got Some(_) instead"
            );
        }
    }

    /// A build with neither phone-home env var set must resolve the
    /// embedded key (`embedded_key()`) unchanged and never attempt any
    /// network access -- the ordinary, default case, and the one every
    /// existing test in this file that predates Phase 7c (the
    /// round-trip tests above) implicitly relies on continuing to work
    /// exactly as before. This test exercises the live `payload` module
    /// compiled into *this* test binary, whatever `VMG_FULL_KEY_HEX`/
    /// `VMG_LICENSE_SERVER_URL` happened to be when it was built --
    /// which, for every normal `cargo test` invocation (no
    /// `pack_and_verify.sh` release step involved), is "both unset," so
    /// this doubles as a check that `cargo test` itself still exercises
    /// the non-phone-home path by default, compiled with
    /// `#[cfg(not(phone_home))]` rather than `#[cfg(phone_home)]` (see
    /// build.rs and this file's own top doc comment for Phase 12's
    /// rewrite of this from a runtime branch into a real `#[cfg]` split
    /// -- this test only exists in a binary compiled this way in the
    /// first place, which is itself part of what it's checking).
    #[test]
    fn resolve_decryption_key_is_infallible_and_matches_the_embedded_key_for_an_ordinary_test_build()
    {
        // `payload::HAS_PHONE_HOME` is a `const` baked in by build.rs
        // for this exact compiled test binary, so this check is really
        // "did *this build* get misconfigured," not something that can
        // vary at runtime within it -- `const { assert!(..) }`, not a
        // plain `assert!`, both says that honestly and (per clippy's
        // own `assertions_on_constants` lint, which a plain `assert!`
        // here triggers) catches a misconfigured test/CI environment
        // at compile time, before the test binary even finishes
        // linking, rather than waiting for this test to run.
        const { assert!(
            !payload::HAS_PHONE_HOME,
            "an ordinary `cargo test` build (no VMG_FULL_KEY_HEX/VMG_LICENSE_SERVER_URL set) \
             must not come out of build.rs as a phone-home build"
        ) };
        let resolved = resolve_decryption_key().expect(
            "a non-phone-home build's key resolution must never fail -- it performs no I/O",
        );
        assert_eq!(resolved, embedded_key());
    }
}
