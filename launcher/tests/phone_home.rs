//! Phase 7c real end-to-end integration test, updated for Phase 12's
//! rewrite of the env var/route names (`VMG_FULL_KEY_HEX` ->
//! `VMG_FULL_KEY_HEX`, `/v1/key-half` -> `/v1/payload-key`, see
//! `launcher/build.rs` and `license-server/src/main.rs`'s own doc
//! comments): a real `license-server` binary, actually listening on a
//! real local TCP port, and a real `launcher` binary built with
//! `VMG_FULL_KEY_HEX` / `VMG_LICENSE_SERVER_URL` actually set, run
//! against each other for real -- not a mocked HTTP client, not a
//! direct in-process function call standing in for what a real build
//! would do.
//!
//! **Why this can't use `CARGO_BIN_EXE_launcher`**, the mechanism
//! `tests/round_trip.rs` already relies on for its own self-tests:
//! confirmed directly (not assumed) that Cargo only ever sets
//! `CARGO_BIN_EXE_<name>` for a binary target *within the same
//! package* as the test -- there is no `CARGO_BIN_EXE_license_server`
//! available here, `license-server` being a separate workspace member.
//! And even `CARGO_BIN_EXE_launcher` itself is the wrong binary for
//! this test's purposes: it was built by *this test run's own*
//! compilation, with `build.rs` seeing whatever `VMG_FULL_KEY_HEX`/
//! `VMG_LICENSE_SERVER_URL` happened to be set to *then* (ordinarily,
//! both unset, for a plain `cargo test`) -- not the specific values
//! each scenario below needs. So this test builds its own copies of
//! both binaries, on demand, via a nested `cargo build` -- see
//! `cargo_build_bin` below.
//!
//! One sequential test function, deliberately, mirroring
//! `round_trip.rs`'s own established reason for the same shape: an
//! ephemeral TCP port and a nested `cargo build` writing into the
//! shared `target/` directory are both shared, external state that
//! parallel `#[test]` functions racing each other would make flaky --
//! not a correctness bug in the code under test, just a bad fit for
//! Rust's default "run every test function in its own thread,
//! concurrently" behavior.
//!
//! Covers, for real: (1) success -- a reachable server with the
//! matching secret, `launcher` decrypts and runs correctly, output
//! identical to running the wrapped program directly; (2) refusal when
//! the server is unreachable (connection refused); (3) refusal when
//! the server is reachable but its response is malformed. **Not**
//! automated here: the real wall-clock-bounded-timeout scenario (a
//! server that accepts the connection but never answers) -- manually
//! verified instead (see ROADMAP.md's Phase 7c entry for the real
//! measured ~10.25s result) specifically so an ordinary `cargo test`
//! run doesn't pay a 10-second tax every time for coverage the
//! connection-refused scenario already exercises at the
//! error-propagation level.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("launcher/ has a parent directory, the workspace root")
        .to_path_buf()
}

/// Builds `pkg`'s `bin` binary in debug profile -- regardless of which
/// profile this test binary itself happens to be running under -- and
/// returns its path. Always debug: this test only cares that the
/// binary is correct, not fast to build or fast to run, and building
/// debug keeps this test's own cost down regardless of how `cargo
/// test` itself was invoked.
fn cargo_build_bin(pkg: &str, bin: &str, extra_env: &[(&str, &str)]) -> PathBuf {
    let status = Command::new(env!("CARGO"))
        .current_dir(workspace_root())
        .args(["build", "-p", pkg, "--bin", bin])
        .envs(extra_env.iter().copied())
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn `cargo build -p {pkg} --bin {bin}`: {e}"));
    assert!(status.success(), "`cargo build -p {pkg} --bin {bin}` failed");

    let bin_name = if cfg!(windows) {
        format!("{bin}.exe")
    } else {
        bin.to_string()
    };
    let path = workspace_root().join("target").join("debug").join(bin_name);
    assert!(
        path.is_file(),
        "expected {path:?} to exist after a successful `cargo build -p {pkg} --bin {bin}`"
    );
    path
}

/// Binds to port 0 so the OS assigns a genuinely free port, reads back
/// which one it picked, then releases it immediately. Standard test
/// port allocation trick; the small window between releasing it here
/// and a real server binding it for real below is a known, accepted
/// race for exactly this pattern, not something worth building retry
/// machinery for in a single sequential test.
fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binding to port 0 must succeed");
    listener
        .local_addr()
        .expect("a bound socket has a local address")
        .port()
}

/// Best-effort kill-and-reap on drop -- the same RAII shape
/// `src/lib.rs`'s own `TempFileGuard` already uses for its temp files,
/// applied here to a child process instead, so a spawned
/// `license-server` (or one-shot malformed responder) this test starts
/// is never left running past this test, on the ordinary panic-unwind
/// path included.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Blocks until something is listening on `addr`, or panics after
/// `timeout` -- so this test fails with a clear message instead of
/// hanging if `license-server` ever fails to come up.
fn wait_until_listening(addr: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("nothing started listening on {addr} within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Spawns a background thread that accepts exactly one TCP connection
/// and writes back a fixed, deliberately malformed HTTP response --
/// valid JSON, but missing the `key_hex` field the real
/// `license-server` always includes. This proves `fetch_full_key`'s
/// error path over a real socket, not only via the pure-function
/// parser tests already in `src/lib.rs`.
fn spawn_one_shot_malformed_server(listener: TcpListener) {
    std::thread::spawn(move || {
        if let Ok((mut stream, _addr)) = listener.accept() {
            let mut discard = [0u8; 1024];
            let _ = stream.read(&mut discard);
            let body = b"{\"oops\":\"not the field you wanted\"}";
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        }
    });
}

#[test]
fn phone_home_end_to_end() {
    // A fixed, obviously-fake secret -- this test's own, never the
    // real thing a real deployment would use (see
    // license-server/src/main.rs's own doc comment on what the real
    // secret protects). Built by repeating a 2-character pair 32
    // times, guaranteeing exactly 64 characters by construction,
    // rather than hand-typed and eyeballed -- this project has a real,
    // documented near-miss earlier in Phase 7c from eyeballing exactly
    // this kind of string instead of checking it programmatically, and
    // writing this very test caught a second one: a first hand-typed
    // attempt at this literal was 62 characters, not 64, and the
    // assert below caught it immediately on the first run.
    let test_secret = "11".repeat(32);
    assert_eq!(test_secret.len(), 64, "test secret must be exactly 64 hex characters");
    let test_secret = test_secret.as_str();

    eprintln!("--- building example (the wrapped-payload stand-in) ---");
    let example_bin = cargo_build_bin("example", "example", &[]);

    eprintln!("--- capturing example's direct output (ground truth) ---");
    let ground_truth = Command::new(&example_bin)
        .output()
        .expect("running example directly must succeed as a process, whatever it prints");

    eprintln!("--- building license-server ---");
    let license_server_bin = cargo_build_bin("license-server", "license-server", &[]);

    // ---------------------------------------------------------------
    // Scenario 1: a reachable server with the matching secret --
    // launcher must decrypt and run correctly, byte-for-byte identical
    // to running `example` directly, exactly like
    // scripts/pack_and_verify.sh already checks for the non-phone-home
    // case.
    // ---------------------------------------------------------------
    eprintln!("--- scenario 1: reachable server, matching secret ---");
    let port = free_local_port();
    let server_addr = format!("127.0.0.1:{port}");
    let server_child = Command::new(&license_server_bin)
        .env("VMG_FULL_KEY_HEX", test_secret)
        .env("PORT", port.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("failed to spawn license-server");
    let _server_guard = ChildGuard(server_child);
    wait_until_listening(&server_addr, Duration::from_secs(5));

    let launcher_bin = cargo_build_bin(
        "launcher",
        "launcher",
        &[
            ("VMG_PAYLOAD_PATH", example_bin.to_str().unwrap()),
            ("VMG_FULL_KEY_HEX", test_secret),
            ("VMG_LICENSE_SERVER_URL", &format!("http://{server_addr}")),
        ],
    );
    let output = Command::new(&launcher_bin)
        .output()
        .expect("running the phone-home launcher must succeed as a process");
    assert_eq!(
        output.stdout, ground_truth.stdout,
        "a phone-home launcher with a reachable, correctly-configured server must produce \
         byte-for-byte identical stdout to running the wrapped program directly"
    );
    assert_eq!(
        output.status.code(),
        ground_truth.status.code(),
        "exit codes must match too"
    );
    eprintln!("    confirmed: matching output and exit code with the server reachable");

    // ---------------------------------------------------------------
    // Scenario 2: the server is unreachable (nothing listening on this
    // port at all) -- launcher must refuse to run (nonzero exit),
    // never fall back to anything, and must not hang.
    // ---------------------------------------------------------------
    eprintln!("--- scenario 2: unreachable server (connection refused) ---");
    let dead_port = free_local_port();
    // Deliberately built with the *same* launcher binary from scenario
    // 1 is not possible here -- the URL is a build-time constant (see
    // build.rs) -- so this really does need its own build, pointed at
    // a port this test confirmed nothing is listening on.
    let launcher_bin_dead = cargo_build_bin(
        "launcher",
        "launcher",
        &[
            ("VMG_PAYLOAD_PATH", example_bin.to_str().unwrap()),
            ("VMG_FULL_KEY_HEX", test_secret),
            (
                "VMG_LICENSE_SERVER_URL",
                &format!("http://127.0.0.1:{dead_port}"),
            ),
        ],
    );
    let start = Instant::now();
    let output = Command::new(&launcher_bin_dead)
        .output()
        .expect("running the launcher against an unreachable server must still succeed as a process (exiting nonzero), not fail to even launch");
    let elapsed = start.elapsed();
    assert_ne!(
        output.status.code(),
        Some(0),
        "launcher must refuse to run (nonzero exit) when its license server is unreachable"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "a connection-refused failure must be fast, not wait anywhere near the full \
         LICENSE_SERVER_TIMEOUT -- took {elapsed:?}"
    );
    eprintln!("    confirmed: nonzero exit in {elapsed:?} (connection refused, not a hang)");

    // ---------------------------------------------------------------
    // Scenario 3: the server is reachable but answers with something
    // that doesn't contain the expected field -- launcher must refuse
    // to run here too, the same as scenario 2, not treat "reachable"
    // as "trustworthy."
    // ---------------------------------------------------------------
    eprintln!("--- scenario 3: reachable server, malformed response ---");
    let malformed_port = free_local_port();
    let malformed_listener = TcpListener::bind(("127.0.0.1", malformed_port))
        .expect("binding the one-shot malformed-server listener must succeed");
    spawn_one_shot_malformed_server(malformed_listener);
    wait_until_listening(&format!("127.0.0.1:{malformed_port}"), Duration::from_secs(5));

    let launcher_bin_malformed = cargo_build_bin(
        "launcher",
        "launcher",
        &[
            ("VMG_PAYLOAD_PATH", example_bin.to_str().unwrap()),
            ("VMG_FULL_KEY_HEX", test_secret),
            (
                "VMG_LICENSE_SERVER_URL",
                &format!("http://127.0.0.1:{malformed_port}"),
            ),
        ],
    );
    let output = Command::new(&launcher_bin_malformed)
        .output()
        .expect("running the launcher against a malformed-response server must still succeed as a process (exiting nonzero)");
    assert_ne!(
        output.status.code(),
        Some(0),
        "launcher must refuse to run (nonzero exit) when its license server's response is \
         malformed, even though the server itself was reachable"
    );
    eprintln!("    confirmed: nonzero exit against a reachable-but-malformed server");
}
