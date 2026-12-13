// launcher: see src/lib.rs's crate-level doc comment for the full
// design. This file is deliberately almost empty -- the real logic
// lives in lib.rs so this crate's integration test can call it
// directly instead of only being able to observe this binary from the
// outside.
fn main() {
    // Self-test hook, used only by this crate's own integration test
    // (tests/round_trip.rs): lets that test use *this exact compiled
    // binary* (via Cargo's own `CARGO_BIN_EXE_launcher` variable) as a
    // real, already-built native executable to wrap end to end,
    // without needing a second toy binary built just for the test.
    // Checked first, before anything below ever touches the embedded
    // key or the real payload machinery, so it can never be reached by
    // accident in a real run: nothing except that one test ever sets
    // this environment variable.
    if std::env::var_os("VMG_LAUNCHER_SELFTEST_CHILD").is_some() {
        if let Ok(marker_path) = std::env::var("VMG_LAUNCHER_SELFTEST_MARKER_PATH") {
            let _ = std::fs::write(marker_path, b"vmg-launcher-selftest-child-marker");
        }
        // Also configurable, and also test-only: lets the integration
        // test confirm a *non-zero* exit code really does propagate all
        // the way back out through `run_bytes_as_child`'s caller,
        // rather than only ever exercising the always-succeeds path.
        let code = std::env::var("VMG_LAUNCHER_SELFTEST_EXIT_CODE")
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        std::process::exit(code);
    }

    let exit_code = match launcher::run_embedded_payload() {
        Ok(status) => status.code().unwrap_or_else(|| {
            eprintln!("launcher: wrapped process terminated by a signal, not a normal exit");
            1
        }),
        Err(e) => {
            eprintln!("launcher: {e}");
            1
        }
    };
    std::process::exit(exit_code);
}
