// Integration test: exercises `launcher::run_bytes_as_child`'s real
// write-temp-file / spawn / wait / cleanup pipeline end to end, against
// a *real*, already-compiled native executable -- this crate's own
// `launcher` binary, re-invoked with a self-test environment variable
// so the "wrapped" copy just records a marker (or exits with a chosen
// code) instead of recursively trying to run itself as a launcher
// again. `CARGO_BIN_EXE_launcher` is a real path Cargo documents and
// sets automatically for a package's own integration tests -- see
// https://doc.rust-lang.org/cargo/reference/environment-variables.html
// -- not something this test has to locate by guessing a target/
// layout itself.
//
// All scenarios below -- including the Phase 6g ones added later --
// are deliberately written as one sequential `#[test]` function, not
// several separate ones. A first attempt split the original two in two
// and hit a real, reproducible failure that had nothing to do with the
// logic under test: Rust's default test harness runs the `#[test]`
// functions *within one integration-test binary* concurrently on
// separate threads, so two separate tests each creating their own
// `vmg-run-*`-prefixed temp file raced each other -- one test's
// before/after leftover-file snapshot could land while the *other*
// test's temp file briefly existed, making a perfectly correct cleanup
// look like a leak (or a leak look clean) depending on timing. Merging
// them into one function removes the race by construction instead of
// narrowing its window. This matters even more for the Phase 6g
// addition below, which actively polls the *entire* temp directory for
// any `vmg-run-*` name system-wide while it runs: if it ran concurrently
// with the original `run_bytes_as_child` checks (which legitimately do
// create such a file, by design, since that function's whole job is the
// temp-file path), it would see that unrelated test's own correct,
// expected file and misreport it as a regression. One function, run
// sequentially, removes that false-positive by construction too.
use std::fs;

fn count_leftover_temp_files() -> usize {
    let dir = std::env::temp_dir();
    fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with(launcher::TEMP_FILE_PREFIX))
                })
                .count()
        })
        .unwrap_or(0)
}

/// Wraps and runs a real executable, confirms its marker made it out
/// and its exit was reported as success, and confirms `run_bytes_as_child`
/// left no `vmg-run-*` temp file behind afterward.
fn check_wraps_runs_and_cleans_up_a_real_executable(launcher_bytes: &[u8]) {
    let marker_path = std::env::temp_dir().join(format!(
        "vmg-selftest-marker-{}",
        std::process::id()
    ));
    // Belt-and-suspenders: make sure a leftover from a previous failed
    // run of this same test can't make a fresh run pass by accident.
    let _ = fs::remove_file(&marker_path);

    let before = count_leftover_temp_files();

    let status = launcher::run_bytes_as_child(
        launcher_bytes,
        &[
            ("VMG_LAUNCHER_SELFTEST_CHILD", "1"),
            (
                "VMG_LAUNCHER_SELFTEST_MARKER_PATH",
                marker_path.to_str().unwrap(),
            ),
        ],
    )
    .expect("run_bytes_as_child failed to run the wrapped executable");

    assert!(
        status.success(),
        "the wrapped self-test child did not exit successfully: {status:?}"
    );

    let marker_contents =
        fs::read(&marker_path).expect("self-test child did not write its marker file");
    assert_eq!(marker_contents, b"vmg-launcher-selftest-child-marker");
    fs::remove_file(&marker_path).ok();

    let after = count_leftover_temp_files();
    assert_eq!(
        after, before,
        "run_bytes_as_child must not leave its own temp file behind after the child exits"
    );
}

/// `run_bytes_as_child` must faithfully propagate a *non-zero* exit
/// code too, not just report success unconditionally -- the real
/// product this wraps may have its own legitimate non-zero exit paths
/// (an invalid-license check, a bad-argument error, ...), and the whole
/// point of this launcher is to be transparent, not to silently turn
/// every run into a reported success.
fn check_propagates_a_non_zero_exit_code(launcher_bytes: &[u8]) {
    let status = launcher::run_bytes_as_child(
        launcher_bytes,
        &[
            ("VMG_LAUNCHER_SELFTEST_CHILD", "1"),
            ("VMG_LAUNCHER_SELFTEST_EXIT_CODE", "7"),
        ],
    )
    .expect("run_bytes_as_child failed to run the wrapped executable");

    assert_eq!(
        status.code(),
        Some(7),
        "expected the wrapped child's exit code 7 to propagate unchanged"
    );
}

/// Phase 6g: `run_decrypted_payload` is the dispatcher
/// `run_embedded_payload` actually calls (preferring the memfd path on
/// Linux, falling back to `run_bytes_as_child`'s temp-file approach
/// elsewhere or on any memfd failure) -- exercised here the same way
/// `check_wraps_runs_and_cleans_up_a_real_executable` above exercises
/// `run_bytes_as_child` directly, so the *real* call path gets the same
/// correctness coverage, not just its fallback half.
fn check_run_decrypted_payload_round_trips_and_propagates_exit_codes(launcher_bytes: &[u8]) {
    let marker_path = std::env::temp_dir().join(format!(
        "vmg-selftest-marker-decrypted-{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&marker_path);

    let status = launcher::run_decrypted_payload(
        launcher_bytes,
        &[
            ("VMG_LAUNCHER_SELFTEST_CHILD", "1"),
            (
                "VMG_LAUNCHER_SELFTEST_MARKER_PATH",
                marker_path.to_str().unwrap(),
            ),
        ],
    )
    .expect("run_decrypted_payload failed to run the wrapped executable");
    assert!(
        status.success(),
        "the wrapped self-test child did not exit successfully: {status:?}"
    );
    let marker_contents =
        fs::read(&marker_path).expect("self-test child did not write its marker file");
    assert_eq!(marker_contents, b"vmg-launcher-selftest-child-marker");
    fs::remove_file(&marker_path).ok();

    let status = launcher::run_decrypted_payload(
        launcher_bytes,
        &[
            ("VMG_LAUNCHER_SELFTEST_CHILD", "1"),
            ("VMG_LAUNCHER_SELFTEST_EXIT_CODE", "9"),
        ],
    )
    .expect("run_decrypted_payload failed to run the wrapped executable");
    assert_eq!(
        status.code(),
        Some(9),
        "expected the wrapped child's exit code 9 to propagate unchanged"
    );
}

/// Phase 6g's actual regression test for the real finding: a prior red
/// -team pass against this exact binary measured the *old*,
/// unconditional temp-file approach as catchable by a plain,
/// unprivileged, no-sleep polling loop in 20 out of 20 attempts, every
/// time in under 10ms (see ROADMAP.md's Phase 6g entry for the full
/// measurement). This confirms the fix directly, the same way the bug
/// itself was found -- by actually racing it, not by inspecting the
/// code and asserting the window is now "small enough" -- rather than
/// merely checking (as the check above already does) that no file is
/// left over *afterward*: a polling thread starts *before*
/// `run_decrypted_payload` is even called and keeps checking throughout
/// its entire run, so a file that appeared and was deleted again within
/// the function call would still have been caught here. Only called on
/// Linux (see `round_trip_end_to_end` below) -- matching
/// `run_decrypted_payload`'s own `cfg`, since the memfd path this
/// actually verifies only exists there at all, and on another OS this
/// function intentionally still uses the ordinary temp-file approach,
/// so this exact assertion would be simply wrong there, not a
/// meaningful check.
#[cfg(target_os = "linux")]
fn check_run_decrypted_payload_never_creates_a_temp_file(launcher_bytes: &[u8]) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let seen = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let seen_clone = Arc::clone(&seen);
    let stop_clone = Arc::clone(&stop);

    // Tight poll loop on its own thread, no sleep -- as aggressive as
    // `race_attempt.py`'s own standalone probe was during this bug's
    // original discovery -- started *before* the call under test, so
    // it is already watching from the first instant the real function
    // runs, with no startup-ordering gap of its own to hide a race in.
    let poller = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok(entries) = fs::read_dir(std::env::temp_dir()) {
                for entry in entries.filter_map(|e| e.ok()) {
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with(launcher::TEMP_FILE_PREFIX))
                    {
                        seen_clone.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    });

    for _ in 0..20 {
        let status = launcher::run_decrypted_payload(
            launcher_bytes,
            &[("VMG_LAUNCHER_SELFTEST_CHILD", "1")],
        )
        .expect("run_decrypted_payload failed to run the wrapped executable");
        assert!(status.success());
    }

    stop.store(true, Ordering::Relaxed);
    poller.join().expect("poller thread panicked");

    assert!(
        !seen.load(Ordering::Relaxed),
        "a vmg-run-* temp file was observed on disk during run_decrypted_payload \
         on Linux -- the memfd path must never touch the filesystem at all, even \
         briefly; either it silently fell back to the temp-file path, or the memfd \
         mechanism itself regressed"
    );
}

#[test]
fn round_trip_end_to_end() {
    let launcher_bytes = fs::read(env!("CARGO_BIN_EXE_launcher"))
        .expect("failed to read this crate's own already-built launcher binary");

    check_wraps_runs_and_cleans_up_a_real_executable(&launcher_bytes);
    check_propagates_a_non_zero_exit_code(&launcher_bytes);
    check_run_decrypted_payload_round_trips_and_propagates_exit_codes(&launcher_bytes);
    #[cfg(target_os = "linux")]
    check_run_decrypted_payload_never_creates_a_temp_file(&launcher_bytes);
}
