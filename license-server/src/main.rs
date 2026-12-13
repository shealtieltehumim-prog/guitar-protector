//! Phase 7c, rewritten by Phase 12: the one real secret behind
//! `launcher`'s payload-decryption key.
//!
//! See ROADMAP.md's Phase 7c entry for the original design and the
//! honest account of what it closed and what it deliberately did not,
//! and Phase 12's entry for why and how this file changed since. Short
//! version, so it's not lost in this file alone: this is **not** a
//! licensing system — there is no per-customer key, no issuing or
//! revoking of individual licenses, no account database. There is
//! exactly one secret, identical for every build and every requester,
//! set once by the project owner and shared between this server and
//! whatever real release build of `launcher` was built against the
//! same value (see `launcher/build.rs`'s own doc comment for the
//! build-time half of this story).
//!
//! **Phase 12 rewrite**: Phase 7c through Phase 11 built and then
//! measured a *split*-key design — this server held only *half* the
//! real key, with the other half embedded (hidden progressively more
//! aggressively across Phase 8b/8c) in each `launcher` binary. Phase
//! 11 found that embedded half was always recoverable in the end (a
//! value fixed at compile time by information already in the shipped
//! binary cannot not be) and, separately, that it bought no real
//! offline-availability benefit any more, since a phone-home build
//! already refuses to run at all without reaching this server. The
//! owner decided (session of 2026-10-25) to act on that finding:
//! `launcher` no longer embeds any local half, and this server now
//! holds, and serves, the **entire** real key directly — serving half
//! as much secret as before was never the honest description once the
//! embedded half stopped doing real work, so this process now says so
//! plainly rather than keeping the old "half" framing as a fiction.
//! `VMG_SERVER_KEY_HALF_HEX` is renamed to `VMG_FULL_KEY_HEX` and the
//! route from `/v1/key-half` to `/v1/payload-key` to match (see
//! `read_full_key_hex_from_env`/`handle_request` below) — this is a
//! breaking rename, not an additive one, deliberately: per
//! `DEPLOYMENT.md`'s own disclaimer, nothing using the old names was
//! ever actually deployed anywhere real, so there is no live build or
//! running service to keep speaking the old protocol for.
//!
//! What that one secret buys, restated for the current design: a
//! purely static look at a shipped `launcher` binary — no network
//! access at all — can recover no key material whatsoever, hidden or
//! not, because none is embedded any more. That is the exact gap
//! Phase 6g's own red-team pass found and measured against the
//! original single-embedded-key design (a complete, zero-execution
//! static key recovery in well under an hour); this closes it for an
//! attacker with no network access, the same property Phase 7c's own
//! split first established and Phase 12 did not change.
//!
//! What this does **not** do, stated as plainly as everything else
//! this project has ever claimed or declined to claim: this secret
//! never rotates and is not gated behind any per-build or per-customer
//! check (there is none to check against — see above), so a single
//! successful request to this server's one real endpoint, from
//! anyone, hands over everything a fully offline attacker was missing
//! — exactly as true of the old split design, since getting the old
//! server half plus that build's own (always, eventually, recoverable
//! per Phase 11) embedded half amounted to the same full key this
//! server now just serves directly. Phase 12 does not newly introduce
//! this property; it stops pretending one network request bought less
//! than it already did. From that point on, that attacker is back to
//! the same fully static analysis Phase 6g already measured, forever,
//! for every build this server's current secret value was ever used
//! with. Doing better than that — issuing distinct, individually
//! revocable keys per build or per customer — is real licensing
//! infrastructure, which this project does not have the budget or the
//! account-management machinery for, and which was an explicit,
//! informed trade-off the owner made, not an oversight.
//!
//! **Deployment**: see `DEPLOYMENT.md` in this same directory for the
//! real step-by-step story — generating the one real secret, deploying
//! behind a TLS-terminating platform, building a matching `launcher`
//! release, and, important enough to read before anyone ever does it,
//! what rotating the secret actually breaks.
//!
//! **Deployment note, important enough to repeat here too, not only in
//! DEPLOYMENT.md/ROADMAP.md**: this process speaks plain HTTP,
//! deliberately — it expects to run behind a platform (Railway,
//! Fly.io, a reverse proxy) that terminates TLS for it, the same way
//! most small hosted services
//! do, rather than hand-rolling certificate management for a service
//! this size. **Never expose this process directly on the public
//! internet without a TLS-terminating layer in front of it** — serving
//! the real key over plain, unencrypted HTTP on the open internet would
//! undermine the one property this whole mechanism exists to provide.
//!
//! **Phase 9 — rate limiting and forensic logging on `/v1/payload-key`
//! (named `/v1/key-half` before Phase 12's rename), the one sensitive
//! route.** Read the two paragraphs above again
//! before reading this one: this process cannot stop the one request
//! a determined attacker who already has the URL needs — nothing
//! added here changes that, and nothing below claims otherwise. What
//! this *does* buy, honestly:
//!
//! - **A per-source-IP cap** (`VMG_RATE_LIMIT_PER_IP_MAX` requests per
//!   `VMG_RATE_LIMIT_PER_IP_WINDOW_SECS` seconds, default 10 per 300)
//!   bounds automated or accidental mass harvesting from one address,
//!   and protects this tiny process's own availability from a flood —
//!   real value, independent of whether it stops a skilled attacker.
//!   Keyed on the real TCP peer address (`Request::remote_addr`), not
//!   on anything a client sends in a header, because a header value is
//!   exactly as trustworthy as whoever is sending it (see below).
//! - **A whole-server cap** (`VMG_RATE_LIMIT_GLOBAL_MAX` requests per
//!   `VMG_RATE_LIMIT_GLOBAL_WINDOW_SECS` seconds, default 120 per 60)
//!   is a cruder backstop against a burst spread across many different
//!   source addresses, which the per-IP cap alone is blind to. Stated
//!   honestly: a patient attacker spreading requests thinly enough
//!   across enough addresses defeats this the same way they'd defeat
//!   any rate limit with no per-identity authentication behind it —
//!   this project still has none, by the same informed trade-off as
//!   the rest of this file. Its real job is as a circuit breaker and
//!   an anomaly signal, not a security boundary.
//! - **Forensic logging** of every `/v1/payload-key` request (allowed or
//!   rejected) — timestamp, real peer IP, outcome, and whatever the
//!   client sent as `X-Forwarded-For` (recorded for an investigator's
//!   own use, explicitly labelled unverified, never trusted for the
//!   rate-limit decision itself — any client reaching this process
//!   directly can put anything at all in that header). Always written
//!   to stderr, which every deployment target this project documents
//!   already captures on its own; optionally also appended to a local
//!   file (`VMG_ACCESS_LOG_PATH`) for an owner who wants a copy under
//!   their own retention. This is the part that actually matters most
//!   given the first paragraph above: since this process cannot
//!   prevent a determined single theft, the next best thing is making
//!   sure it leaves a trace, so the owner can *notice* — unusual
//!   request volume, an unfamiliar address — and make an informed
//!   decision about rotating the secret (`DEPLOYMENT.md` step 5),
//!   rather than finding out only when `launcher`'s payload turns up
//!   cracked somewhere with no idea when or how.
//! - Deliberately **not** applied to `/healthz`: a hosting platform's
//!   own liveness probe can poll that route every few seconds, and
//!   neither logging nor rate-limiting it the same way would do
//!   anything but flood this log with meaningless noise or, worse,
//!   risk a probe tripping its own rate limit and causing the platform
//!   to restart an otherwise-healthy service.
//!
//! See `RateLimiter`/`AccessLogger` below for the implementation, and
//! ROADMAP.md's Phase 9 entry for the measured account (what was
//! tested and how) rather than just this design narrative.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Response, Server, StatusCode};

/// Validates and normalizes a raw candidate value for
/// `VMG_FULL_KEY_HEX`: exactly 64 hex characters (32 bytes), returned
/// lowercased. Pulled out as a pure function -- taking a plain `&str`
/// rather than reading the environment itself -- so it is directly
/// unit-testable without touching process-global env state, mirroring
/// the exact reasoning `vm-core/src/anti_debug.rs`'s own
/// `is_anomalously_slow` already established in this project for the
/// same reason: tests that mutate shared process state (like
/// `std::env::set_var`) can race each other under Rust's default
/// parallel test execution, where a pure function taking its input as
/// a plain argument cannot.
///
/// Phase 12: renamed from `validate_key_half_hex` -- same validation,
/// same shape (still exactly 32 bytes), but what it validates is now
/// the entire real key, not one of two halves (see this file's own top
/// doc comment).
fn validate_full_key_hex(raw: &str) -> Result<String, String> {
    if raw.len() != 64 {
        return Err(format!(
            "must be exactly 64 hex characters (32 bytes) -- got {} characters",
            raw.len()
        ));
    }
    if !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "contains a non-hex character -- must be exactly 64 hex digits (32 bytes)"
                .to_string(),
        );
    }
    Ok(raw.to_ascii_lowercase())
}

/// 32 bytes, hex-encoded (64 hex characters) -- matches
/// `launcher/build.rs`'s own expectation exactly, checked at startup
/// rather than discovered the first time a request comes in and fails
/// confusingly. Fails loudly (a clear panic, not a silent fallback to
/// some default value) on anything else -- consistent with this
/// project's own standing rule for foundational misconfiguration (see
/// e.g. `launcher/build.rs`'s empty-payload check).
///
/// Phase 12: renamed from `read_key_half_hex_from_env`/
/// `VMG_SERVER_KEY_HALF_HEX` to `VMG_FULL_KEY_HEX` -- same value shape
/// and same startup-time validation, under a name that matches what
/// this server now actually serves (see this file's own top doc
/// comment for why the old "half" framing stopped being honest once
/// `launcher` no longer embeds a half of its own).
fn read_full_key_hex_from_env() -> String {
    let raw = std::env::var("VMG_FULL_KEY_HEX").unwrap_or_else(|_| {
        panic!(
            "VMG_FULL_KEY_HEX is not set -- this server refuses to start without the real \
             secret configured. Generate one real value with (for example) `openssl rand -hex \
             32`, set it as this service's VMG_FULL_KEY_HEX, and set the *same* value as \
             VMG_FULL_KEY_HEX when building a real release of `launcher` (see \
             launcher/build.rs). This is not a placeholder to fill in later -- a server with no \
             real secret has nothing legitimate to serve."
        )
    });
    validate_full_key_hex(&raw).unwrap_or_else(|e| {
        panic!(
            "VMG_FULL_KEY_HEX {e}. This is checked at startup, not discovered later from a \
             confusing client-side decryption failure."
        )
    })
}

fn port_from_env() -> u16 {
    // `PORT` -- the de facto standard env var most PaaS platforms
    // (Railway included, per this project's own real deployment
    // target) inject automatically to tell a service which port to
    // bind. Defaults to 8080 for local testing/development, where
    // nothing injects it.
    match std::env::var("PORT") {
        Ok(p) => p
            .parse()
            .unwrap_or_else(|_| panic!("PORT was set to {p:?}, which is not a valid port number")),
        Err(_) => 8080,
    }
}

/// Reads a `u32` from an env var, falling back to `default` when the
/// var is absent *or* fails to parse -- a malformed rate-limit knob
/// (e.g. a stray space, or a value pasted from the wrong field) is
/// recoverable by just running with a safe default rather than a
/// reason to refuse to start the way a missing real secret is (see
/// `read_full_key_hex_from_env`). Rate limiting is defense in depth on
/// top of this process's one real secret, not the secret itself, so
/// failing open to a documented default is the right failure mode
/// here specifically.
fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Configuration for [`RateLimiter`]. See this file's top doc comment
/// ("Phase 9") for the honest account of what these two caps do and do
/// not protect against.
#[derive(Debug, Clone, Copy)]
struct RateLimitConfig {
    per_ip_max: u32,
    per_ip_window: Duration,
    global_max: u32,
    global_window: Duration,
}

impl RateLimitConfig {
    fn from_env() -> Self {
        RateLimitConfig {
            per_ip_max: env_u32("VMG_RATE_LIMIT_PER_IP_MAX", 10),
            per_ip_window: Duration::from_secs(u64::from(env_u32(
                "VMG_RATE_LIMIT_PER_IP_WINDOW_SECS",
                300,
            ))),
            global_max: env_u32("VMG_RATE_LIMIT_GLOBAL_MAX", 120),
            global_window: Duration::from_secs(u64::from(env_u32(
                "VMG_RATE_LIMIT_GLOBAL_WINDOW_SECS",
                60,
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateLimitDecision {
    Allow,
    RejectPerIp,
    RejectGlobal,
}

struct RateLimiterState {
    per_ip: HashMap<IpAddr, (Instant, u32)>,
    global: (Instant, u32),
    last_prune: Instant,
}

/// Above this many distinct source addresses tracked at once, an
/// opportunistic prune (at most once every [`PRUNE_MIN_INTERVAL`])
/// sweeps out any whose window has already elapsed -- bounding this
/// process's memory under a sustained spread of single-shot requests
/// from many different addresses, which is also, not coincidentally,
/// exactly the pattern the per-IP cap alone cannot catch (see the
/// module doc comment's honest note on the global cap's real job).
const PRUNE_THRESHOLD: usize = 4096;
const PRUNE_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Fixed-window counters, per source IP and for the whole process, for
/// the one sensitive route (`/v1/payload-key`). See the module doc
/// comment's "Phase 9" section for what this is and is not meant to
/// achieve before reading this as more than it claims to be.
struct RateLimiter {
    config: RateLimitConfig,
    state: Mutex<RateLimiterState>,
}

impl RateLimiter {
    fn new(config: RateLimitConfig, now: Instant) -> Self {
        RateLimiter {
            config,
            state: Mutex::new(RateLimiterState {
                per_ip: HashMap::new(),
                global: (now, 0),
                last_prune: now,
            }),
        }
    }

    /// Records one request from `ip` at `now` and decides whether to
    /// serve it. Takes `now` as a plain argument rather than calling
    /// `Instant::now()` itself so tests can drive window expiry
    /// deterministically, with no real sleeping -- the same reasoning
    /// `validate_full_key_hex`'s own doc comment already gives for
    /// avoiding shared, racy process state in this project's tests.
    ///
    /// Both the per-IP and the global counter are incremented on
    /// *every* call, including ones this method goes on to reject --
    /// a blocked-but-still-arriving request is still load on this
    /// process and still part of "how much is happening right now,"
    /// which is exactly what the global cap exists to notice (see the
    /// module doc comment). Per-IP is reported first when both trip at
    /// once, since it is the more actionable signal -- it names a
    /// single address to look at, where the global trip just says
    /// "something, in aggregate, is unusual."
    fn check(&self, ip: IpAddr, now: Instant) -> RateLimitDecision {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|e| panic!("rate limiter mutex poisoned by an earlier panic: {e}"));

        if now.saturating_duration_since(state.global.0) > self.config.global_window {
            state.global = (now, 0);
        }
        state.global.1 += 1;
        let global_exceeded = state.global.1 > self.config.global_max;

        let per_ip_window = self.config.per_ip_window;
        let entry = state.per_ip.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) > per_ip_window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        let per_ip_exceeded = entry.1 > self.config.per_ip_max;

        if state.per_ip.len() > PRUNE_THRESHOLD
            && now.saturating_duration_since(state.last_prune) > PRUNE_MIN_INTERVAL
        {
            state
                .per_ip
                .retain(|_, (started, _)| now.saturating_duration_since(*started) <= per_ip_window);
            state.last_prune = now;
        }

        if per_ip_exceeded {
            RateLimitDecision::RejectPerIp
        } else if global_exceeded {
            RateLimitDecision::RejectGlobal
        } else {
            RateLimitDecision::Allow
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum AccessOutcome {
    Served,
    RateLimitedPerIp,
    RateLimitedGlobal,
}

impl AccessOutcome {
    fn as_str(self) -> &'static str {
        match self {
            AccessOutcome::Served => "served",
            AccessOutcome::RateLimitedPerIp => "rate_limited_per_ip",
            AccessOutcome::RateLimitedGlobal => "rate_limited_global",
        }
    }
}

/// Minimal JSON string escaping for the one attacker-influenced value
/// that ends up in this process's own structured log lines (an
/// `X-Forwarded-For` header value -- see `AccessLogger`). Without
/// this, a crafted header value containing a `"` or a newline could
/// break out of its own field and forge adjacent log entries -- the
/// forensic trail this whole mechanism exists to produce would
/// otherwise be exactly the kind of thing it's supposed to help
/// detect. Not a general-purpose JSON encoder, just correct for the
/// one job it has here (a JSON string literal, quotes included).
fn json_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// How much of a client-supplied `X-Forwarded-For` header value this
/// process will ever log -- bounded for the same reason
/// `MAX_REQUEST_BODY_BYTES` bounds the request body below: nothing an
/// outside, untrusted client sends should be read or stored without a
/// limit, however unlikely tiny_http's own header-size handling makes
/// an actually enormous value in practice. Counts Unicode scalar
/// values, not bytes, and so can never split inside a multi-byte
/// character -- though in practice `X-Forwarded-For` is always pure
/// ASCII (tiny_http's `Header::value` is an `AsciiString` by
/// construction; see `header.rs::AsciiString` in the `tiny_http` /
/// `ascii` crates), so this distinction is only ever a correctness
/// margin, not something this code relies on being exercised.
const MAX_FORWARDED_FOR_LOG_CHARS: usize = 256;

fn truncate_for_log(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Forensic trail for the one sensitive route (`/v1/payload-key`). See
/// the module doc comment's "Phase 9" section for the honest account
/// of why this exists and what it is for.
struct AccessLogger {
    file: Option<Mutex<File>>,
}

impl AccessLogger {
    fn from_env() -> Self {
        let file = std::env::var("VMG_ACCESS_LOG_PATH").ok().map(|path| {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap_or_else(|e| {
                    panic!(
                        "VMG_ACCESS_LOG_PATH={path:?} could not be opened for appending: {e}. \
                         Fails loudly at startup, not silently on the first real request, \
                         consistent with this project's standing rule for configuration that \
                         was clearly intended to do something (see e.g. \
                         read_full_key_hex_from_env above)."
                    )
                });
            Mutex::new(f)
        });
        AccessLogger { file }
    }

    /// `peer_ip` is the real TCP peer address (`Request::remote_addr`)
    /// -- the value the rate-limit decision was actually keyed on.
    /// `forwarded_for`, if present, is whatever the client sent in an
    /// `X-Forwarded-For` header, recorded **only** for an investigator's
    /// own later use and never trusted for any decision this process
    /// itself makes: any client that can reach this process at all,
    /// not just through its intended reverse proxy, can put literally
    /// anything in that header, including another real user's address
    /// or a value crafted to look clean. The JSON field name says so
    /// explicitly (`x_forwarded_for_unverified`) so this doesn't get
    /// mistaken for a verified value by whoever reads the log later.
    fn log_payload_key_access(
        &self,
        peer_ip: Option<IpAddr>,
        forwarded_for: Option<&str>,
        outcome: AccessOutcome,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let peer_ip_json = json_escape_string(
            &peer_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
        );
        let xff_json = json_escape_string(forwarded_for.unwrap_or(""));
        let line = format!(
            "{{\"ts\":{ts},\"route\":\"/v1/payload-key\",\"peer_ip\":{peer_ip_json},\
             \"x_forwarded_for_unverified\":{xff_json},\"outcome\":\"{}\"}}",
            outcome.as_str(),
        );

        // Always to stderr -- captured by every deployment target this
        // project documents (Railway, Fly.io, a reverse-proxied host
        // all retain a process's own stdout/stderr on their own), so a
        // real incident leaves a trace with zero extra configuration.
        eprintln!("{line}");

        if let Some(file) = &self.file {
            if let Ok(mut f) = file.lock() {
                // Deliberately ignoring a write failure here, exactly
                // like `handle_request`'s own `response_result`
                // handling below ignores a client that disconnects
                // mid-response: a full disk or a permissions problem
                // on this *optional* local copy must never take this
                // server down or stop it serving legitimate requests.
                // The stderr line above is the line of defense that
                // doesn't depend on local disk state at all, which is
                // exactly why it always runs first and unconditionally.
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

const MAX_REQUEST_BODY_BYTES: u64 = 4096;

fn handle_request(
    mut request: tiny_http::Request,
    full_key_hex: &str,
    rate_limiter: &RateLimiter,
    access_logger: &AccessLogger,
) {
    // Drain and discard any request body, bounded -- this endpoint
    // takes no body, but a client sending one unbounded should not be
    // able to make this thread read forever. Mirrors this project's
    // own standing care about bounding anything that reads from
    // outside this process's control (see e.g. anti_debug.rs's
    // bounded single-step/reap loops).
    let mut discard = Vec::new();
    let _ = request
        .as_reader()
        .take(MAX_REQUEST_BODY_BYTES)
        .read_to_end(&mut discard);

    let method = request.method().clone();
    let url = request.url().to_string();
    // The real TCP peer address -- what the rate limiter actually
    // keys on. `SocketAddr::ip` copies out an owned `IpAddr`, so
    // nothing here keeps borrowing `request` (which `respond` below
    // needs to consume by value).
    let remote_ip = request.remote_addr().map(|addr| addr.ip());
    // Recorded for the forensic log only -- see `AccessLogger::
    // log_payload_key_access`'s own doc comment for why this is never
    // used for the rate-limit decision itself. Collected into an
    // owned, length-capped `String` up front for the same borrow
    // reason as `url` above.
    let forwarded_for: Option<String> = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("X-Forwarded-For"))
        .map(|h| truncate_for_log(h.value.as_str(), MAX_FORWARDED_FOR_LOG_CHARS));

    let response_result = if method == Method::Get && url == "/healthz" {
        request.respond(Response::from_string("ok").with_status_code(StatusCode(200)))
    } else if method == Method::Get && url == "/v1/payload-key" {
        // No usable peer address is not expected in practice -- the
        // only listener `main` ever actually binds is a TCP one (see
        // `Server::http(("0.0.0.0", port))` below), for which tiny_http
        // always has a `remote_addr`. tiny_http's API allows `None` in
        // general (e.g. a Unix-domain-socket listener this project
        // never uses), and without an address there is nothing to key
        // a rate-limit decision or a forensic log entry on, so this
        // falls open (serves the request) rather than silently
        // blocking a request that cannot even be identified -- logged
        // with peer_ip "unknown" so the gap stays visible instead of
        // hidden.
        let decision = match remote_ip {
            Some(ip) => rate_limiter.check(ip, Instant::now()),
            None => RateLimitDecision::Allow,
        };

        match decision {
            RateLimitDecision::Allow => {
                access_logger.log_payload_key_access(
                    remote_ip,
                    forwarded_for.as_deref(),
                    AccessOutcome::Served,
                );
                let body = format!("{{\"key_hex\":\"{full_key_hex}\"}}");
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                    .expect("static header name/value is always valid");
                request.respond(
                    Response::from_string(body)
                        .with_status_code(StatusCode(200))
                        .with_header(header),
                )
            }
            RateLimitDecision::RejectPerIp | RateLimitDecision::RejectGlobal => {
                let (outcome, retry_after_secs) = if decision == RateLimitDecision::RejectPerIp {
                    (
                        AccessOutcome::RateLimitedPerIp,
                        rate_limiter.config.per_ip_window.as_secs(),
                    )
                } else {
                    (
                        AccessOutcome::RateLimitedGlobal,
                        rate_limiter.config.global_window.as_secs(),
                    )
                };
                access_logger.log_payload_key_access(remote_ip, forwarded_for.as_deref(), outcome);
                // The full window length is a conservative (never too
                // short) upper bound on the real remaining wait, which
                // may already be partway elapsed -- simple and never
                // wrong in the unsafe direction, at the cost of
                // occasionally telling a client to wait a little
                // longer than strictly necessary.
                let retry_after = Header::from_bytes(
                    &b"Retry-After"[..],
                    retry_after_secs.to_string().into_bytes(),
                )
                .expect("a decimal number of seconds is always a valid header value");
                request.respond(
                    Response::from_string("rate limited")
                        .with_status_code(StatusCode(429))
                        .with_header(retry_after),
                )
            }
        }
    } else {
        request.respond(
            Response::from_string("not found").with_status_code(StatusCode(404)),
        )
    };

    if let Err(e) = response_result {
        // A client that disconnects mid-response is routine on the
        // open internet, not a reason to log noisily or crash this
        // worker thread -- the next `recv()` call just picks up the
        // next request.
        eprintln!("(non-fatal) failed to write a response: {e}");
    }
}

fn main() {
    let full_key_hex = read_full_key_hex_from_env();
    let port = port_from_env();
    let rate_limit_config = RateLimitConfig::from_env();
    let access_log_path = std::env::var("VMG_ACCESS_LOG_PATH").ok();

    let server = Server::http(("0.0.0.0", port))
        .unwrap_or_else(|e| panic!("failed to bind 0.0.0.0:{port}: {e}"));
    let server = Arc::new(server);
    let rate_limiter = Arc::new(RateLimiter::new(rate_limit_config, Instant::now()));
    let access_logger = Arc::new(AccessLogger::from_env());

    println!("license-server: listening on 0.0.0.0:{port} (GET /v1/payload-key, GET /healthz)");
    println!(
        "license-server: this process must run behind a TLS-terminating platform or proxy -- \
         see this file's own top doc comment"
    );
    println!(
        "license-server: /v1/payload-key rate limits -- {} req / {}s per source IP, {} req / \
         {}s total (override with VMG_RATE_LIMIT_PER_IP_MAX / _PER_IP_WINDOW_SECS / _GLOBAL_MAX \
         / _GLOBAL_WINDOW_SECS)",
        rate_limit_config.per_ip_max,
        rate_limit_config.per_ip_window.as_secs(),
        rate_limit_config.global_max,
        rate_limit_config.global_window.as_secs(),
    );
    println!(
        "license-server: /v1/payload-key forensic log -- stderr{}",
        match &access_log_path {
            Some(p) => format!(" + {p} (VMG_ACCESS_LOG_PATH)"),
            None => " only (set VMG_ACCESS_LOG_PATH for a local copy too)".to_string(),
        }
    );

    // A small, fixed worker pool -- this endpoint does no I/O and no
    // real work beyond formatting one short string, so a handful of
    // threads is far more than this service's actual real-world load
    // (one request per launcher process start) could ever need; it
    // exists so one slow/stalled client connection cannot block every
    // other request, not to handle genuine high concurrency.
    const WORKER_THREADS: usize = 4;
    let mut workers = Vec::with_capacity(WORKER_THREADS);
    for _ in 0..WORKER_THREADS {
        let server = Arc::clone(&server);
        let full_key_hex = full_key_hex.clone();
        let rate_limiter = Arc::clone(&rate_limiter);
        let access_logger = Arc::clone(&access_logger);
        workers.push(std::thread::spawn(move || loop {
            match server.recv() {
                Ok(request) => handle_request(request, &full_key_hex, &rate_limiter, &access_logger),
                Err(e) => {
                    eprintln!("license-server: recv() error, worker exiting: {e}");
                    break;
                }
            }
        }));
    }
    for w in workers {
        let _ = w.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    #[test]
    fn validate_full_key_hex_accepts_64_lowercase_hex_characters() {
        let hex_str = "ab".repeat(32);
        assert_eq!(validate_full_key_hex(&hex_str), Ok(hex_str));
    }

    #[test]
    fn validate_full_key_hex_lowercases_its_output() {
        let hex_str = "AB".repeat(32);
        assert_eq!(validate_full_key_hex(&hex_str), Ok("ab".repeat(32)));
    }

    #[test]
    fn validate_full_key_hex_rejects_the_wrong_length() {
        assert!(validate_full_key_hex(&"ab".repeat(31)).is_err(), "63 characters, too short");
        assert!(validate_full_key_hex(&"ab".repeat(33)).is_err(), "66 characters, too long");
        assert!(validate_full_key_hex("").is_err(), "empty");
    }

    #[test]
    fn validate_full_key_hex_rejects_a_non_hex_character() {
        let mut hex_str = "ab".repeat(32);
        hex_str.replace_range(0..1, "z");
        assert!(validate_full_key_hex(&hex_str).is_err());
    }

    fn generous_rate_limit_config() -> RateLimitConfig {
        // Limits high enough that no test driving a handful of
        // requests through `handle_request` over a real socket could
        // ever trip them by accident -- used by tests whose actual
        // subject is something else entirely (serving the right
        // body/status per route).
        RateLimitConfig {
            per_ip_max: 1_000,
            per_ip_window: Duration::from_secs(300),
            global_max: 1_000,
            global_window: Duration::from_secs(300),
        }
    }

    #[test]
    fn rate_limiter_allows_up_to_the_per_ip_max_then_rejects() {
        let config = RateLimitConfig {
            per_ip_max: 2,
            per_ip_window: Duration::from_secs(300),
            global_max: 1_000,
            global_window: Duration::from_secs(300),
        };
        let t0 = Instant::now();
        let limiter = RateLimiter::new(config, t0);
        let ip: IpAddr = "203.0.113.1".parse().unwrap();

        assert_eq!(limiter.check(ip, t0), RateLimitDecision::Allow, "1st request");
        assert_eq!(limiter.check(ip, t0), RateLimitDecision::Allow, "2nd request");
        assert_eq!(
            limiter.check(ip, t0),
            RateLimitDecision::RejectPerIp,
            "3rd request exceeds per_ip_max=2"
        );
    }

    #[test]
    fn rate_limiter_resets_the_per_ip_window_after_it_elapses() {
        let config = RateLimitConfig {
            per_ip_max: 1,
            per_ip_window: Duration::from_secs(60),
            global_max: 1_000,
            global_window: Duration::from_secs(300),
        };
        let t0 = Instant::now();
        let limiter = RateLimiter::new(config, t0);
        let ip: IpAddr = "203.0.113.2".parse().unwrap();

        assert_eq!(limiter.check(ip, t0), RateLimitDecision::Allow);
        assert_eq!(
            limiter.check(ip, t0),
            RateLimitDecision::RejectPerIp,
            "2nd request within the same 60s window exceeds per_ip_max=1"
        );
        // One second past the 60s window -- a synthetic future
        // `Instant`, not a real sleep, so this test runs instantly and
        // deterministically (see `RateLimiter::check`'s own doc
        // comment for why `now` is a plain argument at all).
        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(
            limiter.check(ip, t1),
            RateLimitDecision::Allow,
            "a new window must reset this IP's count"
        );
    }

    #[test]
    fn rate_limiter_tracks_each_ip_independently() {
        let config = RateLimitConfig {
            per_ip_max: 1,
            per_ip_window: Duration::from_secs(300),
            global_max: 1_000,
            global_window: Duration::from_secs(300),
        };
        let t0 = Instant::now();
        let limiter = RateLimiter::new(config, t0);
        let ip_a: IpAddr = "203.0.113.10".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.20".parse().unwrap();

        assert_eq!(limiter.check(ip_a, t0), RateLimitDecision::Allow);
        assert_eq!(
            limiter.check(ip_a, t0),
            RateLimitDecision::RejectPerIp,
            "ip_a is already over its own per_ip_max=1"
        );
        assert_eq!(
            limiter.check(ip_b, t0),
            RateLimitDecision::Allow,
            "ip_b has made no requests yet and must not be affected by ip_a's count"
        );
    }

    #[test]
    fn rate_limiter_enforces_a_global_cap_across_all_ips() {
        let config = RateLimitConfig {
            per_ip_max: 1_000,
            per_ip_window: Duration::from_secs(300),
            global_max: 2,
            global_window: Duration::from_secs(300),
        };
        let t0 = Instant::now();
        let limiter = RateLimiter::new(config, t0);
        let ip_a: IpAddr = "203.0.113.30".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.40".parse().unwrap();

        assert_eq!(limiter.check(ip_a, t0), RateLimitDecision::Allow, "1st, from ip_a");
        assert_eq!(limiter.check(ip_b, t0), RateLimitDecision::Allow, "2nd, from ip_b");
        assert_eq!(
            limiter.check(ip_a, t0),
            RateLimitDecision::RejectGlobal,
            "3rd overall exceeds global_max=2, even though ip_a alone is under its own limit"
        );
    }

    #[test]
    fn json_escape_string_escapes_quotes_backslashes_and_control_characters() {
        assert_eq!(json_escape_string(""), "\"\"");
        assert_eq!(json_escape_string("plain"), "\"plain\"");
        assert_eq!(
            json_escape_string("a\"b\\c\nd"),
            "\"a\\\"b\\\\c\\nd\""
        );
        // A log-injection attempt: without escaping, this would close
        // the JSON string early and let an attacker forge the rest of
        // the log line (and potentially a second, fabricated one).
        assert_eq!(
            json_escape_string("1.2.3.4\", \"outcome\": \"served\"}\n{\"fake\": \"line\""),
            "\"1.2.3.4\\\", \\\"outcome\\\": \\\"served\\\"}\\n{\\\"fake\\\": \\\"line\\\"\""
        );
    }

    #[test]
    fn truncate_for_log_caps_length_and_leaves_short_strings_untouched() {
        assert_eq!(truncate_for_log("short", 256), "short");
        let long = "x".repeat(500);
        assert_eq!(truncate_for_log(&long, 256).len(), 256);
    }

    /// Reads one raw HTTP/1.1 response off `stream` -- just enough
    /// parsing to get this test's own job done (the status code and
    /// the body), not a general-purpose HTTP client. Blocking, with a
    /// short read timeout, so a bug that left the server hanging would
    /// fail this test with a clear I/O error instead of hanging the
    /// whole test suite.
    fn read_http_response(stream: &mut TcpStream) -> (u16, String) {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("setting a read timeout must succeed");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
                Err(e) => panic!("reading the HTTP response failed: {e}"),
            }
        }
        let text = String::from_utf8(raw).expect("response must be valid UTF-8");
        let mut parts = text.splitn(2, "\r\n\r\n");
        let head = parts.next().unwrap_or_default();
        let body = parts.next().unwrap_or_default().to_string();
        let status_code: u16 = head
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .parse()
            .unwrap_or_else(|_| panic!("could not parse a status code out of {head:?}"));
        (status_code, body)
    }

    /// A real, in-process `tiny_http::Server` bound to an OS-assigned
    /// local port, driven by the exact same `handle_request` function
    /// `main()` actually uses -- not a reimplementation of it, so this
    /// test fails if the real request-handling logic regresses.
    /// Exercises all three routes with real sockets and real HTTP, one
    /// request per connection (matching how `ureq`'s client on the
    /// `launcher` side of this project actually behaves by default).
    /// Uses `generous_rate_limit_config()` because rate limiting is
    /// not this test's subject -- see
    /// `handle_request_rate_limits_v1_payload_key_per_ip_over_a_real_socket`
    /// below for that.
    #[test]
    fn handle_request_serves_all_three_routes_over_a_real_socket() {
        let server = Server::http("127.0.0.1:0").expect("binding to an OS-assigned port must succeed");
        let addr = match server.server_addr() {
            tiny_http::ListenAddr::IP(addr) => addr,
            #[cfg(unix)]
            tiny_http::ListenAddr::Unix(_) => unreachable!("this test bound a TCP address"),
        };
        let server = Arc::new(server);
        let test_full_key = "cd".repeat(32);
        let rate_limiter = Arc::new(RateLimiter::new(generous_rate_limit_config(), Instant::now()));
        let access_logger = Arc::new(AccessLogger { file: None });

        let worker_server = Arc::clone(&server);
        let worker_full_key = test_full_key.clone();
        let worker_rate_limiter = Arc::clone(&rate_limiter);
        let worker_access_logger = Arc::clone(&access_logger);
        let worker = std::thread::spawn(move || {
            // Three requests are made below; handling exactly that
            // many and then returning lets this worker thread end on
            // its own once the test's assertions are done, rather
            // than needing to be killed.
            for _ in 0..3 {
                match worker_server.recv() {
                    Ok(request) => handle_request(
                        request,
                        &worker_full_key,
                        &worker_rate_limiter,
                        &worker_access_logger,
                    ),
                    Err(_) => break,
                }
            }
        });

        // GET /healthz
        let mut stream = TcpStream::connect(addr).expect("connecting to the test server must succeed");
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let (status, body) = read_http_response(&mut stream);
        assert_eq!(status, 200);
        assert_eq!(body, "ok");

        // GET /v1/payload-key
        let mut stream = TcpStream::connect(addr).expect("connecting to the test server must succeed");
        stream
            .write_all(b"GET /v1/payload-key HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let (status, body) = read_http_response(&mut stream);
        assert_eq!(status, 200);
        assert_eq!(body, format!("{{\"key_hex\":\"{test_full_key}\"}}"));

        // GET /some/unknown/path
        let mut stream = TcpStream::connect(addr).expect("connecting to the test server must succeed");
        stream
            .write_all(b"GET /some/unknown/path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let (status, _body) = read_http_response(&mut stream);
        assert_eq!(status, 404);

        worker.join().expect("the worker thread must not panic");
    }

    /// The same real-socket setup as the test above, but this time
    /// actually exercising the rate limiter end to end through
    /// `handle_request` (not just `RateLimiter::check` in isolation) --
    /// a tight `per_ip_max: 2` means the 3rd of 3 requests, all from
    /// the same loopback client, must come back `429` with a
    /// `Retry-After` header, not `200`.
    #[test]
    fn handle_request_rate_limits_v1_payload_key_per_ip_over_a_real_socket() {
        let server = Server::http("127.0.0.1:0").expect("binding to an OS-assigned port must succeed");
        let addr = match server.server_addr() {
            tiny_http::ListenAddr::IP(addr) => addr,
            #[cfg(unix)]
            tiny_http::ListenAddr::Unix(_) => unreachable!("this test bound a TCP address"),
        };
        let server = Arc::new(server);
        let test_full_key = "ef".repeat(32);
        let tight_config = RateLimitConfig {
            per_ip_max: 2,
            per_ip_window: Duration::from_secs(300),
            global_max: 1_000,
            global_window: Duration::from_secs(300),
        };
        let rate_limiter = Arc::new(RateLimiter::new(tight_config, Instant::now()));
        let access_logger = Arc::new(AccessLogger { file: None });

        let worker_server = Arc::clone(&server);
        let worker_full_key = test_full_key.clone();
        let worker_rate_limiter = Arc::clone(&rate_limiter);
        let worker_access_logger = Arc::clone(&access_logger);
        let worker = std::thread::spawn(move || {
            for _ in 0..3 {
                match worker_server.recv() {
                    Ok(request) => handle_request(
                        request,
                        &worker_full_key,
                        &worker_rate_limiter,
                        &worker_access_logger,
                    ),
                    Err(_) => break,
                }
            }
        });

        let mut statuses = Vec::new();
        let mut last_body = String::new();
        let mut last_headers = String::new();
        for _ in 0..3 {
            let mut stream =
                TcpStream::connect(addr).expect("connecting to the test server must succeed");
            stream
                .write_all(b"GET /v1/payload-key HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("setting a read timeout must succeed");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                    Err(e) => panic!("reading the HTTP response failed: {e}"),
                }
            }
            let text = String::from_utf8(raw).expect("response must be valid UTF-8");
            let mut parts = text.splitn(2, "\r\n\r\n");
            let head = parts.next().unwrap_or_default().to_string();
            let body = parts.next().unwrap_or_default().to_string();
            let status: u16 = head
                .lines()
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .parse()
                .unwrap();
            statuses.push(status);
            last_body = body;
            last_headers = head;
        }

        worker.join().expect("the worker thread must not panic");

        assert_eq!(
            statuses,
            vec![200, 200, 429],
            "with per_ip_max=2, the 3rd request from the same client must be rejected"
        );
        assert_eq!(last_body, "rate limited");
        assert!(
            last_headers.to_ascii_lowercase().contains("retry-after:"),
            "the 429 response must carry a Retry-After header, got headers:\n{last_headers}"
        );
    }
}
