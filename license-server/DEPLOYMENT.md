# Deploying `license-server`

This file is the step-by-step counterpart to the design story in
`src/main.rs`'s own doc comment and ROADMAP.md's Phase 7c entry. Read
this before deploying anything for real.

**Stated plainly up front**: the AI session that built this (Claude,
working in a cloud sandbox) has no deployment credentials for Railway,
Fly.io, or any other hosting platform, and no working `docker` daemon
to even build the image locally (checked directly, not assumed --
`docker ps` fails with no daemon socket present). So nothing here was
actually deployed, or build-tested, by that session. Every step below
needs to be carried out by a human with real account access. The
Dockerfile in this directory is believed correct by inspection (a
plain Cargo workspace build, nothing exotic), not proven by actually
running it.

**Phase 12 renamed everything in this file.** `VMG_SERVER_KEY_HALF_HEX`
is now `VMG_FULL_KEY_HEX`, and the route is now `/v1/payload-key`
(was `/v1/key-half`). This is a breaking rename, not an addition --
see ROADMAP.md's Phase 12 entry for why a clean break was the right
call rather than supporting both names side by side (short version:
per this file's own disclaimer above, nothing was ever actually
deployed under the old names, so there is nothing running to break).
If you somehow already have a server or a build using the old names,
you must update both together -- a mismatched pair (an old-name
server behind a new-name build, or vice versa) will not merely
degrade, it will fail to even make contact.

## 1. Generate the one real secret

```sh
openssl rand -hex 32
```

This prints 64 lowercase hex characters -- the **real decryption
key** every phone-home `launcher` build will need, in full (Phase 12
removed the earlier "server half" + embedded "local half" split --
see ROADMAP.md's Phase 12 entry for why: Phase 11 found the local
half added no real security, since it is always eventually
recoverable from the binary by static analysis, and no
offline-availability benefit either, since a phone-home build already
refuses to run without reaching the server at all). Save it somewhere
safe (a password manager, not a chat message or a world-readable
file). Anyone who ever sees this value can decrypt every build it is
used with directly, given that build's own binary (see "What this
does not do" in ROADMAP.md's Phase 7c entry) -- treat it like any
other production secret.

**There is exactly one of these at a time.** This project does not
implement per-customer or per-build secrets (see ROADMAP.md for why,
and what that trade-off costs). Generating a new one and rotating it
is covered in step 5, below -- read that before you do it the first
time, because it is not free.

## 2. Deploy the server

Any platform that can run a container and exposes it over HTTPS
works. Using Railway as a concrete example, since it's this project's
own real deployment target for the actual product this toolkit
protects:

1. Create a new Railway service from this repository, pointed at
   `license-server/Dockerfile` as the Dockerfile path (Railway's
   project settings let you set a custom Dockerfile path and build
   context -- set the build context to the repository root, **not**
   `license-server/`, because this is a Cargo workspace and the build
   needs to see every member's `Cargo.toml`; see the Dockerfile's own
   top comment).
2. Set one environment variable on the service:
   `VMG_FULL_KEY_HEX` = the value from step 1.
3. Do **not** set `PORT` yourself -- Railway injects its own `PORT`
   value automatically, and `license-server` already reads it (see
   `src/main.rs`'s `port_from_env`, which falls back to `8080` only
   when `PORT` is absent, e.g. for local testing).
4. Railway terminates TLS for you at its own edge, in front of your
   service -- confirm this is actually true of whichever platform you
   use before going further. **Do not** expose this service directly
   on the open internet over plain HTTP. `license-server` speaks
   plain HTTP on purpose (see `src/main.rs`'s own doc comment) because
   it expects exactly this kind of TLS-terminating platform in front
   of it, the same way most small hosted services work, rather than
   this project hand-rolling certificate management for a service
   this size.
5. Once deployed, confirm it's alive:
   `curl https://<your-real-domain>/healthz` should return `ok`.
   **Do not** routinely poll `/v1/payload-key` from outside a real
   build -- every successful call to that endpoint hands over the one
   real secret to whoever made it (see ROADMAP.md's Phase 7c entry on
   what this does and does not close); use `/healthz` for routine
   liveness checks instead.
6. Optional, but worth setting deliberately rather than leaving at
   their defaults for anything beyond local testing -- see
   ROADMAP.md's Phase 9 entry and `src/main.rs`'s own doc comment for
   the full honest account of what these do and do not protect
   against:
   - `VMG_RATE_LIMIT_PER_IP_MAX` / `VMG_RATE_LIMIT_PER_IP_WINDOW_SECS`
     (default `10` / `300`) -- how many `/v1/payload-key` requests one
     source address may make before getting a `429` instead of the
     real secret.
   - `VMG_RATE_LIMIT_GLOBAL_MAX` / `VMG_RATE_LIMIT_GLOBAL_WINDOW_SECS`
     (default `120` / `60`) -- the same, but summed across every
     source address; raise this if your real legitimate traffic is
     higher than that (these are a documented starting point, not a
     load-tested ceiling).
   - `VMG_ACCESS_LOG_PATH` -- an absolute path this process will also
     append every `/v1/payload-key` request to (as one JSON object per
     line), on top of the stderr line it always writes regardless.
     Point this at a mounted volume with real retention if your
     platform's own log capture is short-lived; leave it unset to rely
     on stderr alone. The directory must already exist and be
     writable -- this process panics at startup rather than silently
     dropping the log if it cannot open the file, the same as every
     other foundational misconfiguration in this project.

## 3. Build a real phone-home `launcher`

On whatever machine builds your real release (not this AI session,
and not a machine anyone untrusted has shell access to):

```sh
VMG_PAYLOAD_PATH=/path/to/the/real/program/to/wrap \
VMG_FULL_KEY_HEX=<the exact same value from step 1> \
VMG_LICENSE_SERVER_URL=https://<your-real-domain> \
cargo build --release -p launcher
```

`VMG_LICENSE_SERVER_URL` is the server's **base** URL -- no trailing
`/v1/payload-key`; `launcher` appends that path itself (see
`fetch_full_key` in `launcher/src/lib.rs`). Use `https://`, not
`http://` -- this is the one hop in the whole design that travels the
open internet, and it needs the TLS your platform is terminating in
step 2.4.

If you ever see `launcher/build.rs` panic about "both or neither must
be set," you've set exactly one of `VMG_FULL_KEY_HEX`/
`VMG_LICENSE_SERVER_URL` -- see that panic's own message for which one
is missing. Setting neither produces an ordinary, self-contained build
with its whole key embedded (obfuscated) in the binary and no
networking code at all -- that is also a deliberate, supported mode,
not a half-finished one (see ROADMAP.md's Phase 12 entry on the
`#[cfg(phone_home)]` split that makes this a real compile-time choice,
not just a runtime one).

## 4. Verify before shipping

Don't trust the build; run it, for real, against the real deployed
server, before distributing it:

```sh
./target/release/launcher
```

This should produce exactly the same output your wrapped program
produces when run directly. If it instead prints
`launcher: request to license server (...) failed: ...` and exits
non-zero, something is wrong with step 2 or step 3 -- common causes:
the secret in step 3 doesn't exactly match step 1's value (check for
a stray space or truncated copy-paste), the URL is missing `https://`,
or the service isn't actually up yet.

For a repeatable version of this exact check, see
`launcher/tests/phone_home.rs` -- the same three scenarios (success,
unreachable, malformed response) it runs automatically against a
locally-spawned test server can be adapted to point at your real
deployed one if you want extra confidence before a real release.

## 5. Rotating the secret -- read this before you ever do it

**How would you even know to rotate?** This process cannot stop a
single successful, well-aimed request to `/v1/payload-key` -- that
has been true since step 1 above, and Phase 12 did not change it
(it never was what the local-half removal was about -- see
ROADMAP.md's Phase 12 entry). What it can do, per ROADMAP.md's
Phase 9 entry, is leave a trace: watch stderr (or
`VMG_ACCESS_LOG_PATH`, if set) for `/v1/payload-key` lines with an
unfamiliar `peer_ip`, an outcome of `rate_limited_per_ip` or
`rate_limited_global` (someone or something hammering this endpoint
harder than one real `launcher` start ever would), or just a volume of
`served` lines higher than your real install base explains. None of
that proves a theft happened -- and its absence doesn't prove one
didn't, since one single, ordinary-looking request is all it actually
takes -- but it's the best signal this design can offer, and it's
worth actually looking at occasionally rather than only after the
fact.

Changing `VMG_FULL_KEY_HEX` on the running server does **not**
revoke or re-key anything already shipped -- it **breaks** every
`launcher` build that was ever compiled against the *old* value.
Each of those builds was encrypted at build time with the *old* key
and does not store it anywhere of its own (Phase 12 removed the
embedded local half, so a phone-home build carries no key material at
all until it asks the server); once the server starts answering with
a *new* key, `resolve_decryption_key` on the client side fetches a key
that no longer matches what that specific binary was actually
encrypted with, and every copy of it will fail to decrypt its payload
and refuse to run -- not a bug, the mechanism working exactly as
designed, just maybe not in the order you wanted.

Rotate only when you are ready to rebuild and redistribute *every*
build that should keep working, using the new value in step 3 for
each of them. There is no supported way, in this version of this
project, to let old and new builds coexist against a rotated secret;
that would need the per-build/per-customer licensing infrastructure
ROADMAP.md's Phase 7c entry already says this project does not have.
