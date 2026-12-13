# Phase 7c. Builds and runs ONLY license-server -- not launcher, not
# vm-core, not anything else this workspace builds. The build stage
# still needs the *whole* workspace checked out, though: this is a
# Cargo workspace, and `cargo build -p license-server` has to resolve
# every member's Cargo.toml to resolve the workspace's dependency
# graph, even though it only ever *compiles* license-server and its
# own dependency tree.
#
# Build from the REPOSITORY ROOT, not from inside license-server/:
#
#     docker build -f license-server/Dockerfile -t vm-guard-license-server .
#
# See license-server/DEPLOYMENT.md for the full deployment story --
# the one real secret this needs (VMG_SERVER_KEY_HALF_HEX), how it
# must match what a real release build of `launcher` was built with,
# and the TLS requirement this image does **not** satisfy on its own
# (see license-server/src/main.rs's own top doc comment: this process
# speaks plain HTTP and must run behind a TLS-terminating platform or
# reverse proxy -- never expose it directly on the open internet).
#
# Stated plainly rather than silently assumed: this Dockerfile has
# **not** been build-tested in this project's own development sandbox
# -- that sandbox has the `docker` client installed but no daemon
# behind it (`docker ps` fails with "no such file or directory" on the
# daemon socket, checked directly rather than assumed), so there is no
# way to actually run `docker build` here. The floating `rust:slim`
# base tag below (rather than a specific pinned version this session
# could not verify builds this workspace) deliberately mirrors
# `.github/workflows/ci.yml`'s own `dtolnay/rust-toolchain@stable`
# choice -- "whatever the latest stable Rust is," not a guessed pin --
# for the same reason. Please build this once for real after pulling
# it and report back if anything here needs fixing; this is believed
# correct by inspection (a plain Cargo workspace build, nothing exotic)
# but "believed correct by inspection" is exactly the standard this
# project otherwise holds itself to a higher bar than, everywhere it
# *could* instead verify for real.

FROM rust:slim AS builder
WORKDIR /build
# The whole workspace, deliberately -- see this file's own top comment
# for why a single-crate COPY would not be enough for a Cargo
# workspace build. `.dockerignore` (if present) still applies, so this
# does not pull in target/ or any local build artifacts.
COPY . .
RUN cargo build --release -p license-server --bin license-server

FROM debian:bookworm-slim AS runtime
# No ca-certificates package here, deliberately: license-server makes
# no outbound requests of its own at all (see its own doc comment --
# it only ever answers requests), so there is nothing here that needs
# a CA trust store, and the runtime image stays smaller without one.
COPY --from=builder /build/target/release/license-server /usr/local/bin/license-server

# Runs as an unprivileged user -- this process has no need of root,
# and every real deployment platform this project targets (Railway
# included) already expects a container that doesn't require it.
RUN useradd --no-create-home --shell /usr/sbin/nologin license-server
USER license-server

# PORT is read at startup, defaulting to 8080 if unset (see
# license-server/src/main.rs's own port_from_env) -- most platforms,
# Railway included, inject their own real PORT value automatically,
# which this image picks up with no further configuration needed.
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/license-server"]
