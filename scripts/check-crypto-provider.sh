#!/usr/bin/env bash
# Fail if ring re-enters the dependency graph, or rustls gets a second crypto provider.
#
#     ./scripts/check-crypto-provider.sh
#
# This crate links exactly ONE rustls crypto provider: aws-lc-rs (since 0.8; ring up to 0.7). It
# is aws-lc-rs because ring has no ML-KEM, and the hybrid post-quantum key exchange
# X25519MLKEM768 (`[tls]` / `[upstream_tls] post_quantum`) needs it. Exactly one is load-bearing:
#
#   * With two providers linked, `rustls::ClientConfig::builder()` PANICS ("Could not
#     automatically determine the process-level CryptoProvider") unless a process default was
#     installed first. The `redis` crate calls that builder, so `ratelimit.store = "redis"` over
#     `rediss://` used to abort the process on the first rate-limited request (0.3.x). See the
#     rustls entry in Cargo.toml for the full derivation.
#   * ring left the graph entirely with jsonwebtoken 10's `aws_lc_rs` backend. Back in, it is a
#     second C build (and a second crypto library to audit) for nothing.
#
# Neither shows up as a test failure. A `cargo update`, a new dependency, or a point release
# that flips a default feature anywhere in rustls / tokio-rustls / instant-acme / hyper-rustls /
# rcgen / reqwest / jsonwebtoken can put ring back, and the lockfile hides rather than prevents
# it: the monorepo's workspace lock is ~26k lines, so the handful of changed edges is not
# something a reviewer spots. The crate also ships without a lock of its own (the OSS cut
# regenerates one), so there the resolve is genuinely fresh every time. Hence a graph check
# rather than a code check.
#
# Note this reads `cargo tree` (feature-resolved) and not Cargo.lock. The lock keeps entries for
# optional dependencies that no enabled feature activates — ring still appears there under
# rustls-webpki — so grepping it would report a regression that is not one.
set -euo pipefail

cd "$(dirname "$0")/.."

# `cargo tree -i <pkg>` exits 101 both when the package is absent AND on any other cargo error,
# so a broken resolve would read as "clean". Match on real output instead, and let a cargo
# failure fail the script (set -e) rather than pass it.
tree="$(cargo tree -e normal --prefix none)"
# The spec names the version line in Cargo.toml: with more than one rustls in the resolve (the
# monorepo's workspace lock has three), a bare `-i rustls` is ambiguous and cargo aborts.
features="$(cargo tree -e features -i rustls@0.23 --prefix none)"
# Each check below looks for a line that should NOT be there, so an empty or reformatted output
# would pass them all. Require the feature lines this crate turns on itself.
if ! grep -qE '^rustls feature "aws_lc_rs"' <<<"$features"; then
    echo "ERROR: \`cargo tree -e features -i rustls@0.23\` printed no rustls feature lines;" >&2
    echo "the check cannot tell whether ring is turned on. Its output was:" >&2
    sed 's/^/  /' <<<"$features" >&2
    exit 1
fi

fail=0
# `(*)` marks a subtree cargo already printed elsewhere; strip it so a package that appears
# twice in the tree is reported once.
if hits="$(grep -E '^ring ' <<<"$tree" | sed 's/ (\*)$//' | sort -u)"; then
    echo "ERROR: ring is back in the dependency graph:" >&2
    echo "$hits" | sed 's/^/  /' >&2
    echo "Who pulled it in:" >&2
    cargo tree -i ring -e normal 2>/dev/null | sed 's/^/  /' >&2 || true
    echo >&2
    fail=1
fi
if hits="$(grep -E '^rustls feature "ring"' <<<"$features" | sort -u)"; then
    echo "ERROR: rustls has its ring provider turned on beside aws-lc-rs:" >&2
    echo "$hits" | sed 's/^/  /' >&2
    echo >&2
    fail=1
fi
if ! grep -qE '^aws-lc-rs ' <<<"$tree"; then
    echo "ERROR: aws-lc-rs is not in the graph: the post-quantum key exchange needs it." >&2
    fail=1
fi
if [ "$fail" -ne 0 ]; then
    echo "Fix the offending dependency's features (default-features = false + an explicit" >&2
    echo "aws-lc-rs path), don't delete this check — see the rustls entry in Cargo.toml." >&2
    exit 1
fi

echo "ok: aws-lc-rs is the only crypto provider, and ring is not in the graph"
