#!/usr/bin/env bash
# Feature-surface matrix for the explicitly opt-in test-support API.
#
# The published docs must not mention either hook unless the feature is on, and
# must mention both when it is. Both are checked because a docs build that
# dropped one of them would otherwise pass: `write_rekey_ignorable` is the
# write-side hook and `protected_packets_read` is the read-side counter, and they
# gate separate parts of `ServerTransport`.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    target="$CARGO_TARGET_DIR"
    created=0
else
    root="${TMPDIR:-/tmp}/neotales-ssh-feature-surface"
    mkdir -p "$root"
    target="$(mktemp -d "$root/target.XXXXXX")"
    created=1
    export CARGO_TARGET_DIR="$target"
fi

mkdir -p "$target"
tmp="$(mktemp -d "$target/tmp.XXXXXX")"
export TMPDIR="$tmp"

cleanup() {
    if [ -n "${tmp:-}" ]; then
        rm -rf "$tmp"
    fi
    if [ "$created" = 1 ]; then
        rm -rf "$target"
    fi
}
trap cleanup EXIT

docs="$target/doc/neotales_ssh"
page="$docs/server/struct.ServerTransport.html"
hooks="write_rekey_ignorable protected_packets_read"

cargo doc -p neotales-ssh --no-deps >/dev/null
for hook in $hooks; do
    if grep -q "$hook" "$page"; then
        echo "test-support hook $hook is present without the feature" >&2
        exit 1
    fi
done

cargo doc -p neotales-ssh --features test-support --no-deps >/dev/null
for hook in $hooks; do
    if ! grep -q "$hook" "$page"; then
        echo "test-support hook $hook is missing with the feature" >&2
        exit 1
    fi
done

cargo check -p neotales-ssh --features test-support >/dev/null
cargo test -p neotales-ssh --features test-support --test feature_surface >/dev/null
cargo test -p neotales-ssh --features test-support --test server_transport test_support_rekey_ignorable >/dev/null
echo "test-support surface matrix passed"
