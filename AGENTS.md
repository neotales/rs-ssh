# neotales-ssh contributor notes

`neotales-ssh` is the SSH-2 wire codec, key exchange, authentication and transport crate.

## Layout

- The published package is at the repository root: `Cargo.toml`, `src/`, `tests/`, `docs/`, `tools/`.
- `e2e/` is the unpublished companion member `neotales-ssh-e2e` (`publish = false`). Its tests
  drive real Docker and OpenSSH peers. The root `Cargo.toml` is a workspace of those two members,
  so pass `--workspace` (or name the package) whenever a command could otherwise pick one.
- `.github/scripts/*.vts` are VaelJS scripts; run them with the pinned `vjs` from
  `.github/actions/setup-vjs`.

## Toolchain and lints

- Pinned toolchain `1.100.0` in `rust-toolchain.toml`; MSRV `1.100`; edition `2024`. Do not float
  either to stable.
- `unsafe_code = "forbid"` is a workspace lint. Never add an `unsafe` block or relax the lint.
- `missing_docs`, `unreachable_pub` and the clippy `all`/`pedantic` groups are on.

## Verify before submitting

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
cargo deny check
cargo audit
cargo publish -p neotales-ssh --dry-run --locked
```

`cargo publish -p neotales-ssh --dry-run --locked` is the packaging gate. `e2e` is never named.

## Live end-to-end tests

The real-peer tests are off by default: `cargo test` compiles them and skips at runtime. They are
opt-in, and both lanes need the gate:

```sh
NEOTALES_SSH_E2E=1 cargo test -p neotales-ssh-e2e
NEOTALES_SSH_E2E=1 cargo test -p neotales-ssh -- --ignored
```

Docker is needed for the container peer, and a present `sshd` for the native OpenSSH peer. On Linux
CI the gate is set and `NEOTALES_SSH_E2E_REQUIRE_DOCKER=1` makes a missing Docker daemon a failure
instead of a skip.

`tools/unreachable-pub` measures the `unreachable_pub` population per target using `cargo metadata`.
It must report zero for the library target; the test-target count is harness noise and never fails.

## Branches and releases

- `dev` is the default branch. Push there; do not open `main`.
- CI runs on every branch, not only `dev`.
- A release is triggered only by pushing a `v*` tag whose version matches `neotales-ssh`'s
  `Cargo.toml`. A manual `workflow_dispatch` run is a dry run: it checks and packages, and never
  publishes.
- The first version of a new crate is `0.0.0-alpha.0`, published manually. Later versions publish
  from the tag through crates.io trusted publishing. Do not republish a version or move a tag.
