# Contributing to signal-rs

Thanks for your interest in contributing!

## Building and testing

See the [Prerequisites](README.md#prerequisites) section in the README for required system dependencies.

The supported Rust version is 1.93.1 (`rust-version` in `Cargo.toml`, following libsignal); CI builds with it. `Cargo.lock` is committed, so pass `--locked`.

CI runs these checks on every pull request. Run them before you open one:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny --locked check advisories   # needs cargo-deny
```

CI also runs clippy on the latest stable Rust. That job does not block a merge, but new warnings it finds are worth fixing.

## Dependencies

- Add or update a dependency in `[workspace.dependencies]` of the root `Cargo.toml`, and refer to it from crates with `workspace = true`.
- Update `Cargo.lock` in the same pull request. The resolver picks versions that support Rust 1.93.1.
- `deny.toml` lists the security advisories that cannot be fixed yet, each with its reason. Do not add an entry without one.

## Code style

- Format code with `rustfmt` (`cargo fmt --all`).
- Follow existing patterns in the codebase.
- Clippy must pass on all targets with no warnings.

## Pull request process

1. Fork the repository and create a feature branch.
2. Make your changes.
3. Run the checks above.
4. Open a pull request against `main`.

## License

By contributing to signal-rs, you agree that your contributions will be licensed under the AGPL-3.0-only license.
