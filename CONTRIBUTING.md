# Contributing to `sozu-core`

Thank you for your interest in contributing to `sozu-core` (`LGPL-3.0-only`).

## Contributor License Agreement (CLA) Gate

Before external pull requests can be merged into `sozu-core`, contributors must have a signed **Contributor License Agreement (CLA)** on file. If a CLA process has not yet been posted for your PR, please open an issue first to discuss the change before investing significant effort.

## Verification Checklist

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --features sqlite-bundled --all-targets -- -D warnings
cargo test --workspace --features sqlite-bundled
cargo test -p sozu-core --no-default-features
cargo test -p sozu-core --no-default-features --features config
cargo test -p sozu-core --no-default-features --features policy
```

## Scope

`sozu-core` is strictly limited to generic `LGPL-3.0-only` modeling, validation, serialization, layered configuration, and embedded Rego policy primitives. Product-specific schemas, UI coordinates, and credentials do not belong in this repository.
