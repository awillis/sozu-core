# Generated Protobuf Rust Bindings

Generated from `src/model/model.proto` and `src/model/engine.proto` using opt-in
`prost-build = "0.13"` with `.btree_map(["."])` so map iteration is deterministic.

Regenerate (requires `protoc`):
```bash
cargo check --features proto-gen
```

Normal builds (`cargo build`, `cargo test`, `wasm32-unknown-unknown`, downstream
`sozu-ffi` / `sozu-studio` / `sozu-tmt` / `sozu-enterprise`) do **not** require `protoc`.

## ADR: Retaining Custom Deterministic `textproto` (`src/proto/textproto/`)

We keep the custom `prost`-aligned `textproto` lexer/parser/writer instead of adopting
`protobuf-parse` / `rust-protobuf` to avoid pulling a second Protobuf runtime alongside
`prost`, prevent `wasm32` bloat, and guarantee canonical sorted VCS diff determinism.
