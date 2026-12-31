# Third-Party Notices (`sozu-core` v0.1.3)

`sozu-core`, `sozu-ffi`, and `sozu-wasm` are licensed under **`LGPL-3.0-only`** (see [LICENSE](LICENSE)).

## Direct Runtime & Optional Dependencies

| Crate | License | Usage / Feature Gate |
| :--- | :--- | :--- |
| `prost` | `Apache-2.0` | Protocol Buffers wire codecs (`model.proto`, `engine.proto`). |
| `regorus` | `Apache-2.0` | Embedded Rego v1 policy engine (`policy` feature, default on). |
| `serde` / `serde_json` | `MIT OR Apache-2.0` | Domain/config/metadata serialization. |
| `sha2` | `MIT OR Apache-2.0` | FIPS 180-4 SHA-256 finding fingerprints and `.sozu` `content_sha256`. |
| `thiserror` | `MIT OR Apache-2.0` | Typed error enums. |
| `toml` | `MIT OR Apache-2.0` | Layered TOML configuration (`config` feature, default on). |
| `tempfile` | `MIT OR Apache-2.0` | Atomic sparse config writes and `.sozu` staging (non-`wasm32`). |
| `farmhash` | `MIT` | Pure-Rust FarmHash64 (`sozu-ffi` `core_farmhash64`, `sozu-wasm` `farmhash64`). |
| `wasm-bindgen` | `MIT OR Apache-2.0` | WebAssembly bridge (`sozu-wasm`). |
| `rusqlite` | `MIT` | Optional `.sozu` SQLite 3 container (`sqlite` / `sqlite-bundled`, non-`wasm32`). |
| SQLite 3 | `Public Domain` | Dynamically linked via system `libsqlite3.so.0` (`sqlite`) or compiled from source (`sqlite-bundled`). |

## Opt-In Codegen / Build Dependencies

| Crate | License | Usage |
| :--- | :--- | :--- |
| `prost-build` | `Apache-2.0` | Opt-in (`--features proto-gen`) generation of committed `src/proto/generated/*.rs`. Not required for normal builds. |

## `sqlite` vs. `sqlite-bundled` Packaging Note

- **`sqlite` (system `libsqlite3`):** Dynamically links against the host's `libsqlite3.so.0` (smaller binary, inherits distro security updates).
- **`sqlite-bundled`:** Statically compiles SQLite 3 (Public Domain) via `libsqlite3-sys/bundled` for reproducible builds and containers without system `sqlite-devel`.
