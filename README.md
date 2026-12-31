# sozu-core

Core domain model, structured bounded join-semilattice `Classification`, Protocol Buffers & canonical `textproto` serialization, DAG/boundary/port integrity validation, generic layered TOML configuration, embedded Rego v1 policy evaluation, and cross-platform Protobuf-first FFI/WASM bridges.

**License:** `LGPL-3.0-only` (see [LICENSE](LICENSE))

## Scope

This library performs **state-based auditing** on immutable model and diagram snapshots. Presentation coordinates, UI locking, and external persistence adapters live in downstream consumers.

## Workspace Layout

```text
.
├── Cargo.toml                  # Workspace root & sozu-core crate (default features: policy, config)
├── policies/                   # Bundled starter Rego v1 policies
│   ├── boundary_integrity.rego
│   ├── classification_security.rego
│   └── connection_integrity.rego
├── src/
│   ├── config/                 # Generic layered TOML config, extends inheritance, provenance (feature `config`)
│   ├── core/                   # Classification, EntityProvenance, Node, Flow, Boundary, Governance, findings
│   ├── domain/                 # Shared domain re-exports
│   ├── model/                  # Model, Diagram, ContainerStencil, DiagramPort, model.proto, engine.proto
│   ├── proto/                  # Tag-matched prost wire codecs + zero-protoc canonical textproto/ codec
│   ├── graph/                  # DAG cycle detection, boundary trees, port continuity, BFS reachability, HWM propagation
│   ├── policy/                 # Embedded Rego v1 engine (regorus, feature-gated behind `policy`)
│   ├── facade.rs               # Coarse-grained Protobuf (`*_pb`) & textproto entry points shared by FFI & WASM
│   └── lib.rs
└── crates/
    ├── ffi/                    # Panic-safe Protobuf-first C-ABI bridge (`sozu-ffi`) + include/sozu_ffi.h
    └── wasm/                   # wasm-bindgen bridge (`sozu-wasm`) for Web Workers and Web runtimes
```

## Key Features

- **Structured `Classification` Join-Semilattice:** Human-readable dimensions (`Sensitivity`, `Integrity`, `Impact`, `Origin`, `Tlp`, `Ttl` including `Unknown`), `Unspecified = 0` identity semantics, and deterministic `BTreeSet` union over normalized `caveats` and `jurisdictions` slugs (with automatic migration from legacy v0.1 `uint32` wire fields).
- **Canonical Domain Model, Provenance & Cross-Diagram Ports:** `Model`, `Diagram`, `Node`, `Flow` (`Vec<FlowCategory>`), single-source `Boundary` trees (`parent_boundary_id` + `Node.boundary_ids`), `ContainerStencil` flow endpoints, `DiagramPort` / `ContainerPortBinding`, `EntityProvenance`, and plural `external_resource_ids`.
- **Protocol Buffers & Canonical `textproto` (`src/proto/`):** Tag-matched `prost` codecs for `model.proto` and `engine.proto`, plus a self-contained Google Protobuf TextFormat (`textproto`) parser and canonical deterministic formatter (`src/proto/textproto/`) requiring zero external `protoc` binary at build time.
- **Generic Layered TOML Configuration (`src/config/`, feature `config`):** `SozuConfig<E>` layered resolver (`Default` < `Inherited` via `extends` < `System` < `Workspace` < `User Base` < `User UI Delta` < single-underscore `SOZU_*` `Env`), `$HOME/.config/sozu/` write-safety, per-key provenance tracking, and atomic sparse delta updates.
- **DAG, Boundary & Cross-Diagram Port Validation (`src/graph/`):**
  - 3-color DFS cycle detection (`validate_dag`) and `topological_order`.
  - Boundary containment tree validation, `ContainerStencil` flow endpoint checks, cross-diagram port direction validation, standard BFS reachability, and model-wide fixed-point HWM classification propagation (`propagate_model_classifications`).
- **Embedded Rego v1 Policy Engine (`src/policy/`, feature `policy`):** Powered by `regorus` (`no_std`-compatible features) with graph-level `PolicyInput` / `ModelPolicyInput` (`deny` and `deny_model`), four-axis `ViolationMetadata` + declarative `RuleMetadataCatalog` overlays, reusable `CompiledPolicyEngine`, canonical FIPS 180-4 SHA-256 `PolicyViolation.fingerprint`, and three bundled starter policies (`package policies.*`).
- **Cross-Platform Bridges:**
  - **`crates/ffi` (`sozu-ffi`):** Panic-safe `core_*` C-ABI (`crates/ffi/include/sozu_ffi.h`, `core_abi_version() == 1`) with binary Protobuf (`*_pb`), reusable `CorePolicyEngine*`, config resolution/patching (`core_resolve_config_pb`, `core_patch_user_config_pb`), and `textproto` (`*_textproto`) entry points.
  - **`crates/wasm` (`sozu-wasm`):** Matching `wasm-bindgen` exports.

## Feature Flags

| Feature | Default | Description |
| :--- | :--- | :--- |
| `policy` | Enabled | Enables `src/policy/` and the embedded `regorus` Rego v1 engine. |
| `config` | Enabled | Enables `src/config/` layered TOML configuration framework (`toml`, `tempfile`). Disable both default features with `--no-default-features` for minimal domain/graph/proto builds. |
| `sqlite` | Opt-in | Enables `src/sqlite/` portable single-model `.sozu` SQLite 3 container (`rusqlite` dynamically linked against system `libsqlite3.so.0`, `tempfile`). Excluded from `wasm32`. |
| `sqlite-bundled` | Opt-in | Implies `sqlite` and enables `rusqlite/bundled` (compiles SQLite from source; zero runtime `libsqlite3` dependency). |
| `proto-gen` | Opt-in | Enables `prost-build` in `build.rs` to regenerate committed `src/proto/generated/*.rs` from `src/model/*.proto` (requires `protoc`). Normal builds do not need `protoc`. |

## Build & Test

```bash
# Run tests across the full workspace (sozu-core, sozu-ffi, sozu-wasm)
cargo test --workspace

# Run core tests without the embedded Rego engine
cargo test -p sozu-core --no-default-features

# Build the native C-ABI library (libsozu_ffi.so / .dylib / .dll)
cargo build -p sozu-ffi --release

# Lint with warnings denied across default and minimal feature sets
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p sozu-core --no-default-features --all-targets -- -D warnings
```
