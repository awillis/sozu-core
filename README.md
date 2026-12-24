# sozu-core

Core domain model, 32-bit `DataClassification` vector, Protocol Buffers wire serialization, DAG/integrity validation, embedded Rego v1 policy evaluation, and cross-platform FFI/WASM bridges.

**License:** `LGPL-3.0-only` (see [LICENSE](LICENSE))

## Scope

This library performs **state-based auditing** on immutable model and diagram snapshots. Presentation coordinates, UI locking, persistence adapters, and delta/preflight workflows live in downstream consumers.

## Workspace Layout

```text
.
├── Cargo.toml                  # Workspace root & sozu-core crate (default feature: policy)
├── policies/                   # Bundled starter Rego v1 policies
│   ├── boundary_integrity.rego
│   ├── classification_security.rego
│   └── connection_integrity.rego
├── src/
│   ├── core/                   # Domain primitives: DataClassification, Node, Flow, Boundary, Governance, Level
│   ├── domain/                 # Shared domain re-exports
│   ├── model/                  # Model, Diagram, ContainerStencil, StencilObject, Template, canonical model.proto
│   ├── proto/                  # Tag-matched prost wire codecs (no external protoc dependency)
│   ├── graph/                  # DAG cycle detection, topological sort, integrity checks, HWM propagation
│   ├── policy/                 # Embedded Rego v1 engine (regorus, feature-gated behind `policy`)
│   ├── facade.rs               # Coarse-grained JSON/Protobuf entry points shared by FFI & WASM
│   └── lib.rs
└── crates/
    ├── ffi/                    # Panic-safe C-ABI bridge (`sozu-ffi`, cdylib/staticlib/rlib) + include/core_ffi.h
    └── wasm/                   # wasm-bindgen bridge (`sozu-wasm`) for Web Workers and Flutter Web
```

## Key Features

- **32-bit `DataClassification` Vector:** Packs sensitivity (bits 0–2), integrity (3–4), impact (5–6), origin/provenance (7–9), 8 caveat flags (10–17), TLP (18–20), and TTL (21–23) into a single `u32` with `const fn` High-Water-Mark `merge()` semantics and JSON decoding for Rego and cross-language consumers.
- **Canonical Domain Model & `FlowCategory`:** `Model`, `Diagram`, `Node`, `Flow` (supporting `Vec<FlowCategory>` labels), `Boundary`, `ContainerStencil`, `Governance`, `Level`, and `Template`.
- **Protocol Buffers Serialization (`src/proto/`):** Tag-matched `prost` codecs matching `src/model/model.proto` for lossless `Model`, `Diagram`, and `Template` encoding/decoding without requiring `protoc` at build time.
- **DAG & Structural Integrity (`src/graph/`):**
  - 3-color DFS cycle detection (`validate_dag`) and `topological_order` across linked `ContainerStencil`s and `entry_points`.
  - Per-diagram integrity validation (`validate_diagram_integrity` / `validate_model`) detecting duplicate IDs, missing/dangling flow endpoints, and `SelfLoopFlow`.
  - Fixed-point HWM classification propagation (`propagate_classifications`) guaranteed to terminate even on intra-diagram flow cycles.
- **Embedded Rego v1 Policy Engine (`src/policy/`, feature `policy`):** Powered by `regorus` (`no_std`-compatible features) with canonical input projection and three bundled starter policies (`package policies.*`):
  - `connection_integrity.rego` — missing/dangling flow endpoints
  - `classification_security.rego` — unauthenticated sensitive or regulated-caveat flows
  - `boundary_integrity.rego` — empty perimeter boundaries and unauthenticated external flows
- **Cross-Platform Bridges:**
  - **`crates/ffi` (`sozu-ffi`):** Exposes classification helpers, graph/model validation, HWM propagation, Rego evaluation, and Protobuf encode/decode over C ABI (`include/core_ffi.h`, `core_*` symbols) for Dart/Flutter (`dart:ffi`), C/C++, and Python.
  - **`crates/wasm` (`sozu-wasm`):** Exposes the same facade via `wasm-bindgen` for browser Web Workers and Flutter Web.

## Feature Flags

| Feature | Default | Description |
| :--- | :--- | :--- |
| `policy` | Enabled | Enables `src/policy/` and the embedded `regorus` Rego v1 engine. Disable with `--no-default-features` for minimal domain/graph/proto builds. |

## Build & Test

```bash
# Run tests across the full workspace (sozu-core, sozu-ffi, sozu-wasm)
cargo test --workspace

# Run core tests without the embedded Rego engine
cargo test --no-default-features

# Build the native C-ABI library (libsozu_ffi.so / .dylib / .dll)
cargo build -p sozu-ffi --release

# Build the WebAssembly package (requires wasm-pack)
wasm-pack build crates/wasm --target web --release

# Lint
cargo clippy --workspace --all-targets -- -D warnings
```
