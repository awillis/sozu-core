# sozu-core

Rust domain model library for the sozu security governance platform.

## Domain Model

- **Node** — trait + Role enum (Compute, Data)
- **Level** — Context, Component, Process
- **Flow** — trait + ControlFlow, DataFlow
- **Boundary** — trait
- **Governance** — Confidentiality, Provenance, Context enums

## Migration Notes

- XSD schemas (`model/`, `domain/`) are pending migration to Protocol Buffers
- The domain model traits/enums are self-contained and ready for protobuf conversion
