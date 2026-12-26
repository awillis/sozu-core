//! Committed `prost-build` generated Protocol Buffers structs (`.btree_map(["."])`).
//!
//! `sozu::engine::v1` is nested as a sibling of `model` so `prost-build`'s 3-segment
//! `super::super::super::model::*` paths resolve cleanly without `protoc` at build time.

#![allow(clippy::all, dead_code, unused_imports, deprecated)]

pub mod model {
    include!("model.rs");
}

pub mod sozu {
    pub mod engine {
        pub mod v1 {
            include!("sozu.engine.v1.rs");
        }
    }
}
