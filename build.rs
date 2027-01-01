//! Opt-in Protocol Buffers codegen build script (`--features proto-gen`).
//!
//! Normal `x86_64`, `aarch64`, and `wasm32-unknown-unknown` builds do NOT require
//! `protoc`; they consume the committed generated files under `src/proto/generated/`.
//!
//! Regenerate after editing `src/model/*.proto`:
//! ```bash
//! cargo check --features proto-gen
//! ```

fn main() {
    #[cfg(feature = "proto-gen")]
    {
        println!("cargo:rerun-if-changed=src/model/model.proto");
        println!("cargo:rerun-if-changed=src/model/engine.proto");
        println!("cargo:rerun-if-changed=src/model/service.proto");

        let out_dir = std::path::PathBuf::from("src/proto/generated");
        std::fs::create_dir_all(&out_dir).expect("create src/proto/generated");

        prost_build::Config::new()
            .btree_map(["."])
            .out_dir(&out_dir)
            .compile_protos(
                &[
                    "src/model/model.proto",
                    "src/model/engine.proto",
                    "src/model/service.proto",
                ],
                &["src/model"],
            )
            .expect("prost-build compile_protos failed");
    }
}
