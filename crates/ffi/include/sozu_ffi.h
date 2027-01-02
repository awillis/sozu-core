#ifndef SOZU_FFI_H
#define SOZU_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result envelope for UTF-8 string responses (canonical textproto).
 * Exactly one of data/error is non-NULL. */
typedef struct CoreStringResult {
    char *data;
    char *error;
} CoreStringResult;

/* Result envelope for Protocol Buffers binary responses.
 * On success error is NULL (len may be 0 for an empty Protobuf message).
 * On failure data is NULL and error is non-NULL. */
typedef struct CoreBytesResult {
    uint8_t *data;
    size_t len;
    size_t cap;
    char *error;
} CoreBytesResult;

/* Opaque pre-compiled Rego policy engine handle. */
typedef struct CorePolicyEngine CorePolicyEngine;

/* Result envelope for core_policy_engine_new_pb.
 * Exactly one of handle/error is non-NULL. */
typedef struct CoreEngineResult {
    CorePolicyEngine *handle;
    char *error;
} CoreEngineResult;

/* ABI Version (1 — clean Protobuf-first baseline) & Memory Management */
uint32_t core_abi_version(void);
void core_string_result_free(CoreStringResult result);
void core_bytes_result_free(CoreBytesResult result);
void core_engine_error_free(char *error);
void core_policy_engine_free(CorePolicyEngine *engine);

/* Pure-Rust Hashing Utilities (Additive, ABI v1) */
uint64_t core_farmhash64(const uint8_t *data, size_t len);

/* Protobuf-First Graph Validation & Classification Propagation */
CoreBytesResult core_validate_model_pb(const uint8_t *data, size_t len);
CoreBytesResult core_validate_diagram_pb(const uint8_t *data, size_t len);
CoreBytesResult core_propagate_classifications_pb(const uint8_t *data, size_t len);
CoreBytesResult core_propagate_model_classifications_pb(const uint8_t *data, size_t len);

/* Protobuf-First Policy Evaluation & Single-Pass Model Audit */
CoreBytesResult core_evaluate_model_pb(const uint8_t *data, size_t len);
CoreBytesResult core_evaluate_diagram_pb(const uint8_t *data, size_t len);
CoreBytesResult core_audit_model_pb(const uint8_t *data, size_t len);
CoreBytesResult core_builtin_policies_pb(void);

/* Reusable Compiled Policy Engine Handle (Zero-Reparse Audits) */
CoreEngineResult core_policy_engine_new_pb(const uint8_t *data, size_t len);
CoreBytesResult core_policy_engine_audit_model_pb(
    const CorePolicyEngine *engine,
    const uint8_t *data,
    size_t len
);

/* Canonical Protobuf TextFormat (textproto) Conversion */
CoreStringResult core_model_proto_to_textproto(const uint8_t *data, size_t len);
CoreBytesResult core_model_textproto_to_proto(const char *text_ptr);
CoreStringResult core_diagram_proto_to_textproto(const uint8_t *data, size_t len);
CoreBytesResult core_diagram_textproto_to_proto(const char *text_ptr);

/* Layered TOML Configuration Resolution & Atomic Sparse UI Delta Patching */
CoreBytesResult core_resolve_config_pb(const uint8_t *req_data, size_t req_len);
CoreBytesResult core_patch_user_config_pb(const uint8_t *req_data, size_t req_len);

/* Portable Single-Model .sozu SQLite Container (Additive, ABI v1, requires `sqlite` feature) */
CoreBytesResult core_sozu_save_file_pb(const char *path_utf8, const uint8_t *req_pb, size_t len);
CoreBytesResult core_sozu_load_file_pb(const char *path_utf8);
CoreBytesResult core_sozu_inspect_file_pb(const char *path_utf8);
CoreBytesResult core_sozu_validate_file_pb(const char *path_utf8);
CoreBytesResult core_sozu_export_bytes_pb(const uint8_t *req_pb, size_t len);
CoreBytesResult core_sozu_import_bytes_pb(const uint8_t *sqlite_bytes, size_t len);

/* Additive v2 RPC Helpers (ABI v1) */
CoreBytesResult core_export_edge_hwm_pb(const uint8_t *req_pb, size_t len);
CoreBytesResult core_resolve_model_uri_pb(const char *uri_utf8);

#ifdef __cplusplus
}
#endif

#endif /* SOZU_FFI_H */
