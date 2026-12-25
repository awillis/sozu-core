#ifndef SOZU_FFI_H
#define SOZU_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result envelope for UTF-8 string responses (textproto or deprecated JSON).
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

/* ABI Version & Memory Management */
uint32_t core_abi_version(void);
void core_string_result_free(CoreStringResult result);
void core_bytes_result_free(CoreBytesResult result);
void core_engine_error_free(char *error);
void core_policy_engine_free(CorePolicyEngine *engine);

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

/* Deprecated v0.1 JSON Transition Wrappers (Scheduled for Removal Post-Cutover) */
uint32_t core_merge_classification(uint32_t a, uint32_t b);
CoreStringResult core_decode_classification_json(uint32_t raw);
CoreStringResult core_validate_model_json(const char *model_json);
CoreStringResult core_validate_diagram_json(const char *diagram_json);
CoreStringResult core_propagate_classifications_json(const char *diagram_json);
CoreStringResult core_evaluate_diagram_json(
    const char *diagram_json,
    bool include_builtins,
    const char *extra_policies_json
);
CoreStringResult core_evaluate_model_json(
    const char *model_json,
    bool include_builtins,
    const char *extra_policies_json
);
CoreStringResult core_builtin_policies_json(void);
CoreBytesResult core_model_json_to_proto(const char *model_json);
CoreStringResult core_model_proto_to_json(const uint8_t *data, size_t len);
CoreBytesResult core_diagram_json_to_proto(const char *diagram_json);
CoreStringResult core_diagram_proto_to_json(const uint8_t *data, size_t len);
CoreBytesResult core_template_json_to_proto(const char *template_json);
CoreStringResult core_template_proto_to_json(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SOZU_FFI_H */
