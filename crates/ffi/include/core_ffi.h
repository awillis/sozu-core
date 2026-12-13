#ifndef CORE_FFI_H
#define CORE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result envelope for UTF-8 JSON string responses. Exactly one of data/error is non-NULL. */
typedef struct CoreStringResult {
    char *data;
    char *error;
} CoreStringResult;

/* Result envelope for Protobuf binary responses. */
typedef struct CoreBytesResult {
    uint8_t *data;
    size_t len;
    size_t cap;
    char *error;
} CoreBytesResult;

/* Memory management */
void core_string_result_free(CoreStringResult result);
void core_bytes_result_free(CoreBytesResult result);

/* 32-bit DataClassification */
uint32_t core_merge_classification(uint32_t a, uint32_t b);
CoreStringResult core_decode_classification_json(uint32_t raw);

/* DAG & Structural Integrity Validation */
CoreStringResult core_validate_model_json(const char *model_json);
CoreStringResult core_validate_diagram_json(const char *diagram_json);
CoreStringResult core_propagate_classifications_json(const char *diagram_json);

/* Embedded Rego Policy Evaluation */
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

/* Canonical Protobuf Wire Serialization */
CoreBytesResult core_model_json_to_proto(const char *model_json);
CoreStringResult core_model_proto_to_json(const uint8_t *data, size_t len);
CoreBytesResult core_diagram_json_to_proto(const char *diagram_json);
CoreStringResult core_diagram_proto_to_json(const uint8_t *data, size_t len);
CoreBytesResult core_template_json_to_proto(const char *template_json);
CoreStringResult core_template_proto_to_json(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* CORE_FFI_H */
