#ifndef SOZU_FFI_H
#define SOZU_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result envelope for UTF-8 JSON string responses. Exactly one of data/error is non-NULL. */
typedef struct SozuStringResult {
    char *data;
    char *error;
} SozuStringResult;

/* Result envelope for Protobuf binary responses. */
typedef struct SozuBytesResult {
    uint8_t *data;
    size_t len;
    size_t cap;
    char *error;
} SozuBytesResult;

/* Memory management */
void sozu_string_result_free(SozuStringResult result);
void sozu_bytes_result_free(SozuBytesResult result);

/* 32-bit DataClassification */
uint32_t sozu_merge_classification(uint32_t a, uint32_t b);
SozuStringResult sozu_decode_classification_json(uint32_t raw);

/* DAG & Structural Integrity Validation */
SozuStringResult sozu_validate_model_json(const char *model_json);
SozuStringResult sozu_validate_diagram_json(const char *diagram_json);
SozuStringResult sozu_propagate_classifications_json(const char *diagram_json);

/* Embedded Rego Policy Evaluation */
SozuStringResult sozu_evaluate_diagram_json(
    const char *diagram_json,
    bool include_builtins,
    const char *extra_policies_json
);
SozuStringResult sozu_evaluate_model_json(
    const char *model_json,
    bool include_builtins,
    const char *extra_policies_json
);
SozuStringResult sozu_builtin_policies_json(void);

/* Canonical Protobuf Wire Serialization */
SozuBytesResult sozu_model_json_to_proto(const char *model_json);
SozuStringResult sozu_model_proto_to_json(const uint8_t *data, size_t len);
SozuBytesResult sozu_diagram_json_to_proto(const char *diagram_json);
SozuStringResult sozu_diagram_proto_to_json(const uint8_t *data, size_t len);
SozuBytesResult sozu_template_json_to_proto(const char *template_json);
SozuStringResult sozu_template_proto_to_json(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SOZU_FFI_H */
