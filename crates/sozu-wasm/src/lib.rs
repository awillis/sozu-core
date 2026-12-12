//! WebAssembly (`wasm-bindgen`) bridge for `sozu-core`.
//!
//! Targets browser Web Workers (`sozu-tmt/web/workers/validation_worker.js`) and
//! Flutter Web via `wasm-pack build --target web` or `--target no-modules`.

use sozu_core::facade::{self, FacadeError};
use wasm_bindgen::prelude::*;

fn to_js_err(err: FacadeError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// High-Water-Mark merge of two 32-bit `DataClassification` vectors.
#[wasm_bindgen]
pub fn merge_classification(a: u32, b: u32) -> u32 {
    facade::merge_classification(a, b)
}

/// Decodes a 32-bit `DataClassification` vector into JSON.
#[wasm_bindgen]
pub fn decode_classification_json(raw: u32) -> Result<String, JsValue> {
    facade::decode_classification_json(raw).map_err(to_js_err)
}

/// Validates a JSON-encoded `Model` (DAG + structural integrity) and returns JSON `GraphIssue[]`.
#[wasm_bindgen]
pub fn validate_model_json(model_json: &str) -> Result<String, JsValue> {
    facade::validate_model_json(model_json).map_err(to_js_err)
}

/// Validates a JSON-encoded `Diagram` and returns JSON `GraphIssue[]`.
#[wasm_bindgen]
pub fn validate_diagram_json(diagram_json: &str) -> Result<String, JsValue> {
    facade::validate_diagram_json(diagram_json).map_err(to_js_err)
}

/// Propagates HWM classifications across flows in a JSON-encoded `Diagram`.
#[wasm_bindgen]
pub fn propagate_classifications_json(diagram_json: &str) -> Result<String, JsValue> {
    facade::propagate_classifications_json(diagram_json).map_err(to_js_err)
}

/// Evaluates Rego policies against a JSON-encoded `Diagram` and returns JSON `PolicyViolation[]`.
#[wasm_bindgen]
pub fn evaluate_diagram_json(
    diagram_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<String>,
) -> Result<String, JsValue> {
    facade::evaluate_diagram_json(diagram_json, include_builtins, extra_policies_json.as_deref())
        .map_err(to_js_err)
}

/// Evaluates Rego policies against every diagram in a JSON-encoded `Model`.
#[wasm_bindgen]
pub fn evaluate_model_json(
    model_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<String>,
) -> Result<String, JsValue> {
    facade::evaluate_model_json(model_json, include_builtins, extra_policies_json.as_deref())
        .map_err(to_js_err)
}

/// Returns bundled starter Rego policies as a JSON object `{ "id": "rego source" }`.
#[wasm_bindgen]
pub fn builtin_policies_json() -> Result<String, JsValue> {
    facade::builtin_policies_json().map_err(to_js_err)
}

/// Encodes a JSON `Model` into Protocol Buffers wire bytes (`Uint8Array` in JS).
#[wasm_bindgen]
pub fn model_json_to_proto(model_json: &str) -> Result<Vec<u8>, JsValue> {
    facade::model_json_to_proto(model_json).map_err(to_js_err)
}

/// Decodes Protocol Buffers wire bytes into a JSON `Model`.
#[wasm_bindgen]
pub fn model_proto_to_json(bytes: &[u8]) -> Result<String, JsValue> {
    facade::model_proto_to_json(bytes).map_err(to_js_err)
}

/// Encodes a JSON `Diagram` into Protocol Buffers wire bytes (`Uint8Array` in JS).
#[wasm_bindgen]
pub fn diagram_json_to_proto(diagram_json: &str) -> Result<Vec<u8>, JsValue> {
    facade::diagram_json_to_proto(diagram_json).map_err(to_js_err)
}

/// Decodes Protocol Buffers wire bytes into a JSON `Diagram`.
#[wasm_bindgen]
pub fn diagram_proto_to_json(bytes: &[u8]) -> Result<String, JsValue> {
    facade::diagram_proto_to_json(bytes).map_err(to_js_err)
}

/// Encodes a JSON `Template` into Protocol Buffers wire bytes (`Uint8Array` in JS).
#[wasm_bindgen]
pub fn template_json_to_proto(template_json: &str) -> Result<Vec<u8>, JsValue> {
    facade::template_json_to_proto(template_json).map_err(to_js_err)
}

/// Decodes Protocol Buffers wire bytes into a JSON `Template`.
#[wasm_bindgen]
pub fn template_proto_to_json(bytes: &[u8]) -> Result<String, JsValue> {
    facade::template_proto_to_json(bytes).map_err(to_js_err)
}
