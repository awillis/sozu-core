//! WebAssembly (`wasm-bindgen`) bridge for `sozu-core`.
//!
//! Exports Protobuf-first (`*_pb`) and canonical `textproto` (`*_textproto`)
//! entry points alongside deprecated v0.1 JSON transition shims.

use engine::facade::{self, FacadeError};
use wasm_bindgen::prelude::*;

fn to_js_err(err: FacadeError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// Returns the monotonic ABI version (`2`).
#[wasm_bindgen]
pub fn abi_version() -> u32 {
    facade::abi_version()
}

// --- Protobuf-First (`*_pb`) & Canonical `textproto` WASM Entry Points ---

#[wasm_bindgen]
pub fn validate_model_pb(model_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::validate_model_pb(model_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn validate_diagram_pb(diagram_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::validate_diagram_pb(diagram_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn propagate_classifications_pb(diagram_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::propagate_classifications_pb(diagram_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn propagate_model_classifications_pb(model_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::propagate_model_classifications_pb(model_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn evaluate_diagram_pb(req_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::evaluate_diagram_pb(req_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn evaluate_model_pb(req_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::evaluate_model_pb(req_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn audit_model_pb(req_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::audit_model_pb(req_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn builtin_policies_pb() -> Vec<u8> {
    facade::builtin_policies_pb()
}

#[wasm_bindgen]
pub fn model_proto_to_textproto(model_bytes: &[u8]) -> Result<String, JsValue> {
    facade::model_proto_to_textproto(model_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn model_textproto_to_proto(textproto: &str) -> Result<Vec<u8>, JsValue> {
    facade::model_textproto_to_proto(textproto).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn diagram_proto_to_textproto(diagram_bytes: &[u8]) -> Result<String, JsValue> {
    facade::diagram_proto_to_textproto(diagram_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn diagram_textproto_to_proto(textproto: &str) -> Result<Vec<u8>, JsValue> {
    facade::diagram_textproto_to_proto(textproto).map_err(to_js_err)
}

// --- Deprecated v0.1 JSON Transition Wrappers ---

#[allow(deprecated)]
#[wasm_bindgen]
pub fn merge_classification(a: u32, b: u32) -> u32 {
    facade::merge_classification(a, b)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn decode_classification_json(raw: u32) -> Result<String, JsValue> {
    facade::decode_classification_json(raw).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn validate_model_json(model_json: &str) -> Result<String, JsValue> {
    facade::validate_model_json(model_json).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn validate_diagram_json(diagram_json: &str) -> Result<String, JsValue> {
    facade::validate_diagram_json(diagram_json).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn propagate_classifications_json(diagram_json: &str) -> Result<String, JsValue> {
    facade::propagate_classifications_json(diagram_json).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn evaluate_diagram_json(
    diagram_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<String>,
) -> Result<String, JsValue> {
    facade::evaluate_diagram_json(diagram_json, include_builtins, extra_policies_json.as_deref())
        .map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn evaluate_model_json(
    model_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<String>,
) -> Result<String, JsValue> {
    facade::evaluate_model_json(model_json, include_builtins, extra_policies_json.as_deref())
        .map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn builtin_policies_json() -> Result<String, JsValue> {
    facade::builtin_policies_json().map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn model_json_to_proto(model_json: &str) -> Result<Vec<u8>, JsValue> {
    facade::model_json_to_proto(model_json).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn model_proto_to_json(bytes: &[u8]) -> Result<String, JsValue> {
    facade::model_proto_to_json(bytes).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn diagram_json_to_proto(diagram_json: &str) -> Result<Vec<u8>, JsValue> {
    facade::diagram_json_to_proto(diagram_json).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn diagram_proto_to_json(bytes: &[u8]) -> Result<String, JsValue> {
    facade::diagram_proto_to_json(bytes).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn template_json_to_proto(template_json: &str) -> Result<Vec<u8>, JsValue> {
    facade::template_json_to_proto(template_json).map_err(to_js_err)
}

#[allow(deprecated)]
#[wasm_bindgen]
pub fn template_proto_to_json(bytes: &[u8]) -> Result<String, JsValue> {
    facade::template_proto_to_json(bytes).map_err(to_js_err)
}
