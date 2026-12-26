//! Protobuf-first WebAssembly (`wasm-bindgen`) bridge for `sozu-core`.

use engine::facade::{self, FacadeError};
use wasm_bindgen::prelude::*;

fn to_js_err(err: FacadeError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// Returns the monotonic ABI version (`1`).
#[wasm_bindgen]
pub fn abi_version() -> u32 {
    facade::abi_version()
}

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

#[wasm_bindgen]
pub fn resolve_config_pb(req_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::resolve_config_pb(req_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn patch_user_config_pb(req_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    facade::patch_user_config_pb(req_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn farmhash64(data: &[u8]) -> u64 {
    farmhash::hash64(data)
}
