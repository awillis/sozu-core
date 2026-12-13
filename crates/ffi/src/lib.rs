//! Panic-safe C-ABI bridge for the core engine.
//!
//! All returned heap allocations must be released with `core_string_result_free`
//! or `core_bytes_result_free`.

use std::ffi::{CStr, CString};
use std::mem::ManuallyDrop;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use engine::facade::{self, FacadeError};

/// Result envelope for C-ABI functions returning a UTF-8 JSON string.
/// Exactly one of `data` or `error` is non-null.
#[repr(C)]
pub struct CoreStringResult {
    pub data: *mut c_char,
    pub error: *mut c_char,
}

/// Result envelope for C-ABI functions returning raw Protobuf bytes.
/// On success `error` is null and `(data, len, cap)` holds the allocated buffer.
/// On failure `data` is null (`len == 0`, `cap == 0`) and `error` is non-null.
#[repr(C)]
pub struct CoreBytesResult {
    pub data: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub error: *mut c_char,
}

fn to_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new("output contained interior NUL byte")
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut()),
    }
}

fn string_ok(s: String) -> CoreStringResult {
    CoreStringResult {
        data: to_c_string(s),
        error: ptr::null_mut(),
    }
}

fn string_err(msg: impl Into<String>) -> CoreStringResult {
    CoreStringResult {
        data: ptr::null_mut(),
        error: to_c_string(msg.into()),
    }
}

fn bytes_ok(bytes: Vec<u8>) -> CoreBytesResult {
    let mut buf = ManuallyDrop::new(bytes);
    CoreBytesResult {
        data: buf.as_mut_ptr(),
        len: buf.len(),
        cap: buf.capacity(),
        error: ptr::null_mut(),
    }
}

fn bytes_err(msg: impl Into<String>) -> CoreBytesResult {
    CoreBytesResult {
        data: ptr::null_mut(),
        len: 0,
        cap: 0,
        error: to_c_string(msg.into()),
    }
}

unsafe fn read_required_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("null pointer passed for '{name}'"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| format!("invalid UTF-8 in '{name}': {e}"))
}

unsafe fn read_optional_str<'a>(ptr: *const c_char, name: &str) -> Result<Option<&'a str>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(Some)
        .map_err(|e| format!("invalid UTF-8 in '{name}': {e}"))
}

fn wrap_string<F>(f: F) -> CoreStringResult
where
    F: FnOnce() -> Result<String, String>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(data)) => string_ok(data),
        Ok(Err(err)) => string_err(err),
        Err(_) => string_err("internal FFI panic"),
    }
}

fn wrap_bytes<F>(f: F) -> CoreBytesResult
where
    F: FnOnce() -> Result<Vec<u8>, String>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(bytes)) => bytes_ok(bytes),
        Ok(Err(err)) => bytes_err(err),
        Err(_) => bytes_err("internal FFI panic"),
    }
}

fn map_facade_err(err: FacadeError) -> String {
    err.to_string()
}

// --- Memory Management ---

/// Frees a `CoreStringResult` returned by any `core_*` function.
///
/// # Safety
/// Must be called at most once per returned `CoreStringResult`.
#[no_mangle]
pub unsafe extern "C" fn core_string_result_free(result: CoreStringResult) {
    if !result.data.is_null() {
        drop(unsafe { CString::from_raw(result.data) });
    }
    if !result.error.is_null() {
        drop(unsafe { CString::from_raw(result.error) });
    }
}

/// Frees a `CoreBytesResult` returned by any `core_*_to_proto` function.
///
/// # Safety
/// Must be called at most once per returned `CoreBytesResult`.
#[no_mangle]
pub unsafe extern "C" fn core_bytes_result_free(result: CoreBytesResult) {
    if !result.data.is_null() {
        drop(unsafe { Vec::from_raw_parts(result.data, result.len, result.cap) });
    }
    if !result.error.is_null() {
        drop(unsafe { CString::from_raw(result.error) });
    }
}

// --- Classification ---

/// High-Water-Mark merge of two 32-bit `DataClassification` vectors.
#[no_mangle]
pub extern "C" fn core_merge_classification(a: u32, b: u32) -> u32 {
    facade::merge_classification(a, b)
}

/// Decodes a 32-bit `DataClassification` vector into JSON.
#[no_mangle]
pub extern "C" fn core_decode_classification_json(raw: u32) -> CoreStringResult {
    wrap_string(|| facade::decode_classification_json(raw).map_err(map_facade_err))
}

// --- Graph Validation & Classification Propagation ---

/// Validates a JSON-encoded `Model` and returns a JSON array of `GraphIssue`.
///
/// # Safety
/// `model_json` must be a valid NUL-terminated UTF-8 string (or null, which returns an error).
#[no_mangle]
pub unsafe extern "C" fn core_validate_model_json(model_json: *const c_char) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(model_json, "model_json") }?;
        facade::validate_model_json(json).map_err(map_facade_err)
    })
}

/// Validates a JSON-encoded `Diagram` and returns a JSON array of `GraphIssue`.
///
/// # Safety
/// `diagram_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_validate_diagram_json(
    diagram_json: *const c_char,
) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        facade::validate_diagram_json(json).map_err(map_facade_err)
    })
}

/// Propagates HWM classifications across flows in a JSON-encoded `Diagram`.
///
/// # Safety
/// `diagram_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_propagate_classifications_json(
    diagram_json: *const c_char,
) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        facade::propagate_classifications_json(json).map_err(map_facade_err)
    })
}

// --- Policy Evaluation ---

/// Evaluates Rego policies against a JSON-encoded `Diagram` and returns JSON `PolicyViolation[]`.
/// `extra_policies_json` may be null or a JSON object `{ "id": "rego source" }`.
///
/// # Safety
/// Non-null pointers must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn core_evaluate_diagram_json(
    diagram_json: *const c_char,
    include_builtins: bool,
    extra_policies_json: *const c_char,
) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        let extra = unsafe { read_optional_str(extra_policies_json, "extra_policies_json") }?;
        facade::evaluate_diagram_json(json, include_builtins, extra).map_err(map_facade_err)
    })
}

/// Evaluates Rego policies against all diagrams in a JSON-encoded `Model`.
/// `extra_policies_json` may be null or a JSON object `{ "id": "rego source" }`.
///
/// # Safety
/// Non-null pointers must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn core_evaluate_model_json(
    model_json: *const c_char,
    include_builtins: bool,
    extra_policies_json: *const c_char,
) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(model_json, "model_json") }?;
        let extra = unsafe { read_optional_str(extra_policies_json, "extra_policies_json") }?;
        facade::evaluate_model_json(json, include_builtins, extra).map_err(map_facade_err)
    })
}

/// Returns bundled starter Rego policies as a JSON object `{ "id": "rego source" }`.
#[no_mangle]
pub extern "C" fn core_builtin_policies_json() -> CoreStringResult {
    wrap_string(|| facade::builtin_policies_json().map_err(map_facade_err))
}

// --- Protobuf Wire Conversion ---

/// Encodes a JSON `Model` into Protocol Buffers wire bytes.
///
/// # Safety
/// `model_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_model_json_to_proto(model_json: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        let json = unsafe { read_required_str(model_json, "model_json") }?;
        facade::model_json_to_proto(json).map_err(map_facade_err)
    })
}

/// Decodes Protocol Buffers wire bytes into a JSON `Model`.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_model_proto_to_json(
    data: *const u8,
    len: usize,
) -> CoreStringResult {
    wrap_string(|| {
        let bytes = read_bytes(data, len)?;
        facade::model_proto_to_json(bytes).map_err(map_facade_err)
    })
}

/// Encodes a JSON `Diagram` into Protocol Buffers wire bytes.
///
/// # Safety
/// `diagram_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_diagram_json_to_proto(
    diagram_json: *const c_char,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        facade::diagram_json_to_proto(json).map_err(map_facade_err)
    })
}

/// Decodes Protocol Buffers wire bytes into a JSON `Diagram`.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_diagram_proto_to_json(
    data: *const u8,
    len: usize,
) -> CoreStringResult {
    wrap_string(|| {
        let bytes = read_bytes(data, len)?;
        facade::diagram_proto_to_json(bytes).map_err(map_facade_err)
    })
}

/// Encodes a JSON `Template` into Protocol Buffers wire bytes.
///
/// # Safety
/// `template_json` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_template_json_to_proto(
    template_json: *const c_char,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let json = unsafe { read_required_str(template_json, "template_json") }?;
        facade::template_json_to_proto(json).map_err(map_facade_err)
    })
}

/// Decodes Protocol Buffers wire bytes into a JSON `Template`.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_template_proto_to_json(
    data: *const u8,
    len: usize,
) -> CoreStringResult {
    wrap_string(|| {
        let bytes = read_bytes(data, len)?;
        facade::template_proto_to_json(bytes).map_err(map_facade_err)
    })
}

fn read_bytes<'a>(data: *const u8, len: usize) -> Result<&'a [u8], String> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err("null pointer passed with non-zero length".to_string());
    }
    Ok(unsafe { slice::from_raw_parts(data, len) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::domain::{Caveat, DataClassification, Diagram, Flow, Model, Node, Sensitivity};

    unsafe fn take_string(res: CoreStringResult) -> Result<String, String> {
        let out = if !res.error.is_null() {
            Err(unsafe { CStr::from_ptr(res.error) }
                .to_string_lossy()
                .into_owned())
        } else {
            Ok(unsafe { CStr::from_ptr(res.data) }
                .to_string_lossy()
                .into_owned())
        };
        unsafe { core_string_result_free(res) };
        out
    }

    #[test]
    fn ffi_classification_and_null_safety() {
        let a = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Internal)
            .value();
        let b = DataClassification::ZERO
            .with_sensitivity(Sensitivity::TopSecret)
            .with_caveat(Caveat::Pii)
            .value();
        let merged = core_merge_classification(a, b);
        assert_eq!(
            DataClassification::new(merged).sensitivity(),
            Some(Sensitivity::TopSecret)
        );

        let decoded = unsafe { take_string(core_decode_classification_json(merged)) }.unwrap();
        assert!(decoded.contains("\"pii\""));

        let err = unsafe { take_string(core_validate_model_json(ptr::null())) }.unwrap_err();
        assert!(err.contains("null pointer"));
    }

    #[test]
    fn ffi_proto_and_policy_roundtrip() {
        let pii = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii);
        let mut d = Diagram::new("d1", "Main");
        d.add_node(Node::database("db", "DB").with_classification(pii));
        d.add_node(Node::server("api", "API"));
        d.add_flow(Flow::data("f1", "Leak", "db", "api").with_auth_required(false));

        let mut model = Model::new("m1", "Demo");
        model.add_diagram(d);

        let model_c = CString::new(model.to_json().unwrap()).unwrap();

        let pb_res = unsafe { core_model_json_to_proto(model_c.as_ptr()) };
        assert!(pb_res.error.is_null());
        assert!(pb_res.len > 0);

        let json_res = unsafe { core_model_proto_to_json(pb_res.data, pb_res.len) };
        unsafe { core_bytes_result_free(pb_res) };
        let roundtrip = unsafe { take_string(json_res) }.unwrap();
        assert_eq!(Model::from_json(&roundtrip).unwrap(), model);

        let eval_res = unsafe { core_evaluate_model_json(model_c.as_ptr(), true, ptr::null()) };
        let violations_json = unsafe { take_string(eval_res) }.unwrap();
        assert!(violations_json.contains("classification_security.unauthenticated_sensitive_flow"));
    }
}
