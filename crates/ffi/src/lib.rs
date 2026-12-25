//! Panic-safe `core_*` C-ABI bridge for `sozu-core` (`libsozu_ffi`).
//!
//! Primary v2 functions accept and return binary Protocol Buffers (`*_pb`) or
//! canonical `textproto` (`*_textproto`). All returned heap buffers and opaque
//! handles must be released via their matching `core_*_free` function.

use std::ffi::{CStr, CString};
use std::mem::ManuallyDrop;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use engine::domain::CompiledPolicyEngine;
use engine::facade::{self, FacadeError};

/// Result envelope for C-ABI functions returning a UTF-8 string (`textproto` or JSON).
/// Exactly one of `data` or `error` is non-null.
#[repr(C)]
pub struct CoreStringResult {
    pub data: *mut c_char,
    pub error: *mut c_char,
}

/// Result envelope for C-ABI functions returning raw Protocol Buffers wire bytes.
/// On success `error` is null and `(data, len, cap)` holds the allocated buffer
/// (note: an empty Protobuf message legitimately has `len == 0` with `error == null`).
/// On failure `data` is null (`len == 0`, `cap == 0`) and `error` is non-null.
#[repr(C)]
pub struct CoreBytesResult {
    pub data: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub error: *mut c_char,
}

/// Opaque handle to a pre-compiled `CompiledPolicyEngine` for repeated model audits.
pub struct CorePolicyEngine(CompiledPolicyEngine);

/// Result envelope for `core_policy_engine_new_pb`.
/// Exactly one of `handle` or `error` is non-null.
#[repr(C)]
pub struct CoreEngineResult {
    pub handle: *mut CorePolicyEngine,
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

fn read_bytes<'a>(data: *const u8, len: usize) -> Result<&'a [u8], String> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err("null pointer passed with non-zero length".to_string());
    }
    Ok(unsafe { slice::from_raw_parts(data, len) })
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

// ============================================================================
// ABI Version & Memory Management
// ============================================================================

/// Returns the monotonic C-ABI version (`2`).
#[no_mangle]
pub extern "C" fn core_abi_version() -> u32 {
    facade::abi_version()
}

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

/// Frees a `CoreBytesResult` returned by any `core_*_pb` or `core_*_to_proto` function.
///
/// # Safety
/// Must be called at most once per returned `CoreBytesResult`.
#[no_mangle]
pub unsafe extern "C" fn core_bytes_result_free(result: CoreBytesResult) {
    if !result.data.is_null() && result.cap > 0 {
        drop(unsafe { Vec::from_raw_parts(result.data, result.len, result.cap) });
    }
    if !result.error.is_null() {
        drop(unsafe { CString::from_raw(result.error) });
    }
}

/// Frees an error string inside a failed `CoreEngineResult` (leaves non-null `handle` intact;
/// release live handles via `core_policy_engine_free`).
///
/// # Safety
/// Must be called at most once per failed `CoreEngineResult`.
#[no_mangle]
pub unsafe extern "C" fn core_engine_error_free(error: *mut c_char) {
    if !error.is_null() {
        drop(unsafe { CString::from_raw(error) });
    }
}

/// Releases an opaque `CorePolicyEngine*` handle created by `core_policy_engine_new_pb`.
///
/// # Safety
/// `engine` must be null or a valid pointer returned by `core_policy_engine_new_pb` not yet freed.
#[no_mangle]
pub unsafe extern "C" fn core_policy_engine_free(engine: *mut CorePolicyEngine) {
    if !engine.is_null() {
        drop(unsafe { Box::from_raw(engine) });
    }
}

// ============================================================================
// Protobuf-First (`*_pb`) & Canonical `textproto` C-ABI Entry Points
// ============================================================================

/// Validates `model.Model` wire bytes and returns `GraphIssueList` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_validate_model_pb(data: *const u8, len: usize) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::validate_model_pb(bytes).map_err(map_facade_err)
    })
}

/// Validates `model.Diagram` wire bytes and returns `GraphIssueList` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_validate_diagram_pb(data: *const u8, len: usize) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::validate_diagram_pb(bytes).map_err(map_facade_err)
    })
}

/// Propagates classifications within `model.Diagram` wire bytes and returns
/// `PropagateClassificationsResponse` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_propagate_classifications_pb(
    data: *const u8,
    len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::propagate_classifications_pb(bytes).map_err(map_facade_err)
    })
}

/// Propagates classifications across `model.Model` wire bytes (including cross-diagram ports)
/// and returns `PropagateModelClassificationsResponse` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_propagate_model_classifications_pb(
    data: *const u8,
    len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::propagate_model_classifications_pb(bytes).map_err(map_facade_err)
    })
}

/// Evaluates `EvaluateModelRequest` wire bytes and returns `PolicyViolationList` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_evaluate_model_pb(data: *const u8, len: usize) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::evaluate_model_pb(bytes).map_err(map_facade_err)
    })
}

/// Evaluates `EvaluateDiagramRequest` wire bytes and returns `PolicyViolationList` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_evaluate_diagram_pb(data: *const u8, len: usize) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::evaluate_diagram_pb(bytes).map_err(map_facade_err)
    })
}

/// Runs both graph integrity validation and Rego policy evaluation in one call over
/// `EvaluateModelRequest` wire bytes, returning `AuditModelResponse` wire bytes.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_audit_model_pb(data: *const u8, len: usize) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(data, len)?;
        facade::audit_model_pb(bytes).map_err(map_facade_err)
    })
}

/// Returns bundled starter Rego v1 policies as `PolicyMap` wire bytes.
#[no_mangle]
pub extern "C" fn core_builtin_policies_pb() -> CoreBytesResult {
    wrap_bytes(|| Ok(facade::builtin_policies_pb()))
}

/// Formats `model.Model` wire bytes into canonical sorted UTF-8 `textproto`.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_model_proto_to_textproto(
    data: *const u8,
    len: usize,
) -> CoreStringResult {
    wrap_string(|| {
        let bytes = read_bytes(data, len)?;
        facade::model_proto_to_textproto(bytes).map_err(map_facade_err)
    })
}

/// Parses UTF-8 `textproto` into `model.Model` wire bytes.
///
/// # Safety
/// `text_ptr` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_model_textproto_to_proto(text_ptr: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        let text = unsafe { read_required_str(text_ptr, "text_ptr") }?;
        facade::model_textproto_to_proto(text).map_err(map_facade_err)
    })
}

/// Formats `model.Diagram` wire bytes into canonical sorted UTF-8 `textproto`.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_diagram_proto_to_textproto(
    data: *const u8,
    len: usize,
) -> CoreStringResult {
    wrap_string(|| {
        let bytes = read_bytes(data, len)?;
        facade::diagram_proto_to_textproto(bytes).map_err(map_facade_err)
    })
}

/// Parses UTF-8 `textproto` into `model.Diagram` wire bytes.
///
/// # Safety
/// `text_ptr` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_diagram_textproto_to_proto(
    text_ptr: *const c_char,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let text = unsafe { read_required_str(text_ptr, "text_ptr") }?;
        facade::diagram_textproto_to_proto(text).map_err(map_facade_err)
    })
}

/// Compiles `CompilePoliciesRequest` wire bytes into a reusable `CorePolicyEngine*` handle.
///
/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_policy_engine_new_pb(
    data: *const u8,
    len: usize,
) -> CoreEngineResult {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut CorePolicyEngine, String> {
        let bytes = read_bytes(data, len)?;
        let compiled = facade::compile_policy_engine_pb(bytes).map_err(map_facade_err)?;
        Ok(Box::into_raw(Box::new(CorePolicyEngine(compiled))))
    }));

    match res {
        Ok(Ok(handle)) => CoreEngineResult {
            handle,
            error: ptr::null_mut(),
        },
        Ok(Err(err)) => CoreEngineResult {
            handle: ptr::null_mut(),
            error: to_c_string(err),
        },
        Err(_) => CoreEngineResult {
            handle: ptr::null_mut(),
            error: to_c_string("internal FFI panic".into()),
        },
    }
}

/// Audits `model.Model` wire bytes using a pre-compiled `CorePolicyEngine*`, returning
/// `AuditModelResponse` wire bytes.
///
/// # Safety
/// `engine` must be a valid live `CorePolicyEngine*` (or null, which returns an error),
/// and if `len > 0`, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_policy_engine_audit_model_pb(
    engine: *const CorePolicyEngine,
    data: *const u8,
    len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        if engine.is_null() {
            return Err("null pointer passed for 'engine'".to_string());
        }
        let engine_ref = unsafe { &(*engine).0 };
        let bytes = read_bytes(data, len)?;
        facade::compiled_engine_audit_model_pb(engine_ref, bytes).map_err(map_facade_err)
    })
}

// ============================================================================
// Deprecated v0.1 JSON C-ABI Exports (Retained During Downstream Cutover)
// ============================================================================

#[allow(deprecated)]
#[no_mangle]
pub extern "C" fn core_merge_classification(a: u32, b: u32) -> u32 {
    facade::merge_classification(a, b)
}

#[allow(deprecated)]
#[no_mangle]
pub extern "C" fn core_decode_classification_json(raw: u32) -> CoreStringResult {
    wrap_string(|| facade::decode_classification_json(raw).map_err(map_facade_err))
}

/// # Safety
/// `model_json` must be a valid NUL-terminated UTF-8 string (or null, which returns an error).
#[allow(deprecated)]
#[no_mangle]
pub unsafe extern "C" fn core_validate_model_json(model_json: *const c_char) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(model_json, "model_json") }?;
        facade::validate_model_json(json).map_err(map_facade_err)
    })
}

/// # Safety
/// `diagram_json` must be a valid NUL-terminated UTF-8 string.
#[allow(deprecated)]
#[no_mangle]
pub unsafe extern "C" fn core_validate_diagram_json(
    diagram_json: *const c_char,
) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        facade::validate_diagram_json(json).map_err(map_facade_err)
    })
}

/// # Safety
/// `diagram_json` must be a valid NUL-terminated UTF-8 string.
#[allow(deprecated)]
#[no_mangle]
pub unsafe extern "C" fn core_propagate_classifications_json(
    diagram_json: *const c_char,
) -> CoreStringResult {
    wrap_string(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        facade::propagate_classifications_json(json).map_err(map_facade_err)
    })
}

/// # Safety
/// Non-null pointers must be valid NUL-terminated UTF-8 strings.
#[allow(deprecated)]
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

/// # Safety
/// Non-null pointers must be valid NUL-terminated UTF-8 strings.
#[allow(deprecated)]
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

#[allow(deprecated)]
#[no_mangle]
pub extern "C" fn core_builtin_policies_json() -> CoreStringResult {
    wrap_string(|| facade::builtin_policies_json().map_err(map_facade_err))
}

/// # Safety
/// `model_json` must be a valid NUL-terminated UTF-8 string.
#[allow(deprecated)]
#[no_mangle]
pub unsafe extern "C" fn core_model_json_to_proto(model_json: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        let json = unsafe { read_required_str(model_json, "model_json") }?;
        facade::model_json_to_proto(json).map_err(map_facade_err)
    })
}

/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[allow(deprecated)]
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

/// # Safety
/// `diagram_json` must be a valid NUL-terminated UTF-8 string.
#[allow(deprecated)]
#[no_mangle]
pub unsafe extern "C" fn core_diagram_json_to_proto(
    diagram_json: *const c_char,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let json = unsafe { read_required_str(diagram_json, "diagram_json") }?;
        facade::diagram_json_to_proto(json).map_err(map_facade_err)
    })
}

/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[allow(deprecated)]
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

/// # Safety
/// `template_json` must be a valid NUL-terminated UTF-8 string.
#[allow(deprecated)]
#[no_mangle]
pub unsafe extern "C" fn core_template_json_to_proto(
    template_json: *const c_char,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let json = unsafe { read_required_str(template_json, "template_json") }?;
        facade::template_json_to_proto(json).map_err(map_facade_err)
    })
}

/// # Safety
/// If `len > 0`, `data` must point to `len` valid readable bytes.
#[allow(deprecated)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use engine::domain::{Caveat, Classification, Diagram, Flow, Model, Node, Sensitivity};
    use engine::proto::engine::{
        decode_audit_response, ProtoCompilePoliciesRequest, ProtoEvaluateModelRequest,
    };
    use engine::proto::{encode_model, ProtoMessage, ProtoModel};
    use std::collections::BTreeMap;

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

    unsafe fn take_bytes(res: CoreBytesResult) -> Result<Vec<u8>, String> {
        let out = if !res.error.is_null() {
            Err(unsafe { CStr::from_ptr(res.error) }
                .to_string_lossy()
                .into_owned())
        } else if res.len == 0 {
            Ok(Vec::new())
        } else {
            Ok(unsafe { slice::from_raw_parts(res.data, res.len) }.to_vec())
        };
        unsafe { core_bytes_result_free(res) };
        out
    }

    #[test]
    fn ffi_abi_version_and_null_safety() {
        assert_eq!(core_abi_version(), 2);

        let err = unsafe { take_string(core_validate_model_json(ptr::null())) }.unwrap_err();
        assert!(err.contains("null pointer"));

        let bytes_err = unsafe { take_bytes(core_validate_model_pb(ptr::null(), 8)) }.unwrap_err();
        assert!(bytes_err.contains("null pointer"));

        let engine_null_err =
            unsafe { take_bytes(core_policy_engine_audit_model_pb(ptr::null(), ptr::null(), 0)) }
                .unwrap_err();
        assert!(engine_null_err.contains("null pointer"));
    }

    #[test]
    fn ffi_protobuf_textproto_audit_and_engine_handle_roundtrip() {
        let pii = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii)
            .with_jurisdiction("eu");
        let mut d = Diagram::new("d1", "Main");
        d.add_node(Node::database("db", "DB").with_classification(pii));
        d.add_node(Node::server("api", "API"));
        d.add_flow(Flow::data("f1", "Leak", "db", "api").with_auth_required(false));

        let mut model = Model::new("m1", "Demo");
        model.add_diagram(d);

        let model_pb = encode_model(&model);

        // Proto -> Textproto -> Proto
        let txt_res = unsafe { core_model_proto_to_textproto(model_pb.as_ptr(), model_pb.len()) };
        let txt = unsafe { take_string(txt_res) }.unwrap();
        assert!(txt.contains("SENSITIVITY_RESTRICTED"));

        let txt_c = CString::new(txt.clone()).unwrap();
        let pb_roundtrip =
            unsafe { take_bytes(core_model_textproto_to_proto(txt_c.as_ptr())) }.unwrap();
        let txt_again = unsafe {
            take_string(core_model_proto_to_textproto(
                pb_roundtrip.as_ptr(),
                pb_roundtrip.len(),
            ))
        }
        .unwrap();
        assert_eq!(txt, txt_again);

        // Single-call `core_audit_model_pb`
        let req_bytes = ProtoEvaluateModelRequest {
            model: Some(ProtoModel::from(&model)),
            include_builtins: true,
            extra_policies: BTreeMap::new(),
            metadata_catalog: None,
        }
        .encode_to_vec();

        let audit_bytes =
            unsafe { take_bytes(core_audit_model_pb(req_bytes.as_ptr(), req_bytes.len())) }
                .unwrap();
        let (issues, violations) = decode_audit_response(&audit_bytes).unwrap();
        assert!(issues.is_empty());
        assert!(violations
            .iter()
            .any(|v| v.rule_id == "classification_security.unauthenticated_sensitive_flow"));

        // Reusable `CorePolicyEngine*` handle
        let compile_bytes = ProtoCompilePoliciesRequest {
            include_builtins: true,
            extra_policies: BTreeMap::new(),
            metadata_catalog: None,
        }
        .encode_to_vec();

        let eng_res =
            unsafe { core_policy_engine_new_pb(compile_bytes.as_ptr(), compile_bytes.len()) };
        assert!(eng_res.error.is_null());
        assert!(!eng_res.handle.is_null());

        let handle_audit = unsafe {
            take_bytes(core_policy_engine_audit_model_pb(
                eng_res.handle,
                model_pb.as_ptr(),
                model_pb.len(),
            ))
        }
        .unwrap();
        unsafe { core_policy_engine_free(eng_res.handle) };
        assert_eq!(audit_bytes, handle_audit);
    }
}
