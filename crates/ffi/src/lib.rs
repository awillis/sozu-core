//! Panic-safe Protobuf-first `core_*` C-ABI bridge for `sozu-core` (`libsozu_ffi`).
//!
//! All entry points accept and return binary Protocol Buffers (`*_pb`) or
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

/// Result envelope for C-ABI functions returning a UTF-8 `textproto` string.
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

/// Returns the monotonic C-ABI version (`1`).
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

/// Computes pure-Rust FarmHash64 over `data[..len]`.
/// Guards `len == 0` and null pointers by hashing `&[]` with zero UB.
/// Additive export keeping `CORE_ABI_VERSION == 1`.
///
/// # Safety
/// If `len > 0` and `data` is non-null, `data` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_farmhash64(data: *const u8, len: usize) -> u64 {
    if len == 0 || data.is_null() {
        return farmhash::hash64(&[]);
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    farmhash::hash64(slice)
}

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
    let res = catch_unwind(AssertUnwindSafe(
        || -> Result<*mut CorePolicyEngine, String> {
            let bytes = read_bytes(data, len)?;
            let compiled = facade::compile_policy_engine_pb(bytes).map_err(map_facade_err)?;
            Ok(Box::into_raw(Box::new(CorePolicyEngine(compiled))))
        },
    ));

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

/// Resolves layered TOML configuration (`ResolveConfigRequest` wire bytes) and returns
/// `ResolveConfigResponse` wire bytes.
///
/// # Safety
/// If `req_len > 0`, `req_data` must point to `req_len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_resolve_config_pb(
    req_data: *const u8,
    req_len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(req_data, req_len)?;
        facade::resolve_config_pb(bytes).map_err(map_facade_err)
    })
}

/// Atomically updates the sparse user UI delta TOML (`PatchUserConfigRequest` wire bytes)
/// and returns the freshly re-resolved `ResolveConfigResponse` wire bytes.
///
/// # Safety
/// If `req_len > 0`, `req_data` must point to `req_len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_patch_user_config_pb(
    req_data: *const u8,
    req_len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(req_data, req_len)?;
        facade::patch_user_config_pb(bytes).map_err(map_facade_err)
    })
}

// ============================================================================
// Portable Single-Model `.sozu` SQLite Container (Opt-In `sqlite` Feature, ABI v1)
// ============================================================================

/// Saves a `SaveSozuRequest` Protobuf envelope to `path_utf8`, returning `SozuFileSummary` bytes.
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 string (or null), and if `len > 0`,
/// `req_pb` must point to `len` valid readable bytes.
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
#[no_mangle]
pub unsafe extern "C" fn core_sozu_save_file_pb(
    path_utf8: *const c_char,
    req_pb: *const u8,
    len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let path = unsafe { read_required_str(path_utf8, "path_utf8")? };
        let bytes = read_bytes(req_pb, len)?;
        engine::sqlite::save_sozu_file_pb(std::path::Path::new(path), bytes)
            .map_err(|e| e.to_string())
    })
}

/// Loads a `.sozu` file at `path_utf8` and returns `SozuDocument` wire bytes.
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 string (or null).
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
#[no_mangle]
pub unsafe extern "C" fn core_sozu_load_file_pb(path_utf8: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        let path = unsafe { read_required_str(path_utf8, "path_utf8")? };
        engine::sqlite::load_sozu_file_pb(std::path::Path::new(path)).map_err(|e| e.to_string())
    })
}

/// Inspects a `.sozu` file header/metadata and returns `SozuFileSummary` wire bytes.
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 string (or null).
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
#[no_mangle]
pub unsafe extern "C" fn core_sozu_inspect_file_pb(path_utf8: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        let path = unsafe { read_required_str(path_utf8, "path_utf8")? };
        engine::sqlite::inspect_sozu_file_pb(std::path::Path::new(path)).map_err(|e| e.to_string())
    })
}

/// Validates a `.sozu` file (magic, `application_id`, `user_version`, FKs, and graph integrity).
///
/// # Safety
/// `path_utf8` must be a valid null-terminated UTF-8 string (or null).
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
#[no_mangle]
pub unsafe extern "C" fn core_sozu_validate_file_pb(path_utf8: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        let path = unsafe { read_required_str(path_utf8, "path_utf8")? };
        engine::sqlite::validate_sozu_file_pb(std::path::Path::new(path)).map_err(|e| e.to_string())
    })
}

/// Exports a `SaveSozuRequest` Protobuf envelope directly into raw `.sozu` SQLite bytes.
///
/// # Safety
/// If `len > 0`, `req_pb` must point to `len` valid readable bytes.
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
#[no_mangle]
pub unsafe extern "C" fn core_sozu_export_bytes_pb(
    req_pb: *const u8,
    len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(req_pb, len)?;
        engine::sqlite::export_sozu_bytes_pb(bytes).map_err(|e| e.to_string())
    })
}

/// Imports raw `.sozu` SQLite bytes and returns `SozuDocument` wire bytes.
///
/// # Safety
/// If `len > 0`, `sqlite_bytes` must point to `len` valid readable bytes.
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
#[no_mangle]
pub unsafe extern "C" fn core_sozu_import_bytes_pb(
    sqlite_bytes: *const u8,
    len: usize,
) -> CoreBytesResult {
    wrap_bytes(|| {
        let bytes = read_bytes(sqlite_bytes, len)?;
        engine::sqlite::import_sozu_bytes_pb(bytes).map_err(|e| e.to_string())
    })
}

/// Computes `ExportEdgeHwmResponse` wire bytes from an `ExportEdgeHwmRequest` protobuf payload.
///
/// # Safety
/// If `len > 0`, `req_pb` must point to `len` valid readable bytes.
#[no_mangle]
pub unsafe extern "C" fn core_export_edge_hwm_pb(req_pb: *const u8, len: usize) -> CoreBytesResult {
    wrap_bytes(|| {
        use engine::proto::generated::model::Classification as ProtoClassification;
        use engine::proto::generated::sozu::rpc::v1::{
            ExportEdgeHwmRequest, ExportEdgeHwmResponse,
        };
        use engine::proto::ProtoMessage;

        let bytes = read_bytes(req_pb, len)?;
        let req = ExportEdgeHwmRequest::decode(bytes).map_err(|e| e.to_string())?;
        let proto_model = req
            .model
            .ok_or_else(|| "missing required field: model".to_string())?;
        let model = engine::domain::Model::try_from(proto_model).map_err(|e| e.to_string())?;
        let (cls, taint) = engine::graph::propagate::export_edge_hwm(&model, &req.edge_id)
            .ok_or_else(|| format!("edge/flow '{}' not found in model", req.edge_id))?;
        let resp = ExportEdgeHwmResponse {
            edge_id: req.edge_id,
            exported_hwm: Some(ProtoClassification::from(&cls)),
            blast_radius_taint: taint,
        };
        Ok(resp.encode_to_vec())
    })
}

/// Parses a `sozu://` URI string into `ResolveModelUriResponse` wire bytes.
///
/// # Safety
/// `uri_utf8` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn core_resolve_model_uri_pb(uri_utf8: *const c_char) -> CoreBytesResult {
    wrap_bytes(|| {
        use engine::proto::generated::sozu::rpc::v1::ResolveModelUriResponse;
        use engine::proto::ProtoMessage;

        let uri = unsafe { read_required_str(uri_utf8, "uri_utf8") }?;
        let parsed = engine::core::uri::SozuUri::parse(uri).map_err(|e| e.to_string())?;
        let resp = ResolveModelUriResponse {
            authority: parsed.authority,
            model_id: parsed.model_id,
            entity_kind: parsed.entity_kind.unwrap_or_default(),
            entity_id: parsed.entity_id.unwrap_or_default(),
            revision: parsed.revision.unwrap_or_default(),
        };
        Ok(resp.encode_to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::domain::{
        Caveat, Classification, ConfigKeyDescriptor, ConfigValue, Diagram, Flow, Model, Node,
        Sensitivity, SourceKind,
    };
    use engine::proto::engine::{
        decode_audit_response, decode_resolve_config_response, ProtoCompilePoliciesRequest,
        ProtoConfigKeyDescriptor, ProtoConfigValue, ProtoEvaluateModelRequest,
        ProtoPatchUserConfigRequest, ProtoResolveConfigRequest,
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
        assert_eq!(core_abi_version(), 1);

        let err = unsafe { take_bytes(core_model_textproto_to_proto(ptr::null())) }.unwrap_err();
        assert!(err.contains("null pointer"));

        let bytes_err = unsafe { take_bytes(core_validate_model_pb(ptr::null(), 8)) }.unwrap_err();
        assert!(bytes_err.contains("null pointer"));

        let engine_null_err = unsafe {
            take_bytes(core_policy_engine_audit_model_pb(
                ptr::null(),
                ptr::null(),
                0,
            ))
        }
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

    #[test]
    fn ffi_farmhash64_handles_empty_null_and_bytes() {
        let empty_null = unsafe { core_farmhash64(ptr::null(), 0) };
        let non_zero_null = unsafe { core_farmhash64(ptr::null(), 16) };
        let empty_slice = farmhash::hash64(&[]);
        assert_eq!(empty_null, empty_slice);
        assert_eq!(non_zero_null, empty_slice);

        let sample = b"sozu-model-id";
        let got = unsafe { core_farmhash64(sample.as_ptr(), sample.len()) };
        assert_eq!(got, farmhash::hash64(sample));
    }

    #[test]
    fn ffi_resolve_and_patch_user_config_pb_roundtrip() {
        let temp_dir = tempfile::tempdir().unwrap();
        let temp_root = temp_dir.path();
        let ws_dir = temp_root.join("ws");
        let user_delta = temp_root.join("user.toml");
        std::fs::create_dir_all(ws_dir.join(".sozu")).unwrap();
        std::fs::write(
            ws_dir.join(".sozu/config.toml"),
            "[ext]\ntheme = \"workspace_light\"\n",
        )
        .unwrap();

        let ext_desc = ConfigKeyDescriptor::new("ext.theme", ConfigValue::String("dark".into()))
            .ui_editable(true)
            .with_env("SOZU_EXT_THEME");

        let resolve_req = ProtoResolveConfigRequest {
            workspace_dir: ws_dir.to_string_lossy().into_owned(),
            base_config_path: String::new(),
            user_base_path: String::new(),
            user_delta_path: user_delta.to_string_lossy().into_owned(),
            extension_descriptors: vec![ProtoConfigKeyDescriptor::from(&ext_desc)],
            disable_env_overrides: true,
        };
        let req_pb = resolve_req.encode_to_vec();
        let resp_pb =
            unsafe { take_bytes(core_resolve_config_pb(req_pb.as_ptr(), req_pb.len())) }.unwrap();
        let decoded = decode_resolve_config_response(&resp_pb).unwrap();
        let theme_entry = decoded
            .entries
            .iter()
            .find(|e| e.key == "ext.theme")
            .unwrap();
        assert_eq!(
            theme_entry.effective_value,
            ConfigValue::String("workspace_light".into())
        );
        assert!(matches!(theme_entry.source, SourceKind::Workspace(_)));

        // Patch via `core_patch_user_config_pb`
        let mut updates = BTreeMap::new();
        updates.insert(
            "ext.theme".to_string(),
            ProtoConfigValue::from(&ConfigValue::String("user_custom".into())),
        );
        let patch_req = ProtoPatchUserConfigRequest {
            context: Some(resolve_req),
            updates,
            reset_keys: Vec::new(),
        };
        let patch_pb = patch_req.encode_to_vec();
        let patched_resp_pb =
            unsafe { take_bytes(core_patch_user_config_pb(patch_pb.as_ptr(), patch_pb.len())) }
                .unwrap();
        let patched = decode_resolve_config_response(&patched_resp_pb).unwrap();
        let updated_theme = patched
            .entries
            .iter()
            .find(|e| e.key == "ext.theme")
            .unwrap();
        assert_eq!(
            updated_theme.effective_value,
            ConfigValue::String("user_custom".into())
        );
        assert_eq!(
            updated_theme.inherited_value,
            ConfigValue::String("workspace_light".into())
        );
        assert!(matches!(updated_theme.source, SourceKind::UserUiDelta(_)));
    }

    #[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
    #[test]
    fn ffi_sozu_sqlite_file_and_bytes_roundtrip() {
        use engine::proto::engine::{
            decode_graph_issues, ProtoSaveSozuRequest, ProtoSozuClientBlob, ProtoSozuDocument,
            ProtoSozuFileSummary, ProtoSozuStencilLibrary,
        };
        use engine::proto::{ProtoMessage, ProtoModel};

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("ffi_roundtrip.sozu");
        let c_path = CString::new(file_path.to_str().unwrap()).unwrap();

        let mut model = Model::new("m-ffi", "FFI SQLite Model");
        let mut d = Diagram::new("d1", "Main");
        d.add_node(Node::database("db", "DB"));
        d.add_node(Node::server("api", "API"));
        d.add_flow(Flow::data("f1", "Query", "api", "db").with_auth_required(true));
        model.add_diagram(d);

        let doc = ProtoSozuDocument {
            model: Some(ProtoModel::from(&model)),
            stencil_libraries: vec![ProtoSozuStencilLibrary {
                id: "lib-core".into(),
                name: "Core".into(),
                version: "1.0.0".into(),
                enabled: true,
                ..Default::default()
            }],
            client_blobs: vec![ProtoSozuClientBlob {
                namespace: "dev.sozu.studio".into(),
                scope_kind: "model".into(),
                key: "layout.textproto".into(),
                content_type: "text/x-protobuf-text".into(),
                encoding: "utf8".into(),
                payload: b"layout{}".to_vec(),
                ..Default::default()
            }],
            producer: "sozu-ffi-test/0.1.3".into(),
            ..Default::default()
        };
        let req_pb = ProtoSaveSozuRequest {
            document: Some(doc),
        }
        .encode_to_vec();

        // 1. core_sozu_save_file_pb
        let save_pb = unsafe {
            take_bytes(core_sozu_save_file_pb(
                c_path.as_ptr(),
                req_pb.as_ptr(),
                req_pb.len(),
            ))
        }
        .unwrap();
        let saved = ProtoSozuFileSummary::decode(save_pb.as_slice()).unwrap();
        assert_eq!(saved.model_id, "m-ffi");
        assert_eq!(saved.stencil_library_count, 1);
        assert_eq!(saved.client_blob_count, 1);

        // 2. core_sozu_inspect_file_pb
        let inspect_pb = unsafe { take_bytes(core_sozu_inspect_file_pb(c_path.as_ptr())) }.unwrap();
        let inspected = ProtoSozuFileSummary::decode(inspect_pb.as_slice()).unwrap();
        assert_eq!(inspected, saved);

        // 3. core_sozu_validate_file_pb
        let validate_pb =
            unsafe { take_bytes(core_sozu_validate_file_pb(c_path.as_ptr())) }.unwrap();
        assert!(decode_graph_issues(&validate_pb).unwrap().is_empty());

        // 4. core_sozu_load_file_pb
        let load_pb = unsafe { take_bytes(core_sozu_load_file_pb(c_path.as_ptr())) }.unwrap();
        let loaded = ProtoSozuDocument::decode(load_pb.as_slice()).unwrap();
        assert_eq!(loaded.stencil_libraries.len(), 1);
        assert_eq!(loaded.client_blobs.len(), 1);

        // 5. core_sozu_export_bytes_pb
        let exported =
            unsafe { take_bytes(core_sozu_export_bytes_pb(req_pb.as_ptr(), req_pb.len())) }
                .unwrap();
        assert_eq!(&exported[..16], b"SQLite format 3\0");

        // 6. core_sozu_import_bytes_pb
        let imported_pb =
            unsafe { take_bytes(core_sozu_import_bytes_pb(exported.as_ptr(), exported.len())) }
                .unwrap();
        let imported = ProtoSozuDocument::decode(imported_pb.as_slice()).unwrap();
        assert_eq!(imported.model.unwrap().id, "m-ffi");
        assert_eq!(imported.client_blobs.len(), 1);
    }
}
