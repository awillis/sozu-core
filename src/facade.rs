//! Coarse-grained, cross-language facade over the core engine.
//!
//! Primary entry points use binary Protocol Buffers (`*_pb`) and canonical
//! Protobuf TextFormat (`*_textproto`) so FFI, WASM, and service callers pay
//! serialization cost once per logical operation with zero intermediate JSON.

#[cfg(feature = "policy")]
use std::collections::BTreeMap;

use thiserror::Error;

use crate::core::classification::{Classification, LegacyClassificationBits};
use crate::graph::{
    propagate_classifications, propagate_model_classifications, validate_diagram_integrity,
    validate_model,
};
use crate::model::{Diagram, Model, Template};
#[cfg(feature = "policy")]
use crate::policy::{builtins, CompiledPolicyEngine, PolicyEngine, PolicyError};
use crate::proto::engine::{
    encode_graph_issues, encode_propagated_classifications,
    encode_propagated_model_classifications,
};
#[cfg(feature = "policy")]
use crate::proto::engine::{
    decode_compile_policies_request, decode_evaluate_diagram_request,
    decode_evaluate_model_request, encode_audit_response, encode_policy_map,
    encode_policy_violations,
};
use crate::proto::{
    decode_diagram, decode_model, decode_template, diagram_from_textproto, diagram_to_textproto,
    encode_diagram, encode_model, encode_template, model_from_textproto, model_to_textproto,
    ProtoError,
};

/// Monotonic C-ABI / wire schema version for dynamic `libsozu_ffi` loaders.
pub const CORE_ABI_VERSION: u32 = 2;

#[derive(Debug, Error)]
pub enum FacadeError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protobuf error: {0}")]
    Proto(#[from] ProtoError),
    #[cfg(feature = "policy")]
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
}

/// Returns the monotonic ABI version (`2` for Phase 7.5A Protobuf-first v2).
pub const fn abi_version() -> u32 {
    CORE_ABI_VERSION
}

// ============================================================================
// Protobuf-First (`*_pb`) & Canonical `textproto` Entry Points
// ============================================================================

/// Validates a `model.Model` binary Protobuf payload and returns `GraphIssueList` wire bytes.
pub fn validate_model_pb(model_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let model = decode_model(model_bytes)?;
    let issues = validate_model(&model);
    Ok(encode_graph_issues(&issues))
}

/// Validates a `model.Diagram` binary Protobuf payload and returns `GraphIssueList` wire bytes.
pub fn validate_diagram_pb(diagram_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let diagram = decode_diagram(diagram_bytes)?;
    let issues = validate_diagram_integrity(&diagram);
    Ok(encode_graph_issues(&issues))
}

/// Propagates classifications within a `model.Diagram` payload and returns
/// `PropagateClassificationsResponse` wire bytes.
pub fn propagate_classifications_pb(diagram_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let diagram = decode_diagram(diagram_bytes)?;
    let effective = propagate_classifications(&diagram);
    Ok(encode_propagated_classifications(&effective))
}

/// Propagates classifications across an entire `model.Model` payload (including cross-diagram ports)
/// and returns `PropagateModelClassificationsResponse` wire bytes.
pub fn propagate_model_classifications_pb(model_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let model = decode_model(model_bytes)?;
    let effective = propagate_model_classifications(&model);
    Ok(encode_propagated_model_classifications(&effective))
}

/// Converts `model.Model` wire bytes into canonical sorted `textproto`.
pub fn model_proto_to_textproto(model_bytes: &[u8]) -> Result<String, FacadeError> {
    let model = decode_model(model_bytes)?;
    Ok(model_to_textproto(&model))
}

/// Parses `textproto` into canonical `model.Model` wire bytes.
pub fn model_textproto_to_proto(textproto: &str) -> Result<Vec<u8>, FacadeError> {
    let model = model_from_textproto(textproto)?;
    Ok(encode_model(&model))
}

/// Converts `model.Diagram` wire bytes into canonical sorted `textproto`.
pub fn diagram_proto_to_textproto(diagram_bytes: &[u8]) -> Result<String, FacadeError> {
    let diagram = decode_diagram(diagram_bytes)?;
    Ok(diagram_to_textproto(&diagram))
}

/// Parses `textproto` into canonical `model.Diagram` wire bytes.
pub fn diagram_textproto_to_proto(textproto: &str) -> Result<Vec<u8>, FacadeError> {
    let diagram = diagram_from_textproto(textproto)?;
    Ok(encode_diagram(&diagram))
}

/// Evaluates Rego policies over an `EvaluateDiagramRequest` payload and returns
/// `PolicyViolationList` wire bytes.
#[cfg(feature = "policy")]
pub fn evaluate_diagram_pb(req_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let req = decode_evaluate_diagram_request(req_bytes)?;
    let engine = build_engine_from_parts(req.include_builtins, req.extra_policies, req.metadata_catalog);
    let violations = engine.evaluate_diagram(&req.diagram)?;
    Ok(encode_policy_violations(&violations))
}

/// Evaluates Rego policies over an `EvaluateModelRequest` payload and returns
/// `PolicyViolationList` wire bytes.
#[cfg(feature = "policy")]
pub fn evaluate_model_pb(req_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let req = decode_evaluate_model_request(req_bytes)?;
    let engine = build_engine_from_parts(req.include_builtins, req.extra_policies, req.metadata_catalog);
    let violations = engine.evaluate_model(&req.model)?;
    Ok(encode_policy_violations(&violations))
}

/// Runs both graph integrity validation and Rego policy evaluation in a single pass
/// over an `EvaluateModelRequest` payload, returning `AuditModelResponse` wire bytes.
#[cfg(feature = "policy")]
pub fn audit_model_pb(req_bytes: &[u8]) -> Result<Vec<u8>, FacadeError> {
    let req = decode_evaluate_model_request(req_bytes)?;
    let issues = validate_model(&req.model);
    let engine = build_engine_from_parts(req.include_builtins, req.extra_policies, req.metadata_catalog);
    let violations = engine.evaluate_model(&req.model)?;
    Ok(encode_audit_response(&issues, &violations))
}

/// Returns bundled starter Rego v1 policies as `PolicyMap` wire bytes.
#[cfg(feature = "policy")]
pub fn builtin_policies_pb() -> Vec<u8> {
    let map: BTreeMap<String, String> = builtins::builtin_policies()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    encode_policy_map(&map)
}

/// Compiles a `CompilePoliciesRequest` payload into a reusable `CompiledPolicyEngine`.
#[cfg(feature = "policy")]
pub fn compile_policy_engine_pb(req_bytes: &[u8]) -> Result<CompiledPolicyEngine, FacadeError> {
    let req = decode_compile_policies_request(req_bytes)?;
    let engine = build_engine_from_parts(req.include_builtins, req.extra_policies, req.metadata_catalog);
    Ok(engine.compile()?)
}

/// Audits a `model.Model` payload against a pre-compiled `CompiledPolicyEngine`
/// without reparsing base Rego policies, returning `AuditModelResponse` wire bytes.
#[cfg(feature = "policy")]
pub fn compiled_engine_audit_model_pb(
    engine: &CompiledPolicyEngine,
    model_bytes: &[u8],
) -> Result<Vec<u8>, FacadeError> {
    let model = decode_model(model_bytes)?;
    let (issues, violations) = engine.audit_model(&model)?;
    Ok(encode_audit_response(&issues, &violations))
}

#[cfg(feature = "policy")]
fn build_engine_from_parts(
    include_builtins: bool,
    extra_policies: BTreeMap<String, String>,
    metadata_catalog: Option<crate::core::finding::RuleMetadataCatalog>,
) -> PolicyEngine {
    let mut engine = if include_builtins {
        PolicyEngine::with_builtins()
    } else {
        PolicyEngine::new()
    };
    for (id, src) in extra_policies {
        engine.add_policy(id, src);
    }
    if let Some(catalog) = metadata_catalog {
        engine.set_metadata_catalog(catalog);
    }
    engine
}

// ============================================================================
// Transition JSON Wrappers (Deprecated — Scheduled for Removal Post-Cutover)
// ============================================================================

/// Legacy High-Water-Mark merge of two raw v0.1 32-bit `DataClassification` vectors.
#[deprecated(note = "use structured Classification::merge and Protobuf-first *_pb APIs")]
pub const fn merge_classification(a: u32, b: u32) -> u32 {
    LegacyClassificationBits::merge_raw(a, b)
}

/// Decodes a legacy raw v0.1 32-bit `DataClassification` vector into JSON.
#[deprecated(note = "use structured Classification and Protobuf-first *_pb APIs")]
pub fn decode_classification_json(raw: u32) -> Result<String, FacadeError> {
    let decoded = Classification::from_legacy_u32(raw).decode();
    Ok(serde_json::to_string(&decoded)?)
}

/// Validates a JSON-encoded `Model` and returns a JSON array of `GraphIssue`.
#[deprecated(note = "use validate_model_pb")]
pub fn validate_model_json(model_json: &str) -> Result<String, FacadeError> {
    let model = Model::from_json(model_json)?;
    let issues = validate_model(&model);
    Ok(serde_json::to_string(&issues)?)
}

/// Validates a JSON-encoded `Diagram` and returns a JSON array of `GraphIssue`.
#[deprecated(note = "use validate_diagram_pb")]
pub fn validate_diagram_json(diagram_json: &str) -> Result<String, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    let issues = validate_diagram_integrity(&diagram);
    Ok(serde_json::to_string(&issues)?)
}

/// Propagates HWM classifications across flows in a JSON-encoded `Diagram`
/// and returns a JSON map of `node_id -> Classification`.
#[deprecated(note = "use propagate_classifications_pb")]
pub fn propagate_classifications_json(diagram_json: &str) -> Result<String, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    let effective = propagate_classifications(&diagram);
    Ok(serde_json::to_string(&effective)?)
}

/// Encodes a JSON `Model` into canonical Protocol Buffers wire bytes.
#[deprecated(note = "use model_textproto_to_proto or native Protobuf")]
pub fn model_json_to_proto(model_json: &str) -> Result<Vec<u8>, FacadeError> {
    let model = Model::from_json(model_json)?;
    Ok(encode_model(&model))
}

/// Decodes Protocol Buffers wire bytes into a canonical JSON `Model`.
#[deprecated(note = "use model_proto_to_textproto or native Protobuf")]
pub fn model_proto_to_json(bytes: &[u8]) -> Result<String, FacadeError> {
    let model = decode_model(bytes)?;
    Ok(model.to_json()?)
}

/// Encodes a JSON `Diagram` into canonical Protocol Buffers wire bytes.
#[deprecated(note = "use diagram_textproto_to_proto or native Protobuf")]
pub fn diagram_json_to_proto(diagram_json: &str) -> Result<Vec<u8>, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    Ok(encode_diagram(&diagram))
}

/// Decodes Protocol Buffers wire bytes into a canonical JSON `Diagram`.
#[deprecated(note = "use diagram_proto_to_textproto or native Protobuf")]
pub fn diagram_proto_to_json(bytes: &[u8]) -> Result<String, FacadeError> {
    let diagram = decode_diagram(bytes)?;
    Ok(diagram.to_json()?)
}

/// Encodes a JSON `Template` into canonical Protocol Buffers wire bytes.
#[deprecated(note = "use native Protobuf")]
pub fn template_json_to_proto(template_json: &str) -> Result<Vec<u8>, FacadeError> {
    let template = Template::from_json(template_json)?;
    Ok(encode_template(&template))
}

/// Decodes Protocol Buffers wire bytes into a canonical JSON `Template`.
#[deprecated(note = "use native Protobuf")]
pub fn template_proto_to_json(bytes: &[u8]) -> Result<String, FacadeError> {
    let template = decode_template(bytes)?;
    Ok(template.to_json()?)
}

#[cfg(feature = "policy")]
#[deprecated(note = "use evaluate_diagram_pb")]
pub fn evaluate_diagram_json(
    diagram_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<&str>,
) -> Result<String, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    let engine = build_json_engine(include_builtins, extra_policies_json)?;
    let violations = engine.evaluate_diagram(&diagram)?;
    Ok(serde_json::to_string(&violations)?)
}

#[cfg(feature = "policy")]
#[deprecated(note = "use evaluate_model_pb or audit_model_pb")]
pub fn evaluate_model_json(
    model_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<&str>,
) -> Result<String, FacadeError> {
    let model = Model::from_json(model_json)?;
    let engine = build_json_engine(include_builtins, extra_policies_json)?;
    let violations = engine.evaluate_model(&model)?;
    Ok(serde_json::to_string(&violations)?)
}

#[cfg(feature = "policy")]
#[deprecated(note = "use builtin_policies_pb")]
pub fn builtin_policies_json() -> Result<String, FacadeError> {
    let map: BTreeMap<&str, &str> = builtins::builtin_policies().into_iter().collect();
    Ok(serde_json::to_string(&map)?)
}

#[cfg(feature = "policy")]
fn build_json_engine(
    include_builtins: bool,
    extra_policies_json: Option<&str>,
) -> Result<PolicyEngine, FacadeError> {
    let mut engine = if include_builtins {
        PolicyEngine::with_builtins()
    } else {
        PolicyEngine::new()
    };

    if let Some(raw) = extra_policies_json {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let map: BTreeMap<String, String> = serde_json::from_str(trimmed)?;
            for (id, src) in map {
                engine.add_policy(id, src);
            }
        }
    }

    Ok(engine)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::classification::{Caveat, Sensitivity};
    use crate::core::flow::Flow;
    use crate::core::node::Node;
    use crate::proto::engine::{decode_graph_issues, decode_propagated_classifications};

    #[test]
    fn protobuf_and_textproto_facade_roundtrip() {
        assert_eq!(abi_version(), 2);

        let cls = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii)
            .with_jurisdiction("eu");

        let mut d = Diagram::new("d1", "Main");
        d.add_node(Node::database("db1", "DB").with_classification(cls));
        d.add_node(Node::server("s1", "API"));
        d.add_flow(Flow::data("f1", "Read", "db1", "s1").with_auth_required(true));

        let diag_pb = encode_diagram(&d);
        let prop_pb = propagate_classifications_pb(&diag_pb).unwrap();
        let propagated = decode_propagated_classifications(&prop_pb).unwrap();
        assert_eq!(propagated["s1"].sensitivity(), Sensitivity::Restricted);
        assert!(propagated["s1"].has_caveat(Caveat::Pii));

        let mut model = Model::new("m1", "Demo");
        model.add_diagram(d);

        let model_pb = encode_model(&model);
        let issues_pb = validate_model_pb(&model_pb).unwrap();
        assert!(decode_graph_issues(&issues_pb).unwrap().is_empty());

        let textproto = model_proto_to_textproto(&model_pb).unwrap();
        let roundtrip_pb = model_textproto_to_proto(&textproto).unwrap();
        assert_eq!(
            model_proto_to_textproto(&roundtrip_pb).unwrap(),
            textproto
        );
    }

    #[cfg(feature = "policy")]
    #[test]
    fn protobuf_audit_and_compiled_engine_facade() {
        use prost::Message;
        use crate::proto::engine::{
            decode_audit_response, ProtoCompilePoliciesRequest, ProtoEvaluateModelRequest,
        };
        use crate::proto::ProtoModel;

        let secret = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii);
        let mut d = Diagram::new("d1", "Leak");
        d.add_node(Node::database("db", "DB").with_classification(secret));
        d.add_node(Node::server("api", "API"));
        d.add_flow(Flow::data("f1", "Unauth", "db", "api").with_auth_required(false));

        let mut model = Model::new("m1", "Audit Test");
        model.add_diagram(d);

        let eval_req = ProtoEvaluateModelRequest {
            model: Some(ProtoModel::from(&model)),
            include_builtins: true,
            extra_policies: BTreeMap::new(),
            metadata_catalog: None,
        };
        let audit_pb = audit_model_pb(&eval_req.encode_to_vec()).unwrap();
        let (issues, violations) = decode_audit_response(&audit_pb).unwrap();
        assert!(issues.is_empty());
        assert!(violations.len() >= 2);
        assert!(violations[0].fingerprint.starts_with("sha256:"));

        let compile_req = ProtoCompilePoliciesRequest {
            include_builtins: true,
            extra_policies: BTreeMap::new(),
            metadata_catalog: None,
        };
        let compiled = compile_policy_engine_pb(&compile_req.encode_to_vec()).unwrap();
        let audit_pb_2 = compiled_engine_audit_model_pb(&compiled, &encode_model(&model)).unwrap();
        assert_eq!(audit_pb, audit_pb_2);
    }
}
