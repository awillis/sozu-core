//! Coarse-grained, cross-language facade over `sozu-core`.
//!
//! Designed as the single entry point for FFI (`sozu-ffi`), WebAssembly (`sozu-wasm`),
//! and future bindings so callers pay serialization cost once per logical operation
//! rather than per UI frame.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::core::classification::DataClassification;
use crate::graph::{propagate_classifications, validate_diagram_integrity, validate_model};
use crate::model::{Diagram, Model, Template};
#[cfg(feature = "policy")]
use crate::policy::{builtins, PolicyEngine, PolicyError};
use crate::proto::{
    decode_diagram, decode_model, decode_template, encode_diagram, encode_model, encode_template,
    ProtoError,
};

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

/// High-Water-Mark merge of two raw 32-bit `DataClassification` vectors.
pub const fn merge_classification(a: u32, b: u32) -> u32 {
    DataClassification::new(a)
        .merge(DataClassification::new(b))
        .value()
}

/// Decodes a raw 32-bit `DataClassification` vector into JSON.
pub fn decode_classification_json(raw: u32) -> Result<String, FacadeError> {
    let decoded = DataClassification::new(raw).decode();
    Ok(serde_json::to_string(&decoded)?)
}

/// Validates a JSON-encoded `Model` (DAG + per-diagram structural integrity)
/// and returns a JSON array of `GraphIssue`.
pub fn validate_model_json(model_json: &str) -> Result<String, FacadeError> {
    let model = Model::from_json(model_json)?;
    let issues = validate_model(&model);
    Ok(serde_json::to_string(&issues)?)
}

/// Validates a JSON-encoded `Diagram` and returns a JSON array of `GraphIssue`.
pub fn validate_diagram_json(diagram_json: &str) -> Result<String, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    let issues = validate_diagram_integrity(&diagram);
    Ok(serde_json::to_string(&issues)?)
}

/// Propagates High-Water-Mark classifications across flows in a JSON-encoded `Diagram`
/// and returns a JSON map of `node_id -> u32`.
pub fn propagate_classifications_json(diagram_json: &str) -> Result<String, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    let effective: BTreeMap<String, u32> = propagate_classifications(&diagram)
        .into_iter()
        .map(|(id, dc)| (id, dc.value()))
        .collect();
    Ok(serde_json::to_string(&effective)?)
}

/// Encodes a JSON `Model` into canonical Protocol Buffers wire bytes.
pub fn model_json_to_proto(model_json: &str) -> Result<Vec<u8>, FacadeError> {
    let model = Model::from_json(model_json)?;
    Ok(encode_model(&model))
}

/// Decodes Protocol Buffers wire bytes into a canonical JSON `Model`.
pub fn model_proto_to_json(bytes: &[u8]) -> Result<String, FacadeError> {
    let model = decode_model(bytes)?;
    Ok(model.to_json()?)
}

/// Encodes a JSON `Diagram` into canonical Protocol Buffers wire bytes.
pub fn diagram_json_to_proto(diagram_json: &str) -> Result<Vec<u8>, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    Ok(encode_diagram(&diagram))
}

/// Decodes Protocol Buffers wire bytes into a canonical JSON `Diagram`.
pub fn diagram_proto_to_json(bytes: &[u8]) -> Result<String, FacadeError> {
    let diagram = decode_diagram(bytes)?;
    Ok(diagram.to_json()?)
}

/// Encodes a JSON `Template` into canonical Protocol Buffers wire bytes.
pub fn template_json_to_proto(template_json: &str) -> Result<Vec<u8>, FacadeError> {
    let template = Template::from_json(template_json)?;
    Ok(encode_template(&template))
}

/// Decodes Protocol Buffers wire bytes into a canonical JSON `Template`.
pub fn template_proto_to_json(bytes: &[u8]) -> Result<String, FacadeError> {
    let template = decode_template(bytes)?;
    Ok(template.to_json()?)
}

/// Evaluates Rego policies against a JSON-encoded `Diagram` and returns a JSON array
/// of `PolicyViolation`.
///
/// `extra_policies_json`, when provided and non-empty, must be a JSON object mapping
/// `policy_id -> rego_source`.
#[cfg(feature = "policy")]
pub fn evaluate_diagram_json(
    diagram_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<&str>,
) -> Result<String, FacadeError> {
    let diagram = Diagram::from_json(diagram_json)?;
    let engine = build_engine(include_builtins, extra_policies_json)?;
    let violations = engine.evaluate_diagram(&diagram)?;
    Ok(serde_json::to_string(&violations)?)
}

/// Evaluates Rego policies against every diagram in a JSON-encoded `Model` and returns
/// a JSON array of `PolicyViolation`.
#[cfg(feature = "policy")]
pub fn evaluate_model_json(
    model_json: &str,
    include_builtins: bool,
    extra_policies_json: Option<&str>,
) -> Result<String, FacadeError> {
    let model = Model::from_json(model_json)?;
    let engine = build_engine(include_builtins, extra_policies_json)?;
    let violations = engine.evaluate_model(&model)?;
    Ok(serde_json::to_string(&violations)?)
}

/// Returns the bundled starter Rego policies as a JSON object (`policy_id -> rego_source`).
#[cfg(feature = "policy")]
pub fn builtin_policies_json() -> Result<String, FacadeError> {
    let map: BTreeMap<&str, &str> = builtins::builtin_policies().into_iter().collect();
    Ok(serde_json::to_string(&map)?)
}

#[cfg(feature = "policy")]
fn build_engine(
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

    #[test]
    fn classification_facade_merge_and_decode() {
        let a = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Internal)
            .with_caveat(Caveat::Pii)
            .value();
        let b = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::FinancialPci)
            .value();

        let merged = merge_classification(a, b);
        let decoded_json = decode_classification_json(merged).expect("decode json");
        let parsed: serde_json::Value = serde_json::from_str(&decoded_json).unwrap();

        assert_eq!(parsed["sensitivity"], 3);
        assert_eq!(parsed["caveat_flags"], serde_json::json!(["pii", "financial_pci"]));
    }

    #[test]
    fn facade_proto_and_validation_roundtrip() {
        let mut d = Diagram::new("d1", "Main");
        d.add_node(Node::server("s1", "API"));
        d.add_node(Node::database("db1", "DB"));
        d.add_flow(Flow::data("f1", "Query", "s1", "db1").with_auth_required(true));

        let mut model = Model::new("m1", "Demo");
        model.add_diagram(d);

        let json = model.to_json().unwrap();
        let issues_json = validate_model_json(&json).unwrap();
        assert_eq!(issues_json, "[]");

        let pb = model_json_to_proto(&json).unwrap();
        let roundtrip_json = model_proto_to_json(&pb).unwrap();
        assert_eq!(Model::from_json(&roundtrip_json).unwrap(), model);
    }

    #[cfg(feature = "policy")]
    #[test]
    fn facade_policy_evaluation() {
        let secret = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii);
        let mut d = Diagram::new("d1", "Leak");
        d.add_node(Node::database("db", "DB").with_classification(secret));
        d.add_node(Node::server("api", "API"));
        d.add_flow(Flow::data("f1", "Unauth", "db", "api").with_auth_required(false));

        let violations_json = evaluate_diagram_json(&d.to_json().unwrap(), true, None).unwrap();
        let violations: serde_json::Value = serde_json::from_str(&violations_json).unwrap();
        assert!(violations.as_array().unwrap().len() >= 2);
    }
}
