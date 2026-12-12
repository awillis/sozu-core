//! Embedded Rego policy evaluation engine powered by `regorus`.

pub mod builtins;
pub mod input;

use std::collections::{BTreeMap, BTreeSet};

use regorus::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{Diagram, Model};
use crate::policy::input::PolicyInput;

/// Severity level for a Rego policy violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    #[default]
    Error,
    Critical,
}

/// Structured policy violation produced by Rego `deny` rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule_id: String,
    pub package: String,
    pub diagram_id: Option<String>,
    pub entity_id: Option<String>,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse or load Rego policy '{policy_id}': {message}")]
    LoadPolicy { policy_id: String, message: String },
    #[error("failed to serialize policy input: {0}")]
    SerializeInput(#[from] serde_json::Error),
    #[error("failed to evaluate Rego rule '{rule}': {message}")]
    Evaluate { rule: String, message: String },
}

/// Embedded Rego policy engine for evaluating Sozu diagrams and models.
#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    policies: BTreeMap<String, String>,
    rego_v0: bool,
}

impl PolicyEngine {
    /// Creates an empty Rego v1 policy engine.
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
            rego_v0: false,
        }
    }

    /// Creates a policy engine preloaded with Sozu's built-in starter policies.
    pub fn with_builtins() -> Self {
        let mut engine = Self::new();
        engine.add_builtin_policies();
        engine
    }

    /// Enables or disables Rego v0 syntax compatibility (defaults to Rego v1).
    pub fn with_rego_v0(mut self, rego_v0: bool) -> Self {
        self.rego_v0 = rego_v0;
        self
    }

    /// Registers all built-in starter policies.
    pub fn add_builtin_policies(&mut self) {
        for (id, source) in builtins::builtin_policies() {
            self.add_policy(id, source);
        }
    }

    /// Adds or replaces a Rego policy by ID/path.
    pub fn add_policy(&mut self, id: impl Into<String>, rego_source: impl Into<String>) {
        self.policies.insert(id.into(), rego_source.into());
    }

    /// Evaluates all registered policies plus any policies attached to `diagram.policies`.
    pub fn evaluate_diagram(&self, diagram: &Diagram) -> Result<Vec<PolicyViolation>, PolicyError> {
        let mut combined = self.policies.clone();
        for (id, source) in &diagram.policies {
            combined.insert(format!("diagram/{}/{id}", diagram.id), source.clone());
        }
        evaluate_policy_set(diagram, &combined, self.rego_v0)
    }

    /// Evaluates all registered policies, model-wide `model.policies`, and each
    /// diagram's local `diagram.policies` across every diagram in `model`.
    pub fn evaluate_model(&self, model: &Model) -> Result<Vec<PolicyViolation>, PolicyError> {
        let mut violations = Vec::new();
        for diagram in model.diagrams.values() {
            let mut combined = self.policies.clone();
            for (id, source) in &model.policies {
                combined.insert(format!("model/{}/{id}", model.id), source.clone());
            }
            for (id, source) in &diagram.policies {
                combined.insert(format!("diagram/{}/{id}", diagram.id), source.clone());
            }
            violations.extend(evaluate_policy_set(diagram, &combined, self.rego_v0)?);
        }
        violations.sort();
        Ok(violations)
    }
}

/// Stateless convenience helper for evaluating a diagram against an explicit map of policies.
pub fn evaluate_diagram_with_policies(
    diagram: &Diagram,
    policies: &BTreeMap<String, String>,
) -> Result<Vec<PolicyViolation>, PolicyError> {
    evaluate_policy_set(diagram, policies, false)
}

fn evaluate_policy_set(
    diagram: &Diagram,
    policies: &BTreeMap<String, String>,
    rego_v0: bool,
) -> Result<Vec<PolicyViolation>, PolicyError> {
    if policies.is_empty() {
        return Ok(Vec::new());
    }

    let mut engine = Engine::new();
    engine.set_rego_v0(rego_v0);

    let mut packages = BTreeSet::new();
    for (id, source) in policies {
        let pkg = engine
            .add_policy(id.clone(), source.clone())
            .map_err(|e| PolicyError::LoadPolicy {
                policy_id: id.clone(),
                message: e.to_string(),
            })?;
        packages.insert(pkg);
    }

    let input_json = PolicyInput::from_diagram(diagram).to_json()?;
    engine
        .set_input_json(&input_json)
        .map_err(|e| PolicyError::Evaluate {
            rule: "input".into(),
            message: e.to_string(),
        })?;

    let mut violations = Vec::new();
    for pkg in packages {
        let rule = format!("{pkg}.deny");
        let value = engine
            .eval_rule(rule.clone())
            .map_err(|e| PolicyError::Evaluate {
                rule: rule.clone(),
                message: e.to_string(),
            })?;

        let json_str = value.to_json_str().map_err(|e| PolicyError::Evaluate {
            rule: rule.clone(),
            message: e.to_string(),
        })?;

        // Undefined rules serialize as "undefined" or JSON null; skip gracefully.
        let trimmed = json_str.trim();
        if trimmed.is_empty() || trimmed == "undefined" || trimmed == "null" {
            continue;
        }

        let parsed: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| PolicyError::Evaluate {
                rule: rule.clone(),
                message: format!("unexpected JSON from Rego rule: {e} (raw: {trimmed})"),
            })?;

        extract_violations(&pkg, &diagram.id, &parsed, &mut violations);
    }

    violations.sort();
    Ok(violations)
}

fn extract_violations(
    package: &str,
    diagram_id: &str,
    value: &serde_json::Value,
    out: &mut Vec<PolicyViolation>,
) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(v) = parse_violation_item(package, diagram_id, item) {
                    out.push(v);
                }
            }
        }
        serde_json::Value::String(_) | serde_json::Value::Object(_) => {
            if let Some(v) = parse_violation_item(package, diagram_id, value) {
                out.push(v);
            }
        }
        _ => {}
    }
}

fn parse_violation_item(
    package: &str,
    diagram_id: &str,
    item: &serde_json::Value,
) -> Option<PolicyViolation> {
    match item {
        serde_json::Value::String(msg) => Some(PolicyViolation {
            rule_id: package.to_string(),
            package: package.to_string(),
            diagram_id: Some(diagram_id.to_string()),
            entity_id: None,
            severity: Severity::Error,
            message: msg.clone(),
        }),
        serde_json::Value::Object(map) => {
            let message = map
                .get("message")
                .or_else(|| map.get("msg"))
                .and_then(|v| v.as_str())
                .map(str::to_string)?;
            let rule_id = map
                .get("rule_id")
                .and_then(|v| v.as_str())
                .unwrap_or(package)
                .to_string();
            let entity_id = map
                .get("entity_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let severity = map
                .get("severity")
                .and_then(|v| v.as_str())
                .map(parse_severity)
                .unwrap_or(Severity::Error);

            Some(PolicyViolation {
                rule_id,
                package: package.to_string(),
                diagram_id: Some(diagram_id.to_string()),
                entity_id,
                severity,
                message,
            })
        }
        _ => None,
    }
}

fn parse_severity(raw: &str) -> Severity {
    match raw.to_ascii_lowercase().as_str() {
        "info" => Severity::Info,
        "warning" | "warn" => Severity::Warning,
        "critical" => Severity::Critical,
        _ => Severity::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::boundary::Boundary;
    use crate::core::classification::{Caveat, DataClassification, Sensitivity};
    use crate::core::flow::Flow;
    use crate::core::node::Node;

    #[test]
    fn builtins_pass_on_clean_authenticated_diagram() {
        let confidential_pii = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Confidential)
            .with_caveat(Caveat::Pii);

        let mut d = Diagram::new("d-clean", "Clean Architecture");
        d.add_boundary(Boundary::perimeter("b1", "VPC"));
        d.add_node(Node::client("n-client", "Web Client"));
        d.add_node(Node::server("n-api", "API Server"));
        d.add_node(Node::database("n-db", "User DB").with_classification(confidential_pii));
        d.add_flow(
            Flow::data("f1", "Client -> API", "n-client", "n-api")
                .with_auth_required(true)
                .with_classification(confidential_pii),
        );
        d.add_flow(
            Flow::data("f2", "API -> DB", "n-api", "n-db")
                .with_auth_required(true)
                .with_classification(confidential_pii),
        );

        let engine = PolicyEngine::with_builtins();
        let violations = engine.evaluate_diagram(&d).expect("evaluate clean diagram");
        assert!(violations.is_empty(), "expected no violations, got {violations:?}");
    }

    #[test]
    fn builtins_catch_connection_classification_and_boundary_violations() {
        let pii_secret = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii);

        let mut d = Diagram::new("d-bad", "Insecure Diagram");
        d.add_node(Node::database("db", "PII DB").with_classification(pii_secret));
        d.add_node(Node::client("ext", "Public Client"));
        // Unauthenticated flow carrying propagated Restricted + PII data to external client
        d.add_flow(Flow::data("f-leak", "Leak", "db", "ext").with_auth_required(false));
        // Dangling flow
        d.add_flow(Flow::data("f-dangling", "Broken", "db", "ghost"));
        // Missing source
        d.add_flow(Flow::data("f-nosrc", "No Source", "", "db"));

        let engine = PolicyEngine::with_builtins();
        let violations = engine.evaluate_diagram(&d).expect("evaluate bad diagram");

        let rule_ids: BTreeSet<&str> = violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(rule_ids.contains("connection_integrity.missing_source"));
        assert!(rule_ids.contains("connection_integrity.dangling_target"));
        assert!(rule_ids.contains("classification_security.unauthenticated_sensitive_flow"));
        assert!(rule_ids.contains("classification_security.unauthenticated_regulated_caveat"));
        assert!(rule_ids.contains("boundary_integrity.unauthenticated_external_flow"));
    }

    #[test]
    fn custom_flow_category_policy_and_string_deny_compatibility() {
        let mut d = Diagram::new("d-cat", "Payments");
        d.add_node(Node::server("api", "API"));
        d.add_node(Node::service("ledger", "Ledger"));
        d.add_flow(
            Flow::data("f-pay", "Charge", "api", "ledger")
                .with_auth_required(false)
                .with_category(100, "pci-payment"),
        );

        let custom_policy = r#"
package sozu.custom.payments

deny contains violation if {
    some flow in input.diagram.flows
    some cat in flow.categories
    cat.value == 100
    not flow.auth_required
    violation := {
        "rule_id": "payments.require_auth_category_100",
        "entity_id": flow.id,
        "severity": "critical",
        "message": sprintf("Payment flow '%s' (%s) must require auth.", [flow.id, cat.label]),
    }
}
"#;

        let simple_string_policy = r#"
package sozu.custom.simple

deny contains msg if {
    some flow in input.diagram.flows
    flow.id == "f-pay"
    msg := "Simple string violation for f-pay"
}
"#;

        let mut engine = PolicyEngine::new();
        engine.add_policy("payments.rego", custom_policy);
        engine.add_policy("simple.rego", simple_string_policy);

        let violations = engine.evaluate_diagram(&d).expect("evaluate custom policies");
        assert_eq!(violations.len(), 2);

        let pay = violations
            .iter()
            .find(|v| v.rule_id == "payments.require_auth_category_100")
            .expect("structured violation present");
        assert_eq!(pay.severity, Severity::Critical);
        assert_eq!(pay.entity_id.as_deref(), Some("f-pay"));
        assert!(pay.message.contains("pci-payment"));

        let simple = violations
            .iter()
            .find(|v| v.package == "data.sozu.custom.simple")
            .expect("string violation present");
        assert_eq!(simple.severity, Severity::Error);
        assert_eq!(simple.message, "Simple string violation for f-pay");
    }

    #[test]
    fn evaluate_model_runs_across_all_diagrams_with_model_and_diagram_policies() {
        let mut d1 = Diagram::new("d1", "Empty Perimeter");
        d1.add_boundary(Boundary::perimeter("vpc-1", "Empty VPC"));

        let mut d2 = Diagram::new("d2", "Service Layer");
        d2.add_node(Node::server("s1", "S1"));
        d2.add_policy(
            "local.rego",
            r#"
package sozu.local.check
deny contains "Local rule triggered" if {
    count(input.diagram.nodes) == 1
}
"#,
        );

        let mut model = Model::new("m1", "Multi-Diagram");
        model.add_diagram(d1);
        model.add_diagram(d2);

        let engine = PolicyEngine::with_builtins();
        let violations = engine.evaluate_model(&model).expect("evaluate model");

        assert!(violations
            .iter()
            .any(|v| v.diagram_id.as_deref() == Some("d1")
                && v.rule_id == "boundary_integrity.empty_perimeter"));
        assert!(violations
            .iter()
            .any(|v| v.diagram_id.as_deref() == Some("d2")
                && v.message == "Local rule triggered"));
    }

    #[test]
    fn invalid_rego_returns_load_policy_error() {
        let d = Diagram::new("d1", "Test");
        let mut engine = PolicyEngine::new();
        engine.add_policy("broken.rego", "this is not valid rego {{{");

        let err = engine.evaluate_diagram(&d).expect_err("should fail parse");
        assert!(matches!(err, PolicyError::LoadPolicy { .. }));
    }
}
