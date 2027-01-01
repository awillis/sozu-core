//! Embedded Rego v1 policy evaluation engine powered by `regorus`.

pub mod builtins;
pub mod input;

use std::collections::{BTreeMap, BTreeSet};

use regorus::Engine;
use thiserror::Error;

use crate::core::classification::normalize_slug;
pub use crate::core::finding::{
    compute_finding_fingerprint, ApplicationMeta, ComplianceMeta, GovernanceRiskMeta,
    LinddunCategory, PastaStage, PolicyViolation, PrivacyMeta, RuleMetadataCatalog, Severity,
    StrideCategory, ViolationMetadata,
};
use crate::graph::{propagate_model_classifications_full, validate_model, GraphIssue};
use crate::model::{Diagram, Model};
use crate::policy::input::{ModelPolicyInput, PolicyInput};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse or load Rego policy '{policy_id}': {message}")]
    LoadPolicy { policy_id: String, message: String },
    #[error("failed to serialize policy input: {0}")]
    SerializeInput(#[from] serde_json::Error),
    #[error("failed to evaluate Rego rule '{rule}': {message}")]
    Evaluate { rule: String, message: String },
}

/// Pre-parsed and compiled Rego policy engine suitable for repeated model and diagram
/// evaluations without reparsing Rego ASTs.
#[derive(Clone)]
pub struct CompiledPolicyEngine {
    base_engine: Engine,
    base_packages: BTreeSet<String>,
    metadata_catalog: RuleMetadataCatalog,
}

impl CompiledPolicyEngine {
    pub fn evaluate_diagram(&self, diagram: &Diagram) -> Result<Vec<PolicyViolation>, PolicyError> {
        let mut engine = self.base_engine.clone();
        let mut packages = self.base_packages.clone();

        for (id, source) in &diagram.policies {
            let scoped_id = format!("diagram/{}/{id}", diagram.id);
            let pkg = engine
                .add_policy(scoped_id.clone(), source.clone())
                .map_err(|e| PolicyError::LoadPolicy {
                    policy_id: scoped_id,
                    message: e.to_string(),
                })?;
            packages.insert(pkg);
        }

        if packages.is_empty() {
            return Ok(Vec::new());
        }

        let input_json = PolicyInput::from_diagram(diagram).to_json()?;
        let mut violations = eval_packages_rule(
            &mut engine,
            &packages,
            "deny",
            &input_json,
            Some(diagram.id.as_str()),
            &self.metadata_catalog,
        )?;
        violations.sort();
        Ok(violations)
    }

    pub fn evaluate_model(&self, model: &Model) -> Result<Vec<PolicyViolation>, PolicyError> {
        let (node_eff, container_eff) = propagate_model_classifications_full(model);
        let empty_map = BTreeMap::new();

        // Build engine with model-scoped policies layered once onto base_engine
        let mut model_engine = self.base_engine.clone();
        let mut model_packages = self.base_packages.clone();
        for (id, source) in &model.policies {
            let scoped_id = format!("model/{}/{id}", model.id);
            let pkg = model_engine
                .add_policy(scoped_id.clone(), source.clone())
                .map_err(|e| PolicyError::LoadPolicy {
                    policy_id: scoped_id,
                    message: e.to_string(),
                })?;
            model_packages.insert(pkg);
        }

        let mut violations = Vec::new();

        // 1. Per-diagram evaluation pass (with model-wide propagated classifications)
        for (d_id, diagram) in &model.diagrams {
            let mut diag_engine = model_engine.clone();
            let mut diag_packages = model_packages.clone();
            for (id, source) in &diagram.policies {
                let scoped_id = format!("diagram/{d_id}/{id}");
                let pkg = diag_engine
                    .add_policy(scoped_id.clone(), source.clone())
                    .map_err(|e| PolicyError::LoadPolicy {
                        policy_id: scoped_id,
                        message: e.to_string(),
                    })?;
                diag_packages.insert(pkg);
            }
            if diag_packages.is_empty() {
                continue;
            }
            let n_map = node_eff.get(d_id).unwrap_or(&empty_map);
            let c_map = container_eff.get(d_id).unwrap_or(&empty_map);
            let input_json =
                PolicyInput::from_diagram_with_propagated(diagram, n_map, c_map).to_json()?;
            violations.extend(eval_packages_rule(
                &mut diag_engine,
                &diag_packages,
                "deny",
                &input_json,
                Some(d_id.as_str()),
                &self.metadata_catalog,
            )?);
        }

        // 2. Whole-model evaluation pass (`deny_model` rules over stitched cross-diagram graph)
        if !model_packages.is_empty() {
            let model_input_json =
                ModelPolicyInput::from_model_with_propagated(model, &node_eff, &container_eff)
                    .to_json()?;
            violations.extend(eval_packages_rule(
                &mut model_engine,
                &model_packages,
                "deny_model",
                &model_input_json,
                None,
                &self.metadata_catalog,
            )?);
        }

        violations.sort();
        Ok(violations)
    }

    pub fn audit_model(
        &self,
        model: &Model,
    ) -> Result<(Vec<GraphIssue>, Vec<PolicyViolation>), PolicyError> {
        let issues = validate_model(model);
        let violations = self.evaluate_model(model)?;
        Ok((issues, violations))
    }
}

/// Embedded Rego policy engine builder/facade for evaluating diagrams and models.
#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    policies: BTreeMap<String, String>,
    metadata_catalog: RuleMetadataCatalog,
    rego_v0: bool,
}

impl PolicyEngine {
    /// Creates an empty Rego v1 policy engine.
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
            metadata_catalog: RuleMetadataCatalog::default(),
            rego_v0: false,
        }
    }

    /// Creates a policy engine preloaded with built-in starter policies.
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

    /// Attaches a declarative four-axis `RuleMetadataCatalog` overlay.
    pub fn with_metadata_catalog(mut self, catalog: RuleMetadataCatalog) -> Self {
        self.metadata_catalog = catalog;
        self
    }

    pub fn set_metadata_catalog(&mut self, catalog: RuleMetadataCatalog) {
        self.metadata_catalog = catalog;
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

    /// Compiles all currently registered policies into a reusable `CompiledPolicyEngine`.
    pub fn compile(&self) -> Result<CompiledPolicyEngine, PolicyError> {
        let mut base_engine = Engine::new();
        base_engine.set_rego_v0(self.rego_v0);

        let mut base_packages = BTreeSet::new();
        for (id, source) in &self.policies {
            let pkg = base_engine
                .add_policy(id.clone(), source.clone())
                .map_err(|e| PolicyError::LoadPolicy {
                    policy_id: id.clone(),
                    message: e.to_string(),
                })?;
            base_packages.insert(pkg);
        }

        Ok(CompiledPolicyEngine {
            base_engine,
            base_packages,
            metadata_catalog: self.metadata_catalog.clone(),
        })
    }

    /// Evaluates all registered policies plus any policies attached to `diagram.policies`.
    pub fn evaluate_diagram(&self, diagram: &Diagram) -> Result<Vec<PolicyViolation>, PolicyError> {
        self.compile()?.evaluate_diagram(diagram)
    }

    /// Evaluates all registered policies, model-wide `model.policies` (`deny` + `deny_model`),
    /// and each diagram's local `diagram.policies` across `model`.
    pub fn evaluate_model(&self, model: &Model) -> Result<Vec<PolicyViolation>, PolicyError> {
        self.compile()?.evaluate_model(model)
    }
}

/// Stateless convenience helper for evaluating a diagram against an explicit map of policies.
pub fn evaluate_diagram_with_policies(
    diagram: &Diagram,
    policies: &BTreeMap<String, String>,
) -> Result<Vec<PolicyViolation>, PolicyError> {
    let mut engine = PolicyEngine::new();
    for (id, src) in policies {
        engine.add_policy(id.clone(), src.clone());
    }
    engine.evaluate_diagram(diagram)
}

fn eval_packages_rule(
    engine: &mut Engine,
    packages: &BTreeSet<String>,
    rule_suffix: &str,
    input_json: &str,
    default_diagram_id: Option<&str>,
    catalog: &RuleMetadataCatalog,
) -> Result<Vec<PolicyViolation>, PolicyError> {
    engine
        .set_input_json(input_json)
        .map_err(|e| PolicyError::Evaluate {
            rule: "input".into(),
            message: e.to_string(),
        })?;

    let mut violations = Vec::new();
    for pkg in packages {
        let rule = format!("{pkg}.{rule_suffix}");
        let value = match engine.eval_rule(rule.clone()) {
            Ok(v) => v,
            Err(e) => {
                let msg = e.to_string();
                // Undefined rule (e.g. package defines `deny` but not `deny_model`, or vice versa)
                if msg.contains("not a valid rule")
                    || msg.contains("undefined")
                    || msg.contains("not found")
                {
                    continue;
                }
                return Err(PolicyError::Evaluate { rule, message: msg });
            }
        };

        let json_str = value.to_json_str().map_err(|e| PolicyError::Evaluate {
            rule: rule.clone(),
            message: e.to_string(),
        })?;

        let trimmed = json_str.trim();
        if trimmed.is_empty() || trimmed == "undefined" || trimmed == "null" {
            continue;
        }

        let parsed: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| PolicyError::Evaluate {
                rule: rule.clone(),
                message: format!("unexpected JSON from Rego rule: {e} (raw: {trimmed})"),
            })?;

        extract_violations(pkg, default_diagram_id, &parsed, catalog, &mut violations);
    }

    Ok(violations)
}

fn extract_violations(
    package: &str,
    default_diagram_id: Option<&str>,
    value: &serde_json::Value,
    catalog: &RuleMetadataCatalog,
    out: &mut Vec<PolicyViolation>,
) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(v) = parse_violation_item(package, default_diagram_id, item, catalog) {
                    out.push(v);
                }
            }
        }
        serde_json::Value::String(_) | serde_json::Value::Object(_) => {
            if let Some(v) = parse_violation_item(package, default_diagram_id, value, catalog) {
                out.push(v);
            }
        }
        _ => {}
    }
}

fn parse_violation_item(
    package: &str,
    default_diagram_id: Option<&str>,
    item: &serde_json::Value,
    catalog: &RuleMetadataCatalog,
) -> Option<PolicyViolation> {
    let mut violation = match item {
        serde_json::Value::String(msg) => {
            let norm_pkg = package.strip_prefix("data.").unwrap_or(package);
            PolicyViolation {
                rule_id: norm_pkg.to_string(),
                package: package.to_string(),
                diagram_id: default_diagram_id.map(str::to_string),
                entity_id: None,
                severity: Severity::Error,
                message: msg.clone(),
                fingerprint: String::new(),
                metadata: None,
                related_entity_ids: Vec::new(),
                crossed_boundary_ids: Vec::new(),
                interaction_ids: default_diagram_id
                    .map(|id| vec![id.to_string()])
                    .unwrap_or_default(),
            }
        }
        serde_json::Value::Object(map) => {
            let message = map
                .get("message")
                .or_else(|| map.get("msg"))
                .and_then(|v| v.as_str())
                .map(str::to_string)?;
            let norm_pkg = package.strip_prefix("data.").unwrap_or(package);
            let rule_id = map
                .get("rule_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(norm_pkg)
                .to_string();
            let diagram_id = map
                .get("diagram_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| default_diagram_id.map(str::to_string));
            let entity_id = map
                .get("entity_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let severity = map
                .get("severity")
                .and_then(|v| v.as_str())
                .map(Severity::from_str_loose)
                .unwrap_or(Severity::Error);

            let related_entity_ids = parse_str_array(map.get("related_entity_ids"));
            let mut crossed_boundary_ids = parse_str_array(map.get("crossed_boundary_ids"));
            crossed_boundary_ids.sort();
            crossed_boundary_ids.dedup();

            let metadata = map.get("metadata").and_then(parse_violation_metadata);
            let mut interaction_ids = parse_str_array(map.get("interaction_ids"));
            if interaction_ids.is_empty() {
                if let Some(d_id) = diagram_id.as_ref() {
                    interaction_ids.push(d_id.clone());
                }
            }
            interaction_ids.sort();
            interaction_ids.dedup();

            PolicyViolation {
                rule_id,
                package: package.to_string(),
                diagram_id,
                entity_id,
                severity,
                message,
                fingerprint: String::new(),
                metadata,
                related_entity_ids,
                crossed_boundary_ids,
                interaction_ids,
            }
        }
        _ => return None,
    };

    if let Some(cat_meta) = catalog.get(&violation.rule_id) {
        if !cat_meta.is_empty() {
            violation
                .metadata
                .get_or_insert_with(ViolationMetadata::default)
                .merge_from_catalog(cat_meta);
        }
    }
    if violation
        .metadata
        .as_ref()
        .is_some_and(ViolationMetadata::is_empty)
    {
        violation.metadata = None;
    }

    violation.refresh_fingerprint();
    Some(violation)
}

fn parse_str_array(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_str_set(val: Option<&serde_json::Value>) -> BTreeSet<String> {
    parse_str_array(val).into_iter().collect()
}

fn parse_violation_metadata(val: &serde_json::Value) -> Option<ViolationMetadata> {
    let map = val.as_object()?;
    let mut meta = ViolationMetadata::default();

    if let Some(app) = map.get("application").and_then(|v| v.as_object()) {
        let mut stride = BTreeSet::new();
        for s in parse_str_array(app.get("stride")) {
            if let Some(cat) = StrideCategory::from_str_loose(&s) {
                stride.insert(cat);
            }
        }
        let app_meta = ApplicationMeta {
            stride,
            png_personas: parse_str_set(app.get("png_personas")),
            cwe: parse_str_set(app.get("cwe")),
            mitre_attack: parse_str_set(app.get("mitre_attack")),
            capec: parse_str_set(app.get("capec")),
            remediation: app
                .get("remediation")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        };
        if !app_meta.is_empty() {
            meta.application = Some(app_meta);
        }
    }

    if let Some(priv_obj) = map.get("privacy").and_then(|v| v.as_object()) {
        let mut linddun = BTreeSet::new();
        for l in parse_str_array(priv_obj.get("linddun")) {
            if let Some(cat) = LinddunCategory::from_str_loose(&l) {
                linddun.insert(cat);
            }
        }
        let jurisdictions: BTreeSet<String> = parse_str_array(priv_obj.get("jurisdictions"))
            .into_iter()
            .filter_map(|j| normalize_slug(&j))
            .collect();
        let priv_meta = PrivacyMeta {
            linddun,
            jurisdictions,
            ttl_impact: priv_obj
                .get("ttl_impact")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        };
        if !priv_meta.is_empty() {
            meta.privacy = Some(priv_meta);
        }
    }

    if let Some(gov) = map.get("governance_risk").and_then(|v| v.as_object()) {
        let pasta_stage = gov
            .get("pasta_stage")
            .and_then(|v| v.as_str())
            .map(PastaStage::from_str_loose)
            .unwrap_or(PastaStage::Unspecified);
        let gov_meta = GovernanceRiskMeta {
            pasta_stage,
            domain: gov
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            objectives: parse_str_set(gov.get("objectives")),
        };
        if !gov_meta.is_empty() {
            meta.governance_risk = Some(gov_meta);
        }
    }

    if let Some(comp) = map.get("compliance").and_then(|v| v.as_object()) {
        let comp_meta = ComplianceMeta {
            controls: parse_str_set(comp.get("controls")),
        };
        if !comp_meta.is_empty() {
            meta.compliance = Some(comp_meta);
        }
    }

    if let Some(tags) = map.get("tags").and_then(|v| v.as_object()) {
        for (k, v) in tags {
            if let Some(s) = v.as_str() {
                meta.tags.insert(k.clone(), s.to_string());
            }
        }
    }

    (!meta.is_empty()).then_some(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::boundary::Boundary;
    use crate::core::classification::{Caveat, Classification, Sensitivity};
    use crate::core::flow::Flow;
    use crate::core::node::Node;
    use crate::model::{ContainerStencil, DiagramPort};

    #[test]
    fn builtins_pass_on_clean_authenticated_diagram() {
        let confidential_pii = Classification::new()
            .with_sensitivity(Sensitivity::Confidential)
            .with_caveat(Caveat::Pii);

        let mut d = Diagram::new("d-clean", "Clean Architecture");
        d.add_boundary(Boundary::perimeter("b1", "VPC"));
        d.add_node(Node::client("n-client", "Web Client"));
        d.add_node(Node::server("n-api", "API Server").with_boundary_id("b1"));
        d.add_node(
            Node::database("n-db", "User DB")
                .with_classification(confidential_pii.clone())
                .with_boundary_id("b1"),
        );
        d.add_flow(
            Flow::data("f1", "Client -> API", "n-client", "n-api")
                .with_auth_required(true)
                .with_classification(confidential_pii.clone()),
        );
        d.add_flow(
            Flow::data("f2", "API -> DB", "n-api", "n-db")
                .with_auth_required(true)
                .with_classification(confidential_pii),
        );

        let engine = PolicyEngine::with_builtins();
        let violations = engine.evaluate_diagram(&d).expect("evaluate clean diagram");
        assert!(
            violations.is_empty(),
            "expected no violations, got {violations:?}"
        );
    }

    #[test]
    fn builtins_catch_connection_classification_and_boundary_violations_with_fingerprints() {
        let pii_secret = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii)
            .with_jurisdiction("eu");

        let mut d = Diagram::new("d-bad", "Insecure Diagram");
        d.add_boundary(Boundary::perimeter("b-pci", "PCI Zone"));
        d.add_node(
            Node::database("db", "PII DB")
                .with_classification(pii_secret)
                .with_boundary_id("b-pci"),
        );
        d.add_node(Node::client("ext", "Public Client"));
        // Unauthenticated flow carrying propagated Restricted + PII data across boundary `b-pci`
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

        for v in &violations {
            assert!(v.fingerprint.starts_with("sha256:"));
            assert_eq!(v.fingerprint.len(), 71);
        }

        let leak = violations
            .iter()
            .find(|v| v.rule_id == "classification_security.unauthenticated_sensitive_flow")
            .unwrap();
        assert_eq!(leak.crossed_boundary_ids, vec!["b-pci".to_string()]);
        assert!(leak.metadata.is_some());
    }

    #[test]
    fn rule_metadata_catalog_merges_without_changing_fingerprint() {
        let mut d = Diagram::new("d-cat", "Payments");
        d.add_node(Node::server("api", "API"));
        d.add_node(Node::service("ledger", "Ledger"));
        d.add_flow(
            Flow::data("f-pay", "Charge", "api", "ledger")
                .with_auth_required(false)
                .with_category(100, "pci-payment"),
        );

        let custom_policy = r#"
package custom.payments

deny contains violation if {
    some flow in input.diagram.flows
    some cat in flow.categories
    cat.value == 100
    not flow.auth_required
    violation := {
        "rule_id": "payments.require_auth_category_100",
        "entity_id": flow.id,
        "related_entity_ids": [flow.source, flow.target],
        "severity": "critical",
        "message": sprintf("Payment flow '%s' (%s) must require auth.", [flow.id, cat.label]),
        "metadata": {
            "application": {
                "stride": ["spoofing"],
                "cwe": ["CWE-306"]
            }
        }
    }
}
"#;

        let mut engine_plain = PolicyEngine::new();
        engine_plain.add_policy("payments.rego", custom_policy);
        let v_plain = &engine_plain.evaluate_diagram(&d).unwrap()[0];

        let mut catalog = RuleMetadataCatalog::new();
        let overlay = ViolationMetadata {
            compliance: Some(ComplianceMeta {
                controls: ["PCI-DSS:4.2.1".into(), "SOC2:CC6.1".into()]
                    .into_iter()
                    .collect(),
            }),
            governance_risk: Some(GovernanceRiskMeta {
                pasta_stage: PastaStage::WeaknessAnalysis,
                domain: "payment_security".into(),
                objectives: ["obj.pci_cde".into()].into_iter().collect(),
            }),
            ..Default::default()
        };
        catalog.insert("payments.require_auth_category_100", overlay);

        let engine_with_cat = engine_plain.with_metadata_catalog(catalog);
        let v_cat = &engine_with_cat.evaluate_diagram(&d).unwrap()[0];

        assert_eq!(
            v_plain.fingerprint, v_cat.fingerprint,
            "compliance catalog edits must never alter PolicyViolation.fingerprint"
        );
        let meta = v_cat.metadata.as_ref().unwrap();
        assert!(meta
            .application
            .as_ref()
            .unwrap()
            .stride
            .contains(&StrideCategory::Spoofing));
        assert!(meta
            .compliance
            .as_ref()
            .unwrap()
            .controls
            .contains("PCI-DSS:4.2.1"));
        assert_eq!(
            meta.governance_risk.as_ref().unwrap().pasta_stage,
            PastaStage::WeaknessAnalysis
        );
    }

    #[test]
    fn model_level_evaluation_catches_cross_diagram_attack_paths_and_hwm_leaks() {
        let pci = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::FinancialPci);

        let mut root = Diagram::new("root", "Edge");
        root.add_node(Node::client("attacker", "External Client"));
        root.add_node(Node::service("public-log", "Public Log Bucket"));
        root.add_flow(Flow::data("f-in", "Req", "attacker", "pay-c").with_auth_required(true));
        // Unauthenticated egress flow out of child container carrying propagated PCI data!
        root.add_flow(
            Flow::data("f-leak", "Dump", "pay-c", "public-log").with_auth_required(false),
        );
        root.add_container_stencil(
            ContainerStencil::new("pay-c", "Payments", "child")
                .with_port_binding("p-in", "f-in")
                .with_port_binding("p-out", "f-leak"),
        );

        let mut child = Diagram::new("child", "Payments Child");
        child.add_node(Node::service("svc", "Billing").with_classification(pci));
        child.add_port(DiagramPort::ingress("p-in", "In", "svc"));
        child.add_port(DiagramPort::egress("p-out", "Out", "svc"));

        let mut model = Model::new("m1", "Stitched Model");
        model.add_diagram(root);
        model.add_diagram(child);
        model.add_policy(
            "blast_radius.rego",
            r#"
package org.blast_radius

deny_model contains violation if {
    targets := input.graph.reachable_from["root/attacker"]
    "root/public-log" in targets
    violation := {
        "rule_id": "blast_radius.external_to_public_log",
        "entity_id": "root/public-log",
        "related_entity_ids": ["root/attacker", "child/svc", "root/public-log"],
        "severity": "warning",
        "message": "External client has a transitive cross-diagram path to public-log."
    }
}
"#,
        );

        let engine = PolicyEngine::with_builtins();
        let violations = engine.evaluate_model(&model).expect("evaluate model");

        // 1. Built-in classification_security catches unauthenticated `f-leak` in `root` because child's PCI classification propagated across `p-out`!
        assert!(violations.iter().any(|v| {
            v.diagram_id.as_deref() == Some("root")
                && v.entity_id.as_deref() == Some("f-leak")
                && v.rule_id == "classification_security.unauthenticated_regulated_caveat"
        }));

        // 2. Model-level `deny_model` rule catches cross-diagram stitched reachability!
        let model_v = violations
            .iter()
            .find(|v| v.rule_id == "blast_radius.external_to_public_log")
            .expect("model-level blast radius rule fired");
        assert!(model_v.diagram_id.is_none());
        assert_eq!(model_v.related_entity_ids.len(), 3);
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
