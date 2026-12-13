//! Graph integrity, DAG cycle detection, and classification propagation for domain models.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::core::classification::DataClassification;
use crate::core::flow::Flow;
use crate::model::{Diagram, Model};

/// Stable machine-readable issue codes suitable for UI mentor feedback mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueCode {
    DagCycleDetected,
    MissingTargetDiagram,
    InvalidEntryPoint,
    DuplicateNodeId,
    DuplicateFlowId,
    DuplicateBoundaryId,
    DuplicateContainerId,
    MissingFlowSource,
    MissingFlowTarget,
    DanglingFlowSource,
    DanglingFlowTarget,
    SelfLoopFlow,
    EmptyContainerTarget,
}

/// Structured integrity finding returned by model and diagram validators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphIssue {
    pub code: IssueCode,
    pub diagram_id: Option<String>,
    pub entity_id: Option<String>,
    pub message: String,
}

impl GraphIssue {
    pub fn new(
        code: IssueCode,
        diagram_id: Option<String>,
        entity_id: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            diagram_id,
            entity_id,
            message: message.into(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphError {
    #[error("diagram DAG contains a cycle: {}", .0.join(" -> "))]
    CycleDetected(Vec<String>),
    #[error("container stencil '{container_id}' in diagram '{diagram_id}' targets missing diagram '{target_diagram_id}'")]
    MissingTargetDiagram {
        diagram_id: String,
        container_id: String,
        target_diagram_id: String,
    },
}

/// Validates that the model's diagram graph is a valid Directed Acyclic Graph (DAG)
/// and that all entry points and container stencil links resolve to existing diagrams.
pub fn validate_dag(model: &Model) -> Result<(), Vec<GraphIssue>> {
    let mut issues = Vec::new();

    // 1. Validate entry points
    for (group, target_id) in &model.entry_points {
        if !model.diagrams.contains_key(target_id) {
            issues.push(GraphIssue::new(
                IssueCode::InvalidEntryPoint,
                None,
                Some(group.clone()),
                format!(
                    "Entry point for group '{group}' references missing diagram '{target_id}'."
                ),
            ));
        }
    }

    // 2. Validate container stencil links & build adjacency list
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (diagram_id, diagram) in &model.diagrams {
        let entry = adj.entry(diagram_id.as_str()).or_default();
        for container in &diagram.container_stencils {
            if container.target_diagram_id.is_empty() {
                issues.push(GraphIssue::new(
                    IssueCode::EmptyContainerTarget,
                    Some(diagram_id.clone()),
                    Some(container.id.clone()),
                    format!(
                        "Container stencil '{}' in diagram '{diagram_id}' has an empty target_diagram_id.",
                        container.id
                    ),
                ));
            } else if !model.diagrams.contains_key(&container.target_diagram_id) {
                issues.push(GraphIssue::new(
                    IssueCode::MissingTargetDiagram,
                    Some(diagram_id.clone()),
                    Some(container.id.clone()),
                    format!(
                        "Container stencil '{}' in diagram '{diagram_id}' targets missing diagram '{}'.",
                        container.id, container.target_diagram_id
                    ),
                ));
            } else {
                entry.push(container.target_diagram_id.as_str());
            }
        }
    }

    // 3. 3-color DFS cycle detection (0 = unvisited, 1 = visiting, 2 = visited)
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();

    for diagram_id in model.diagrams.keys() {
        let id = diagram_id.as_str();
        if state.get(id).copied().unwrap_or(0) == 0 {
            dfs_detect_cycles(id, &adj, &mut state, &mut stack, &mut issues);
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

fn dfs_detect_cycles<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    issues: &mut Vec<GraphIssue>,
) {
    state.insert(node, 1);
    stack.push(node);

    if let Some(neighbors) = adj.get(node) {
        for &next in neighbors {
            match state.get(next).copied().unwrap_or(0) {
                0 => dfs_detect_cycles(next, adj, state, stack, issues),
                1 => {
                    let start = stack.iter().position(|&n| n == next).unwrap_or(0);
                    let mut cycle: Vec<String> =
                        stack[start..].iter().map(|s| (*s).to_string()).collect();
                    cycle.push(next.to_string());
                    issues.push(GraphIssue::new(
                        IssueCode::DagCycleDetected,
                        Some(node.to_string()),
                        None,
                        format!("Diagram DAG contains a cycle: {}", cycle.join(" -> ")),
                    ));
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
}

/// Returns diagram IDs in topological order (parents before linked child diagrams),
/// or `GraphError` if a missing target or cycle exists.
pub fn topological_order(model: &Model) -> Result<Vec<String>, GraphError> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (diagram_id, diagram) in &model.diagrams {
        let entry = adj.entry(diagram_id.as_str()).or_default();
        for container in &diagram.container_stencils {
            if !model.diagrams.contains_key(&container.target_diagram_id) {
                return Err(GraphError::MissingTargetDiagram {
                    diagram_id: diagram_id.clone(),
                    container_id: container.id.clone(),
                    target_diagram_id: container.target_diagram_id.clone(),
                });
            }
            entry.push(container.target_diagram_id.as_str());
        }
    }

    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut postorder: Vec<String> = Vec::with_capacity(model.diagrams.len());

    fn visit<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
        postorder: &mut Vec<String>,
    ) -> Result<(), GraphError> {
        state.insert(node, 1);
        stack.push(node);

        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                match state.get(next).copied().unwrap_or(0) {
                    0 => visit(next, adj, state, stack, postorder)?,
                    1 => {
                        let start = stack.iter().position(|&n| n == next).unwrap_or(0);
                        let mut cycle: Vec<String> =
                            stack[start..].iter().map(|s| (*s).to_string()).collect();
                        cycle.push(next.to_string());
                        return Err(GraphError::CycleDetected(cycle));
                    }
                    _ => {}
                }
            }
        }

        stack.pop();
        state.insert(node, 2);
        postorder.push(node.to_string());
        Ok(())
    }

    for diagram_id in model.diagrams.keys() {
        let id = diagram_id.as_str();
        if state.get(id).copied().unwrap_or(0) == 0 {
            visit(id, &adj, &mut state, &mut stack, &mut postorder)?;
        }
    }

    postorder.reverse();
    Ok(postorder)
}

/// Validates structural integrity within a single diagram:
/// duplicate IDs, missing flow endpoints, and dangling node references.
pub fn validate_diagram_integrity(diagram: &Diagram) -> Vec<GraphIssue> {
    let mut issues = Vec::new();
    let mut node_ids = BTreeSet::new();

    for node in &diagram.nodes {
        if !node_ids.insert(node.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DuplicateNodeId,
                Some(diagram.id.clone()),
                Some(node.id.clone()),
                format!("Duplicate node ID '{}' in diagram '{}'.", node.id, diagram.id),
            ));
        }
    }

    let mut flow_ids = BTreeSet::new();
    for flow in &diagram.flows {
        if !flow_ids.insert(flow.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DuplicateFlowId,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!("Duplicate flow ID '{}' in diagram '{}'.", flow.id, diagram.id),
            ));
        }

        if flow.source.trim().is_empty() {
            issues.push(GraphIssue::new(
                IssueCode::MissingFlowSource,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!("Flow '{}' is missing a source node.", flow.id),
            ));
        } else if !node_ids.contains(flow.source.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DanglingFlowSource,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' references unknown source node '{}'.",
                    flow.id, flow.source
                ),
            ));
        }

        if flow.target.trim().is_empty() {
            issues.push(GraphIssue::new(
                IssueCode::MissingFlowTarget,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!("Flow '{}' is missing a target node.", flow.id),
            ));
        } else if !node_ids.contains(flow.target.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DanglingFlowTarget,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' references unknown target node '{}'.",
                    flow.id, flow.target
                ),
            ));
        }

        if !flow.source.trim().is_empty() && flow.source == flow.target {
            issues.push(GraphIssue::new(
                IssueCode::SelfLoopFlow,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' cannot connect node '{}' to itself.",
                    flow.id, flow.source
                ),
            ));
        }
    }

    let mut boundary_ids = BTreeSet::new();
    for boundary in &diagram.boundaries {
        if !boundary_ids.insert(boundary.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DuplicateBoundaryId,
                Some(diagram.id.clone()),
                Some(boundary.id.clone()),
                format!(
                    "Duplicate boundary ID '{}' in diagram '{}'.",
                    boundary.id, diagram.id
                ),
            ));
        }
    }

    let mut container_ids = BTreeSet::new();
    for container in &diagram.container_stencils {
        if !container_ids.insert(container.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DuplicateContainerId,
                Some(diagram.id.clone()),
                Some(container.id.clone()),
                format!(
                    "Duplicate container stencil ID '{}' in diagram '{}'.",
                    container.id, diagram.id
                ),
            ));
        }
    }

    issues
}

/// Runs both model-level DAG validation and per-diagram structural integrity checks.
pub fn validate_model(model: &Model) -> Vec<GraphIssue> {
    let mut issues = Vec::new();
    if let Err(dag_issues) = validate_dag(model) {
        issues.extend(dag_issues);
    }
    for diagram in model.diagrams.values() {
        issues.extend(validate_diagram_integrity(diagram));
    }
    issues
}

/// Computes the effective High-Water-Mark classification carried by `flow`,
/// combining its own classification with its source node's classification (when present).
pub fn effective_flow_classification(diagram: &Diagram, flow: &Flow) -> DataClassification {
    match diagram.node_by_id(&flow.source) {
        Some(source) => source.attributes.classification.merge(flow.attributes.classification),
        None => flow.attributes.classification,
    }
}

/// Propagates High-Water-Mark `DataClassification` across all nodes in `diagram`
/// along directed flows until a fixed point is reached (safe even with internal flow cycles).
pub fn propagate_classifications(diagram: &Diagram) -> BTreeMap<String, DataClassification> {
    let mut effective: BTreeMap<String, DataClassification> = diagram
        .nodes
        .iter()
        .map(|n| (n.id.clone(), n.attributes.classification))
        .collect();

    loop {
        let mut changed = false;
        for flow in &diagram.flows {
            let source_dc = effective
                .get(&flow.source)
                .copied()
                .unwrap_or(DataClassification::ZERO);
            let carried = source_dc.merge(flow.attributes.classification);

            if let Some(target_dc) = effective.get_mut(&flow.target) {
                let merged = target_dc.merge(carried);
                if merged != *target_dc {
                    *target_dc = merged;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::classification::{Caveat, Integrity, Origin, Sensitivity};
    use crate::core::node::Node;
    use crate::model::ContainerStencil;

    #[test]
    fn valid_dag_and_topological_order() {
        let mut root = Diagram::new("root", "Root");
        root.add_container_stencil(ContainerStencil::new("c1", "App", "app"));
        root.add_container_stencil(ContainerStencil::new("c2", "Data", "data"));

        let mut app = Diagram::new("app", "App");
        app.add_container_stencil(ContainerStencil::new("c3", "Data Link", "data"));

        let data = Diagram::new("data", "Data");

        let mut model = Model::new("m1", "Valid DAG");
        model.add_diagram(root);
        model.add_diagram(app);
        model.add_diagram(data);
        model.set_entry_point("default", "root");

        assert!(validate_dag(&model).is_ok());
        let order = topological_order(&model).expect("valid topo sort");
        let pos = |id: &str| order.iter().position(|x| x == id).unwrap();
        assert!(pos("root") < pos("app"));
        assert!(pos("app") < pos("data"));
    }

    #[test]
    fn detects_dag_cycle() {
        let mut d1 = Diagram::new("d1", "D1");
        d1.add_container_stencil(ContainerStencil::new("c1", "To D2", "d2"));
        let mut d2 = Diagram::new("d2", "D2");
        d2.add_container_stencil(ContainerStencil::new("c2", "Back to D1", "d1"));

        let mut model = Model::new("m-cycle", "Cyclic");
        model.add_diagram(d1);
        model.add_diagram(d2);

        let issues = validate_dag(&model).expect_err("cycle should fail");
        assert!(issues.iter().any(|i| i.code == IssueCode::DagCycleDetected));
        assert!(matches!(
            topological_order(&model),
            Err(GraphError::CycleDetected(_))
        ));
    }

    #[test]
    fn detects_dangling_and_missing_flows() {
        let mut d = Diagram::new("d1", "Broken Diagram");
        d.add_node(Node::server("n1", "Web"));
        d.add_flow(Flow::data("f1", "Missing source", "", "n1"));
        d.add_flow(Flow::data("f2", "Dangling target", "n1", "n-missing"));
        d.add_flow(Flow::data("f3", "Self loop", "n1", "n1"));

        let issues = validate_diagram_integrity(&d);
        assert!(issues.iter().any(|i| i.code == IssueCode::MissingFlowSource));
        assert!(issues.iter().any(|i| i.code == IssueCode::DanglingFlowTarget));
        assert!(issues.iter().any(|i| i.code == IssueCode::SelfLoopFlow));
    }

    #[test]
    fn propagates_hwm_classification_across_flows() {
        let untrusted = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Internal)
            .with_integrity(Integrity::Unverified)
            .with_origin(Origin::UntrustedExternal);

        let pii_store = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::HardwareSealed)
            .with_origin(Origin::InternalService)
            .with_caveat(Caveat::Pii);

        let mut d = Diagram::new("d1", "Pipeline");
        d.add_node(Node::client("edge", "External Client").with_classification(untrusted));
        d.add_node(Node::database("db", "User DB").with_classification(pii_store));
        d.add_node(Node::service("analytics", "Analytics"));

        d.add_flow(Flow::data("f1", "Ingest", "edge", "db"));
        d.add_flow(Flow::data("f2", "Export", "db", "analytics"));

        let propagated = propagate_classifications(&d);
        let analytics_dc = propagated["analytics"];

        assert_eq!(analytics_dc.sensitivity(), Some(Sensitivity::Restricted));
        assert_eq!(analytics_dc.integrity(), Integrity::Unverified);
        assert_eq!(analytics_dc.origin(), Some(Origin::UntrustedExternal));
        assert!(analytics_dc.has_caveat(Caveat::Pii));
    }

    #[test]
    fn propagate_classifications_terminates_on_internal_flow_cycles() {
        let high = DataClassification::ZERO
            .with_sensitivity(Sensitivity::TopSecret)
            .with_caveat(Caveat::AuthSecret);
        let pci = DataClassification::ZERO.with_caveat(Caveat::FinancialPci);

        let mut d = Diagram::new("d-loop", "Bidirectional Service Loop");
        d.add_node(Node::service("a", "Service A").with_classification(high));
        d.add_node(Node::service("b", "Service B").with_classification(pci));
        d.add_flow(Flow::data("f1", "A->B", "a", "b"));
        d.add_flow(Flow::data("f2", "B->A", "b", "a"));

        let propagated = propagate_classifications(&d);
        assert_eq!(propagated["a"], propagated["b"]);
        assert_eq!(propagated["a"].sensitivity(), Some(Sensitivity::TopSecret));
        assert!(propagated["a"].has_caveat(Caveat::AuthSecret));
        assert!(propagated["a"].has_caveat(Caveat::FinancialPci));
    }

    #[test]
    fn validate_model_aggregates_dag_and_diagram_issues() {
        let mut d1 = Diagram::new("d1", "Main");
        d1.add_node(Node::server("dup", "First"));
        d1.add_node(Node::server("dup", "Duplicate"));
        d1.add_container_stencil(ContainerStencil::new("c1", "Broken Link", "missing-diagram"));

        let mut model = Model::new("m-err", "Broken Model");
        model.add_diagram(d1);
        model.set_entry_point("ops", "nonexistent");

        let issues = validate_model(&model);
        assert!(issues.iter().any(|i| i.code == IssueCode::InvalidEntryPoint));
        assert!(issues.iter().any(|i| i.code == IssueCode::MissingTargetDiagram));
        assert!(issues.iter().any(|i| i.code == IssueCode::DuplicateNodeId));
    }
}
