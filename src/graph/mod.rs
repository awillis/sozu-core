//! Graph integrity, DAG cycle detection, single-source boundary containment,
//! cross-diagram port continuity, textbook BFS reachability, and bounded
//! join-semilattice classification propagation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::core::classification::Classification;
use crate::core::flow::Flow;
use crate::model::{Diagram, Model, PortDirection};

/// Stable machine-readable issue codes suitable for UI diagnostics and CI gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    DanglingPortNode,
    MissingTargetPort,
    PortDirectionMismatch,
    MissingParentBoundary,
    BoundaryCycleDetected,
    DuplicatePortId,
    UnboundContainerFlow,
    DanglingPortFlow,
    MissingEnclosingBoundary,
    EntityIdCollision,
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
/// duplicate/colliding IDs, boundary containment tree, `Node`/`ContainerStencil` flow endpoints,
/// `DiagramPort` internal targets, and local `ContainerPortBinding` flow references.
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
        if node_ids.contains(container.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::EntityIdCollision,
                Some(diagram.id.clone()),
                Some(container.id.clone()),
                format!(
                    "Container stencil ID '{}' collides with a node ID in diagram '{}'.",
                    container.id, diagram.id
                ),
            ));
        }
    }

    // Validate boundaries & parent containment tree
    let mut boundary_ids = BTreeSet::new();
    let mut boundary_parent: BTreeMap<&str, &str> = BTreeMap::new();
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
        } else if !boundary.parent_boundary_id.trim().is_empty() {
            boundary_parent.insert(boundary.id.as_str(), boundary.parent_boundary_id.as_str());
        }
    }

    for boundary in &diagram.boundaries {
        let parent = boundary.parent_boundary_id.trim();
        if !parent.is_empty() && !boundary_ids.contains(parent) {
            issues.push(GraphIssue::new(
                IssueCode::MissingParentBoundary,
                Some(diagram.id.clone()),
                Some(boundary.id.clone()),
                format!(
                    "Boundary '{}' in diagram '{}' references missing parent boundary '{parent}'.",
                    boundary.id, diagram.id
                ),
            ));
        }
    }

    // Detect cycles in boundary parent pointers
    let mut b_state: BTreeMap<&str, u8> = BTreeMap::new();
    for &bid in &boundary_ids {
        if b_state.get(bid).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut chain: Vec<&str> = Vec::new();
        let mut cur = Some(bid);
        while let Some(c) = cur {
            match b_state.get(c).copied().unwrap_or(0) {
                0 => {
                    b_state.insert(c, 1);
                    chain.push(c);
                    cur = boundary_parent.get(c).copied().filter(|p| boundary_ids.contains(p));
                }
                1 => {
                    issues.push(GraphIssue::new(
                        IssueCode::BoundaryCycleDetected,
                        Some(diagram.id.clone()),
                        Some(c.to_string()),
                        format!("Boundary containment hierarchy in diagram '{}' contains a cycle at '{c}'.", diagram.id),
                    ));
                    break;
                }
                _ => break,
            }
        }
        for visited in chain {
            b_state.insert(visited, 2);
        }
    }

    for node in &diagram.nodes {
        for bid in &node.boundary_ids {
            if !boundary_ids.contains(bid.as_str()) {
                issues.push(GraphIssue::new(
                    IssueCode::MissingEnclosingBoundary,
                    Some(diagram.id.clone()),
                    Some(node.id.clone()),
                    format!(
                        "Node '{}' in diagram '{}' references unknown boundary '{bid}'.",
                        node.id, diagram.id
                    ),
                ));
            }
        }
    }

    for container in &diagram.container_stencils {
        for bid in &container.boundary_ids {
            if !boundary_ids.contains(bid.as_str()) {
                issues.push(GraphIssue::new(
                    IssueCode::MissingEnclosingBoundary,
                    Some(diagram.id.clone()),
                    Some(container.id.clone()),
                    format!(
                        "Container stencil '{}' in diagram '{}' references unknown boundary '{bid}'.",
                        container.id, diagram.id
                    ),
                ));
            }
        }
    }

    // Validate DiagramPorts
    let mut port_ids = BTreeSet::new();
    for port in &diagram.ports {
        if !port_ids.insert(port.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DuplicatePortId,
                Some(diagram.id.clone()),
                Some(port.id.clone()),
                format!("Duplicate port ID '{}' in diagram '{}'.", port.id, diagram.id),
            ));
        }
        if port.internal_node_id.trim().is_empty()
            || !node_ids.contains(port.internal_node_id.as_str())
        {
            issues.push(GraphIssue::new(
                IssueCode::DanglingPortNode,
                Some(diagram.id.clone()),
                Some(port.id.clone()),
                format!(
                    "Port '{}' in diagram '{}' references missing internal node '{}'.",
                    port.id, diagram.id, port.internal_node_id
                ),
            ));
        }
        if port.direction == PortDirection::Unspecified {
            issues.push(GraphIssue::new(
                IssueCode::PortDirectionMismatch,
                Some(diagram.id.clone()),
                Some(port.id.clone()),
                format!(
                    "Port '{}' in diagram '{}' has an unspecified direction.",
                    port.id, diagram.id
                ),
            ));
        }
    }

    // Validate Flows (endpoints can be either Node.id or ContainerStencil.id)
    let is_valid_endpoint = |id: &str| node_ids.contains(id) || container_ids.contains(id);
    let mut flows_by_id: BTreeMap<&str, &Flow> = BTreeMap::new();

    for flow in &diagram.flows {
        if flows_by_id.insert(flow.id.as_str(), flow).is_some() {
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
                format!("Flow '{}' is missing a source endpoint.", flow.id),
            ));
        } else if !is_valid_endpoint(flow.source.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DanglingFlowSource,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' references unknown source endpoint '{}'.",
                    flow.id, flow.source
                ),
            ));
        }

        if flow.target.trim().is_empty() {
            issues.push(GraphIssue::new(
                IssueCode::MissingFlowTarget,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!("Flow '{}' is missing a target endpoint.", flow.id),
            ));
        } else if !is_valid_endpoint(flow.target.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DanglingFlowTarget,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' references unknown target endpoint '{}'.",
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
                    "Flow '{}' cannot connect endpoint '{}' to itself.",
                    flow.id, flow.source
                ),
            ));
        }
    }

    // Validate local ContainerPortBindings <-> Flows touching ContainerStencil
    let mut bound_container_flows: BTreeSet<(&str, &str)> = BTreeSet::new();
    for container in &diagram.container_stencils {
        for binding in &container.port_bindings {
            match flows_by_id.get(binding.parent_flow_id.as_str()) {
                None => {
                    issues.push(GraphIssue::new(
                        IssueCode::DanglingPortFlow,
                        Some(diagram.id.clone()),
                        Some(container.id.clone()),
                        format!(
                            "Container '{}' port binding '{}' references missing parent flow '{}'.",
                            container.id, binding.container_port_id, binding.parent_flow_id
                        ),
                    ));
                }
                Some(flow)
                    if flow.source != container.id && flow.target != container.id =>
                {
                    issues.push(GraphIssue::new(
                        IssueCode::DanglingPortFlow,
                        Some(diagram.id.clone()),
                        Some(container.id.clone()),
                        format!(
                            "Container '{}' port binding '{}' references flow '{}' which does not touch '{}'.",
                            container.id, binding.container_port_id, binding.parent_flow_id, container.id
                        ),
                    ));
                }
                Some(_) => {
                    bound_container_flows
                        .insert((container.id.as_str(), binding.parent_flow_id.as_str()));
                }
            }
        }
    }

    for flow in &diagram.flows {
        if container_ids.contains(flow.source.as_str())
            && !bound_container_flows.contains(&(flow.source.as_str(), flow.id.as_str()))
        {
            issues.push(GraphIssue::new(
                IssueCode::UnboundContainerFlow,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' originates from container '{}' without a matching ContainerPortBinding.",
                    flow.id, flow.source
                ),
            ));
        }
        if container_ids.contains(flow.target.as_str())
            && !bound_container_flows.contains(&(flow.target.as_str(), flow.id.as_str()))
        {
            issues.push(GraphIssue::new(
                IssueCode::UnboundContainerFlow,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Flow '{}' terminates on container '{}' without a matching ContainerPortBinding.",
                    flow.id, flow.target
                ),
            ));
        }
    }

    issues
}

/// Runs model-level DAG validation, per-diagram integrity checks, and cross-diagram port continuity validation.
pub fn validate_model(model: &Model) -> Vec<GraphIssue> {
    let mut issues = Vec::new();
    if let Err(dag_issues) = validate_dag(model) {
        issues.extend(dag_issues);
    }
    for diagram in model.diagrams.values() {
        issues.extend(validate_diagram_integrity(diagram));

        let flows_by_id: BTreeMap<&str, &Flow> = diagram
            .flows
            .iter()
            .map(|f| (f.id.as_str(), f))
            .collect();

        for container in &diagram.container_stencils {
            let Some(target_diagram) = model.diagrams.get(&container.target_diagram_id) else {
                continue;
            };
            for binding in &container.port_bindings {
                let Some(port) = target_diagram.port_by_id(&binding.container_port_id) else {
                    issues.push(GraphIssue::new(
                        IssueCode::MissingTargetPort,
                        Some(diagram.id.clone()),
                        Some(container.id.clone()),
                        format!(
                            "Container '{}' in diagram '{}' binds missing port '{}' on target diagram '{}'.",
                            container.id, diagram.id, binding.container_port_id, target_diagram.id
                        ),
                    ));
                    continue;
                };

                if let Some(flow) = flows_by_id.get(binding.parent_flow_id.as_str()) {
                    if flow.target == container.id && !port.direction.allows_ingress() {
                        issues.push(GraphIssue::new(
                            IssueCode::PortDirectionMismatch,
                            Some(diagram.id.clone()),
                            Some(container.id.clone()),
                            format!(
                                "Parent flow '{}' enters container '{}', but target port '{}' in diagram '{}' has direction '{}'.",
                                flow.id, container.id, port.id, target_diagram.id, port.direction
                            ),
                        ));
                    }
                    if flow.source == container.id && !port.direction.allows_egress() {
                        issues.push(GraphIssue::new(
                            IssueCode::PortDirectionMismatch,
                            Some(diagram.id.clone()),
                            Some(container.id.clone()),
                            format!(
                                "Parent flow '{}' exits container '{}', but target port '{}' in diagram '{}' has direction '{}'.",
                                flow.id, container.id, port.id, target_diagram.id, port.direction
                            ),
                        ));
                    }
                }
            }
        }
    }
    issues
}

/// Computes full ancestor boundary sets (`{self} ∪ ancestors`) for every boundary in `diagram`.
/// Cycle-safe even on malformed input.
pub fn compute_boundary_ancestors(diagram: &Diagram) -> BTreeMap<String, BTreeSet<String>> {
    let parent_map: BTreeMap<&str, &str> = diagram
        .boundaries
        .iter()
        .map(|b| (b.id.as_str(), b.parent_boundary_id.trim()))
        .collect();

    let mut out = BTreeMap::new();
    for b in &diagram.boundaries {
        let mut ancestors = BTreeSet::new();
        let mut cur = b.id.as_str();
        while !cur.is_empty() && parent_map.contains_key(cur) && ancestors.insert(cur.to_string()) {
            cur = parent_map.get(cur).copied().unwrap_or("");
        }
        out.insert(b.id.clone(), ancestors);
    }
    out
}

/// Expands direct `boundary_ids` into the full transitive set of enclosing boundaries.
pub fn enclosing_boundaries_for_ids(
    boundary_ids: &[String],
    ancestors: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for bid in boundary_ids {
        if let Some(chain) = ancestors.get(bid) {
            set.extend(chain.iter().cloned());
        } else if !bid.is_empty() {
            set.insert(bid.clone());
        }
    }
    set
}

/// Exact crossed boundaries for a flow (`source_enclosing Δ target_enclosing`), sorted deterministically.
pub fn crossed_boundaries(
    source_enclosing: &BTreeSet<String>,
    target_enclosing: &BTreeSet<String>,
) -> Vec<String> {
    source_enclosing
        .symmetric_difference(target_enclosing)
        .cloned()
        .collect()
}

/// Standard textbook BFS reachability per endpoint within a single `Diagram`.
pub fn compute_diagram_reachability(diagram: &Diagram) -> BTreeMap<String, Vec<String>> {
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for node in &diagram.nodes {
        adj.entry(node.id.as_str()).or_default();
    }
    for container in &diagram.container_stencils {
        adj.entry(container.id.as_str()).or_default();
    }
    for flow in &diagram.flows {
        let src = flow.source.trim();
        let dst = flow.target.trim();
        if !src.is_empty() && !dst.is_empty() {
            adj.entry(src).or_default().insert(dst);
        }
    }

    let mut reachability = BTreeMap::new();
    for &start in adj.keys() {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(neighbors) = adj.get(start) {
            for &n in neighbors {
                if n != start && visited.insert(n) {
                    queue.push_back(n);
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(neighbors) = adj.get(cur) {
                for &next in neighbors {
                    if next != start && visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        reachability.insert(
            start.to_string(),
            visited.into_iter().map(str::to_string).collect(),
        );
    }
    reachability
}

/// Standard textbook BFS reachability across the whole `Model`, stitching parent flows
/// through `ContainerPortBinding`s (`"<diagram_id>/<node_id>"`).
pub fn compute_model_reachability(model: &Model) -> BTreeMap<String, Vec<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (d_id, diagram) in &model.diagrams {
        for node in &diagram.nodes {
            adj.entry(format!("{d_id}/{}", node.id)).or_default();
        }
        for container in &diagram.container_stencils {
            adj.entry(format!("{d_id}/{}", container.id)).or_default();
        }
        for flow in &diagram.flows {
            let src = flow.source.trim();
            let dst = flow.target.trim();
            if !src.is_empty() && !dst.is_empty() {
                adj.entry(format!("{d_id}/{src}"))
                    .or_default()
                    .insert(format!("{d_id}/{dst}"));
            }
        }

        let flows_by_id: BTreeMap<&str, &Flow> = diagram
            .flows
            .iter()
            .map(|f| (f.id.as_str(), f))
            .collect();

        for container in &diagram.container_stencils {
            let Some(target_diagram) = model.diagrams.get(&container.target_diagram_id) else {
                continue;
            };
            let container_key = format!("{d_id}/{}", container.id);
            for binding in &container.port_bindings {
                let Some(port) = target_diagram.port_by_id(&binding.container_port_id) else {
                    continue;
                };
                if port.internal_node_id.trim().is_empty() {
                    continue;
                }
                let child_key = format!("{}/{}", target_diagram.id, port.internal_node_id);
                if let Some(flow) = flows_by_id.get(binding.parent_flow_id.as_str()) {
                    if flow.target == container.id && port.direction.allows_ingress() {
                        adj.entry(container_key.clone())
                            .or_default()
                            .insert(child_key.clone());
                    }
                    if flow.source == container.id && port.direction.allows_egress() {
                        adj.entry(child_key)
                            .or_default()
                            .insert(container_key.clone());
                    }
                }
            }
        }
    }

    let keys: Vec<String> = adj.keys().cloned().collect();
    let mut reachability = BTreeMap::new();
    for start in &keys {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(neighbors) = adj.get(start) {
            for n in neighbors {
                if n != start && visited.insert(n.clone()) {
                    queue.push_back(n.clone());
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(neighbors) = adj.get(&cur) {
                for next in neighbors {
                    if next != start && visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        reachability.insert(start.clone(), visited.into_iter().collect());
    }
    reachability
}

/// Computes the effective High-Water-Mark classification carried by `flow`,
/// combining its own classification with its source endpoint's classification (when present).
pub fn effective_flow_classification(diagram: &Diagram, flow: &Flow) -> Classification {
    if let Some(source_node) = diagram.node_by_id(&flow.source) {
        source_node
            .attributes
            .classification
            .merge(&flow.attributes.classification)
    } else if let Some(source_container) = diagram.container_by_id(&flow.source) {
        source_container
            .classification
            .merge(&flow.attributes.classification)
    } else {
        flow.attributes.classification.clone()
    }
}

/// Propagates bounded join-semilattice `Classification` across all nodes in a single `Diagram`
/// along directed flows until fixed point (terminates even on cyclic flows).
pub fn propagate_classifications(diagram: &Diagram) -> BTreeMap<String, Classification> {
    let mut node_eff: BTreeMap<String, Classification> = diagram
        .nodes
        .iter()
        .map(|n| (n.id.clone(), n.attributes.classification.clone()))
        .collect();
    let mut container_eff: BTreeMap<String, Classification> = diagram
        .container_stencils
        .iter()
        .map(|c| (c.id.clone(), c.classification.clone()))
        .collect();

    loop {
        let mut changed = false;
        for flow in &diagram.flows {
            let source_cls = node_eff
                .get(&flow.source)
                .or_else(|| container_eff.get(&flow.source))
                .cloned()
                .unwrap_or_default();
            let carried = source_cls.merge(&flow.attributes.classification);

            if let Some(target_cls) = node_eff.get_mut(&flow.target) {
                let merged = target_cls.merge(&carried);
                if merged != *target_cls {
                    *target_cls = merged;
                    changed = true;
                }
            } else if let Some(target_cls) = container_eff.get_mut(&flow.target) {
                let merged = target_cls.merge(&carried);
                if merged != *target_cls {
                    *target_cls = merged;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    node_eff
}

/// Per-diagram map of `node_id -> propagated Classification`.
pub type ModelClassifications = BTreeMap<String, BTreeMap<String, Classification>>;

/// Propagates bounded join-semilattice `Classification` across the entire `Model`,
/// stitching parent ↔ child diagrams through `ContainerPortBinding`s (`Ingress`, `Egress`, `Bidirectional`)
/// until global fixed point.
pub fn propagate_model_classifications(model: &Model) -> ModelClassifications {
    let (nodes, _) = propagate_model_classifications_full(model);
    nodes
}

pub(crate) fn propagate_model_classifications_full(
    model: &Model,
) -> (ModelClassifications, ModelClassifications) {
    let mut node_eff: BTreeMap<String, BTreeMap<String, Classification>> = model
        .diagrams
        .iter()
        .map(|(d_id, d)| {
            (
                d_id.clone(),
                d.nodes
                    .iter()
                    .map(|n| (n.id.clone(), n.attributes.classification.clone()))
                    .collect(),
            )
        })
        .collect();

    let mut container_eff: BTreeMap<String, BTreeMap<String, Classification>> = model
        .diagrams
        .iter()
        .map(|(d_id, d)| {
            (
                d_id.clone(),
                d.container_stencils
                    .iter()
                    .map(|c| (c.id.clone(), c.classification.clone()))
                    .collect(),
            )
        })
        .collect();

    // Use topological order when valid for fast convergence; fall back to deterministic map order on malformed graphs.
    let order: Vec<String> =
        topological_order(model).unwrap_or_else(|_| model.diagrams.keys().cloned().collect());

    loop {
        let mut changed = false;

        for d_id in &order {
            let Some(diagram) = model.diagrams.get(d_id) else {
                continue;
            };

            // 1. Pull egress classifications from child internal nodes out onto parent ContainerStencils & parent flows
            for container in &diagram.container_stencils {
                let Some(target_diagram) = model.diagrams.get(&container.target_diagram_id) else {
                    continue;
                };
                for binding in &container.port_bindings {
                    let Some(port) = target_diagram.port_by_id(&binding.container_port_id) else {
                        continue;
                    };
                    if !port.direction.allows_egress() {
                        continue;
                    }
                    let Some(flow) = diagram.flow_by_id(&binding.parent_flow_id) else {
                        continue;
                    };
                    if flow.source != container.id {
                        continue;
                    }
                    let child_cls = node_eff
                        .get(&target_diagram.id)
                        .and_then(|m| m.get(&port.internal_node_id))
                        .cloned()
                        .unwrap_or_default();

                    if let Some(c_map) = container_eff.get_mut(d_id) {
                        if let Some(c_cls) = c_map.get_mut(&container.id) {
                            let merged = c_cls.merge(&child_cls);
                            if merged != *c_cls {
                                *c_cls = merged;
                                changed = true;
                            }
                        }
                    }
                }
            }

            // 2. Intra-diagram propagation + push ingress classifications into child internal nodes
            for flow in &diagram.flows {
                let source_cls = node_eff
                    .get(d_id)
                    .and_then(|m| m.get(&flow.source))
                    .or_else(|| container_eff.get(d_id).and_then(|m| m.get(&flow.source)))
                    .cloned()
                    .unwrap_or_default();
                let carried = source_cls.merge(&flow.attributes.classification);

                if let Some(target_node_cls) =
                    node_eff.get_mut(d_id).and_then(|m| m.get_mut(&flow.target))
                {
                    let merged = target_node_cls.merge(&carried);
                    if merged != *target_node_cls {
                        *target_node_cls = merged;
                        changed = true;
                    }
                } else if let Some(container) = diagram.container_by_id(&flow.target) {
                    if let Some(c_cls) = container_eff
                        .get_mut(d_id)
                        .and_then(|m| m.get_mut(&container.id))
                    {
                        let merged = c_cls.merge(&carried);
                        if merged != *c_cls {
                            *c_cls = merged;
                            changed = true;
                        }
                    }

                    if let Some(target_diagram) = model.diagrams.get(&container.target_diagram_id) {
                        for binding in &container.port_bindings {
                            if binding.parent_flow_id != flow.id {
                                continue;
                            }
                            let Some(port) = target_diagram.port_by_id(&binding.container_port_id)
                            else {
                                continue;
                            };
                            if !port.direction.allows_ingress() {
                                continue;
                            }
                            if let Some(child_node_cls) = node_eff
                                .get_mut(&target_diagram.id)
                                .and_then(|m| m.get_mut(&port.internal_node_id))
                            {
                                let merged = child_node_cls.merge(&carried);
                                if merged != *child_node_cls {
                                    *child_node_cls = merged;
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        if !changed {
            break;
        }
    }

    (node_eff, container_eff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::boundary::Boundary;
    use crate::core::classification::{Caveat, Integrity, Origin, Sensitivity};
    use crate::core::node::Node;
    use crate::model::{ContainerStencil, DiagramPort};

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
    fn boundary_hierarchy_validation_and_crossed_boundaries() {
        let mut d = Diagram::new("d1", "Boundaries");
        d.add_boundary(Boundary::perimeter("vpc", "VPC"));
        d.add_boundary(Boundary::perimeter("app-sub", "App Subnet").with_parent_boundary("vpc"));
        d.add_boundary(Boundary::perimeter("pci-sub", "PCI CDE").with_parent_boundary("vpc"));

        d.add_node(Node::service("api", "API").with_boundary_id("app-sub"));
        d.add_node(Node::database("db", "Card DB").with_boundary_id("pci-sub"));
        d.add_flow(Flow::data("f1", "Charge", "api", "db"));

        assert!(validate_diagram_integrity(&d).is_empty());

        let ancestors = compute_boundary_ancestors(&d);
        let src_enc = enclosing_boundaries_for_ids(&d.nodes[0].boundary_ids, &ancestors);
        let dst_enc = enclosing_boundaries_for_ids(&d.nodes[1].boundary_ids, &ancestors);
        assert!(src_enc.contains("vpc") && src_enc.contains("app-sub"));
        assert!(dst_enc.contains("vpc") && dst_enc.contains("pci-sub"));

        let crossed = crossed_boundaries(&src_enc, &dst_enc);
        assert_eq!(crossed, vec!["app-sub".to_string(), "pci-sub".to_string()]);

        // Cycle + missing parent check
        let mut broken = Diagram::new("d-broken", "Broken Boundaries");
        broken.add_boundary(Boundary::perimeter("b1", "B1").with_parent_boundary("b2"));
        broken.add_boundary(Boundary::perimeter("b2", "B2").with_parent_boundary("b1"));
        broken.add_boundary(Boundary::perimeter("b3", "B3").with_parent_boundary("missing"));
        let issues = validate_diagram_integrity(&broken);
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::BoundaryCycleDetected));
        assert!(issues
            .iter()
            .any(|i| i.code == IssueCode::MissingParentBoundary));
    }

    #[test]
    fn cross_diagram_ports_validate_and_propagate_hwm_classifications() {
        let pii = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::HardwareSealed)
            .with_origin(Origin::InternalUser)
            .with_caveat(Caveat::Pii)
            .with_jurisdiction("eu");
        let pci = Classification::new()
            .with_caveat(Caveat::FinancialPci)
            .with_integrity(Integrity::TransportVerified);

        let mut root = Diagram::new("root", "System Context");
        root.add_node(Node::client("client", "EU User").with_classification(pii));
        root.add_node(Node::service("audit-sink", "Audit Sink"));
        root.add_flow(Flow::data("f-in", "Checkout", "client", "pay-box").with_auth_required(true));
        root.add_flow(
            Flow::data("f-out", "Audit Event", "pay-box", "audit-sink").with_auth_required(true),
        );
        root.add_container_stencil(
            ContainerStencil::new("pay-box", "Payment Service", "payments")
                .with_port_binding("port-ingress", "f-in")
                .with_port_binding("port-egress", "f-out"),
        );

        let mut payments = Diagram::new("payments", "Payment Internals");
        payments.add_node(Node::service("handler", "Checkout Handler"));
        payments.add_node(Node::database("ledger", "Card Vault").with_classification(pci));
        payments.add_flow(Flow::data("f-internal", "Tokenize", "handler", "ledger"));
        payments.add_port(DiagramPort::ingress("port-ingress", "API In", "handler"));
        payments.add_port(DiagramPort::egress("port-egress", "Events Out", "ledger"));

        let mut model = Model::new("m-ports", "Cross-Diagram Model");
        model.add_diagram(root);
        model.add_diagram(payments);
        model.set_entry_point("default", "root");

        let issues = validate_model(&model);
        assert!(issues.is_empty(), "expected valid port model, got {issues:?}");

        let propagated = propagate_model_classifications(&model);
        let ledger_cls = &propagated["payments"]["ledger"];
        assert_eq!(ledger_cls.sensitivity(), Sensitivity::Restricted);
        assert_eq!(ledger_cls.integrity(), Integrity::TransportVerified);
        assert!(ledger_cls.has_caveat(Caveat::Pii));
        assert!(ledger_cls.has_caveat(Caveat::FinancialPci));
        assert!(ledger_cls.has_jurisdiction("eu"));

        // Child egress propagates merged PII + PCI back out to parent `audit-sink`!
        let sink_cls = &propagated["root"]["audit-sink"];
        assert_eq!(sink_cls.sensitivity(), Sensitivity::Restricted);
        assert!(sink_cls.has_caveat(Caveat::Pii));
        assert!(sink_cls.has_caveat(Caveat::FinancialPci));
        assert!(sink_cls.has_jurisdiction("eu"));

        // Verify cross-diagram textbook BFS reachability
        let reach = compute_model_reachability(&model);
        assert!(reach["root/client"].contains(&"payments/ledger".to_string()));
        assert!(reach["root/client"].contains(&"root/audit-sink".to_string()));
    }

    #[test]
    fn propagates_hwm_without_unspecified_flow_degrading_integrity_or_origin() {
        let sealed_source = Classification::new()
            .with_sensitivity(Sensitivity::Confidential)
            .with_integrity(Integrity::HardwareSealed)
            .with_origin(Origin::HardwareAttested)
            .with_caveat(Caveat::AuthSecret);

        let mut d = Diagram::new("d1", "Pass-Through");
        d.add_node(Node::service("hsm", "HSM").with_classification(sealed_source));
        d.add_node(Node::service("enclave", "Enclave"));
        // Default flow has Unspecified classification — must NOT degrade HardwareSealed or HardwareAttested!
        d.add_flow(Flow::data("f1", "Attested Channel", "hsm", "enclave"));

        let propagated = propagate_classifications(&d);
        let enclave_cls = &propagated["enclave"];
        assert_eq!(enclave_cls.sensitivity(), Sensitivity::Confidential);
        assert_eq!(enclave_cls.integrity(), Integrity::HardwareSealed);
        assert_eq!(enclave_cls.origin(), Origin::HardwareAttested);
        assert!(enclave_cls.has_caveat(Caveat::AuthSecret));
    }

    #[test]
    fn propagate_classifications_terminates_on_internal_flow_cycles() {
        let high = Classification::new()
            .with_sensitivity(Sensitivity::TopSecret)
            .with_caveat(Caveat::AuthSecret);
        let pci = Classification::new().with_caveat(Caveat::FinancialPci);

        let mut d = Diagram::new("d-loop", "Bidirectional Service Loop");
        d.add_node(Node::service("a", "Service A").with_classification(high));
        d.add_node(Node::service("b", "Service B").with_classification(pci));
        d.add_flow(Flow::data("f1", "A->B", "a", "b"));
        d.add_flow(Flow::data("f2", "B->A", "b", "a"));

        let propagated = propagate_classifications(&d);
        assert_eq!(propagated["a"], propagated["b"]);
        assert_eq!(propagated["a"].sensitivity(), Sensitivity::TopSecret);
        assert!(propagated["a"].has_caveat(Caveat::AuthSecret));
        assert!(propagated["a"].has_caveat(Caveat::FinancialPci));
    }

    #[test]
    fn validate_model_aggregates_dag_diagram_and_port_issues() {
        let mut d1 = Diagram::new("d1", "Main");
        d1.add_node(Node::server("dup", "First"));
        d1.add_node(Node::server("dup", "Duplicate"));
        d1.add_container_stencil(ContainerStencil::new("c1", "Broken Link", "missing-diagram"));
        d1.add_container_stencil(
            ContainerStencil::new("c2", "Bad Port", "d2").with_port_binding("no-such-port", "f1"),
        );
        d1.add_flow(Flow::data("f1", "To C2", "dup", "c2"));

        let mut d2 = Diagram::new("d2", "Child");
        d2.add_port(DiagramPort::ingress("p-orphan", "Orphan Port", "missing-node"));

        let mut model = Model::new("m-err", "Broken Model");
        model.add_diagram(d1);
        model.add_diagram(d2);
        model.set_entry_point("ops", "nonexistent");

        let issues = validate_model(&model);
        assert!(issues.iter().any(|i| i.code == IssueCode::InvalidEntryPoint));
        assert!(issues.iter().any(|i| i.code == IssueCode::MissingTargetDiagram));
        assert!(issues.iter().any(|i| i.code == IssueCode::DuplicateNodeId));
        assert!(issues.iter().any(|i| i.code == IssueCode::MissingTargetPort));
        assert!(issues.iter().any(|i| i.code == IssueCode::DanglingPortNode));
    }
}
