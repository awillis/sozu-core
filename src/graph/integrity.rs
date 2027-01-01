//! Structural diagram & model integrity checks, single-source boundary containment trees,
//! and cross-diagram port continuity validation.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::flow::Flow;
use crate::graph::dag::validate_dag;
use crate::graph::{GraphIssue, IssueCode, VisitState};
use crate::model::{Diagram, Model, PortDirection};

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
                format!(
                    "Duplicate node ID '{}' in diagram '{}'.",
                    node.id, diagram.id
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

    // Detect cycles in boundary parent pointers using typed `VisitState`
    let mut b_state: BTreeMap<&str, VisitState> = BTreeMap::new();
    for &bid in &boundary_ids {
        if b_state.get(bid).copied().unwrap_or_default() != VisitState::Unvisited {
            continue;
        }
        let mut chain: Vec<&str> = Vec::new();
        let mut cur = Some(bid);
        while let Some(c) = cur {
            match b_state.get(c).copied().unwrap_or_default() {
                VisitState::Unvisited => {
                    b_state.insert(c, VisitState::Visiting);
                    chain.push(c);
                    cur = boundary_parent
                        .get(c)
                        .copied()
                        .filter(|p| boundary_ids.contains(p));
                }
                VisitState::Visiting => {
                    issues.push(GraphIssue::new(
                        IssueCode::BoundaryCycleDetected,
                        Some(diagram.id.clone()),
                        Some(c.to_string()),
                        format!(
                            "Boundary containment hierarchy in diagram '{}' contains a cycle at '{c}'.",
                            diagram.id
                        ),
                    ));
                    break;
                }
                VisitState::Visited => break,
            }
        }
        for visited in chain {
            b_state.insert(visited, VisitState::Visited);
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

    let mut port_ids = BTreeSet::new();
    for port in &diagram.ports {
        if !port_ids.insert(port.id.as_str()) {
            issues.push(GraphIssue::new(
                IssueCode::DuplicatePortId,
                Some(diagram.id.clone()),
                Some(port.id.clone()),
                format!(
                    "Duplicate port ID '{}' in diagram '{}'.",
                    port.id, diagram.id
                ),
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

    let is_valid_endpoint = |id: &str| node_ids.contains(id) || container_ids.contains(id);
    let mut flows_by_id: BTreeMap<&str, &Flow> = BTreeMap::new();

    for flow in &diagram.flows {
        if flows_by_id.insert(flow.id.as_str(), flow).is_some() {
            issues.push(GraphIssue::new(
                IssueCode::DuplicateFlowId,
                Some(diagram.id.clone()),
                Some(flow.id.clone()),
                format!(
                    "Duplicate flow ID '{}' in diagram '{}'.",
                    flow.id, diagram.id
                ),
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
                Some(flow) if flow.source != container.id && flow.target != container.id => {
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

/// Validates normalized v2 `Interaction` references, flow-set uniqueness, `IntendedPath` steps,
/// and `InteractionLink` DAG acyclicity (`IssueCode` 24–28).
pub fn validate_interactions(model: &Model, issues: &mut Vec<GraphIssue>) {
    if model.interactions.is_empty() && model.interaction_links.is_empty() {
        return;
    }

    let node_ids: BTreeSet<&str> = model
        .nodes
        .iter()
        .map(|n| n.id.as_str())
        .chain(
            model
                .diagrams
                .values()
                .flat_map(|d| d.nodes.iter().map(|n| n.id.as_str())),
        )
        .collect();
    let flow_ids: BTreeSet<&str> = model
        .flows
        .iter()
        .map(|f| f.id.as_str())
        .chain(
            model
                .diagrams
                .values()
                .flat_map(|d| d.flows.iter().map(|f| f.id.as_str())),
        )
        .collect();

    let mut seen_flow_sets: BTreeMap<Vec<&str>, &str> = BTreeMap::new();
    for ix in &model.interactions {
        for nid in &ix.node_ids {
            if !node_ids.contains(nid.as_str()) {
                issues.push(GraphIssue::new(
                    IssueCode::MissingInteractionNode,
                    Some(ix.id.clone()),
                    Some(nid.clone()),
                    format!("Interaction '{}' references missing node '{}'.", ix.id, nid),
                ));
            }
        }

        let ix_flow_set: BTreeSet<&str> = ix.flow_ids.iter().map(String::as_str).collect();
        for fid in &ix.flow_ids {
            if !flow_ids.contains(fid.as_str()) {
                issues.push(GraphIssue::new(
                    IssueCode::MissingInteractionFlow,
                    Some(ix.id.clone()),
                    Some(fid.clone()),
                    format!("Interaction '{}' references missing flow '{}'.", ix.id, fid),
                ));
            }
        }

        if !ix_flow_set.is_empty() {
            let key: Vec<&str> = ix_flow_set.iter().copied().collect();
            if let Some(prev_id) = seen_flow_sets.insert(key, ix.id.as_str()) {
                issues.push(GraphIssue::new(
                    IssueCode::DuplicateInteractionFlowSet,
                    Some(ix.id.clone()),
                    Some(prev_id.to_string()),
                    format!(
                        "Interaction '{}' shares the exact same non-empty flow_ids set as '{}'.",
                        ix.id, prev_id
                    ),
                ));
            }
        }

        for path in &ix.intended_paths {
            for step in &path.steps {
                if !ix_flow_set.contains(step.flow_id.as_str()) {
                    issues.push(GraphIssue::new(
                        IssueCode::InvalidIntendedPathStep,
                        Some(ix.id.clone()),
                        Some(step.flow_id.clone()),
                        format!(
                            "IntendedPath '{}' in interaction '{}' references flow '{}' not in interaction.flow_ids.",
                            path.id, ix.id, step.flow_id
                        ),
                    ));
                }
            }
        }
    }

    // DFS cycle detection over `model.interaction_links`.
    if !model.interaction_links.is_empty() {
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for link in &model.interaction_links {
            adj.entry(link.source_interaction_id.as_str())
                .or_default()
                .push(link.target_interaction_id.as_str());
        }
        let mut state: BTreeMap<&str, u8> = BTreeMap::new();
        fn dfs<'a>(
            u: &'a str,
            adj: &BTreeMap<&'a str, Vec<&'a str>>,
            state: &mut BTreeMap<&'a str, u8>,
        ) -> Option<&'a str> {
            state.insert(u, 1);
            if let Some(neighbors) = adj.get(u) {
                for &v in neighbors {
                    match state.get(v).copied().unwrap_or(0) {
                        1 => return Some(v),
                        0 => {
                            if let Some(cyc) = dfs(v, adj, state) {
                                return Some(cyc);
                            }
                        }
                        _ => {}
                    }
                }
            }
            state.insert(u, 2);
            None
        }
        let starts: Vec<&str> = adj.keys().copied().collect();
        for s in starts {
            if state.get(s).copied().unwrap_or(0) == 0 {
                if let Some(cyc) = dfs(s, &adj, &mut state) {
                    issues.push(GraphIssue::new(
                        IssueCode::InteractionCycleDetected,
                        Some(cyc.to_string()),
                        Some(cyc.to_string()),
                        format!("Cycle detected in interaction_links involving '{}'.", cyc),
                    ));
                    break;
                }
            }
        }
    }
}

/// Runs model-level DAG validation, per-diagram integrity checks, cross-diagram port continuity,
/// and normalized v2 interaction checks.
pub fn validate_model(model: &Model) -> Vec<GraphIssue> {
    let mut issues = Vec::new();
    validate_interactions(model, &mut issues);
    if let Err(dag_issues) = validate_dag(model) {
        issues.extend(dag_issues);
    }
    for diagram in model.diagrams.values() {
        issues.extend(validate_diagram_integrity(diagram));

        let flows_by_id: BTreeMap<&str, &Flow> =
            diagram.flows.iter().map(|f| (f.id.as_str(), f)).collect();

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
