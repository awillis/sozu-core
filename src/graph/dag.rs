//! Diagram DAG cycle detection, topological ordering, and textbook BFS reachability.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::core::flow::Flow;
use crate::graph::{GraphError, GraphIssue, IssueCode, VisitState};
use crate::model::{Diagram, Model};

/// Unified three-color DFS traversal over a directed adjacency map.
///
/// Invokes `on_cycle(from_node, cycle_path)` whenever a back-edge to a `VisitState::Visiting`
/// ancestor is encountered; returns `Err(E)` immediately if `on_cycle` short-circuits,
/// otherwise returns the postorder sequence of visited node IDs.
pub(crate) fn traverse_dfs<'a, E, F>(
    keys: impl IntoIterator<Item = &'a str>,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    mut on_cycle: F,
) -> Result<Vec<String>, E>
where
    F: FnMut(&'a str, Vec<String>) -> Result<(), E>,
{
    fn visit<'a, E, F>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, VisitState>,
        stack: &mut Vec<&'a str>,
        postorder: &mut Vec<String>,
        on_cycle: &mut F,
    ) -> Result<(), E>
    where
        F: FnMut(&'a str, Vec<String>) -> Result<(), E>,
    {
        state.insert(node, VisitState::Visiting);
        stack.push(node);

        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                match state.get(next).copied().unwrap_or_default() {
                    VisitState::Unvisited => {
                        visit(next, adj, state, stack, postorder, on_cycle)?;
                    }
                    VisitState::Visiting => {
                        let start = stack.iter().position(|&n| n == next).unwrap_or(0);
                        let mut cycle: Vec<String> =
                            stack[start..].iter().map(|s| (*s).to_string()).collect();
                        cycle.push(next.to_string());
                        on_cycle(node, cycle)?;
                    }
                    VisitState::Visited => {}
                }
            }
        }

        stack.pop();
        state.insert(node, VisitState::Visited);
        postorder.push(node.to_string());
        Ok(())
    }

    let mut state: BTreeMap<&'a str, VisitState> = BTreeMap::new();
    let mut stack: Vec<&'a str> = Vec::new();
    let mut postorder: Vec<String> = Vec::with_capacity(adj.len());

    for id in keys {
        if state.get(id).copied().unwrap_or_default() == VisitState::Unvisited {
            visit(
                id,
                adj,
                &mut state,
                &mut stack,
                &mut postorder,
                &mut on_cycle,
            )?;
        }
    }

    Ok(postorder)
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

    let _ = traverse_dfs::<(), _>(
        model.diagrams.keys().map(String::as_str),
        &adj,
        |node, cycle| {
            issues.push(GraphIssue::new(
                IssueCode::DagCycleDetected,
                Some(node.to_string()),
                None,
                format!("Diagram DAG contains a cycle: {}", cycle.join(" -> ")),
            ));
            Ok(())
        },
    );

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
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

    let mut postorder = traverse_dfs(
        model.diagrams.keys().map(String::as_str),
        &adj,
        |_node, cycle| Err(GraphError::CycleDetected(cycle)),
    )?;
    postorder.reverse();
    Ok(postorder)
}

/// Standard textbook BFS reachability over a generic ordered adjacency map.
fn bfs_reachability(adj: &BTreeMap<String, BTreeSet<String>>) -> BTreeMap<String, Vec<String>> {
    let mut reachability = BTreeMap::new();
    for start in adj.keys() {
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

/// Standard textbook BFS reachability per endpoint within a single `Diagram`.
pub fn compute_diagram_reachability(diagram: &Diagram) -> BTreeMap<String, Vec<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &diagram.nodes {
        adj.entry(node.id.clone()).or_default();
    }
    for container in &diagram.container_stencils {
        adj.entry(container.id.clone()).or_default();
    }
    for flow in &diagram.flows {
        let src = flow.source.trim();
        let dst = flow.target.trim();
        if !src.is_empty() && !dst.is_empty() {
            adj.entry(src.to_string())
                .or_default()
                .insert(dst.to_string());
        }
    }
    bfs_reachability(&adj)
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

        let flows_by_id: BTreeMap<&str, &Flow> =
            diagram.flows.iter().map(|f| (f.id.as_str(), f)).collect();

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

    bfs_reachability(&adj)
}
