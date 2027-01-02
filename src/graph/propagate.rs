//! Bounded join-semilattice High-Water-Mark (HWM) classification propagation
//! within single diagrams and across whole models via `ContainerPortBinding`s.

use std::collections::BTreeMap;

use crate::core::classification::Classification;
use crate::core::flow::Flow;
use crate::graph::dag::topological_order;
use crate::model::{Diagram, Model};

/// Per-diagram map of `node_id -> propagated Classification`.
pub type ModelClassifications = BTreeMap<String, BTreeMap<String, Classification>>;

fn merge_in_place(slot: &mut Classification, incoming: &Classification) -> bool {
    let merged = slot.merge(incoming);
    if merged != *slot {
        *slot = merged;
        true
    } else {
        false
    }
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
                changed |= merge_in_place(target_cls, &carried);
            } else if let Some(target_cls) = container_eff.get_mut(&flow.target) {
                changed |= merge_in_place(target_cls, &carried);
            }
        }
        if !changed {
            break;
        }
    }

    node_eff
}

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
    let mut node_eff: ModelClassifications = model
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

    let mut container_eff: ModelClassifications = model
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

    let order: Vec<String> =
        topological_order(model).unwrap_or_else(|_| model.diagrams.keys().cloned().collect());

    loop {
        let mut changed = false;

        for d_id in &order {
            let Some(diagram) = model.diagrams.get(d_id) else {
                continue;
            };

            // 1. Pull egress classifications from child internal nodes out onto parent ContainerStencils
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

                    if let Some(c_cls) = container_eff
                        .get_mut(d_id)
                        .and_then(|m| m.get_mut(&container.id))
                    {
                        changed |= merge_in_place(c_cls, &child_cls);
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
                    changed |= merge_in_place(target_node_cls, &carried);
                } else if let Some(container) = diagram.container_by_id(&flow.target) {
                    if let Some(c_cls) = container_eff
                        .get_mut(d_id)
                        .and_then(|m| m.get_mut(&container.id))
                    {
                        changed |= merge_in_place(c_cls, &carried);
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
                                changed |= merge_in_place(child_node_cls, &carried);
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

/// Computes the effective exported HWM classification and taint caveats for a given edge/flow ID
/// across either normalized v2 `model.flows` or legacy v1 `model.diagrams[*].flows`.
pub fn export_edge_hwm(model: &Model, edge_id: &str) -> Option<(Classification, Vec<String>)> {
    let flow = model.flows.iter().find(|f| f.id == edge_id).or_else(|| {
        model
            .diagrams
            .values()
            .flat_map(|d| d.flows.iter())
            .find(|f| f.id == edge_id)
    })?;
    let exported = flow.attributes.classification.clone();
    let blast_radius_taint: Vec<String> = exported.caveats.iter().cloned().collect();
    Some((exported, blast_radius_taint))
}
