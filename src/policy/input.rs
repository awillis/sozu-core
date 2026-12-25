//! Canonical JSON input projections (`PolicyInput` and `ModelPolicyInput`) for Rego v1 evaluation.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::core::boundary::Boundary;
use crate::core::classification::{Classification, DecodedClassification};
use crate::core::flow::{Direction, Flow, FlowCategory, FlowType};
use crate::core::node::Node;
use crate::graph::{
    compute_boundary_ancestors, compute_diagram_reachability, compute_model_reachability,
    crossed_boundaries, effective_flow_classification, enclosing_boundaries_for_ids,
    propagate_classifications, propagate_model_classifications_full,
};
use crate::model::{ContainerPortBinding, ContainerStencil, Diagram, DiagramPort, Model};

/// Symbolic + rank-indexed projection of `Classification` for ergonomic Rego rules.
pub type ClassificationView = DecodedClassification;

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub node_type: String,
    pub classification: ClassificationView,
    pub effective_classification: ClassificationView,
    pub authorized_users: Vec<String>,
    pub description: String,
    pub custom: BTreeMap<String, String>,
    pub provenance: String,
    pub external_resource_ids: Vec<String>,
    pub boundary_ids: Vec<String>,
    pub enclosing_boundaries: Vec<String>,
}

impl NodeView {
    fn from_node(
        node: &Node,
        effective: &Classification,
        enclosing: &BTreeSet<String>,
    ) -> Self {
        Self {
            id: node.id.clone(),
            name: node.name.clone(),
            node_type: node.node_type.to_string(),
            classification: ClassificationView::from(&node.attributes.classification),
            effective_classification: ClassificationView::from(effective),
            authorized_users: node.attributes.authorized_users.clone(),
            description: node.attributes.description.clone(),
            custom: node.attributes.custom.clone(),
            provenance: node.provenance.as_str().to_string(),
            external_resource_ids: node.external_resource_ids.clone(),
            boundary_ids: node.boundary_ids.clone(),
            enclosing_boundaries: enclosing.iter().cloned().collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowView {
    pub id: String,
    pub name: String,
    pub flow_type: FlowType,
    pub source: String,
    pub target: String,
    pub direction: Direction,
    pub auth_required: bool,
    pub authorized_users: Vec<String>,
    pub classification: ClassificationView,
    pub effective_classification: ClassificationView,
    pub categories: Vec<FlowCategory>,
    pub description: String,
    pub custom: BTreeMap<String, String>,
    pub provenance: String,
    pub external_resource_ids: Vec<String>,
    pub crossed_boundaries: Vec<String>,
}

impl FlowView {
    fn from_flow(
        flow: &Flow,
        effective: &Classification,
        crossed: Vec<String>,
    ) -> Self {
        Self {
            id: flow.id.clone(),
            name: flow.name.clone(),
            flow_type: flow.flow_type,
            source: flow.source.clone(),
            target: flow.target.clone(),
            direction: flow.attributes.direction,
            auth_required: flow.attributes.auth_required,
            authorized_users: flow.attributes.authorized_users.clone(),
            classification: ClassificationView::from(&flow.attributes.classification),
            effective_classification: ClassificationView::from(effective),
            categories: flow.attributes.categories.clone(),
            description: flow.attributes.description.clone(),
            custom: flow.attributes.custom.clone(),
            provenance: flow.provenance.as_str().to_string(),
            external_resource_ids: flow.external_resource_ids.clone(),
            crossed_boundaries: crossed,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BoundaryView {
    pub id: String,
    pub name: String,
    pub boundary_type: String,
    pub classification: ClassificationView,
    pub description: String,
    pub custom: BTreeMap<String, String>,
    pub parent_boundary_id: String,
    pub ancestor_boundaries: Vec<String>,
    pub provenance: String,
    pub external_resource_ids: Vec<String>,
}

impl BoundaryView {
    fn from_boundary(b: &Boundary, ancestors: &BTreeSet<String>) -> Self {
        Self {
            id: b.id.clone(),
            name: b.name.clone(),
            boundary_type: b.boundary_type.to_string(),
            classification: ClassificationView::from(&b.attributes.classification),
            description: b.attributes.description.clone(),
            custom: b.attributes.custom.clone(),
            parent_boundary_id: b.parent_boundary_id.clone(),
            ancestor_boundaries: ancestors.iter().cloned().collect(),
            provenance: b.provenance.as_str().to_string(),
            external_resource_ids: b.external_resource_ids.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerPortBindingView {
    pub container_port_id: String,
    pub parent_flow_id: String,
}

impl From<&ContainerPortBinding> for ContainerPortBindingView {
    fn from(b: &ContainerPortBinding) -> Self {
        Self {
            container_port_id: b.container_port_id.clone(),
            parent_flow_id: b.parent_flow_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerStencilView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub target_diagram_id: String,
    pub classification: ClassificationView,
    pub effective_classification: ClassificationView,
    pub custom: BTreeMap<String, String>,
    pub provenance: String,
    pub external_resource_ids: Vec<String>,
    pub boundary_ids: Vec<String>,
    pub enclosing_boundaries: Vec<String>,
    pub port_bindings: Vec<ContainerPortBindingView>,
}

impl ContainerStencilView {
    fn from_container(
        c: &ContainerStencil,
        effective: &Classification,
        enclosing: &BTreeSet<String>,
    ) -> Self {
        Self {
            id: c.id.clone(),
            name: c.name.clone(),
            description: c.description.clone(),
            target_diagram_id: c.target_diagram_id.clone(),
            classification: ClassificationView::from(&c.classification),
            effective_classification: ClassificationView::from(effective),
            custom: c.custom.clone(),
            provenance: c.provenance.as_str().to_string(),
            external_resource_ids: c.external_resource_ids.clone(),
            boundary_ids: c.boundary_ids.clone(),
            enclosing_boundaries: enclosing.iter().cloned().collect(),
            port_bindings: c
                .port_bindings
                .iter()
                .map(ContainerPortBindingView::from)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagramPortView {
    pub id: String,
    pub name: String,
    pub direction: String,
    pub internal_node_id: String,
}

impl From<&DiagramPort> for DiagramPortView {
    fn from(p: &DiagramPort) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            direction: p.direction.as_str().to_string(),
            internal_node_id: p.internal_node_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphAnalysisView {
    pub inbound_flows: BTreeMap<String, Vec<String>>,
    pub outbound_flows: BTreeMap<String, Vec<String>>,
    pub reachable_from: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagramView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub classification: ClassificationView,
    pub nodes: Vec<NodeView>,
    pub flows: Vec<FlowView>,
    pub boundaries: Vec<BoundaryView>,
    pub container_stencils: Vec<ContainerStencilView>,
    pub ports: Vec<DiagramPortView>,
    pub custom: BTreeMap<String, String>,
}

/// Top-level Rego `input` document for evaluating a single diagram.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyInput {
    pub diagram: DiagramView,
    pub nodes_by_id: BTreeMap<String, NodeView>,
    pub containers_by_id: BTreeMap<String, ContainerStencilView>,
    pub boundaries_by_id: BTreeMap<String, BoundaryView>,
    pub graph: GraphAnalysisView,
}

impl PolicyInput {
    pub fn from_diagram(diagram: &Diagram) -> Self {
        let node_eff = propagate_classifications(diagram);
        let container_eff: BTreeMap<String, Classification> = diagram
            .container_stencils
            .iter()
            .map(|c| (c.id.clone(), c.classification.clone()))
            .collect();
        Self::from_diagram_with_propagated(diagram, &node_eff, &container_eff)
    }

    pub(crate) fn from_diagram_with_propagated(
        diagram: &Diagram,
        node_eff: &BTreeMap<String, Classification>,
        container_eff: &BTreeMap<String, Classification>,
    ) -> Self {
        let boundary_ancestors = compute_boundary_ancestors(diagram);

        let mut endpoint_enclosing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut inbound_flows: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut outbound_flows: BTreeMap<String, Vec<String>> = BTreeMap::new();

        let nodes: Vec<NodeView> = diagram
            .nodes
            .iter()
            .map(|n| {
                let eff = node_eff
                    .get(&n.id)
                    .unwrap_or(&n.attributes.classification);
                let enc = enclosing_boundaries_for_ids(&n.boundary_ids, &boundary_ancestors);
                endpoint_enclosing.insert(n.id.clone(), enc.clone());
                inbound_flows.entry(n.id.clone()).or_default();
                outbound_flows.entry(n.id.clone()).or_default();
                NodeView::from_node(n, eff, &enc)
            })
            .collect();

        let container_stencils: Vec<ContainerStencilView> = diagram
            .container_stencils
            .iter()
            .map(|c| {
                let eff = container_eff.get(&c.id).unwrap_or(&c.classification);
                let enc = enclosing_boundaries_for_ids(&c.boundary_ids, &boundary_ancestors);
                endpoint_enclosing.insert(c.id.clone(), enc.clone());
                inbound_flows.entry(c.id.clone()).or_default();
                outbound_flows.entry(c.id.clone()).or_default();
                ContainerStencilView::from_container(c, eff, &enc)
            })
            .collect();

        let nodes_by_id: BTreeMap<String, NodeView> =
            nodes.iter().map(|n| (n.id.clone(), n.clone())).collect();
        let containers_by_id: BTreeMap<String, ContainerStencilView> = container_stencils
            .iter()
            .map(|c| (c.id.clone(), c.clone()))
            .collect();

        let empty_set = BTreeSet::new();
        let flows: Vec<FlowView> = diagram
            .flows
            .iter()
            .map(|f| {
                if !f.source.trim().is_empty() {
                    outbound_flows
                        .entry(f.source.clone())
                        .or_default()
                        .push(f.id.clone());
                }
                if !f.target.trim().is_empty() {
                    inbound_flows
                        .entry(f.target.clone())
                        .or_default()
                        .push(f.id.clone());
                }

                let source_eff = node_eff
                    .get(&f.source)
                    .or_else(|| container_eff.get(&f.source))
                    .cloned()
                    .unwrap_or_else(|| effective_flow_classification(diagram, f));
                let eff = source_eff.merge(&f.attributes.classification);

                let crossed = if !f.source.trim().is_empty() && !f.target.trim().is_empty() {
                    let src_enc = endpoint_enclosing.get(&f.source).unwrap_or(&empty_set);
                    let dst_enc = endpoint_enclosing.get(&f.target).unwrap_or(&empty_set);
                    crossed_boundaries(src_enc, dst_enc)
                } else {
                    Vec::new()
                };

                FlowView::from_flow(f, &eff, crossed)
            })
            .collect();

        for list in inbound_flows.values_mut() {
            list.sort();
        }
        for list in outbound_flows.values_mut() {
            list.sort();
        }

        let boundaries: Vec<BoundaryView> = diagram
            .boundaries
            .iter()
            .map(|b| {
                let anc = boundary_ancestors.get(&b.id).unwrap_or(&empty_set);
                BoundaryView::from_boundary(b, anc)
            })
            .collect();
        let boundaries_by_id: BTreeMap<String, BoundaryView> = boundaries
            .iter()
            .map(|b| (b.id.clone(), b.clone()))
            .collect();

        let ports: Vec<DiagramPortView> = diagram.ports.iter().map(DiagramPortView::from).collect();
        let reachable_from = compute_diagram_reachability(diagram);

        let diagram_view = DiagramView {
            id: diagram.id.clone(),
            name: diagram.name.clone(),
            description: diagram.description.clone(),
            classification: ClassificationView::from(&diagram.classification),
            nodes,
            flows,
            boundaries,
            container_stencils,
            ports,
            custom: diagram.custom.clone(),
        };

        Self {
            diagram: diagram_view,
            nodes_by_id,
            containers_by_id,
            boundaries_by_id,
            graph: GraphAnalysisView {
                inbound_flows,
                outbound_flows,
                reachable_from,
            },
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub classification: ClassificationView,
    pub entry_points: BTreeMap<String, String>,
    pub diagrams: BTreeMap<String, DiagramView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelGraphAnalysisView {
    pub reachable_from: BTreeMap<String, Vec<String>>,
}

/// Top-level Rego `input` document for evaluating whole-model `deny_model` rules.
#[derive(Debug, Clone, Serialize)]
pub struct ModelPolicyInput {
    pub model: ModelView,
    pub graph: ModelGraphAnalysisView,
}

impl ModelPolicyInput {
    pub fn from_model(model: &Model) -> Self {
        let (node_eff, container_eff) = propagate_model_classifications_full(model);
        Self::from_model_with_propagated(model, &node_eff, &container_eff)
    }

    pub(crate) fn from_model_with_propagated(
        model: &Model,
        node_eff: &BTreeMap<String, BTreeMap<String, Classification>>,
        container_eff: &BTreeMap<String, BTreeMap<String, Classification>>,
    ) -> Self {
        let empty_map = BTreeMap::new();
        let mut diagrams = BTreeMap::new();
        for (d_id, d) in &model.diagrams {
            let n_map = node_eff.get(d_id).unwrap_or(&empty_map);
            let c_map = container_eff.get(d_id).unwrap_or(&empty_map);
            let diag_input = PolicyInput::from_diagram_with_propagated(d, n_map, c_map);
            diagrams.insert(d_id.clone(), diag_input.diagram);
        }

        Self {
            model: ModelView {
                id: model.id.clone(),
                name: model.name.clone(),
                description: model.description.clone(),
                classification: ClassificationView::from(&model.classification),
                entry_points: model.entry_points.clone(),
                diagrams,
            },
            graph: ModelGraphAnalysisView {
                reachable_from: compute_model_reachability(model),
            },
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}
