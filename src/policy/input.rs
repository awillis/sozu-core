//! Canonical JSON input projection for Rego policy evaluation.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::core::boundary::Boundary;
use crate::core::classification::{DataClassification, DecodedClassification};
use crate::core::flow::{Direction, Flow, FlowCategory, FlowType};
use crate::core::node::Node;
use crate::graph::{effective_flow_classification, propagate_classifications};
use crate::model::{ContainerStencil, Diagram};

/// Decoded projection of a 32-bit `DataClassification` vector for ergonomic Rego rules.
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
}

impl NodeView {
    fn from_node(node: &Node, effective: DataClassification) -> Self {
        Self {
            id: node.id.clone(),
            name: node.name.clone(),
            node_type: node.node_type.to_string(),
            classification: ClassificationView::from(node.attributes.classification),
            effective_classification: ClassificationView::from(effective),
            authorized_users: node.attributes.authorized_users.clone(),
            description: node.attributes.description.clone(),
            custom: node.attributes.custom.clone(),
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
}

impl FlowView {
    fn from_flow(flow: &Flow, effective: DataClassification) -> Self {
        Self {
            id: flow.id.clone(),
            name: flow.name.clone(),
            flow_type: flow.flow_type,
            source: flow.source.clone(),
            target: flow.target.clone(),
            direction: flow.attributes.direction,
            auth_required: flow.attributes.auth_required,
            authorized_users: flow.attributes.authorized_users.clone(),
            classification: ClassificationView::from(flow.attributes.classification),
            effective_classification: ClassificationView::from(effective),
            categories: flow.attributes.categories.clone(),
            description: flow.attributes.description.clone(),
            custom: flow.attributes.custom.clone(),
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
}

impl From<&Boundary> for BoundaryView {
    fn from(b: &Boundary) -> Self {
        Self {
            id: b.id.clone(),
            name: b.name.clone(),
            boundary_type: b.boundary_type.to_string(),
            classification: ClassificationView::from(b.attributes.classification),
            description: b.attributes.description.clone(),
            custom: b.attributes.custom.clone(),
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
    pub custom: BTreeMap<String, String>,
}

impl From<&ContainerStencil> for ContainerStencilView {
    fn from(c: &ContainerStencil) -> Self {
        Self {
            id: c.id.clone(),
            name: c.name.clone(),
            description: c.description.clone(),
            target_diagram_id: c.target_diagram_id.clone(),
            classification: ClassificationView::from(c.classification),
            custom: c.custom.clone(),
        }
    }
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
    pub custom: BTreeMap<String, String>,
}

/// Top-level Rego `input` document for evaluating a single diagram.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyInput {
    pub diagram: DiagramView,
    pub nodes_by_id: BTreeMap<String, NodeView>,
}

impl PolicyInput {
    pub fn from_diagram(diagram: &Diagram) -> Self {
        let propagated = propagate_classifications(diagram);

        let nodes: Vec<NodeView> = diagram
            .nodes
            .iter()
            .map(|n| {
                let eff = propagated
                    .get(&n.id)
                    .copied()
                    .unwrap_or(n.attributes.classification);
                NodeView::from_node(n, eff)
            })
            .collect();

        let nodes_by_id: BTreeMap<String, NodeView> = nodes
            .iter()
            .map(|n| (n.id.clone(), n.clone()))
            .collect();

        let flows: Vec<FlowView> = diagram
            .flows
            .iter()
            .map(|f| {
                let source_eff = propagated
                    .get(&f.source)
                    .copied()
                    .unwrap_or_else(|| effective_flow_classification(diagram, f));
                let eff = source_eff.merge(f.attributes.classification);
                FlowView::from_flow(f, eff)
            })
            .collect();

        let boundaries: Vec<BoundaryView> = diagram.boundaries.iter().map(BoundaryView::from).collect();
        let container_stencils: Vec<ContainerStencilView> = diagram
            .container_stencils
            .iter()
            .map(ContainerStencilView::from)
            .collect();

        let diagram_view = DiagramView {
            id: diagram.id.clone(),
            name: diagram.name.clone(),
            description: diagram.description.clone(),
            classification: ClassificationView::from(diagram.classification),
            nodes,
            flows,
            boundaries,
            container_stencils,
            custom: diagram.custom.clone(),
        };

        Self {
            diagram: diagram_view,
            nodes_by_id,
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}
