pub mod interaction;
pub mod template;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::boundary::Boundary;
use crate::core::classification::{Classification, EntityProvenance};
use crate::core::flow::Flow;
use crate::core::governance::Governance;
use crate::core::node::Node;

pub use interaction::{
    HwmIsolationMode, IntendedPath, IntendedStep, Interaction, InteractionLink,
    InteractionReviewStatus, InteractionSizeTier, StencilRef,
};
pub use template::Template;

/// Direction of an exposed cross-diagram port on a child `Diagram`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PortDirection {
    #[default]
    Unspecified = 0,
    Ingress = 1,
    Egress = 2,
    Bidirectional = 3,
}

impl PortDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Ingress => "ingress",
            Self::Egress => "egress",
            Self::Bidirectional => "bidirectional",
        }
    }

    pub const fn allows_ingress(self) -> bool {
        matches!(self, Self::Ingress | Self::Bidirectional)
    }

    pub const fn allows_egress(self) -> bool {
        matches!(self, Self::Egress | Self::Bidirectional)
    }
}

impl fmt::Display for PortDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exposed entry/exit port on a `Diagram` bound to an internal `Node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramPort {
    pub id: String,
    pub name: String,
    pub direction: PortDirection,
    pub internal_node_id: String,
}

impl DiagramPort {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        direction: PortDirection,
        internal_node_id: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            direction,
            internal_node_id: internal_node_id.into(),
        }
    }

    pub fn ingress(
        id: impl Into<String>,
        name: impl Into<String>,
        internal_node_id: impl Into<String>,
    ) -> Self {
        Self::new(id, name, PortDirection::Ingress, internal_node_id)
    }

    pub fn egress(
        id: impl Into<String>,
        name: impl Into<String>,
        internal_node_id: impl Into<String>,
    ) -> Self {
        Self::new(id, name, PortDirection::Egress, internal_node_id)
    }

    pub fn bidirectional(
        id: impl Into<String>,
        name: impl Into<String>,
        internal_node_id: impl Into<String>,
    ) -> Self {
        Self::new(id, name, PortDirection::Bidirectional, internal_node_id)
    }
}

/// Binds a parent-diagram `Flow` touching a `ContainerStencil` to a `DiagramPort` in `target_diagram_id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ContainerPortBinding {
    pub container_port_id: String,
    pub parent_flow_id: String,
}

impl ContainerPortBinding {
    pub fn new(container_port_id: impl Into<String>, parent_flow_id: impl Into<String>) -> Self {
        Self {
            container_port_id: container_port_id.into(),
            parent_flow_id: parent_flow_id.into(),
        }
    }
}

/// Container stencils connect diagrams together, forming the hierarchical DAG structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerStencil {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub target_diagram_id: String,
    #[serde(default)]
    pub classification: Classification,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
    #[serde(default)]
    pub provenance: EntityProvenance,
    #[serde(default)]
    pub external_resource_ids: Vec<String>,
    #[serde(default)]
    pub port_bindings: Vec<ContainerPortBinding>,
    #[serde(default)]
    pub boundary_ids: Vec<String>,
}

impl ContainerStencil {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        target_diagram_id: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            target_diagram_id: target_diagram_id.into(),
            classification: Classification::ZERO,
            custom: BTreeMap::new(),
            provenance: EntityProvenance::Unspecified,
            external_resource_ids: Vec::new(),
            port_bindings: Vec::new(),
            boundary_ids: Vec::new(),
        }
    }

    pub fn with_classification(mut self, classification: Classification) -> Self {
        self.classification = classification;
        self
    }

    pub fn with_provenance(mut self, provenance: EntityProvenance) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn with_port_binding(
        mut self,
        container_port_id: impl Into<String>,
        parent_flow_id: impl Into<String>,
    ) -> Self {
        self.port_bindings
            .push(ContainerPortBinding::new(container_port_id, parent_flow_id));
        self
    }

    pub fn with_boundary_id(mut self, boundary_id: impl Into<String>) -> Self {
        let id = boundary_id.into();
        if !id.is_empty() && !self.boundary_ids.contains(&id) {
            self.boundary_ids.push(id);
            self.boundary_ids.sort();
        }
        self
    }

    pub fn with_external_resource_id(mut self, resource_id: impl Into<String>) -> Self {
        let id = resource_id.into();
        if !id.is_empty() && !self.external_resource_ids.contains(&id) {
            self.external_resource_ids.push(id);
        }
        self
    }
}

/// Polymorphic view of stencil objects within a diagram (nodes, flows, boundaries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StencilObject {
    Node(Node),
    Flow(Flow),
    Boundary(Boundary),
}

/// A diagram represents a single view or perspective of the model.
/// Diagrams are connected via container stencils and ports forming a DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagram {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub classification: Classification,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub flows: Vec<Flow>,
    #[serde(default)]
    pub boundaries: Vec<Boundary>,
    /// Container stencils that link this diagram to child diagrams.
    #[serde(default)]
    pub container_stencils: Vec<ContainerStencil>,
    /// Exposed cross-diagram entry/exit ports bound to internal nodes.
    #[serde(default)]
    pub ports: Vec<DiagramPort>,
    /// Rego policies associated with this diagram (`policy_id -> rego source`).
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
    /// Declarative governance rules associated with this diagram.
    #[serde(default)]
    pub governance: Vec<Governance>,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl Diagram {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            classification: Classification::ZERO,
            nodes: Vec::new(),
            flows: Vec::new(),
            boundaries: Vec::new(),
            container_stencils: Vec::new(),
            ports: Vec::new(),
            policies: BTreeMap::new(),
            governance: Vec::new(),
            custom: BTreeMap::new(),
        }
    }

    pub fn add_node(&mut self, node: Node) {
        self.nodes.push(node);
    }

    pub fn add_flow(&mut self, flow: Flow) {
        self.flows.push(flow);
    }

    pub fn add_boundary(&mut self, boundary: Boundary) {
        self.boundaries.push(boundary);
    }

    pub fn add_port(&mut self, port: DiagramPort) {
        self.ports.push(port);
    }

    pub fn add_stencil_object(&mut self, obj: StencilObject) {
        match obj {
            StencilObject::Node(n) => self.nodes.push(n),
            StencilObject::Flow(f) => self.flows.push(f),
            StencilObject::Boundary(b) => self.boundaries.push(b),
        }
    }

    pub fn stencil_objects(&self) -> Vec<StencilObject> {
        let mut out =
            Vec::with_capacity(self.nodes.len() + self.flows.len() + self.boundaries.len());
        out.extend(self.nodes.iter().cloned().map(StencilObject::Node));
        out.extend(self.flows.iter().cloned().map(StencilObject::Flow));
        out.extend(self.boundaries.iter().cloned().map(StencilObject::Boundary));
        out
    }

    pub fn add_container_stencil(&mut self, stencil: ContainerStencil) {
        self.container_stencils.push(stencil);
    }

    pub fn add_policy(&mut self, id: impl Into<String>, policy: impl Into<String>) {
        self.policies.insert(id.into(), policy.into());
    }

    pub fn add_governance(&mut self, governance: Governance) {
        self.governance.push(governance);
    }

    pub fn node_by_id(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn container_by_id(&self, id: &str) -> Option<&ContainerStencil> {
        self.container_stencils.iter().find(|c| c.id == id)
    }

    pub fn port_by_id(&self, id: &str) -> Option<&DiagramPort> {
        self.ports.iter().find(|p| p.id == id)
    }

    pub fn flow_by_id(&self, id: &str) -> Option<&Flow> {
        self.flows.iter().find(|f| f.id == id)
    }

    pub fn boundary_by_id(&self, id: &str) -> Option<&Boundary> {
        self.boundaries.iter().find(|b| b.id == id)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// The Model is the collection of diagrams — it IS the graph itself.
/// The graph structure is a DAG (Directed Acyclic Graph) to prevent loops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Model {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub classification: Classification,
    /// All diagrams in the model keyed by diagram ID.
    #[serde(default)]
    pub diagrams: BTreeMap<String, Diagram>,
    /// Entry points per group (different groups start from different diagrams).
    #[serde(default)]
    pub entry_points: BTreeMap<String, String>,
    /// Model-wide Rego policies (`policy_id -> rego source`).
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
    // Normalized v2 model-canonical collections (0.1.4+)
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub flows: Vec<Flow>,
    #[serde(default)]
    pub boundaries: Vec<Boundary>,
    #[serde(default)]
    pub interactions: Vec<Interaction>,
    #[serde(default)]
    pub interaction_links: Vec<InteractionLink>,
    #[serde(default)]
    pub governance: Vec<Governance>,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl Model {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            classification: Classification::ZERO,
            diagrams: BTreeMap::new(),
            entry_points: BTreeMap::new(),
            policies: BTreeMap::new(),
            nodes: Vec::new(),
            flows: Vec::new(),
            boundaries: Vec::new(),
            interactions: Vec::new(),
            interaction_links: Vec::new(),
            governance: Vec::new(),
            custom: BTreeMap::new(),
        }
    }

    /// Returns all model-canonical `flow_ids` not referenced by any `Interaction`.
    pub fn uncovered_flow_ids(&self) -> Vec<String> {
        let covered: BTreeSet<&str> = self
            .interactions
            .iter()
            .flat_map(|i| i.flow_ids.iter().map(String::as_str))
            .collect();
        let mut uncovered: Vec<String> = self
            .flows
            .iter()
            .filter(|f| !covered.contains(f.id.as_str()))
            .map(|f| f.id.clone())
            .collect();
        uncovered.sort();
        uncovered.dedup();
        uncovered
    }

    /// Losslessly lifts legacy v1 `diagrams` into normalized v2 `Model` collections
    /// (`nodes`, `flows`, `boundaries`, `interactions`, `interaction_links`),
    /// collision-namespacing duplicate non-identical IDs as `{diagram_id}/{id}`.
    pub fn upgrade_diagrams_to_interactions(&mut self) {
        if !self.interactions.is_empty() || self.diagrams.is_empty() {
            return;
        }
        let mut seen_nodes: BTreeMap<String, Node> = BTreeMap::new();
        let mut seen_flows: BTreeMap<String, Flow> = BTreeMap::new();
        let mut seen_boundaries: BTreeMap<String, Boundary> = BTreeMap::new();

        for (d_id, diag) in &self.diagrams {
            let mut inter = Interaction::new(d_id.clone(), diag.name.clone());
            inter.description = diag.description.clone();
            inter.classification = diag.classification.clone();
            inter.governance = diag.governance.clone();
            inter.custom = diag.custom.clone();
            inter.policies = diag.policies.clone();

            for b in &diag.boundaries {
                let id = match seen_boundaries.get(&b.id) {
                    Some(existing) if existing != b => format!("{d_id}/{}", b.id),
                    _ => b.id.clone(),
                };
                let mut cloned = b.clone();
                cloned.id = id.clone();
                seen_boundaries.entry(id).or_insert(cloned);
            }

            let mut node_remap: BTreeMap<String, String> = BTreeMap::new();
            for n in &diag.nodes {
                let id = match seen_nodes.get(&n.id) {
                    Some(existing) if existing != n => format!("{d_id}/{}", n.id),
                    _ => n.id.clone(),
                };
                if id != n.id {
                    node_remap.insert(n.id.clone(), id.clone());
                }
                let mut cloned = n.clone();
                cloned.id = id.clone();
                inter.node_ids.push(id.clone());
                seen_nodes.entry(id).or_insert(cloned);
            }

            for f in &diag.flows {
                let mut cloned = f.clone();
                if let Some(m) = node_remap.get(&cloned.source) {
                    cloned.source = m.clone();
                }
                if let Some(m) = node_remap.get(&cloned.target) {
                    cloned.target = m.clone();
                }
                let id = match seen_flows.get(&cloned.id) {
                    Some(existing) if existing != &cloned => format!("{d_id}/{}", cloned.id),
                    _ => cloned.id.clone(),
                };
                cloned.id = id.clone();
                inter.flow_ids.push(id.clone());
                seen_flows.entry(id).or_insert(cloned);
            }

            for c in &diag.container_stencils {
                if !c.target_diagram_id.is_empty() {
                    self.interaction_links.push(InteractionLink {
                        id: format!("link:{d_id}->{}", c.target_diagram_id),
                        source_interaction_id: d_id.clone(),
                        target_interaction_id: c.target_diagram_id.clone(),
                        shared_entity_ids: Vec::new(),
                        description: c.description.clone(),
                    });
                }
            }

            inter.node_ids.sort();
            inter.node_ids.dedup();
            inter.flow_ids.sort();
            inter.flow_ids.dedup();
            self.interactions.push(inter);
        }

        self.boundaries = seen_boundaries.into_values().collect();
        self.nodes = seen_nodes.into_values().collect();
        self.flows = seen_flows.into_values().collect();
    }

    pub fn add_diagram(&mut self, diagram: Diagram) {
        self.diagrams.insert(diagram.id.clone(), diagram);
    }

    pub fn get_diagram(&self, id: &str) -> Option<&Diagram> {
        self.diagrams.get(id)
    }

    pub fn get_diagram_mut(&mut self, id: &str) -> Option<&mut Diagram> {
        self.diagrams.get_mut(id)
    }

    pub fn set_entry_point(&mut self, group: impl Into<String>, diagram_id: impl Into<String>) {
        self.entry_points.insert(group.into(), diagram_id.into());
    }

    pub fn get_entry_point(&self, group: &str) -> Option<&str> {
        self.entry_points.get(group).map(|s| s.as_str())
    }

    pub fn add_policy(&mut self, id: impl Into<String>, policy: impl Into<String>) {
        self.policies.insert(id.into(), policy.into());
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}
