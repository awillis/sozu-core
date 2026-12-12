pub mod template;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::boundary::Boundary;
use crate::core::classification::DataClassification;
use crate::core::flow::Flow;
use crate::core::governance::Governance;
use crate::core::node::Node;

pub use template::Template;

/// Container stencils connect diagrams together, forming the DAG structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerStencil {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub target_diagram_id: String,
    #[serde(default)]
    pub classification: DataClassification,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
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
            classification: DataClassification::ZERO,
            custom: BTreeMap::new(),
        }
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
/// Diagrams are connected via container stencils forming a DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagram {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub classification: DataClassification,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub flows: Vec<Flow>,
    #[serde(default)]
    pub boundaries: Vec<Boundary>,
    /// Container stencils that link this diagram to others.
    #[serde(default)]
    pub container_stencils: Vec<ContainerStencil>,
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
            classification: DataClassification::ZERO,
            nodes: Vec::new(),
            flows: Vec::new(),
            boundaries: Vec::new(),
            container_stencils: Vec::new(),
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

    pub fn add_stencil_object(&mut self, obj: StencilObject) {
        match obj {
            StencilObject::Node(n) => self.nodes.push(n),
            StencilObject::Flow(f) => self.flows.push(f),
            StencilObject::Boundary(b) => self.boundaries.push(b),
        }
    }

    pub fn stencil_objects(&self) -> Vec<StencilObject> {
        let mut out = Vec::with_capacity(self.nodes.len() + self.flows.len() + self.boundaries.len());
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
    pub classification: DataClassification,
    /// All diagrams in the model keyed by diagram ID.
    #[serde(default)]
    pub diagrams: BTreeMap<String, Diagram>,
    /// Entry points per group (different groups start from different diagrams).
    #[serde(default)]
    pub entry_points: BTreeMap<String, String>,
    /// Model-wide Rego policies (`policy_id -> rego source`).
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
}

impl Model {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            classification: DataClassification::ZERO,
            diagrams: BTreeMap::new(),
            entry_points: BTreeMap::new(),
            policies: BTreeMap::new(),
        }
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
