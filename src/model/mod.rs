use std::collections::HashMap;

use crate::core::node::Node;
use crate::core::flow::Flow;
use crate::core::boundary::Boundary;

/// A diagram represents a single view or perspective of the model.
/// Diagrams are connected via container stencils forming a DAG.
#[derive(Debug, Clone)]
pub struct Diagram {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Container stencils that link this diagram to others
    pub container_stencils: Vec<ContainerStencil>,
    /// The stencil objects within this diagram (nodes, flows, boundaries)
    pub stencil_objects: Vec<StencilObject>,
    /// Rego policies associated with this diagram
    pub policies: HashMap<String, String>,
}

/// Container stencils connect diagrams together, forming the DAG structure.
#[derive(Debug, Clone)]
pub struct ContainerStencil {
    pub id: String,
    pub name: String,
    pub target_diagram_id: String,
}

/// Stencil objects within a diagram (nodes, flows, boundaries)
#[derive(Debug, Clone)]
pub enum StencilObject {
    Node(Node),
    Flow(Flow),
    Boundary(Boundary),
}

impl Diagram {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            container_stencils: Vec::new(),
            stencil_objects: Vec::new(),
            policies: HashMap::new(),
        }
    }

    pub fn add_stencil_object(&mut self, obj: StencilObject) {
        self.stencil_objects.push(obj);
    }

    pub fn add_container_stencil(&mut self, stencil: ContainerStencil) {
        self.container_stencils.push(stencil);
    }

    pub fn add_policy(&mut self, id: impl Into<String>, policy: impl Into<String>) {
        self.policies.insert(id.into(), policy.into());
    }
}

/// The Model is the collection of diagrams — it IS the graph itself.
/// The graph structure is a DAG (Directed Acyclic Graph) to prevent loops.
#[derive(Debug, Clone)]
pub struct Model {
    pub id: String,
    pub name: String,
    pub description: String,
    /// All diagrams in the model
    pub diagrams: HashMap<String, Diagram>,
    /// Entry points per group (different groups start from different diagrams)
    pub entry_points: HashMap<String, String>,
}

impl Model {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            diagrams: HashMap::new(),
            entry_points: HashMap::new(),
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
}
