use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::classification::{Classification, EntityProvenance};

/// A node represents a system component in the diagram.
/// Nodes are the entities that produce, consume, or transform data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub node_type: NodeType,
    #[serde(default)]
    pub attributes: NodeAttributes,
    #[serde(default)]
    pub provenance: EntityProvenance,
    /// Canonical upstream IaC / cloud resource addresses folded into this node.
    #[serde(default)]
    pub external_resource_ids: Vec<String>,
    /// Directly enclosing security boundary IDs within the same diagram.
    #[serde(default)]
    pub boundary_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    Compute,
    Data,
    Application,
    Service,
    Server,
    Client,
    Database,
    Firewall,
    ExternalService,
    Other(String),
}

impl fmt::Display for NodeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeType::Compute => write!(f, "compute"),
            NodeType::Data => write!(f, "data"),
            NodeType::Application => write!(f, "application"),
            NodeType::Service => write!(f, "service"),
            NodeType::Server => write!(f, "server"),
            NodeType::Client => write!(f, "client"),
            NodeType::Database => write!(f, "database"),
            NodeType::Firewall => write!(f, "firewall"),
            NodeType::ExternalService => write!(f, "external_service"),
            NodeType::Other(s) => write!(f, "{s}"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttributes {
    #[serde(default)]
    pub classification: Classification,
    #[serde(default)]
    pub authorized_users: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl Node {
    pub fn new(id: impl Into<String>, name: impl Into<String>, node_type: NodeType) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            node_type,
            attributes: NodeAttributes::default(),
            provenance: EntityProvenance::Unspecified,
            external_resource_ids: Vec::new(),
            boundary_ids: Vec::new(),
        }
    }

    pub fn with_classification(mut self, classification: Classification) -> Self {
        self.attributes.classification = classification;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.attributes.description = description.into();
        self
    }

    pub fn with_provenance(mut self, provenance: EntityProvenance) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn with_external_resource_id(mut self, resource_id: impl Into<String>) -> Self {
        let id = resource_id.into();
        if !id.is_empty() && !self.external_resource_ids.contains(&id) {
            self.external_resource_ids.push(id);
        }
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

    pub fn server(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::Server)
    }

    pub fn client(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::Client)
    }

    pub fn database(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::Database)
    }

    pub fn application(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::Application)
    }

    pub fn service(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::Service)
    }

    pub fn firewall(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::Firewall)
    }

    pub fn external_service(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, NodeType::ExternalService)
    }
}
