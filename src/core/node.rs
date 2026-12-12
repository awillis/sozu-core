use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::classification::DataClassification;

/// A node represents a system component in the diagram.
/// Nodes are the entities that produce, consume, or transform data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub node_type: NodeType,
    #[serde(default)]
    pub attributes: NodeAttributes,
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
    pub classification: DataClassification,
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
        }
    }

    pub fn with_classification(mut self, classification: DataClassification) -> Self {
        self.attributes.classification = classification;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.attributes.description = description.into();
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
