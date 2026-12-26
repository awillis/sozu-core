use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::classification::{Classification, EntityProvenance};

/// Qualitative category tag attached to a flow for Rego policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FlowCategory {
    pub value: i32,
    pub label: String,
}

impl FlowCategory {
    pub fn new(value: i32, label: impl Into<String>) -> Self {
        Self {
            value,
            label: label.into(),
        }
    }
}

/// A flow describes a communication path between two endpoints (`Node` or `ContainerStencil`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub id: String,
    pub name: String,
    pub flow_type: FlowType,
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub attributes: FlowAttributes,
    #[serde(default)]
    pub provenance: EntityProvenance,
    #[serde(default)]
    pub external_resource_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowType {
    Data,
    Control,
}

impl fmt::Display for FlowType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowType::Data => write!(f, "data"),
            FlowType::Control => write!(f, "control"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowAttributes {
    #[serde(default)]
    pub direction: Direction,
    #[serde(default)]
    pub auth_required: bool,
    #[serde(default)]
    pub authorized_users: Vec<String>,
    #[serde(default)]
    pub classification: Classification,
    #[serde(default)]
    pub categories: Vec<FlowCategory>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    #[default]
    Inbound,
    Outbound,
    Bidirectional,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Inbound => write!(f, "inbound"),
            Direction::Outbound => write!(f, "outbound"),
            Direction::Bidirectional => write!(f, "bidirectional"),
        }
    }
}

impl Flow {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        flow_type: FlowType,
        source: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            flow_type,
            source: source.into(),
            target: target.into(),
            attributes: FlowAttributes::default(),
            provenance: EntityProvenance::Unspecified,
            external_resource_ids: Vec::new(),
        }
    }

    pub fn data(
        id: impl Into<String>,
        name: impl Into<String>,
        source: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self::new(id, name, FlowType::Data, source, target)
    }

    pub fn control(
        id: impl Into<String>,
        name: impl Into<String>,
        source: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self::new(id, name, FlowType::Control, source, target)
    }

    pub fn with_classification(mut self, classification: Classification) -> Self {
        self.attributes.classification = classification;
        self
    }

    pub fn with_category(mut self, value: i32, label: impl Into<String>) -> Self {
        self.attributes
            .categories
            .push(FlowCategory::new(value, label));
        self
    }

    pub fn with_auth_required(mut self, auth_required: bool) -> Self {
        self.attributes.auth_required = auth_required;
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
}
