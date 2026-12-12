use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::classification::DataClassification;

/// A boundary represents a security boundary in the diagram.
/// Boundaries can be between nodes (cross-boundary flow) or around nodes (perimeter).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boundary {
    pub id: String,
    pub name: String,
    pub boundary_type: BoundaryType,
    #[serde(default)]
    pub attributes: BoundaryAttributes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryType {
    CrossBoundary, // Between two nodes
    Perimeter,     // Around a node or group of nodes
    External,      // External boundary (internet, cloud edge)
}

impl fmt::Display for BoundaryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BoundaryType::CrossBoundary => write!(f, "cross-boundary"),
            BoundaryType::Perimeter => write!(f, "perimeter"),
            BoundaryType::External => write!(f, "external"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryAttributes {
    #[serde(default)]
    pub classification: DataClassification,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl Boundary {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        boundary_type: BoundaryType,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            boundary_type,
            attributes: BoundaryAttributes::default(),
        }
    }

    pub fn perimeter(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, BoundaryType::Perimeter)
    }

    pub fn cross_boundary(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, BoundaryType::CrossBoundary)
    }

    pub fn external(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self::new(id, name, BoundaryType::External)
    }

    pub fn with_classification(mut self, classification: DataClassification) -> Self {
        self.attributes.classification = classification;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.attributes.description = description.into();
        self
    }
}
