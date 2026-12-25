use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::core::classification::{Classification, EntityProvenance};

/// A boundary represents a security trust/scope boundary in the diagram.
/// Boundaries form a strict containment tree via `parent_boundary_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boundary {
    pub id: String,
    pub name: String,
    pub boundary_type: BoundaryType,
    #[serde(default)]
    pub attributes: BoundaryAttributes,
    /// Optional enclosing parent boundary ID within the same diagram (`""` when root).
    #[serde(default)]
    pub parent_boundary_id: String,
    #[serde(default)]
    pub provenance: EntityProvenance,
    #[serde(default)]
    pub external_resource_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryType {
    CrossBoundary,
    Perimeter,
    External,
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
    pub classification: Classification,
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
            parent_boundary_id: String::new(),
            provenance: EntityProvenance::Unspecified,
            external_resource_ids: Vec::new(),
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

    pub fn with_classification(mut self, classification: Classification) -> Self {
        self.attributes.classification = classification;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.attributes.description = description.into();
        self
    }

    pub fn with_parent_boundary(mut self, parent_boundary_id: impl Into<String>) -> Self {
        self.parent_boundary_id = parent_boundary_id.into();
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
