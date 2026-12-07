use std::fmt;

/// A boundary represents a security boundary in the diagram.
/// Boundaries can be between nodes (cross-boundary flow) or around nodes (perimeter).
#[derive(Debug, Clone)]
pub struct Boundary {
    pub id: String,
    pub name: String,
    pub boundary_type: BoundaryType,
    pub attributes: BoundaryAttributes,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoundaryType {
    CrossBoundary,  // Between two nodes
    Perimeter,      // Around a node
    External,       // External boundary (internet, cloud edge)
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

#[derive(Debug, Clone, Default)]
pub struct BoundaryAttributes {
    pub description: String,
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
}
