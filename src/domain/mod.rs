//! Unified re-exports of the canonical Sozu domain model.

pub use crate::core::boundary::{Boundary, BoundaryAttributes, BoundaryType};
pub use crate::core::classification::{
    Caveat, DataClassification, Impact, Integrity, Origin, Sensitivity, Tlp, Ttl,
};
pub use crate::core::flow::{Direction, Flow, FlowAttributes, FlowCategory, FlowType};
pub use crate::core::governance::{Governance, GovernanceRule, RuleTarget, RuleType};
pub use crate::core::level::Level;
pub use crate::core::node::{Node, NodeAttributes, NodeType};
pub use crate::graph::{
    effective_flow_classification, propagate_classifications, topological_order, validate_dag,
    validate_diagram_integrity, validate_model, GraphError, GraphIssue, IssueCode,
};
pub use crate::model::{ContainerStencil, Diagram, Model, StencilObject, Template};
#[cfg(feature = "policy")]
pub use crate::policy::{
    evaluate_diagram_with_policies, PolicyEngine, PolicyError, PolicyViolation, Severity,
};
