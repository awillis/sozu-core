//! Unified re-exports of the canonical domain model.

#[cfg(feature = "config")]
pub use crate::config::{
    ConfigError, ConfigExtension, ConfigKeyDescriptor, ConfigLayerPaths, ConfigSourceLoader,
    ConfigValue, ConfigValueType, CoreConfig, CoreFormatConfig, CorePolicyConfig, EnvBinding,
    MemoryConfigLoader, NoExtension, ResolveOptions, ResolvedConfig, ResolvedConfigEntry,
    SourceKind, SozuConfig,
};
pub use crate::core::boundary::{Boundary, BoundaryAttributes, BoundaryType};
pub use crate::core::classification::{
    normalize_slug, Caveat, Classification, DataClassification, DecodedClassification,
    EntityProvenance, Impact, Integrity, LegacyClassificationBits, Origin, Sensitivity, Tlp, Ttl,
};
pub use crate::core::finding::{
    compute_finding_fingerprint, ApplicationMeta, ComplianceMeta, GovernanceRiskMeta,
    LinddunCategory, PastaStage, PolicyViolation, PrivacyMeta, RuleMetadataCatalog, Severity,
    StrideCategory, ViolationMetadata,
};
pub use crate::core::flow::{Direction, Flow, FlowAttributes, FlowCategory, FlowType};
pub use crate::core::governance::{Governance, GovernanceRule, RuleTarget, RuleType};
pub use crate::core::level::Level;
pub use crate::core::node::{Node, NodeAttributes, NodeType};
pub use crate::graph::{
    compute_boundary_ancestors, compute_diagram_reachability, compute_model_reachability,
    crossed_boundaries, effective_flow_classification, enclosing_boundaries_for_ids,
    propagate_classifications, propagate_model_classifications, topological_order, validate_dag,
    validate_diagram_integrity, validate_model, GraphError, GraphIssue, IssueCode,
};
pub use crate::model::{
    ContainerPortBinding, ContainerStencil, Diagram, DiagramPort, Model, PortDirection,
    StencilObject, Template,
};
#[cfg(feature = "policy")]
pub use crate::policy::{
    evaluate_diagram_with_policies, CompiledPolicyEngine, PolicyEngine, PolicyError,
};
