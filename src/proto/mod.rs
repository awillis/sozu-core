//! Wire-compatible Protocol Buffers bindings matching `src/model/model.proto` (v2).
//!
//! Implemented directly with `prost` derive macros and declarative conversion macros so
//! builds do not require an external `protoc` binary across `x86_64`, `aarch64`, or `wasm32`.

#![allow(deprecated)]

#[macro_use]
pub(crate) mod macros;
pub mod engine;
pub mod generated;
pub mod textproto;

use std::collections::{BTreeMap, BTreeSet};

use prost::Message;
use thiserror::Error;

use crate::core::boundary::{Boundary, BoundaryAttributes, BoundaryType};
use crate::core::classification::{
    normalize_slug, Classification, EntityProvenance, Impact, Integrity, Origin, Sensitivity, Tlp,
    Ttl,
};
use crate::core::flow::{Direction, Flow, FlowAttributes, FlowCategory, FlowType};
use crate::core::governance::{Governance, GovernanceRule, RuleTarget, RuleType};
use crate::core::level::Level;
use crate::core::node::{Node, NodeAttributes, NodeType};
use crate::model::{
    ContainerPortBinding, ContainerStencil, Diagram, DiagramPort, HwmIsolationMode, IntendedPath,
    IntendedStep, Interaction, InteractionLink, InteractionReviewStatus, InteractionSizeTier,
    Model, PortDirection, Template,
};

pub use prost::Message as ProtoMessage;
pub use textproto::TextProtoError;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("textproto error: {0}")]
    TextProto(#[from] TextProtoError),
    #[error("invalid enum value {value} for {field}")]
    InvalidEnum { field: &'static str, value: i32 },
    #[error("missing required field: {0}")]
    MissingField(&'static str),
}

// --- Enumerations (tag-matched to src/model/model.proto) ---

define_proto_enum! {
    with_unspecified(pub ProtoSensitivity <=> Sensitivity, field = "classification.sensitivity") {
        Unspecified = 0 => ("SENSITIVITY_UNSPECIFIED", "UNSPECIFIED"),
        Unclassified = 1 => ("SENSITIVITY_UNCLASSIFIED", "UNCLASSIFIED"),
        Internal = 2 => ("SENSITIVITY_INTERNAL", "INTERNAL"),
        Confidential = 3 => ("SENSITIVITY_CONFIDENTIAL", "CONFIDENTIAL"),
        Restricted = 4 => ("SENSITIVITY_RESTRICTED", "RESTRICTED"),
        Compartmented = 5 => ("SENSITIVITY_COMPARTMENTED", "COMPARTMENTED"),
        TopSecret = 6 => ("SENSITIVITY_TOP_SECRET", "TOP_SECRET"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoIntegrity <=> Integrity, field = "classification.integrity") {
        Unspecified = 0 => ("INTEGRITY_UNSPECIFIED", "UNSPECIFIED"),
        Unverified = 1 => ("INTEGRITY_UNVERIFIED", "UNVERIFIED"),
        TransportVerified = 2 => ("INTEGRITY_TRANSPORT_VERIFIED", "TRANSPORT_VERIFIED"),
        SignedImmutable = 3 => ("INTEGRITY_SIGNED_IMMUTABLE", "SIGNED_IMMUTABLE"),
        HardwareSealed = 4 => ("INTEGRITY_HARDWARE_SEALED", "HARDWARE_SEALED"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoImpact <=> Impact, field = "classification.impact") {
        Unspecified = 0 => ("IMPACT_UNSPECIFIED", "UNSPECIFIED"),
        None = 1 => ("IMPACT_NONE", "NONE"),
        Low = 2 => ("IMPACT_LOW", "LOW"),
        Moderate = 3 => ("IMPACT_MODERATE", "MODERATE"),
        High = 4 => ("IMPACT_HIGH", "HIGH"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoOrigin <=> Origin, field = "classification.origin") {
        Unspecified = 0 => ("ORIGIN_UNSPECIFIED", "UNSPECIFIED"),
        UntrustedExternal = 1 => ("ORIGIN_UNTRUSTED_EXTERNAL", "UNTRUSTED_EXTERNAL"),
        ThirdPartyExternal = 2 => ("ORIGIN_THIRD_PARTY_EXTERNAL", "THIRD_PARTY_EXTERNAL"),
        InternalUser = 3 => ("ORIGIN_INTERNAL_USER", "INTERNAL_USER"),
        InternalService = 4 => ("ORIGIN_INTERNAL_SERVICE", "INTERNAL_SERVICE"),
        ControlPlane = 5 => ("ORIGIN_CONTROL_PLANE", "CONTROL_PLANE"),
        HardwareAttested = 6 => ("ORIGIN_HARDWARE_ATTESTED", "HARDWARE_ATTESTED"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoTlp <=> Tlp, field = "classification.tlp") {
        Unspecified = 0 => ("TLP_UNSPECIFIED", "UNSPECIFIED"),
        Clear = 1 => ("TLP_CLEAR", "CLEAR"),
        Green = 2 => ("TLP_GREEN", "GREEN"),
        Amber = 3 => ("TLP_AMBER", "AMBER"),
        AmberStrict = 4 => ("TLP_AMBER_STRICT", "AMBER_STRICT"),
        Red = 5 => ("TLP_RED", "RED"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoTtl <=> Ttl, field = "classification.ttl") {
        Unspecified = 0 => ("TTL_UNSPECIFIED", "UNSPECIFIED"),
        Ephemeral = 1 => ("TTL_EPHEMERAL", "EPHEMERAL"),
        ShortSession = 2 => ("TTL_SHORT_SESSION", "SHORT_SESSION"),
        Operational = 3 => ("TTL_OPERATIONAL", "OPERATIONAL"),
        MediumTerm = 4 => ("TTL_MEDIUM_TERM", "MEDIUM_TERM"),
        MultiYear = 5 => ("TTL_MULTI_YEAR", "MULTI_YEAR"),
        Perpetual = 6 => ("TTL_PERPETUAL", "PERPETUAL"),
        Historical = 7 => ("TTL_HISTORICAL", "HISTORICAL"),
        Unknown = 8 => ("TTL_UNKNOWN", "UNKNOWN"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoEntityProvenance <=> EntityProvenance, field = "provenance") {
        Unspecified = 0 => ("ENTITY_PROVENANCE_UNSPECIFIED", "UNSPECIFIED"),
        Manual = 1 => ("ENTITY_PROVENANCE_MANUAL", "MANUAL"),
        IacExtracted = 2 => ("ENTITY_PROVENANCE_IAC_EXTRACTED", "IAC_EXTRACTED"),
        AiProposed = 3 => ("ENTITY_PROVENANCE_AI_PROPOSED", "AI_PROPOSED"),
        HumanVerified = 4 => ("ENTITY_PROVENANCE_HUMAN_VERIFIED", "HUMAN_VERIFIED"),
    }
}

define_proto_enum! {
    proto_only(pub ProtoNodeType) {
        Unspecified = 0 => ("NODE_TYPE_UNSPECIFIED", "UNSPECIFIED"),
        Compute = 1 => ("NODE_TYPE_COMPUTE", "COMPUTE"),
        Data = 2 => ("NODE_TYPE_DATA", "DATA"),
        Application = 3 => ("NODE_TYPE_APPLICATION", "APPLICATION"),
        Service = 4 => ("NODE_TYPE_SERVICE", "SERVICE"),
        Server = 5 => ("NODE_TYPE_SERVER", "SERVER"),
        Client = 6 => ("NODE_TYPE_CLIENT", "CLIENT"),
        Database = 7 => ("NODE_TYPE_DATABASE", "DATABASE"),
        Firewall = 8 => ("NODE_TYPE_FIREWALL", "FIREWALL"),
        ExternalService = 9 => ("NODE_TYPE_EXTERNAL_SERVICE", "EXTERNAL_SERVICE"),
        Other = 10 => ("NODE_TYPE_OTHER", "OTHER"),
    }
}

define_proto_enum! {
    non_zero(pub ProtoFlowType <=> FlowType, field = "flow_type") {
        Unspecified = 0 => ("FLOW_TYPE_UNSPECIFIED", "UNSPECIFIED"),
        Data = 1 => ("FLOW_TYPE_DATA", "DATA"),
        Control = 2 => ("FLOW_TYPE_CONTROL", "CONTROL"),
    }
}

define_proto_enum! {
    default_zero(pub ProtoDirection <=> Direction, default = Inbound, field = "direction") {
        Unspecified = 0 => ("DIRECTION_UNSPECIFIED", "UNSPECIFIED"),
        Inbound = 1 => ("DIRECTION_INBOUND", "INBOUND"),
        Outbound = 2 => ("DIRECTION_OUTBOUND", "OUTBOUND"),
        Bidirectional = 3 => ("DIRECTION_BIDIRECTIONAL", "BIDIRECTIONAL"),
    }
}

define_proto_enum! {
    non_zero(pub ProtoBoundaryType <=> BoundaryType, field = "boundary_type") {
        Unspecified = 0 => ("BOUNDARY_TYPE_UNSPECIFIED", "UNSPECIFIED"),
        CrossBoundary = 1 => ("BOUNDARY_TYPE_CROSS_BOUNDARY", "CROSS_BOUNDARY"),
        Perimeter = 2 => ("BOUNDARY_TYPE_PERIMETER", "PERIMETER"),
        External = 3 => ("BOUNDARY_TYPE_EXTERNAL", "EXTERNAL"),
    }
}

define_proto_enum! {
    non_zero(pub ProtoLevel <=> Level, field = "level") {
        Unspecified = 0 => ("LEVEL_UNSPECIFIED", "UNSPECIFIED"),
        Context = 1 => ("LEVEL_CONTEXT", "CONTEXT"),
        Component = 2 => ("LEVEL_COMPONENT", "COMPONENT"),
        Process = 3 => ("LEVEL_PROCESS", "PROCESS"),
    }
}

define_proto_enum! {
    non_zero(pub ProtoRuleType <=> RuleType, field = "rule_type") {
        Unspecified = 0 => ("RULE_TYPE_UNSPECIFIED", "UNSPECIFIED"),
        Confidentiality = 1 => ("RULE_TYPE_CONFIDENTIALITY", "CONFIDENTIALITY"),
        Provenance = 2 => ("RULE_TYPE_PROVENANCE", "PROVENANCE"),
        Context = 3 => ("RULE_TYPE_CONTEXT", "CONTEXT"),
        Flow = 4 => ("RULE_TYPE_FLOW", "FLOW"),
        Boundary = 5 => ("RULE_TYPE_BOUNDARY", "BOUNDARY"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoPortDirection <=> PortDirection, field = "port.direction") {
        Unspecified = 0 => ("PORT_DIRECTION_UNSPECIFIED", "UNSPECIFIED"),
        Ingress = 1 => ("PORT_DIRECTION_INGRESS", "INGRESS"),
        Egress = 2 => ("PORT_DIRECTION_EGRESS", "EGRESS"),
        Bidirectional = 3 => ("PORT_DIRECTION_BIDIRECTIONAL", "BIDIRECTIONAL"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoInteractionSizeTier <=> InteractionSizeTier, field = "interaction.size_tier") {
        Unspecified = 0 => ("INTERACTION_SIZE_TIER_UNSPECIFIED", "UNSPECIFIED"),
        Small = 1 => ("INTERACTION_SIZE_TIER_SMALL", "SMALL"),
        Medium = 2 => ("INTERACTION_SIZE_TIER_MEDIUM", "MEDIUM"),
        Large = 3 => ("INTERACTION_SIZE_TIER_LARGE", "LARGE"),
        Oversized = 4 => ("INTERACTION_SIZE_TIER_OVERSIZED", "OVERSIZED"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoHwmIsolationMode <=> HwmIsolationMode, field = "hwm_isolation_mode") {
        Unspecified = 0 => ("HWM_ISOLATION_MODE_UNSPECIFIED", "UNSPECIFIED"),
        PassThrough = 1 => ("HWM_ISOLATION_MODE_PASS_THROUGH", "PASS_THROUGH"),
        Isolated = 2 => ("HWM_ISOLATION_MODE_ISOLATED", "ISOLATED"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoInteractionReviewStatus <=> InteractionReviewStatus, field = "interaction.review_status") {
        Unspecified = 0 => ("INTERACTION_REVIEW_STATUS_UNSPECIFIED", "UNSPECIFIED"),
        Unreviewed = 1 => ("INTERACTION_REVIEW_STATUS_UNREVIEWED", "UNREVIEWED"),
        InReview = 2 => ("INTERACTION_REVIEW_STATUS_IN_REVIEW", "IN_REVIEW"),
        Reviewed = 3 => ("INTERACTION_REVIEW_STATUS_REVIEWED", "REVIEWED"),
        Stale = 4 => ("INTERACTION_REVIEW_STATUS_STALE", "STALE"),
    }
}

// --- Messages (re-exported from committed `prost-build` generated `src/proto/generated/model.rs`) ---

pub use generated::model::{
    governance_rule::Target as ProtoRuleTarget, Boundary as ProtoBoundary,
    BoundaryAttributes as ProtoBoundaryAttributes, Classification as ProtoClassification,
    ContainerPortBinding as ProtoContainerPortBinding, ContainerStencil as ProtoContainerStencil,
    Diagram as ProtoDiagram, DiagramPort as ProtoDiagramPort, Flow as ProtoFlow,
    FlowAttributes as ProtoFlowAttributes, FlowCategory as ProtoFlowCategory,
    Governance as ProtoGovernance, GovernanceRule as ProtoGovernanceRule, Model as ProtoModel,
    Node as ProtoNode, NodeAttributes as ProtoNodeAttributes, Template as ProtoTemplate,
};
pub use generated::model::{
    IntendedPath as ProtoIntendedPath, IntendedStep as ProtoIntendedStep,
    Interaction as ProtoInteraction, InteractionLink as ProtoInteractionLink,
    StencilRef as ProtoStencilRef, StencilValue as ProtoStencilValue,
};

// --- Conversions: Domain -> Proto ---

pub(crate) fn opt_proto_classification(c: &Classification) -> Option<ProtoClassification> {
    (!c.is_unspecified()).then(|| ProtoClassification::from(c))
}

impl From<&Classification> for ProtoClassification {
    fn from(c: &Classification) -> Self {
        Self {
            sensitivity: ProtoSensitivity::from(c.sensitivity) as i32,
            integrity: ProtoIntegrity::from(c.integrity) as i32,
            impact: ProtoImpact::from(c.impact) as i32,
            origin: ProtoOrigin::from(c.origin) as i32,
            tlp: ProtoTlp::from(c.tlp) as i32,
            ttl: ProtoTtl::from(c.ttl) as i32,
            caveats: c.caveats.iter().cloned().collect(),
            jurisdictions: c.jurisdictions.iter().cloned().collect(),
        }
    }
}

impl From<&DiagramPort> for ProtoDiagramPort {
    fn from(p: &DiagramPort) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            direction: ProtoPortDirection::from(p.direction) as i32,
            internal_node_id: p.internal_node_id.clone(),
        }
    }
}

impl From<&ContainerPortBinding> for ProtoContainerPortBinding {
    fn from(b: &ContainerPortBinding) -> Self {
        Self {
            container_port_id: b.container_port_id.clone(),
            parent_flow_id: b.parent_flow_id.clone(),
        }
    }
}

impl From<&FlowCategory> for ProtoFlowCategory {
    fn from(c: &FlowCategory) -> Self {
        Self {
            value: c.value,
            label: c.label.clone(),
        }
    }
}

impl From<&NodeAttributes> for ProtoNodeAttributes {
    fn from(a: &NodeAttributes) -> Self {
        Self {
            legacy_classification: 0,
            authorized_users: a.authorized_users.clone(),
            description: a.description.clone(),
            custom: a.custom.clone(),
            classification: opt_proto_classification(&a.classification),
            hwm_isolation_mode: 0,
            stencil_attributes: BTreeMap::new(),
        }
    }
}

impl From<&Node> for ProtoNode {
    fn from(n: &Node) -> Self {
        let (node_type, other_node_type) = match &n.node_type {
            NodeType::Compute => (ProtoNodeType::Compute, String::new()),
            NodeType::Data => (ProtoNodeType::Data, String::new()),
            NodeType::Application => (ProtoNodeType::Application, String::new()),
            NodeType::Service => (ProtoNodeType::Service, String::new()),
            NodeType::Server => (ProtoNodeType::Server, String::new()),
            NodeType::Client => (ProtoNodeType::Client, String::new()),
            NodeType::Database => (ProtoNodeType::Database, String::new()),
            NodeType::Firewall => (ProtoNodeType::Firewall, String::new()),
            NodeType::ExternalService => (ProtoNodeType::ExternalService, String::new()),
            NodeType::Other(s) => (ProtoNodeType::Other, s.clone()),
        };

        Self {
            id: n.id.clone(),
            name: n.name.clone(),
            node_type: node_type as i32,
            attributes: Some(ProtoNodeAttributes::from(&n.attributes)),
            other_node_type,
            provenance: ProtoEntityProvenance::from(n.provenance) as i32,
            external_resource_ids: n.external_resource_ids.clone(),
            boundary_ids: n.boundary_ids.clone(),
            stencil_ref: None,
        }
    }
}

impl From<&FlowAttributes> for ProtoFlowAttributes {
    fn from(a: &FlowAttributes) -> Self {
        Self {
            direction: ProtoDirection::from(a.direction) as i32,
            auth_required: a.auth_required,
            authorized_users: a.authorized_users.clone(),
            legacy_classification: 0,
            categories: a.categories.iter().map(ProtoFlowCategory::from).collect(),
            description: a.description.clone(),
            custom: a.custom.clone(),
            classification: opt_proto_classification(&a.classification),
        }
    }
}

impl From<&Flow> for ProtoFlow {
    fn from(f: &Flow) -> Self {
        Self {
            id: f.id.clone(),
            name: f.name.clone(),
            flow_type: ProtoFlowType::from(f.flow_type) as i32,
            source: f.source.clone(),
            target: f.target.clone(),
            attributes: Some(ProtoFlowAttributes::from(&f.attributes)),
            provenance: ProtoEntityProvenance::from(f.provenance) as i32,
            external_resource_ids: f.external_resource_ids.clone(),
            stencil_ref: None,
        }
    }
}

impl From<&BoundaryAttributes> for ProtoBoundaryAttributes {
    fn from(a: &BoundaryAttributes) -> Self {
        Self {
            legacy_classification: 0,
            description: a.description.clone(),
            custom: a.custom.clone(),
            classification: opt_proto_classification(&a.classification),
        }
    }
}

impl From<&Boundary> for ProtoBoundary {
    fn from(b: &Boundary) -> Self {
        Self {
            id: b.id.clone(),
            name: b.name.clone(),
            boundary_type: ProtoBoundaryType::from(b.boundary_type) as i32,
            attributes: Some(ProtoBoundaryAttributes::from(&b.attributes)),
            parent_boundary_id: b.parent_boundary_id.clone(),
            provenance: ProtoEntityProvenance::from(b.provenance) as i32,
            external_resource_ids: b.external_resource_ids.clone(),
            stencil_ref: None,
        }
    }
}

impl From<&ContainerStencil> for ProtoContainerStencil {
    fn from(c: &ContainerStencil) -> Self {
        Self {
            id: c.id.clone(),
            name: c.name.clone(),
            description: c.description.clone(),
            target_diagram_id: c.target_diagram_id.clone(),
            legacy_classification: 0,
            custom: c.custom.clone(),
            classification: opt_proto_classification(&c.classification),
            provenance: ProtoEntityProvenance::from(c.provenance) as i32,
            external_resource_ids: c.external_resource_ids.clone(),
            port_bindings: c
                .port_bindings
                .iter()
                .map(ProtoContainerPortBinding::from)
                .collect(),
            boundary_ids: c.boundary_ids.clone(),
        }
    }
}

impl From<&GovernanceRule> for ProtoGovernanceRule {
    fn from(r: &GovernanceRule) -> Self {
        let target = match &r.target {
            RuleTarget::Node(cls) => {
                ProtoRuleTarget::NodeClassification(ProtoClassification::from(cls))
            }
            RuleTarget::Flow(ft) => ProtoRuleTarget::FlowType(ProtoFlowType::from(*ft) as i32),
            RuleTarget::FlowCategory(v) => ProtoRuleTarget::FlowCategory(*v),
            RuleTarget::Boundary(bt) => {
                ProtoRuleTarget::BoundaryType(ProtoBoundaryType::from(*bt) as i32)
            }
        };
        Self {
            rule_type: ProtoRuleType::from(r.rule_type) as i32,
            policy: r.policy.clone(),
            target: Some(target),
        }
    }
}

impl From<&Governance> for ProtoGovernance {
    fn from(g: &Governance) -> Self {
        Self {
            level: ProtoLevel::from(g.level) as i32,
            rules: g.rules.iter().map(ProtoGovernanceRule::from).collect(),
        }
    }
}

impl From<&Diagram> for ProtoDiagram {
    fn from(d: &Diagram) -> Self {
        Self {
            id: d.id.clone(),
            name: d.name.clone(),
            description: d.description.clone(),
            legacy_classification: 0,
            nodes: d.nodes.iter().map(ProtoNode::from).collect(),
            flows: d.flows.iter().map(ProtoFlow::from).collect(),
            boundaries: d.boundaries.iter().map(ProtoBoundary::from).collect(),
            container_stencils: d
                .container_stencils
                .iter()
                .map(ProtoContainerStencil::from)
                .collect(),
            policies: d.policies.clone(),
            governance: d.governance.iter().map(ProtoGovernance::from).collect(),
            custom: d.custom.clone(),
            classification: opt_proto_classification(&d.classification),
            ports: d.ports.iter().map(ProtoDiagramPort::from).collect(),
        }
    }
}

impl From<&IntendedStep> for ProtoIntendedStep {
    fn from(s: &IntendedStep) -> Self {
        Self {
            step_order: s.step_order,
            flow_id: s.flow_id.clone(),
            annotation: s.annotation.clone(),
            provenance: ProtoEntityProvenance::from(s.provenance) as i32,
        }
    }
}

impl From<&IntendedPath> for ProtoIntendedPath {
    fn from(p: &IntendedPath) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            description: p.description.clone(),
            steps: p.steps.iter().map(ProtoIntendedStep::from).collect(),
        }
    }
}

impl From<&Interaction> for ProtoInteraction {
    fn from(ix: &Interaction) -> Self {
        Self {
            id: ix.id.clone(),
            name: ix.name.clone(),
            description: ix.description.clone(),
            node_ids: ix.node_ids.clone(),
            flow_ids: ix.flow_ids.clone(),
            intended_paths: ix
                .intended_paths
                .iter()
                .map(ProtoIntendedPath::from)
                .collect(),
            suppress_size_warning: ix.suppress_size_warning,
            review_status: ProtoInteractionReviewStatus::from(ix.review_status) as i32,
            reviewed_content_sha256: ix.reviewed_content_sha256.clone(),
            classification: opt_proto_classification(&ix.classification),
            governance: ix.governance.iter().map(ProtoGovernance::from).collect(),
            custom: ix.custom.clone(),
            policies: ix.policies.clone(),
        }
    }
}

impl From<&InteractionLink> for ProtoInteractionLink {
    fn from(l: &InteractionLink) -> Self {
        Self {
            id: l.id.clone(),
            source_interaction_id: l.source_interaction_id.clone(),
            target_interaction_id: l.target_interaction_id.clone(),
            shared_entity_ids: l.shared_entity_ids.clone(),
            description: l.description.clone(),
        }
    }
}

impl TryFrom<ProtoIntendedStep> for IntendedStep {
    type Error = ProtoError;

    fn try_from(p: ProtoIntendedStep) -> Result<Self, Self::Error> {
        Ok(Self {
            step_order: p.step_order,
            flow_id: p.flow_id,
            annotation: p.annotation,
            provenance: ProtoEntityProvenance::decode_domain(p.provenance)?,
        })
    }
}

impl TryFrom<ProtoIntendedPath> for IntendedPath {
    type Error = ProtoError;

    fn try_from(p: ProtoIntendedPath) -> Result<Self, Self::Error> {
        Ok(Self {
            id: p.id,
            name: p.name,
            description: p.description,
            steps: p
                .steps
                .into_iter()
                .map(IntendedStep::try_from)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

impl TryFrom<ProtoInteraction> for Interaction {
    type Error = ProtoError;

    fn try_from(p: ProtoInteraction) -> Result<Self, Self::Error> {
        Ok(Self {
            id: p.id,
            name: p.name,
            description: p.description,
            node_ids: p.node_ids,
            flow_ids: p.flow_ids,
            intended_paths: p
                .intended_paths
                .into_iter()
                .map(IntendedPath::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            suppress_size_warning: p.suppress_size_warning,
            review_status: ProtoInteractionReviewStatus::decode_domain(p.review_status)?,
            reviewed_content_sha256: p.reviewed_content_sha256,
            classification: decode_classification_fields(0, p.classification)?,
            governance: p
                .governance
                .into_iter()
                .map(Governance::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            custom: p.custom,
            policies: p.policies,
        })
    }
}

impl TryFrom<ProtoInteractionLink> for InteractionLink {
    type Error = ProtoError;

    fn try_from(p: ProtoInteractionLink) -> Result<Self, Self::Error> {
        Ok(Self {
            id: p.id,
            source_interaction_id: p.source_interaction_id,
            target_interaction_id: p.target_interaction_id,
            shared_entity_ids: p.shared_entity_ids,
            description: p.description,
        })
    }
}

impl From<&Model> for ProtoModel {
    fn from(m: &Model) -> Self {
        Self {
            id: m.id.clone(),
            name: m.name.clone(),
            description: m.description.clone(),
            legacy_classification: 0,
            diagrams: m.diagrams.values().map(ProtoDiagram::from).collect(),
            entry_points: m.entry_points.clone(),
            policies: m.policies.clone(),
            classification: opt_proto_classification(&m.classification),
            nodes: m.nodes.iter().map(ProtoNode::from).collect(),
            flows: m.flows.iter().map(ProtoFlow::from).collect(),
            boundaries: m.boundaries.iter().map(ProtoBoundary::from).collect(),
            interactions: m.interactions.iter().map(ProtoInteraction::from).collect(),
            interaction_links: m
                .interaction_links
                .iter()
                .map(ProtoInteractionLink::from)
                .collect(),
            governance: m.governance.iter().map(ProtoGovernance::from).collect(),
            custom: m.custom.clone(),
        }
    }
}

impl From<&Template> for ProtoTemplate {
    fn from(t: &Template) -> Self {
        Self {
            id: t.id.clone(),
            name: t.name.clone(),
            description: t.description.clone(),
            model: Some(ProtoModel::from(&t.model)),
        }
    }
}

// --- Conversions: Proto -> Domain ---

pub(crate) fn decode_classification_fields(
    legacy_raw: u32,
    structured: Option<ProtoClassification>,
) -> Result<Classification, ProtoError> {
    let legacy = Classification::from_legacy_u32(legacy_raw);
    match structured {
        Some(p) => Ok(legacy.merge(&Classification::try_from(p)?)),
        None => Ok(legacy),
    }
}

impl TryFrom<ProtoClassification> for Classification {
    type Error = ProtoError;

    fn try_from(p: ProtoClassification) -> Result<Self, Self::Error> {
        let caveats: BTreeSet<String> = p
            .caveats
            .into_iter()
            .filter_map(|s| normalize_slug(&s))
            .collect();
        let jurisdictions: BTreeSet<String> = p
            .jurisdictions
            .into_iter()
            .filter_map(|s| normalize_slug(&s))
            .collect();

        Ok(Classification {
            sensitivity: ProtoSensitivity::decode_domain(p.sensitivity)?,
            integrity: ProtoIntegrity::decode_domain(p.integrity)?,
            impact: ProtoImpact::decode_domain(p.impact)?,
            origin: ProtoOrigin::decode_domain(p.origin)?,
            tlp: ProtoTlp::decode_domain(p.tlp)?,
            ttl: ProtoTtl::decode_domain(p.ttl)?,
            caveats,
            jurisdictions,
        })
    }
}

impl TryFrom<ProtoDiagramPort> for DiagramPort {
    type Error = ProtoError;

    fn try_from(p: ProtoDiagramPort) -> Result<Self, Self::Error> {
        Ok(Self {
            id: p.id,
            name: p.name,
            direction: ProtoPortDirection::decode_domain(p.direction)?,
            internal_node_id: p.internal_node_id,
        })
    }
}

impl From<ProtoContainerPortBinding> for ContainerPortBinding {
    fn from(p: ProtoContainerPortBinding) -> Self {
        Self {
            container_port_id: p.container_port_id,
            parent_flow_id: p.parent_flow_id,
        }
    }
}

impl TryFrom<ProtoNode> for Node {
    type Error = ProtoError;

    fn try_from(p: ProtoNode) -> Result<Self, Self::Error> {
        let node_type = match ProtoNodeType::try_from(p.node_type) {
            Ok(ProtoNodeType::Compute) => NodeType::Compute,
            Ok(ProtoNodeType::Data) => NodeType::Data,
            Ok(ProtoNodeType::Application) => NodeType::Application,
            Ok(ProtoNodeType::Service) => NodeType::Service,
            Ok(ProtoNodeType::Server) => NodeType::Server,
            Ok(ProtoNodeType::Client) => NodeType::Client,
            Ok(ProtoNodeType::Database) => NodeType::Database,
            Ok(ProtoNodeType::Firewall) => NodeType::Firewall,
            Ok(ProtoNodeType::ExternalService) => NodeType::ExternalService,
            Ok(ProtoNodeType::Other) => NodeType::Other(p.other_node_type),
            _ => {
                return Err(ProtoError::InvalidEnum {
                    field: "node_type",
                    value: p.node_type,
                })
            }
        };

        let provenance = ProtoEntityProvenance::decode_domain(p.provenance)?;
        let attributes = match p.attributes {
            Some(a) => NodeAttributes {
                classification: decode_classification_fields(
                    a.legacy_classification,
                    a.classification,
                )?,
                authorized_users: a.authorized_users,
                description: a.description,
                custom: a.custom,
            },
            None => NodeAttributes::default(),
        };

        Ok(Node {
            id: p.id,
            name: p.name,
            node_type,
            attributes,
            provenance,
            external_resource_ids: p.external_resource_ids,
            boundary_ids: p.boundary_ids,
        })
    }
}

impl TryFrom<ProtoFlow> for Flow {
    type Error = ProtoError;

    fn try_from(p: ProtoFlow) -> Result<Self, Self::Error> {
        let flow_type = ProtoFlowType::decode_domain(p.flow_type)?;
        let provenance = ProtoEntityProvenance::decode_domain(p.provenance)?;
        let attributes = match p.attributes {
            Some(a) => FlowAttributes {
                direction: ProtoDirection::decode_domain(a.direction)?,
                auth_required: a.auth_required,
                authorized_users: a.authorized_users,
                classification: decode_classification_fields(
                    a.legacy_classification,
                    a.classification,
                )?,
                categories: a
                    .categories
                    .into_iter()
                    .map(|c| FlowCategory {
                        value: c.value,
                        label: c.label,
                    })
                    .collect(),
                description: a.description,
                custom: a.custom,
            },
            None => FlowAttributes::default(),
        };

        Ok(Flow {
            id: p.id,
            name: p.name,
            flow_type,
            source: p.source,
            target: p.target,
            attributes,
            provenance,
            external_resource_ids: p.external_resource_ids,
        })
    }
}

impl TryFrom<ProtoBoundary> for Boundary {
    type Error = ProtoError;

    fn try_from(p: ProtoBoundary) -> Result<Self, Self::Error> {
        let boundary_type = ProtoBoundaryType::decode_domain(p.boundary_type)?;
        let provenance = ProtoEntityProvenance::decode_domain(p.provenance)?;
        let attributes = match p.attributes {
            Some(a) => BoundaryAttributes {
                classification: decode_classification_fields(
                    a.legacy_classification,
                    a.classification,
                )?,
                description: a.description,
                custom: a.custom,
            },
            None => BoundaryAttributes::default(),
        };

        Ok(Boundary {
            id: p.id,
            name: p.name,
            boundary_type,
            attributes,
            parent_boundary_id: p.parent_boundary_id,
            provenance,
            external_resource_ids: p.external_resource_ids,
        })
    }
}

impl TryFrom<ProtoContainerStencil> for ContainerStencil {
    type Error = ProtoError;

    fn try_from(p: ProtoContainerStencil) -> Result<Self, Self::Error> {
        Ok(ContainerStencil {
            id: p.id,
            name: p.name,
            description: p.description,
            target_diagram_id: p.target_diagram_id,
            classification: decode_classification_fields(
                p.legacy_classification,
                p.classification,
            )?,
            custom: p.custom,
            provenance: ProtoEntityProvenance::decode_domain(p.provenance)?,
            external_resource_ids: p.external_resource_ids,
            port_bindings: p
                .port_bindings
                .into_iter()
                .map(ContainerPortBinding::from)
                .collect(),
            boundary_ids: p.boundary_ids,
        })
    }
}

impl TryFrom<ProtoGovernanceRule> for GovernanceRule {
    type Error = ProtoError;

    fn try_from(p: ProtoGovernanceRule) -> Result<Self, Self::Error> {
        let rule_type = ProtoRuleType::decode_domain(p.rule_type)?;
        let target = match p
            .target
            .ok_or(ProtoError::MissingField("governance_rule.target"))?
        {
            ProtoRuleTarget::LegacyNodeClassification(v) => {
                RuleTarget::Node(Classification::from_legacy_u32(v))
            }
            ProtoRuleTarget::NodeClassification(cls) => {
                RuleTarget::Node(Classification::try_from(cls)?)
            }
            ProtoRuleTarget::FlowType(ft) => RuleTarget::Flow(ProtoFlowType::decode_domain(ft)?),
            ProtoRuleTarget::FlowCategory(v) => RuleTarget::FlowCategory(v),
            ProtoRuleTarget::BoundaryType(bt) => {
                RuleTarget::Boundary(ProtoBoundaryType::decode_domain(bt)?)
            }
        };

        Ok(GovernanceRule {
            rule_type,
            target,
            policy: p.policy,
        })
    }
}

impl TryFrom<ProtoGovernance> for Governance {
    type Error = ProtoError;

    fn try_from(p: ProtoGovernance) -> Result<Self, Self::Error> {
        Ok(Governance {
            level: ProtoLevel::decode_domain(p.level)?,
            rules: p
                .rules
                .into_iter()
                .map(GovernanceRule::try_from)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

impl TryFrom<ProtoDiagram> for Diagram {
    type Error = ProtoError;

    fn try_from(p: ProtoDiagram) -> Result<Self, Self::Error> {
        Ok(Diagram {
            id: p.id,
            name: p.name,
            description: p.description,
            classification: decode_classification_fields(
                p.legacy_classification,
                p.classification,
            )?,
            nodes: p
                .nodes
                .into_iter()
                .map(Node::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            flows: p
                .flows
                .into_iter()
                .map(Flow::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            boundaries: p
                .boundaries
                .into_iter()
                .map(Boundary::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            container_stencils: p
                .container_stencils
                .into_iter()
                .map(ContainerStencil::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            ports: p
                .ports
                .into_iter()
                .map(DiagramPort::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            policies: p.policies,
            governance: p
                .governance
                .into_iter()
                .map(Governance::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            custom: p.custom,
        })
    }
}

impl TryFrom<ProtoModel> for Model {
    type Error = ProtoError;

    fn try_from(p: ProtoModel) -> Result<Self, Self::Error> {
        let mut diagrams = BTreeMap::new();
        for d in p.diagrams {
            let diagram = Diagram::try_from(d)?;
            diagrams.insert(diagram.id.clone(), diagram);
        }

        let mut model = Model {
            id: p.id,
            name: p.name,
            description: p.description,
            classification: decode_classification_fields(
                p.legacy_classification,
                p.classification,
            )?,
            diagrams,
            entry_points: p.entry_points,
            policies: p.policies,
            nodes: p
                .nodes
                .into_iter()
                .map(Node::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            flows: p
                .flows
                .into_iter()
                .map(Flow::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            boundaries: p
                .boundaries
                .into_iter()
                .map(Boundary::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            interactions: p
                .interactions
                .into_iter()
                .map(Interaction::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            interaction_links: p
                .interaction_links
                .into_iter()
                .map(InteractionLink::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            governance: p
                .governance
                .into_iter()
                .map(Governance::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            custom: p.custom,
        };
        if model.interactions.is_empty() && !model.diagrams.is_empty() {
            model.upgrade_diagrams_to_interactions();
        }
        Ok(model)
    }
}

impl TryFrom<ProtoTemplate> for Template {
    type Error = ProtoError;

    fn try_from(p: ProtoTemplate) -> Result<Self, Self::Error> {
        let model = Model::try_from(p.model.ok_or(ProtoError::MissingField("template.model"))?)?;
        Ok(Template {
            id: p.id,
            name: p.name,
            description: p.description,
            model,
        })
    }
}

// --- Public Encode / Decode Helpers ---

pub fn encode_model(model: &Model) -> Vec<u8> {
    ProtoModel::from(model).encode_to_vec()
}

pub fn decode_model(bytes: &[u8]) -> Result<Model, ProtoError> {
    Model::try_from(ProtoModel::decode(bytes)?)
}

pub fn encode_diagram(diagram: &Diagram) -> Vec<u8> {
    ProtoDiagram::from(diagram).encode_to_vec()
}

pub fn decode_diagram(bytes: &[u8]) -> Result<Diagram, ProtoError> {
    Diagram::try_from(ProtoDiagram::decode(bytes)?)
}

pub fn encode_template(template: &Template) -> Vec<u8> {
    ProtoTemplate::from(template).encode_to_vec()
}

pub fn decode_template(bytes: &[u8]) -> Result<Template, ProtoError> {
    Template::try_from(ProtoTemplate::decode(bytes)?)
}

pub fn model_to_textproto(model: &Model) -> String {
    textproto::format_model(&ProtoModel::from(model))
}

pub fn model_from_textproto(text: &str) -> Result<Model, ProtoError> {
    Model::try_from(textproto::parse_model(text)?)
}

pub fn diagram_to_textproto(diagram: &Diagram) -> String {
    textproto::format_diagram(&ProtoDiagram::from(diagram))
}

pub fn diagram_from_textproto(text: &str) -> Result<Diagram, ProtoError> {
    Diagram::try_from(textproto::parse_diagram(text)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::classification::Caveat;

    fn sample_model() -> Model {
        let dc_db = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::SignedImmutable)
            .with_impact(Impact::High)
            .with_origin(Origin::InternalService)
            .with_caveat(Caveat::Pii)
            .with_caveat(Caveat::FinancialPci)
            .with_caveat_slug("GDPR")
            .with_jurisdiction("EU")
            .with_jurisdiction("US-CA")
            .with_tlp(Tlp::AmberStrict)
            .with_ttl(Ttl::MultiYear);

        let mut d1 = Diagram::new("d1", "Edge Layer");
        d1.description = "Public entry".into();
        d1.classification = dc_db.clone();

        let vpc = Boundary::perimeter("b-vpc", "VPC Perimeter").with_classification(dc_db.clone());
        let subnet = Boundary::perimeter("b-app", "App Subnet").with_parent_boundary("b-vpc");
        d1.add_boundary(vpc);
        d1.add_boundary(subnet);

        let mut web = Node::server("n-web", "API Gateway")
            .with_provenance(EntityProvenance::IacExtracted)
            .with_external_resource_id("aws_apigatewayv2_api.main")
            .with_boundary_id("b-app");
        web.attributes.authorized_users.push("public".into());
        web.attributes
            .custom
            .insert("region".into(), "us-east-1".into());
        d1.add_node(web);

        let db = Node::database("n-db", "Ledger DB")
            .with_classification(dc_db.clone())
            .with_provenance(EntityProvenance::HumanVerified)
            .with_external_resource_id("aws_rds_cluster.ledger")
            .with_boundary_id("b-vpc");
        d1.add_node(db);

        let custom_node = Node::new("n-hsm", "CloudHSM", NodeType::Other("hsm".into()));
        d1.add_node(custom_node);

        let mut flow = Flow::data("f1", "Write Ledger", "n-web", "c1")
            .with_auth_required(true)
            .with_classification(dc_db.clone())
            .with_provenance(EntityProvenance::AiProposed)
            .with_external_resource_id("aws_security_group_rule.app_to_data")
            .with_category(10, "payment-write")
            .with_category(20, "pii-ingress");
        flow.attributes.direction = Direction::Outbound;
        flow.attributes.authorized_users.push("svc-ledger".into());
        d1.add_flow(flow);

        d1.add_container_stencil(
            ContainerStencil::new("c1", "Data Tier", "d2")
                .with_port_binding("p-in", "f1")
                .with_boundary_id("b-vpc"),
        );
        d1.add_policy("p1", "package policies\ndeny contains msg if { false }");

        let mut gov = Governance::new(Level::Component);
        gov.add_rule(GovernanceRule {
            rule_type: RuleType::Flow,
            target: RuleTarget::FlowCategory(10),
            policy: "require_mtls".into(),
        });
        gov.add_rule(GovernanceRule {
            rule_type: RuleType::Confidentiality,
            target: RuleTarget::Node(dc_db.clone()),
            policy: "encrypt_at_rest".into(),
        });
        d1.add_governance(gov);

        let mut d2 = Diagram::new("d2", "Data Tier");
        d2.add_node(Node::database("n-vault", "Vault Store"));
        d2.add_port(DiagramPort::ingress("p-in", "Ledger Ingress", "n-vault"));

        let mut model = Model::new("m1", "Payments Platform");
        model.description = "Core payments threat model".into();
        model.classification = dc_db;
        model.add_diagram(d1);
        model.add_diagram(d2);
        model.set_entry_point("security", "d1");
        model.add_policy("global-1", "package global");
        model
    }

    #[test]
    fn model_protobuf_roundtrip_is_lossless() {
        let mut original = sample_model();
        let bytes = encode_model(&original);
        let decoded = decode_model(&bytes).expect("decode model");
        original.upgrade_diagrams_to_interactions();
        assert_eq!(original, decoded);
    }

    #[test]
    fn legacy_v0_1_uint32_classification_auto_migrates_on_decode() {
        let legacy_bits: u32 = 3 | (1 << 10);
        let legacy_proto = ProtoModel {
            id: "m-legacy".into(),
            name: "Legacy v0.1".into(),
            description: String::new(),
            legacy_classification: legacy_bits,
            diagrams: vec![ProtoDiagram {
                id: "d-legacy".into(),
                name: "Legacy Diagram".into(),
                description: String::new(),
                legacy_classification: 0,
                nodes: vec![ProtoNode {
                    id: "n1".into(),
                    name: "Legacy DB".into(),
                    node_type: ProtoNodeType::Database as i32,
                    attributes: Some(ProtoNodeAttributes {
                        legacy_classification: legacy_bits,
                        authorized_users: Vec::new(),
                        description: String::new(),
                        custom: BTreeMap::new(),
                        classification: None,
                        hwm_isolation_mode: 0,
                        stencil_attributes: BTreeMap::new(),
                    }),
                    other_node_type: String::new(),
                    provenance: 0,
                    external_resource_ids: Vec::new(),
                    boundary_ids: Vec::new(),
                    stencil_ref: None,
                }],
                flows: Vec::new(),
                boundaries: Vec::new(),
                container_stencils: Vec::new(),
                policies: BTreeMap::new(),
                governance: Vec::new(),
                custom: BTreeMap::new(),
                classification: None,
                ports: Vec::new(),
            }],
            entry_points: BTreeMap::new(),
            policies: BTreeMap::new(),
            classification: None,
            ..Default::default()
        };

        let wire = legacy_proto.encode_to_vec();
        let migrated = decode_model(&wire).expect("decode legacy wire");
        assert_eq!(migrated.classification.sensitivity, Sensitivity::Restricted);
        assert!(migrated.classification.has_caveat(Caveat::Pii));
        let node = migrated.diagrams["d-legacy"]
            .node_by_id("n1")
            .expect("node migrated");
        assert_eq!(
            node.attributes.classification.sensitivity,
            Sensitivity::Restricted
        );
        assert!(node.attributes.classification.has_caveat(Caveat::Pii));
    }

    #[test]
    fn template_protobuf_and_json_roundtrip() {
        let template = Template::new("tpl-1", "Payments Baseline", "Golden path", sample_model());

        let pb_bytes = encode_template(&template);
        let from_pb = decode_template(&pb_bytes).expect("decode template proto");
        let mut expected = template.clone();
        expected.model.upgrade_diagrams_to_interactions();
        assert_eq!(expected, from_pb);

        let json = template.to_json().expect("serialize template json");
        let from_json = Template::from_json(&json).expect("deserialize template json");
        assert_eq!(template, from_json);
    }

    #[test]
    fn rejects_invalid_enum_and_missing_template_model() {
        let bad_template = ProtoTemplate {
            id: "t1".into(),
            name: "Bad".into(),
            description: String::new(),
            model: None,
        };
        assert!(matches!(
            Template::try_from(bad_template),
            Err(ProtoError::MissingField("template.model"))
        ));

        let bad_node = ProtoNode {
            id: "n1".into(),
            name: "Bad".into(),
            node_type: 999,
            attributes: None,
            other_node_type: String::new(),
            provenance: 0,
            external_resource_ids: Vec::new(),
            boundary_ids: Vec::new(),
            stencil_ref: None,
        };
        assert!(matches!(
            Node::try_from(bad_node),
            Err(ProtoError::InvalidEnum {
                field: "node_type",
                value: 999
            })
        ));
    }
}
