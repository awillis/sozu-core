//! Wire-compatible Protocol Buffers bindings matching `src/model/model.proto` (v2).
//!
//! Implemented directly with `prost` derive macros so builds do not require an
//! external `protoc` binary on host or cross-compilation targets (`aarch64`, `wasm32`).

pub mod engine;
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
    ContainerPortBinding, ContainerStencil, Diagram, DiagramPort, Model, PortDirection, Template,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoSensitivity {
    Unspecified = 0,
    Unclassified = 1,
    Internal = 2,
    Confidential = 3,
    Restricted = 4,
    Compartmented = 5,
    TopSecret = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoIntegrity {
    Unspecified = 0,
    Unverified = 1,
    TransportVerified = 2,
    SignedImmutable = 3,
    HardwareSealed = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoImpact {
    Unspecified = 0,
    None = 1,
    Low = 2,
    Moderate = 3,
    High = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoOrigin {
    Unspecified = 0,
    UntrustedExternal = 1,
    ThirdPartyExternal = 2,
    InternalUser = 3,
    InternalService = 4,
    ControlPlane = 5,
    HardwareAttested = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoTlp {
    Unspecified = 0,
    Clear = 1,
    Green = 2,
    Amber = 3,
    AmberStrict = 4,
    Red = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoTtl {
    Unspecified = 0,
    Ephemeral = 1,
    ShortSession = 2,
    Operational = 3,
    MediumTerm = 4,
    MultiYear = 5,
    Perpetual = 6,
    Historical = 7,
    Unknown = 8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoEntityProvenance {
    Unspecified = 0,
    Manual = 1,
    IacExtracted = 2,
    AiProposed = 3,
    HumanVerified = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoNodeType {
    Unspecified = 0,
    Compute = 1,
    Data = 2,
    Application = 3,
    Service = 4,
    Server = 5,
    Client = 6,
    Database = 7,
    Firewall = 8,
    ExternalService = 9,
    Other = 10,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoFlowType {
    Unspecified = 0,
    Data = 1,
    Control = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoDirection {
    Unspecified = 0,
    Inbound = 1,
    Outbound = 2,
    Bidirectional = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoBoundaryType {
    Unspecified = 0,
    CrossBoundary = 1,
    Perimeter = 2,
    External = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoLevel {
    Unspecified = 0,
    Context = 1,
    Component = 2,
    Process = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoRuleType {
    Unspecified = 0,
    Confidentiality = 1,
    Provenance = 2,
    Context = 3,
    Flow = 4,
    Boundary = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoPortDirection {
    Unspecified = 0,
    Ingress = 1,
    Egress = 2,
    Bidirectional = 3,
}

// --- Messages (tag-matched to src/model/model.proto) ---

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoClassification {
    #[prost(enumeration = "ProtoSensitivity", tag = "1")]
    pub sensitivity: i32,
    #[prost(enumeration = "ProtoIntegrity", tag = "2")]
    pub integrity: i32,
    #[prost(enumeration = "ProtoImpact", tag = "3")]
    pub impact: i32,
    #[prost(enumeration = "ProtoOrigin", tag = "4")]
    pub origin: i32,
    #[prost(enumeration = "ProtoTlp", tag = "5")]
    pub tlp: i32,
    #[prost(enumeration = "ProtoTtl", tag = "6")]
    pub ttl: i32,
    #[prost(string, repeated, tag = "7")]
    pub caveats: Vec<String>,
    #[prost(string, repeated, tag = "8")]
    pub jurisdictions: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoDiagramPort {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(enumeration = "ProtoPortDirection", tag = "3")]
    pub direction: i32,
    #[prost(string, tag = "4")]
    pub internal_node_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoContainerPortBinding {
    #[prost(string, tag = "1")]
    pub container_port_id: String,
    #[prost(string, tag = "2")]
    pub parent_flow_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoFlowCategory {
    #[prost(int32, tag = "1")]
    pub value: i32,
    #[prost(string, tag = "2")]
    pub label: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoNodeAttributes {
    #[prost(uint32, tag = "1")]
    pub legacy_classification: u32,
    #[prost(string, repeated, tag = "2")]
    pub authorized_users: Vec<String>,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(btree_map = "string, string", tag = "4")]
    pub custom: BTreeMap<String, String>,
    #[prost(message, optional, tag = "5")]
    pub classification: Option<ProtoClassification>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoNode {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(enumeration = "ProtoNodeType", tag = "3")]
    pub node_type: i32,
    #[prost(message, optional, tag = "4")]
    pub attributes: Option<ProtoNodeAttributes>,
    #[prost(string, tag = "5")]
    pub other_node_type: String,
    #[prost(enumeration = "ProtoEntityProvenance", tag = "6")]
    pub provenance: i32,
    #[prost(string, repeated, tag = "7")]
    pub external_resource_ids: Vec<String>,
    #[prost(string, repeated, tag = "8")]
    pub boundary_ids: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoFlowAttributes {
    #[prost(enumeration = "ProtoDirection", tag = "1")]
    pub direction: i32,
    #[prost(bool, tag = "2")]
    pub auth_required: bool,
    #[prost(string, repeated, tag = "3")]
    pub authorized_users: Vec<String>,
    #[prost(uint32, tag = "4")]
    pub legacy_classification: u32,
    #[prost(message, repeated, tag = "5")]
    pub categories: Vec<ProtoFlowCategory>,
    #[prost(string, tag = "6")]
    pub description: String,
    #[prost(btree_map = "string, string", tag = "7")]
    pub custom: BTreeMap<String, String>,
    #[prost(message, optional, tag = "8")]
    pub classification: Option<ProtoClassification>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoFlow {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(enumeration = "ProtoFlowType", tag = "3")]
    pub flow_type: i32,
    #[prost(string, tag = "4")]
    pub source: String,
    #[prost(string, tag = "5")]
    pub target: String,
    #[prost(message, optional, tag = "6")]
    pub attributes: Option<ProtoFlowAttributes>,
    #[prost(enumeration = "ProtoEntityProvenance", tag = "7")]
    pub provenance: i32,
    #[prost(string, repeated, tag = "8")]
    pub external_resource_ids: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoBoundaryAttributes {
    #[prost(uint32, tag = "1")]
    pub legacy_classification: u32,
    #[prost(string, tag = "2")]
    pub description: String,
    #[prost(btree_map = "string, string", tag = "3")]
    pub custom: BTreeMap<String, String>,
    #[prost(message, optional, tag = "4")]
    pub classification: Option<ProtoClassification>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoBoundary {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(enumeration = "ProtoBoundaryType", tag = "3")]
    pub boundary_type: i32,
    #[prost(message, optional, tag = "4")]
    pub attributes: Option<ProtoBoundaryAttributes>,
    #[prost(string, tag = "5")]
    pub parent_boundary_id: String,
    #[prost(enumeration = "ProtoEntityProvenance", tag = "6")]
    pub provenance: i32,
    #[prost(string, repeated, tag = "7")]
    pub external_resource_ids: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoContainerStencil {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(string, tag = "4")]
    pub target_diagram_id: String,
    #[prost(uint32, tag = "5")]
    pub legacy_classification: u32,
    #[prost(btree_map = "string, string", tag = "6")]
    pub custom: BTreeMap<String, String>,
    #[prost(message, optional, tag = "7")]
    pub classification: Option<ProtoClassification>,
    #[prost(enumeration = "ProtoEntityProvenance", tag = "8")]
    pub provenance: i32,
    #[prost(string, repeated, tag = "9")]
    pub external_resource_ids: Vec<String>,
    #[prost(message, repeated, tag = "10")]
    pub port_bindings: Vec<ProtoContainerPortBinding>,
    #[prost(string, repeated, tag = "11")]
    pub boundary_ids: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoRuleTarget {
    #[prost(uint32, tag = "3")]
    LegacyNodeClassification(u32),
    #[prost(enumeration = "ProtoFlowType", tag = "4")]
    FlowType(i32),
    #[prost(int32, tag = "5")]
    FlowCategory(i32),
    #[prost(enumeration = "ProtoBoundaryType", tag = "6")]
    BoundaryType(i32),
    #[prost(message, tag = "7")]
    NodeClassification(ProtoClassification),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGovernanceRule {
    #[prost(enumeration = "ProtoRuleType", tag = "1")]
    pub rule_type: i32,
    #[prost(string, tag = "2")]
    pub policy: String,
    #[prost(oneof = "ProtoRuleTarget", tags = "3, 4, 5, 6, 7")]
    pub target: Option<ProtoRuleTarget>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGovernance {
    #[prost(enumeration = "ProtoLevel", tag = "1")]
    pub level: i32,
    #[prost(message, repeated, tag = "2")]
    pub rules: Vec<ProtoGovernanceRule>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoDiagram {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(uint32, tag = "4")]
    pub legacy_classification: u32,
    #[prost(message, repeated, tag = "5")]
    pub nodes: Vec<ProtoNode>,
    #[prost(message, repeated, tag = "6")]
    pub flows: Vec<ProtoFlow>,
    #[prost(message, repeated, tag = "7")]
    pub boundaries: Vec<ProtoBoundary>,
    #[prost(message, repeated, tag = "8")]
    pub container_stencils: Vec<ProtoContainerStencil>,
    #[prost(btree_map = "string, string", tag = "9")]
    pub policies: BTreeMap<String, String>,
    #[prost(message, repeated, tag = "10")]
    pub governance: Vec<ProtoGovernance>,
    #[prost(btree_map = "string, string", tag = "11")]
    pub custom: BTreeMap<String, String>,
    #[prost(message, optional, tag = "12")]
    pub classification: Option<ProtoClassification>,
    #[prost(message, repeated, tag = "13")]
    pub ports: Vec<ProtoDiagramPort>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoModel {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(uint32, tag = "4")]
    pub legacy_classification: u32,
    #[prost(message, repeated, tag = "5")]
    pub diagrams: Vec<ProtoDiagram>,
    #[prost(btree_map = "string, string", tag = "6")]
    pub entry_points: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "7")]
    pub policies: BTreeMap<String, String>,
    #[prost(message, optional, tag = "8")]
    pub classification: Option<ProtoClassification>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoTemplate {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(message, optional, tag = "4")]
    pub model: Option<ProtoModel>,
}

// --- Conversions: Domain -> Proto ---

pub(crate) fn opt_proto_classification(c: &Classification) -> Option<ProtoClassification> {
    if c.is_unspecified() {
        None
    } else {
        Some(ProtoClassification::from(c))
    }
}

impl From<&Classification> for ProtoClassification {
    fn from(c: &Classification) -> Self {
        Self {
            sensitivity: match c.sensitivity {
                Sensitivity::Unspecified => ProtoSensitivity::Unspecified as i32,
                Sensitivity::Unclassified => ProtoSensitivity::Unclassified as i32,
                Sensitivity::Internal => ProtoSensitivity::Internal as i32,
                Sensitivity::Confidential => ProtoSensitivity::Confidential as i32,
                Sensitivity::Restricted => ProtoSensitivity::Restricted as i32,
                Sensitivity::Compartmented => ProtoSensitivity::Compartmented as i32,
                Sensitivity::TopSecret => ProtoSensitivity::TopSecret as i32,
            },
            integrity: match c.integrity {
                Integrity::Unspecified => ProtoIntegrity::Unspecified as i32,
                Integrity::Unverified => ProtoIntegrity::Unverified as i32,
                Integrity::TransportVerified => ProtoIntegrity::TransportVerified as i32,
                Integrity::SignedImmutable => ProtoIntegrity::SignedImmutable as i32,
                Integrity::HardwareSealed => ProtoIntegrity::HardwareSealed as i32,
            },
            impact: match c.impact {
                Impact::Unspecified => ProtoImpact::Unspecified as i32,
                Impact::None => ProtoImpact::None as i32,
                Impact::Low => ProtoImpact::Low as i32,
                Impact::Moderate => ProtoImpact::Moderate as i32,
                Impact::High => ProtoImpact::High as i32,
            },
            origin: match c.origin {
                Origin::Unspecified => ProtoOrigin::Unspecified as i32,
                Origin::UntrustedExternal => ProtoOrigin::UntrustedExternal as i32,
                Origin::ThirdPartyExternal => ProtoOrigin::ThirdPartyExternal as i32,
                Origin::InternalUser => ProtoOrigin::InternalUser as i32,
                Origin::InternalService => ProtoOrigin::InternalService as i32,
                Origin::ControlPlane => ProtoOrigin::ControlPlane as i32,
                Origin::HardwareAttested => ProtoOrigin::HardwareAttested as i32,
            },
            tlp: match c.tlp {
                Tlp::Unspecified => ProtoTlp::Unspecified as i32,
                Tlp::Clear => ProtoTlp::Clear as i32,
                Tlp::Green => ProtoTlp::Green as i32,
                Tlp::Amber => ProtoTlp::Amber as i32,
                Tlp::AmberStrict => ProtoTlp::AmberStrict as i32,
                Tlp::Red => ProtoTlp::Red as i32,
            },
            ttl: match c.ttl {
                Ttl::Unspecified => ProtoTtl::Unspecified as i32,
                Ttl::Ephemeral => ProtoTtl::Ephemeral as i32,
                Ttl::ShortSession => ProtoTtl::ShortSession as i32,
                Ttl::Operational => ProtoTtl::Operational as i32,
                Ttl::MediumTerm => ProtoTtl::MediumTerm as i32,
                Ttl::MultiYear => ProtoTtl::MultiYear as i32,
                Ttl::Perpetual => ProtoTtl::Perpetual as i32,
                Ttl::Historical => ProtoTtl::Historical as i32,
                Ttl::Unknown => ProtoTtl::Unknown as i32,
            },
            caveats: c.caveats.iter().cloned().collect(),
            jurisdictions: c.jurisdictions.iter().cloned().collect(),
        }
    }
}

impl From<EntityProvenance> for ProtoEntityProvenance {
    fn from(p: EntityProvenance) -> Self {
        match p {
            EntityProvenance::Unspecified => Self::Unspecified,
            EntityProvenance::Manual => Self::Manual,
            EntityProvenance::IacExtracted => Self::IacExtracted,
            EntityProvenance::AiProposed => Self::AiProposed,
            EntityProvenance::HumanVerified => Self::HumanVerified,
        }
    }
}

impl From<PortDirection> for ProtoPortDirection {
    fn from(d: PortDirection) -> Self {
        match d {
            PortDirection::Unspecified => Self::Unspecified,
            PortDirection::Ingress => Self::Ingress,
            PortDirection::Egress => Self::Egress,
            PortDirection::Bidirectional => Self::Bidirectional,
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
        }
    }
}

impl From<FlowType> for ProtoFlowType {
    fn from(ft: FlowType) -> Self {
        match ft {
            FlowType::Data => ProtoFlowType::Data,
            FlowType::Control => ProtoFlowType::Control,
        }
    }
}

impl From<Direction> for ProtoDirection {
    fn from(d: Direction) -> Self {
        match d {
            Direction::Inbound => ProtoDirection::Inbound,
            Direction::Outbound => ProtoDirection::Outbound,
            Direction::Bidirectional => ProtoDirection::Bidirectional,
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
        }
    }
}

impl From<BoundaryType> for ProtoBoundaryType {
    fn from(bt: BoundaryType) -> Self {
        match bt {
            BoundaryType::CrossBoundary => ProtoBoundaryType::CrossBoundary,
            BoundaryType::Perimeter => ProtoBoundaryType::Perimeter,
            BoundaryType::External => ProtoBoundaryType::External,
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

impl From<Level> for ProtoLevel {
    fn from(l: Level) -> Self {
        match l {
            Level::Context => ProtoLevel::Context,
            Level::Component => ProtoLevel::Component,
            Level::Process => ProtoLevel::Process,
        }
    }
}

impl From<RuleType> for ProtoRuleType {
    fn from(r: RuleType) -> Self {
        match r {
            RuleType::Confidentiality => ProtoRuleType::Confidentiality,
            RuleType::Provenance => ProtoRuleType::Provenance,
            RuleType::Context => ProtoRuleType::Context,
            RuleType::Flow => ProtoRuleType::Flow,
            RuleType::Boundary => ProtoRuleType::Boundary,
        }
    }
}

impl From<&GovernanceRule> for ProtoGovernanceRule {
    fn from(r: &GovernanceRule) -> Self {
        let target = match &r.target {
            RuleTarget::Node(cls) => ProtoRuleTarget::NodeClassification(ProtoClassification::from(cls)),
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
        Some(p) => {
            let decoded = Classification::try_from(p)?;
            Ok(legacy.merge(&decoded))
        }
        None => Ok(legacy),
    }
}

impl TryFrom<ProtoClassification> for Classification {
    type Error = ProtoError;

    fn try_from(p: ProtoClassification) -> Result<Self, Self::Error> {
        let sensitivity = match ProtoSensitivity::try_from(p.sensitivity) {
            Ok(ProtoSensitivity::Unspecified) => Sensitivity::Unspecified,
            Ok(ProtoSensitivity::Unclassified) => Sensitivity::Unclassified,
            Ok(ProtoSensitivity::Internal) => Sensitivity::Internal,
            Ok(ProtoSensitivity::Confidential) => Sensitivity::Confidential,
            Ok(ProtoSensitivity::Restricted) => Sensitivity::Restricted,
            Ok(ProtoSensitivity::Compartmented) => Sensitivity::Compartmented,
            Ok(ProtoSensitivity::TopSecret) => Sensitivity::TopSecret,
            Err(_) => {
                return Err(ProtoError::InvalidEnum {
                    field: "classification.sensitivity",
                    value: p.sensitivity,
                })
            }
        };
        let integrity = match ProtoIntegrity::try_from(p.integrity) {
            Ok(ProtoIntegrity::Unspecified) => Integrity::Unspecified,
            Ok(ProtoIntegrity::Unverified) => Integrity::Unverified,
            Ok(ProtoIntegrity::TransportVerified) => Integrity::TransportVerified,
            Ok(ProtoIntegrity::SignedImmutable) => Integrity::SignedImmutable,
            Ok(ProtoIntegrity::HardwareSealed) => Integrity::HardwareSealed,
            Err(_) => {
                return Err(ProtoError::InvalidEnum {
                    field: "classification.integrity",
                    value: p.integrity,
                })
            }
        };
        let impact = match ProtoImpact::try_from(p.impact) {
            Ok(ProtoImpact::Unspecified) => Impact::Unspecified,
            Ok(ProtoImpact::None) => Impact::None,
            Ok(ProtoImpact::Low) => Impact::Low,
            Ok(ProtoImpact::Moderate) => Impact::Moderate,
            Ok(ProtoImpact::High) => Impact::High,
            Err(_) => {
                return Err(ProtoError::InvalidEnum {
                    field: "classification.impact",
                    value: p.impact,
                })
            }
        };
        let origin = match ProtoOrigin::try_from(p.origin) {
            Ok(ProtoOrigin::Unspecified) => Origin::Unspecified,
            Ok(ProtoOrigin::UntrustedExternal) => Origin::UntrustedExternal,
            Ok(ProtoOrigin::ThirdPartyExternal) => Origin::ThirdPartyExternal,
            Ok(ProtoOrigin::InternalUser) => Origin::InternalUser,
            Ok(ProtoOrigin::InternalService) => Origin::InternalService,
            Ok(ProtoOrigin::ControlPlane) => Origin::ControlPlane,
            Ok(ProtoOrigin::HardwareAttested) => Origin::HardwareAttested,
            Err(_) => {
                return Err(ProtoError::InvalidEnum {
                    field: "classification.origin",
                    value: p.origin,
                })
            }
        };
        let tlp = match ProtoTlp::try_from(p.tlp) {
            Ok(ProtoTlp::Unspecified) => Tlp::Unspecified,
            Ok(ProtoTlp::Clear) => Tlp::Clear,
            Ok(ProtoTlp::Green) => Tlp::Green,
            Ok(ProtoTlp::Amber) => Tlp::Amber,
            Ok(ProtoTlp::AmberStrict) => Tlp::AmberStrict,
            Ok(ProtoTlp::Red) => Tlp::Red,
            Err(_) => {
                return Err(ProtoError::InvalidEnum {
                    field: "classification.tlp",
                    value: p.tlp,
                })
            }
        };
        let ttl = match ProtoTtl::try_from(p.ttl) {
            Ok(ProtoTtl::Unspecified) => Ttl::Unspecified,
            Ok(ProtoTtl::Ephemeral) => Ttl::Ephemeral,
            Ok(ProtoTtl::ShortSession) => Ttl::ShortSession,
            Ok(ProtoTtl::Operational) => Ttl::Operational,
            Ok(ProtoTtl::MediumTerm) => Ttl::MediumTerm,
            Ok(ProtoTtl::MultiYear) => Ttl::MultiYear,
            Ok(ProtoTtl::Perpetual) => Ttl::Perpetual,
            Ok(ProtoTtl::Historical) => Ttl::Historical,
            Ok(ProtoTtl::Unknown) => Ttl::Unknown,
            Err(_) => {
                return Err(ProtoError::InvalidEnum {
                    field: "classification.ttl",
                    value: p.ttl,
                })
            }
        };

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
            sensitivity,
            integrity,
            impact,
            origin,
            tlp,
            ttl,
            caveats,
            jurisdictions,
        })
    }
}

fn provenance_from_i32(value: i32) -> Result<EntityProvenance, ProtoError> {
    match ProtoEntityProvenance::try_from(value) {
        Ok(ProtoEntityProvenance::Unspecified) => Ok(EntityProvenance::Unspecified),
        Ok(ProtoEntityProvenance::Manual) => Ok(EntityProvenance::Manual),
        Ok(ProtoEntityProvenance::IacExtracted) => Ok(EntityProvenance::IacExtracted),
        Ok(ProtoEntityProvenance::AiProposed) => Ok(EntityProvenance::AiProposed),
        Ok(ProtoEntityProvenance::HumanVerified) => Ok(EntityProvenance::HumanVerified),
        Err(_) => Err(ProtoError::InvalidEnum {
            field: "provenance",
            value,
        }),
    }
}

fn port_direction_from_i32(value: i32) -> Result<PortDirection, ProtoError> {
    match ProtoPortDirection::try_from(value) {
        Ok(ProtoPortDirection::Unspecified) => Ok(PortDirection::Unspecified),
        Ok(ProtoPortDirection::Ingress) => Ok(PortDirection::Ingress),
        Ok(ProtoPortDirection::Egress) => Ok(PortDirection::Egress),
        Ok(ProtoPortDirection::Bidirectional) => Ok(PortDirection::Bidirectional),
        Err(_) => Err(ProtoError::InvalidEnum {
            field: "port.direction",
            value,
        }),
    }
}

fn flow_type_from_i32(value: i32) -> Result<FlowType, ProtoError> {
    match ProtoFlowType::try_from(value) {
        Ok(ProtoFlowType::Data) => Ok(FlowType::Data),
        Ok(ProtoFlowType::Control) => Ok(FlowType::Control),
        _ => Err(ProtoError::InvalidEnum {
            field: "flow_type",
            value,
        }),
    }
}

fn boundary_type_from_i32(value: i32) -> Result<BoundaryType, ProtoError> {
    match ProtoBoundaryType::try_from(value) {
        Ok(ProtoBoundaryType::CrossBoundary) => Ok(BoundaryType::CrossBoundary),
        Ok(ProtoBoundaryType::Perimeter) => Ok(BoundaryType::Perimeter),
        Ok(ProtoBoundaryType::External) => Ok(BoundaryType::External),
        _ => Err(ProtoError::InvalidEnum {
            field: "boundary_type",
            value,
        }),
    }
}

impl TryFrom<ProtoDiagramPort> for DiagramPort {
    type Error = ProtoError;

    fn try_from(p: ProtoDiagramPort) -> Result<Self, Self::Error> {
        Ok(Self {
            id: p.id,
            name: p.name,
            direction: port_direction_from_i32(p.direction)?,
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

        let provenance = provenance_from_i32(p.provenance)?;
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
        let flow_type = flow_type_from_i32(p.flow_type)?;
        let provenance = provenance_from_i32(p.provenance)?;
        let attributes = match p.attributes {
            Some(a) => {
                let direction = match ProtoDirection::try_from(a.direction) {
                    Ok(ProtoDirection::Inbound) | Ok(ProtoDirection::Unspecified) => {
                        Direction::Inbound
                    }
                    Ok(ProtoDirection::Outbound) => Direction::Outbound,
                    Ok(ProtoDirection::Bidirectional) => Direction::Bidirectional,
                    Err(_) => {
                        return Err(ProtoError::InvalidEnum {
                            field: "direction",
                            value: a.direction,
                        })
                    }
                };
                FlowAttributes {
                    direction,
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
                }
            }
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
        let boundary_type = boundary_type_from_i32(p.boundary_type)?;
        let provenance = provenance_from_i32(p.provenance)?;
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
            classification: decode_classification_fields(p.legacy_classification, p.classification)?,
            custom: p.custom,
            provenance: provenance_from_i32(p.provenance)?,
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
        let rule_type = match ProtoRuleType::try_from(p.rule_type) {
            Ok(ProtoRuleType::Confidentiality) => RuleType::Confidentiality,
            Ok(ProtoRuleType::Provenance) => RuleType::Provenance,
            Ok(ProtoRuleType::Context) => RuleType::Context,
            Ok(ProtoRuleType::Flow) => RuleType::Flow,
            Ok(ProtoRuleType::Boundary) => RuleType::Boundary,
            _ => {
                return Err(ProtoError::InvalidEnum {
                    field: "rule_type",
                    value: p.rule_type,
                })
            }
        };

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
            ProtoRuleTarget::FlowType(ft) => RuleTarget::Flow(flow_type_from_i32(ft)?),
            ProtoRuleTarget::FlowCategory(v) => RuleTarget::FlowCategory(v),
            ProtoRuleTarget::BoundaryType(bt) => RuleTarget::Boundary(boundary_type_from_i32(bt)?),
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
        let level = match ProtoLevel::try_from(p.level) {
            Ok(ProtoLevel::Context) => Level::Context,
            Ok(ProtoLevel::Component) => Level::Component,
            Ok(ProtoLevel::Process) => Level::Process,
            _ => {
                return Err(ProtoError::InvalidEnum {
                    field: "level",
                    value: p.level,
                })
            }
        };

        let rules = p
            .rules
            .into_iter()
            .map(GovernanceRule::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Governance { level, rules })
    }
}

impl TryFrom<ProtoDiagram> for Diagram {
    type Error = ProtoError;

    fn try_from(p: ProtoDiagram) -> Result<Self, Self::Error> {
        Ok(Diagram {
            id: p.id,
            name: p.name,
            description: p.description,
            classification: decode_classification_fields(p.legacy_classification, p.classification)?,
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

        Ok(Model {
            id: p.id,
            name: p.name,
            description: p.description,
            classification: decode_classification_fields(p.legacy_classification, p.classification)?,
            diagrams,
            entry_points: p.entry_points,
            policies: p.policies,
        })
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
    let proto = ProtoModel::decode(bytes)?;
    Model::try_from(proto)
}

pub fn encode_diagram(diagram: &Diagram) -> Vec<u8> {
    ProtoDiagram::from(diagram).encode_to_vec()
}

pub fn decode_diagram(bytes: &[u8]) -> Result<Diagram, ProtoError> {
    let proto = ProtoDiagram::decode(bytes)?;
    Diagram::try_from(proto)
}

pub fn encode_template(template: &Template) -> Vec<u8> {
    ProtoTemplate::from(template).encode_to_vec()
}

pub fn decode_template(bytes: &[u8]) -> Result<Template, ProtoError> {
    let proto = ProtoTemplate::decode(bytes)?;
    Template::try_from(proto)
}

pub fn model_to_textproto(model: &Model) -> String {
    textproto::format_model(&ProtoModel::from(model))
}

pub fn model_from_textproto(text: &str) -> Result<Model, ProtoError> {
    let proto = textproto::parse_model(text)?;
    Model::try_from(proto)
}

pub fn diagram_to_textproto(diagram: &Diagram) -> String {
    textproto::format_diagram(&ProtoDiagram::from(diagram))
}

pub fn diagram_from_textproto(text: &str) -> Result<Diagram, ProtoError> {
    let proto = textproto::parse_diagram(text)?;
    Diagram::try_from(proto)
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
        let original = sample_model();
        let bytes = encode_model(&original);
        let decoded = decode_model(&bytes).expect("decode model");
        assert_eq!(original, decoded);
    }

    #[test]
    fn legacy_v0_1_uint32_classification_auto_migrates_on_decode() {
        // Construct a legacy wire message with v0.1 uint32 bitfield tags set (`Restricted = 3 | Pii = 1<<10`)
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
                    }),
                    other_node_type: String::new(),
                    provenance: 0,
                    external_resource_ids: Vec::new(),
                    boundary_ids: Vec::new(),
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
        assert_eq!(template, from_pb);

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
