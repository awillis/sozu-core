//! Wire-compatible Protocol Buffers bindings matching `src/model/sozu.proto`.
//!
//! Implemented directly with `prost` derive macros so builds do not require an
//! external `protoc` binary on host or cross-compilation targets (`aarch64`, `wasm32`).

use std::collections::BTreeMap;

use prost::Message;
use thiserror::Error;

use crate::core::boundary::{Boundary, BoundaryAttributes, BoundaryType};
use crate::core::classification::DataClassification;
use crate::core::flow::{Direction, Flow, FlowAttributes, FlowCategory, FlowType};
use crate::core::governance::{Governance, GovernanceRule, RuleTarget, RuleType};
use crate::core::level::Level;
use crate::core::node::{Node, NodeAttributes, NodeType};
use crate::model::{ContainerStencil, Diagram, Model, Template};

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("invalid enum value {value} for {field}")]
    InvalidEnum { field: &'static str, value: i32 },
    #[error("missing required field: {0}")]
    MissingField(&'static str),
}

// --- Enumerations (tag-matched to src/model/sozu.proto) ---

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

// --- Messages (tag-matched to src/model/sozu.proto) ---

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
    pub classification: u32,
    #[prost(string, repeated, tag = "2")]
    pub authorized_users: Vec<String>,
    #[prost(string, tag = "3")]
    pub description: String,
    #[prost(btree_map = "string, string", tag = "4")]
    pub custom: BTreeMap<String, String>,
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
    pub classification: u32,
    #[prost(message, repeated, tag = "5")]
    pub categories: Vec<ProtoFlowCategory>,
    #[prost(string, tag = "6")]
    pub description: String,
    #[prost(btree_map = "string, string", tag = "7")]
    pub custom: BTreeMap<String, String>,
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
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoBoundaryAttributes {
    #[prost(uint32, tag = "1")]
    pub classification: u32,
    #[prost(string, tag = "2")]
    pub description: String,
    #[prost(btree_map = "string, string", tag = "3")]
    pub custom: BTreeMap<String, String>,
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
    pub classification: u32,
    #[prost(btree_map = "string, string", tag = "6")]
    pub custom: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoRuleTarget {
    #[prost(uint32, tag = "3")]
    NodeClassification(u32),
    #[prost(enumeration = "ProtoFlowType", tag = "4")]
    FlowType(i32),
    #[prost(int32, tag = "5")]
    FlowCategory(i32),
    #[prost(enumeration = "ProtoBoundaryType", tag = "6")]
    BoundaryType(i32),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGovernanceRule {
    #[prost(enumeration = "ProtoRuleType", tag = "1")]
    pub rule_type: i32,
    #[prost(string, tag = "2")]
    pub policy: String,
    #[prost(oneof = "ProtoRuleTarget", tags = "3, 4, 5, 6")]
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
    pub classification: u32,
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
    pub classification: u32,
    #[prost(message, repeated, tag = "5")]
    pub diagrams: Vec<ProtoDiagram>,
    #[prost(btree_map = "string, string", tag = "6")]
    pub entry_points: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "7")]
    pub policies: BTreeMap<String, String>,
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
            classification: a.classification.value(),
            authorized_users: a.authorized_users.clone(),
            description: a.description.clone(),
            custom: a.custom.clone(),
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
            classification: a.classification.value(),
            categories: a.categories.iter().map(ProtoFlowCategory::from).collect(),
            description: a.description.clone(),
            custom: a.custom.clone(),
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
            classification: a.classification.value(),
            description: a.description.clone(),
            custom: a.custom.clone(),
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
            classification: c.classification.value(),
            custom: c.custom.clone(),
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
            RuleTarget::Node(dc) => ProtoRuleTarget::NodeClassification(dc.value()),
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
            classification: d.classification.value(),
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
        }
    }
}

impl From<&Model> for ProtoModel {
    fn from(m: &Model) -> Self {
        Self {
            id: m.id.clone(),
            name: m.name.clone(),
            description: m.description.clone(),
            classification: m.classification.value(),
            diagrams: m.diagrams.values().map(ProtoDiagram::from).collect(),
            entry_points: m.entry_points.clone(),
            policies: m.policies.clone(),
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

        let attributes = match p.attributes {
            Some(a) => NodeAttributes {
                classification: DataClassification::new(a.classification),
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
        })
    }
}

impl TryFrom<ProtoFlow> for Flow {
    type Error = ProtoError;

    fn try_from(p: ProtoFlow) -> Result<Self, Self::Error> {
        let flow_type = flow_type_from_i32(p.flow_type)?;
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
                    classification: DataClassification::new(a.classification),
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
        })
    }
}

impl TryFrom<ProtoBoundary> for Boundary {
    type Error = ProtoError;

    fn try_from(p: ProtoBoundary) -> Result<Self, Self::Error> {
        let boundary_type = boundary_type_from_i32(p.boundary_type)?;
        let attributes = match p.attributes {
            Some(a) => BoundaryAttributes {
                classification: DataClassification::new(a.classification),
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
        })
    }
}

impl From<ProtoContainerStencil> for ContainerStencil {
    fn from(p: ProtoContainerStencil) -> Self {
        ContainerStencil {
            id: p.id,
            name: p.name,
            description: p.description,
            target_diagram_id: p.target_diagram_id,
            classification: DataClassification::new(p.classification),
            custom: p.custom,
        }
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

        let target = match p.target.ok_or(ProtoError::MissingField("governance_rule.target"))? {
            ProtoRuleTarget::NodeClassification(v) => RuleTarget::Node(DataClassification::new(v)),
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
            classification: DataClassification::new(p.classification),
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
                .map(ContainerStencil::from)
                .collect(),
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
            classification: DataClassification::new(p.classification),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::classification::{Caveat, Impact, Integrity, Origin, Sensitivity, Tlp, Ttl};

    fn sample_model() -> Model {
        let dc_db = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::SignedImmutable)
            .with_impact(Impact::High)
            .with_origin(Origin::InternalService)
            .with_caveat(Caveat::Pii)
            .with_caveat(Caveat::FinancialPci)
            .with_tlp(Tlp::AmberStrict)
            .with_ttl(Ttl::MultiYear);

        let mut d1 = Diagram::new("d1", "Edge Layer");
        d1.description = "Public entry".into();
        d1.classification = dc_db;

        let mut web = Node::server("n-web", "API Gateway");
        web.attributes.authorized_users.push("public".into());
        web.attributes.custom.insert("region".into(), "us-east-1".into());
        d1.add_node(web);

        let db = Node::database("n-db", "Ledger DB").with_classification(dc_db);
        d1.add_node(db);

        let custom_node = Node::new("n-hsm", "CloudHSM", NodeType::Other("hsm".into()));
        d1.add_node(custom_node);

        let mut flow = Flow::data("f1", "Write Ledger", "n-web", "n-db")
            .with_auth_required(true)
            .with_classification(dc_db)
            .with_category(10, "payment-write")
            .with_category(20, "pii-ingress");
        flow.attributes.direction = Direction::Outbound;
        flow.attributes.authorized_users.push("svc-ledger".into());
        d1.add_flow(flow);

        d1.add_boundary(Boundary::perimeter("b1", "VPC Perimeter").with_classification(dc_db));
        d1.add_container_stencil(ContainerStencil::new("c1", "Data Tier", "d2"));
        d1.add_policy("p1", "package sozu.policies\ndeny[msg] { false }");

        let mut gov = Governance::new(Level::Component);
        gov.add_rule(GovernanceRule {
            rule_type: RuleType::Flow,
            target: RuleTarget::FlowCategory(10),
            policy: "require_mtls".into(),
        });
        gov.add_rule(GovernanceRule {
            rule_type: RuleType::Confidentiality,
            target: RuleTarget::Node(dc_db),
            policy: "encrypt_at_rest".into(),
        });
        d1.add_governance(gov);

        let d2 = Diagram::new("d2", "Data Tier");

        let mut model = Model::new("m1", "Payments Platform");
        model.description = "Core payments threat model".into();
        model.classification = dc_db;
        model.add_diagram(d1);
        model.add_diagram(d2);
        model.set_entry_point("security", "d1");
        model.add_policy("global-1", "package sozu.global");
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
