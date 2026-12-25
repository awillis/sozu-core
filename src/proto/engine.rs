//! Tag-matched Protocol Buffers wire envelopes for `src/model/engine.proto` (`sozu.engine.v1`).

use std::collections::{BTreeMap, BTreeSet};

use prost::Message;

use crate::core::classification::Classification;
use crate::core::finding::{
    ApplicationMeta, ComplianceMeta, GovernanceRiskMeta, LinddunCategory, PastaStage,
    PolicyViolation, PrivacyMeta, RuleMetadataCatalog, Severity, StrideCategory, ViolationMetadata,
};
use crate::graph::{GraphIssue, IssueCode};
use crate::model::{Diagram, Model};
use crate::proto::{ProtoClassification, ProtoDiagram, ProtoError, ProtoModel};

// --- Enumerations (tag-matched to src/model/engine.proto) ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoIssueCode {
    Unspecified = 0,
    DagCycleDetected = 1,
    MissingTargetDiagram = 2,
    InvalidEntryPoint = 3,
    DuplicateNodeId = 4,
    DuplicateFlowId = 5,
    DuplicateBoundaryId = 6,
    DuplicateContainerId = 7,
    MissingFlowSource = 8,
    MissingFlowTarget = 9,
    DanglingFlowSource = 10,
    DanglingFlowTarget = 11,
    SelfLoopFlow = 12,
    EmptyContainerTarget = 13,
    DanglingPortNode = 14,
    MissingTargetPort = 15,
    PortDirectionMismatch = 16,
    MissingParentBoundary = 17,
    BoundaryCycleDetected = 18,
    DuplicatePortId = 19,
    UnboundContainerFlow = 20,
    DanglingPortFlow = 21,
    MissingEnclosingBoundary = 22,
    EntityIdCollision = 23,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoSeverity {
    Unspecified = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
    Critical = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoPastaStage {
    Unspecified = 0,
    DefineObjectives = 1,
    DefineTechnicalScope = 2,
    ApplicationDecomposition = 3,
    ThreatAnalysis = 4,
    WeaknessAnalysis = 5,
    AttackModeling = 6,
    RiskImpactAnalysis = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoStrideCategory {
    Unspecified = 0,
    Spoofing = 1,
    Tampering = 2,
    Repudiation = 3,
    InformationDisclosure = 4,
    DenialOfService = 5,
    ElevationOfPrivilege = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoLinddunCategory {
    Unspecified = 0,
    Linking = 1,
    Identifying = 2,
    NonRepudiation = 3,
    Detecting = 4,
    DataDisclosure = 5,
    UnawarenessUnintervenability = 6,
    NonCompliance = 7,
}

// --- Messages (tag-matched to src/model/engine.proto) ---

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGraphIssue {
    #[prost(enumeration = "ProtoIssueCode", tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub diagram_id: String,
    #[prost(string, tag = "3")]
    pub entity_id: String,
    #[prost(string, tag = "4")]
    pub message: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGraphIssueList {
    #[prost(message, repeated, tag = "1")]
    pub issues: Vec<ProtoGraphIssue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoApplicationMeta {
    #[prost(enumeration = "ProtoStrideCategory", repeated, tag = "1")]
    pub stride: Vec<i32>,
    #[prost(string, repeated, tag = "2")]
    pub png_personas: Vec<String>,
    #[prost(string, repeated, tag = "3")]
    pub cwe: Vec<String>,
    #[prost(string, repeated, tag = "4")]
    pub mitre_attack: Vec<String>,
    #[prost(string, repeated, tag = "5")]
    pub capec: Vec<String>,
    #[prost(string, tag = "6")]
    pub remediation: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPrivacyMeta {
    #[prost(enumeration = "ProtoLinddunCategory", repeated, tag = "1")]
    pub linddun: Vec<i32>,
    #[prost(string, repeated, tag = "2")]
    pub jurisdictions: Vec<String>,
    #[prost(string, tag = "3")]
    pub ttl_impact: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGovernanceRiskMeta {
    #[prost(enumeration = "ProtoPastaStage", tag = "1")]
    pub pasta_stage: i32,
    #[prost(string, tag = "2")]
    pub domain: String,
    #[prost(string, repeated, tag = "3")]
    pub objectives: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoComplianceMeta {
    #[prost(string, repeated, tag = "1")]
    pub controls: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoViolationMetadata {
    #[prost(message, optional, tag = "1")]
    pub application: Option<ProtoApplicationMeta>,
    #[prost(message, optional, tag = "2")]
    pub privacy: Option<ProtoPrivacyMeta>,
    #[prost(message, optional, tag = "3")]
    pub governance_risk: Option<ProtoGovernanceRiskMeta>,
    #[prost(message, optional, tag = "4")]
    pub compliance: Option<ProtoComplianceMeta>,
    #[prost(btree_map = "string, string", tag = "5")]
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoRuleMetadataCatalog {
    #[prost(btree_map = "string, message", tag = "1")]
    pub rules: BTreeMap<String, ProtoViolationMetadata>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPolicyViolation {
    #[prost(string, tag = "1")]
    pub rule_id: String,
    #[prost(string, tag = "2")]
    pub package: String,
    #[prost(string, tag = "3")]
    pub diagram_id: String,
    #[prost(string, tag = "4")]
    pub entity_id: String,
    #[prost(enumeration = "ProtoSeverity", tag = "5")]
    pub severity: i32,
    #[prost(string, tag = "6")]
    pub message: String,
    #[prost(string, tag = "7")]
    pub fingerprint: String,
    #[prost(message, optional, tag = "8")]
    pub metadata: Option<ProtoViolationMetadata>,
    #[prost(string, repeated, tag = "9")]
    pub related_entity_ids: Vec<String>,
    #[prost(string, repeated, tag = "10")]
    pub crossed_boundary_ids: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPolicyViolationList {
    #[prost(message, repeated, tag = "1")]
    pub violations: Vec<ProtoPolicyViolation>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPolicyMap {
    #[prost(btree_map = "string, string", tag = "1")]
    pub policies: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoCompilePoliciesRequest {
    #[prost(bool, tag = "1")]
    pub include_builtins: bool,
    #[prost(btree_map = "string, string", tag = "2")]
    pub extra_policies: BTreeMap<String, String>,
    #[prost(message, optional, tag = "3")]
    pub metadata_catalog: Option<ProtoRuleMetadataCatalog>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoEvaluateModelRequest {
    #[prost(message, optional, tag = "1")]
    pub model: Option<ProtoModel>,
    #[prost(bool, tag = "2")]
    pub include_builtins: bool,
    #[prost(btree_map = "string, string", tag = "3")]
    pub extra_policies: BTreeMap<String, String>,
    #[prost(message, optional, tag = "4")]
    pub metadata_catalog: Option<ProtoRuleMetadataCatalog>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoEvaluateDiagramRequest {
    #[prost(message, optional, tag = "1")]
    pub diagram: Option<ProtoDiagram>,
    #[prost(bool, tag = "2")]
    pub include_builtins: bool,
    #[prost(btree_map = "string, string", tag = "3")]
    pub extra_policies: BTreeMap<String, String>,
    #[prost(message, optional, tag = "4")]
    pub metadata_catalog: Option<ProtoRuleMetadataCatalog>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPropagateClassificationsResponse {
    #[prost(btree_map = "string, message", tag = "1")]
    pub node_classifications: BTreeMap<String, ProtoClassification>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoDiagramClassifications {
    #[prost(btree_map = "string, message", tag = "1")]
    pub node_classifications: BTreeMap<String, ProtoClassification>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPropagateModelClassificationsResponse {
    #[prost(btree_map = "string, message", tag = "1")]
    pub diagrams: BTreeMap<String, ProtoDiagramClassifications>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAuditModelResponse {
    #[prost(message, repeated, tag = "1")]
    pub issues: Vec<ProtoGraphIssue>,
    #[prost(message, repeated, tag = "2")]
    pub violations: Vec<ProtoPolicyViolation>,
}

// --- Conversions ---

impl From<IssueCode> for ProtoIssueCode {
    fn from(c: IssueCode) -> Self {
        match c {
            IssueCode::DagCycleDetected => Self::DagCycleDetected,
            IssueCode::MissingTargetDiagram => Self::MissingTargetDiagram,
            IssueCode::InvalidEntryPoint => Self::InvalidEntryPoint,
            IssueCode::DuplicateNodeId => Self::DuplicateNodeId,
            IssueCode::DuplicateFlowId => Self::DuplicateFlowId,
            IssueCode::DuplicateBoundaryId => Self::DuplicateBoundaryId,
            IssueCode::DuplicateContainerId => Self::DuplicateContainerId,
            IssueCode::MissingFlowSource => Self::MissingFlowSource,
            IssueCode::MissingFlowTarget => Self::MissingFlowTarget,
            IssueCode::DanglingFlowSource => Self::DanglingFlowSource,
            IssueCode::DanglingFlowTarget => Self::DanglingFlowTarget,
            IssueCode::SelfLoopFlow => Self::SelfLoopFlow,
            IssueCode::EmptyContainerTarget => Self::EmptyContainerTarget,
            IssueCode::DanglingPortNode => Self::DanglingPortNode,
            IssueCode::MissingTargetPort => Self::MissingTargetPort,
            IssueCode::PortDirectionMismatch => Self::PortDirectionMismatch,
            IssueCode::MissingParentBoundary => Self::MissingParentBoundary,
            IssueCode::BoundaryCycleDetected => Self::BoundaryCycleDetected,
            IssueCode::DuplicatePortId => Self::DuplicatePortId,
            IssueCode::UnboundContainerFlow => Self::UnboundContainerFlow,
            IssueCode::DanglingPortFlow => Self::DanglingPortFlow,
            IssueCode::MissingEnclosingBoundary => Self::MissingEnclosingBoundary,
            IssueCode::EntityIdCollision => Self::EntityIdCollision,
        }
    }
}

impl TryFrom<i32> for IssueCode {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match ProtoIssueCode::try_from(value) {
            Ok(ProtoIssueCode::DagCycleDetected) => Ok(Self::DagCycleDetected),
            Ok(ProtoIssueCode::MissingTargetDiagram) => Ok(Self::MissingTargetDiagram),
            Ok(ProtoIssueCode::InvalidEntryPoint) => Ok(Self::InvalidEntryPoint),
            Ok(ProtoIssueCode::DuplicateNodeId) => Ok(Self::DuplicateNodeId),
            Ok(ProtoIssueCode::DuplicateFlowId) => Ok(Self::DuplicateFlowId),
            Ok(ProtoIssueCode::DuplicateBoundaryId) => Ok(Self::DuplicateBoundaryId),
            Ok(ProtoIssueCode::DuplicateContainerId) => Ok(Self::DuplicateContainerId),
            Ok(ProtoIssueCode::MissingFlowSource) => Ok(Self::MissingFlowSource),
            Ok(ProtoIssueCode::MissingFlowTarget) => Ok(Self::MissingFlowTarget),
            Ok(ProtoIssueCode::DanglingFlowSource) => Ok(Self::DanglingFlowSource),
            Ok(ProtoIssueCode::DanglingFlowTarget) => Ok(Self::DanglingFlowTarget),
            Ok(ProtoIssueCode::SelfLoopFlow) => Ok(Self::SelfLoopFlow),
            Ok(ProtoIssueCode::EmptyContainerTarget) => Ok(Self::EmptyContainerTarget),
            Ok(ProtoIssueCode::DanglingPortNode) => Ok(Self::DanglingPortNode),
            Ok(ProtoIssueCode::MissingTargetPort) => Ok(Self::MissingTargetPort),
            Ok(ProtoIssueCode::PortDirectionMismatch) => Ok(Self::PortDirectionMismatch),
            Ok(ProtoIssueCode::MissingParentBoundary) => Ok(Self::MissingParentBoundary),
            Ok(ProtoIssueCode::BoundaryCycleDetected) => Ok(Self::BoundaryCycleDetected),
            Ok(ProtoIssueCode::DuplicatePortId) => Ok(Self::DuplicatePortId),
            Ok(ProtoIssueCode::UnboundContainerFlow) => Ok(Self::UnboundContainerFlow),
            Ok(ProtoIssueCode::DanglingPortFlow) => Ok(Self::DanglingPortFlow),
            Ok(ProtoIssueCode::MissingEnclosingBoundary) => Ok(Self::MissingEnclosingBoundary),
            Ok(ProtoIssueCode::EntityIdCollision) => Ok(Self::EntityIdCollision),
            _ => Err(ProtoError::InvalidEnum {
                field: "issue.code",
                value,
            }),
        }
    }
}

impl From<&GraphIssue> for ProtoGraphIssue {
    fn from(i: &GraphIssue) -> Self {
        Self {
            code: ProtoIssueCode::from(i.code) as i32,
            diagram_id: i.diagram_id.clone().unwrap_or_default(),
            entity_id: i.entity_id.clone().unwrap_or_default(),
            message: i.message.clone(),
        }
    }
}

impl TryFrom<ProtoGraphIssue> for GraphIssue {
    type Error = ProtoError;

    fn try_from(p: ProtoGraphIssue) -> Result<Self, Self::Error> {
        Ok(Self {
            code: IssueCode::try_from(p.code)?,
            diagram_id: (!p.diagram_id.is_empty()).then_some(p.diagram_id),
            entity_id: (!p.entity_id.is_empty()).then_some(p.entity_id),
            message: p.message,
        })
    }
}

impl From<Severity> for ProtoSeverity {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Info => Self::Info,
            Severity::Warning => Self::Warning,
            Severity::Error => Self::Error,
            Severity::Critical => Self::Critical,
        }
    }
}

fn severity_from_i32(value: i32) -> Result<Severity, ProtoError> {
    match ProtoSeverity::try_from(value) {
        Ok(ProtoSeverity::Info) => Ok(Severity::Info),
        Ok(ProtoSeverity::Warning) => Ok(Severity::Warning),
        Ok(ProtoSeverity::Error) | Ok(ProtoSeverity::Unspecified) => Ok(Severity::Error),
        Ok(ProtoSeverity::Critical) => Ok(Severity::Critical),
        Err(_) => Err(ProtoError::InvalidEnum {
            field: "severity",
            value,
        }),
    }
}

impl From<StrideCategory> for ProtoStrideCategory {
    fn from(s: StrideCategory) -> Self {
        match s {
            StrideCategory::Unspecified => Self::Unspecified,
            StrideCategory::Spoofing => Self::Spoofing,
            StrideCategory::Tampering => Self::Tampering,
            StrideCategory::Repudiation => Self::Repudiation,
            StrideCategory::InformationDisclosure => Self::InformationDisclosure,
            StrideCategory::DenialOfService => Self::DenialOfService,
            StrideCategory::ElevationOfPrivilege => Self::ElevationOfPrivilege,
        }
    }
}

fn stride_from_i32(value: i32) -> Result<StrideCategory, ProtoError> {
    match ProtoStrideCategory::try_from(value) {
        Ok(ProtoStrideCategory::Unspecified) => Ok(StrideCategory::Unspecified),
        Ok(ProtoStrideCategory::Spoofing) => Ok(StrideCategory::Spoofing),
        Ok(ProtoStrideCategory::Tampering) => Ok(StrideCategory::Tampering),
        Ok(ProtoStrideCategory::Repudiation) => Ok(StrideCategory::Repudiation),
        Ok(ProtoStrideCategory::InformationDisclosure) => Ok(StrideCategory::InformationDisclosure),
        Ok(ProtoStrideCategory::DenialOfService) => Ok(StrideCategory::DenialOfService),
        Ok(ProtoStrideCategory::ElevationOfPrivilege) => Ok(StrideCategory::ElevationOfPrivilege),
        Err(_) => Err(ProtoError::InvalidEnum {
            field: "stride",
            value,
        }),
    }
}

impl From<LinddunCategory> for ProtoLinddunCategory {
    fn from(l: LinddunCategory) -> Self {
        match l {
            LinddunCategory::Unspecified => Self::Unspecified,
            LinddunCategory::Linking => Self::Linking,
            LinddunCategory::Identifying => Self::Identifying,
            LinddunCategory::NonRepudiation => Self::NonRepudiation,
            LinddunCategory::Detecting => Self::Detecting,
            LinddunCategory::DataDisclosure => Self::DataDisclosure,
            LinddunCategory::UnawarenessUnintervenability => Self::UnawarenessUnintervenability,
            LinddunCategory::NonCompliance => Self::NonCompliance,
        }
    }
}

fn linddun_from_i32(value: i32) -> Result<LinddunCategory, ProtoError> {
    match ProtoLinddunCategory::try_from(value) {
        Ok(ProtoLinddunCategory::Unspecified) => Ok(LinddunCategory::Unspecified),
        Ok(ProtoLinddunCategory::Linking) => Ok(LinddunCategory::Linking),
        Ok(ProtoLinddunCategory::Identifying) => Ok(LinddunCategory::Identifying),
        Ok(ProtoLinddunCategory::NonRepudiation) => Ok(LinddunCategory::NonRepudiation),
        Ok(ProtoLinddunCategory::Detecting) => Ok(LinddunCategory::Detecting),
        Ok(ProtoLinddunCategory::DataDisclosure) => Ok(LinddunCategory::DataDisclosure),
        Ok(ProtoLinddunCategory::UnawarenessUnintervenability) => {
            Ok(LinddunCategory::UnawarenessUnintervenability)
        }
        Ok(ProtoLinddunCategory::NonCompliance) => Ok(LinddunCategory::NonCompliance),
        Err(_) => Err(ProtoError::InvalidEnum {
            field: "linddun",
            value,
        }),
    }
}

impl From<PastaStage> for ProtoPastaStage {
    fn from(p: PastaStage) -> Self {
        match p {
            PastaStage::Unspecified => Self::Unspecified,
            PastaStage::DefineObjectives => Self::DefineObjectives,
            PastaStage::DefineTechnicalScope => Self::DefineTechnicalScope,
            PastaStage::ApplicationDecomposition => Self::ApplicationDecomposition,
            PastaStage::ThreatAnalysis => Self::ThreatAnalysis,
            PastaStage::WeaknessAnalysis => Self::WeaknessAnalysis,
            PastaStage::AttackModeling => Self::AttackModeling,
            PastaStage::RiskImpactAnalysis => Self::RiskImpactAnalysis,
        }
    }
}

fn pasta_from_i32(value: i32) -> Result<PastaStage, ProtoError> {
    match ProtoPastaStage::try_from(value) {
        Ok(ProtoPastaStage::Unspecified) => Ok(PastaStage::Unspecified),
        Ok(ProtoPastaStage::DefineObjectives) => Ok(PastaStage::DefineObjectives),
        Ok(ProtoPastaStage::DefineTechnicalScope) => Ok(PastaStage::DefineTechnicalScope),
        Ok(ProtoPastaStage::ApplicationDecomposition) => Ok(PastaStage::ApplicationDecomposition),
        Ok(ProtoPastaStage::ThreatAnalysis) => Ok(PastaStage::ThreatAnalysis),
        Ok(ProtoPastaStage::WeaknessAnalysis) => Ok(PastaStage::WeaknessAnalysis),
        Ok(ProtoPastaStage::AttackModeling) => Ok(PastaStage::AttackModeling),
        Ok(ProtoPastaStage::RiskImpactAnalysis) => Ok(PastaStage::RiskImpactAnalysis),
        Err(_) => Err(ProtoError::InvalidEnum {
            field: "pasta_stage",
            value,
        }),
    }
}

impl From<&ApplicationMeta> for ProtoApplicationMeta {
    fn from(a: &ApplicationMeta) -> Self {
        Self {
            stride: a
                .stride
                .iter()
                .copied()
                .filter(|&s| s != StrideCategory::Unspecified)
                .map(|s| ProtoStrideCategory::from(s) as i32)
                .collect(),
            png_personas: a.png_personas.iter().cloned().collect(),
            cwe: a.cwe.iter().cloned().collect(),
            mitre_attack: a.mitre_attack.iter().cloned().collect(),
            capec: a.capec.iter().cloned().collect(),
            remediation: a.remediation.clone(),
        }
    }
}

impl TryFrom<ProtoApplicationMeta> for ApplicationMeta {
    type Error = ProtoError;

    fn try_from(p: ProtoApplicationMeta) -> Result<Self, Self::Error> {
        let mut stride = BTreeSet::new();
        for s in p.stride {
            let cat = stride_from_i32(s)?;
            if cat != StrideCategory::Unspecified {
                stride.insert(cat);
            }
        }
        Ok(Self {
            stride,
            png_personas: p.png_personas.into_iter().collect(),
            cwe: p.cwe.into_iter().collect(),
            mitre_attack: p.mitre_attack.into_iter().collect(),
            capec: p.capec.into_iter().collect(),
            remediation: p.remediation,
        })
    }
}

impl From<&PrivacyMeta> for ProtoPrivacyMeta {
    fn from(p: &PrivacyMeta) -> Self {
        Self {
            linddun: p
                .linddun
                .iter()
                .copied()
                .filter(|&l| l != LinddunCategory::Unspecified)
                .map(|l| ProtoLinddunCategory::from(l) as i32)
                .collect(),
            jurisdictions: p.jurisdictions.iter().cloned().collect(),
            ttl_impact: p.ttl_impact.clone(),
        }
    }
}

impl TryFrom<ProtoPrivacyMeta> for PrivacyMeta {
    type Error = ProtoError;

    fn try_from(p: ProtoPrivacyMeta) -> Result<Self, Self::Error> {
        let mut linddun = BTreeSet::new();
        for l in p.linddun {
            let cat = linddun_from_i32(l)?;
            if cat != LinddunCategory::Unspecified {
                linddun.insert(cat);
            }
        }
        Ok(Self {
            linddun,
            jurisdictions: p.jurisdictions.into_iter().collect(),
            ttl_impact: p.ttl_impact,
        })
    }
}

impl From<&GovernanceRiskMeta> for ProtoGovernanceRiskMeta {
    fn from(g: &GovernanceRiskMeta) -> Self {
        Self {
            pasta_stage: ProtoPastaStage::from(g.pasta_stage) as i32,
            domain: g.domain.clone(),
            objectives: g.objectives.iter().cloned().collect(),
        }
    }
}

impl TryFrom<ProtoGovernanceRiskMeta> for GovernanceRiskMeta {
    type Error = ProtoError;

    fn try_from(p: ProtoGovernanceRiskMeta) -> Result<Self, Self::Error> {
        Ok(Self {
            pasta_stage: pasta_from_i32(p.pasta_stage)?,
            domain: p.domain,
            objectives: p.objectives.into_iter().collect(),
        })
    }
}

impl From<&ComplianceMeta> for ProtoComplianceMeta {
    fn from(c: &ComplianceMeta) -> Self {
        Self {
            controls: c.controls.iter().cloned().collect(),
        }
    }
}

impl From<ProtoComplianceMeta> for ComplianceMeta {
    fn from(p: ProtoComplianceMeta) -> Self {
        Self {
            controls: p.controls.into_iter().collect(),
        }
    }
}

impl From<&ViolationMetadata> for ProtoViolationMetadata {
    fn from(m: &ViolationMetadata) -> Self {
        Self {
            application: m
                .application
                .as_ref()
                .filter(|a| !a.is_empty())
                .map(ProtoApplicationMeta::from),
            privacy: m
                .privacy
                .as_ref()
                .filter(|p| !p.is_empty())
                .map(ProtoPrivacyMeta::from),
            governance_risk: m
                .governance_risk
                .as_ref()
                .filter(|g| !g.is_empty())
                .map(ProtoGovernanceRiskMeta::from),
            compliance: m
                .compliance
                .as_ref()
                .filter(|c| !c.is_empty())
                .map(ProtoComplianceMeta::from),
            tags: m.tags.clone(),
        }
    }
}

impl TryFrom<ProtoViolationMetadata> for ViolationMetadata {
    type Error = ProtoError;

    fn try_from(p: ProtoViolationMetadata) -> Result<Self, Self::Error> {
        Ok(Self {
            application: p.application.map(ApplicationMeta::try_from).transpose()?,
            privacy: p.privacy.map(PrivacyMeta::try_from).transpose()?,
            governance_risk: p
                .governance_risk
                .map(GovernanceRiskMeta::try_from)
                .transpose()?,
            compliance: p.compliance.map(ComplianceMeta::from),
            tags: p.tags,
        })
    }
}

impl From<&RuleMetadataCatalog> for ProtoRuleMetadataCatalog {
    fn from(c: &RuleMetadataCatalog) -> Self {
        Self {
            rules: c
                .rules
                .iter()
                .map(|(k, v)| (k.clone(), ProtoViolationMetadata::from(v)))
                .collect(),
        }
    }
}

impl TryFrom<ProtoRuleMetadataCatalog> for RuleMetadataCatalog {
    type Error = ProtoError;

    fn try_from(p: ProtoRuleMetadataCatalog) -> Result<Self, Self::Error> {
        let mut rules = BTreeMap::new();
        for (k, v) in p.rules {
            rules.insert(k, ViolationMetadata::try_from(v)?);
        }
        Ok(Self { rules })
    }
}

impl From<&PolicyViolation> for ProtoPolicyViolation {
    fn from(v: &PolicyViolation) -> Self {
        Self {
            rule_id: v.rule_id.clone(),
            package: v.package.clone(),
            diagram_id: v.diagram_id.clone().unwrap_or_default(),
            entity_id: v.entity_id.clone().unwrap_or_default(),
            severity: ProtoSeverity::from(v.severity) as i32,
            message: v.message.clone(),
            fingerprint: v.fingerprint.clone(),
            metadata: v
                .metadata
                .as_ref()
                .filter(|m| !m.is_empty())
                .map(ProtoViolationMetadata::from),
            related_entity_ids: v.related_entity_ids.clone(),
            crossed_boundary_ids: v.crossed_boundary_ids.clone(),
        }
    }
}

impl TryFrom<ProtoPolicyViolation> for PolicyViolation {
    type Error = ProtoError;

    fn try_from(p: ProtoPolicyViolation) -> Result<Self, Self::Error> {
        let mut violation = Self {
            rule_id: p.rule_id,
            package: p.package,
            diagram_id: (!p.diagram_id.is_empty()).then_some(p.diagram_id),
            entity_id: (!p.entity_id.is_empty()).then_some(p.entity_id),
            severity: severity_from_i32(p.severity)?,
            message: p.message,
            fingerprint: p.fingerprint,
            metadata: p.metadata.map(ViolationMetadata::try_from).transpose()?,
            related_entity_ids: p.related_entity_ids,
            crossed_boundary_ids: p.crossed_boundary_ids,
        };
        if violation.fingerprint.is_empty() {
            violation.refresh_fingerprint();
        }
        Ok(violation)
    }
}

// --- High-level Wire Encode / Decode Helpers ---

pub struct DecodedEvaluateModelRequest {
    pub model: Model,
    pub include_builtins: bool,
    pub extra_policies: BTreeMap<String, String>,
    pub metadata_catalog: Option<RuleMetadataCatalog>,
}

pub struct DecodedEvaluateDiagramRequest {
    pub diagram: Diagram,
    pub include_builtins: bool,
    pub extra_policies: BTreeMap<String, String>,
    pub metadata_catalog: Option<RuleMetadataCatalog>,
}

pub struct DecodedCompilePoliciesRequest {
    pub include_builtins: bool,
    pub extra_policies: BTreeMap<String, String>,
    pub metadata_catalog: Option<RuleMetadataCatalog>,
}

pub fn encode_graph_issues(issues: &[GraphIssue]) -> Vec<u8> {
    ProtoGraphIssueList {
        issues: issues.iter().map(ProtoGraphIssue::from).collect(),
    }
    .encode_to_vec()
}

pub fn decode_graph_issues(bytes: &[u8]) -> Result<Vec<GraphIssue>, ProtoError> {
    let list = ProtoGraphIssueList::decode(bytes)?;
    list.issues
        .into_iter()
        .map(GraphIssue::try_from)
        .collect()
}

pub fn encode_policy_violations(violations: &[PolicyViolation]) -> Vec<u8> {
    ProtoPolicyViolationList {
        violations: violations.iter().map(ProtoPolicyViolation::from).collect(),
    }
    .encode_to_vec()
}

pub fn decode_policy_violations(bytes: &[u8]) -> Result<Vec<PolicyViolation>, ProtoError> {
    let list = ProtoPolicyViolationList::decode(bytes)?;
    list.violations
        .into_iter()
        .map(PolicyViolation::try_from)
        .collect()
}

pub fn encode_policy_map(policies: &BTreeMap<String, String>) -> Vec<u8> {
    ProtoPolicyMap {
        policies: policies.clone(),
    }
    .encode_to_vec()
}

pub fn encode_audit_response(issues: &[GraphIssue], violations: &[PolicyViolation]) -> Vec<u8> {
    ProtoAuditModelResponse {
        issues: issues.iter().map(ProtoGraphIssue::from).collect(),
        violations: violations.iter().map(ProtoPolicyViolation::from).collect(),
    }
    .encode_to_vec()
}

pub fn decode_audit_response(
    bytes: &[u8],
) -> Result<(Vec<GraphIssue>, Vec<PolicyViolation>), ProtoError> {
    let resp = ProtoAuditModelResponse::decode(bytes)?;
    let issues = resp
        .issues
        .into_iter()
        .map(GraphIssue::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    let violations = resp
        .violations
        .into_iter()
        .map(PolicyViolation::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((issues, violations))
}

pub fn encode_propagated_classifications(
    node_classifications: &BTreeMap<String, Classification>,
) -> Vec<u8> {
    ProtoPropagateClassificationsResponse {
        node_classifications: node_classifications
            .iter()
            .map(|(k, v)| (k.clone(), ProtoClassification::from(v)))
            .collect(),
    }
    .encode_to_vec()
}

pub fn decode_propagated_classifications(
    bytes: &[u8],
) -> Result<BTreeMap<String, Classification>, ProtoError> {
    let resp = ProtoPropagateClassificationsResponse::decode(bytes)?;
    let mut out = BTreeMap::new();
    for (k, v) in resp.node_classifications {
        out.insert(k, Classification::try_from(v)?);
    }
    Ok(out)
}

pub fn encode_propagated_model_classifications(
    diagrams: &BTreeMap<String, BTreeMap<String, Classification>>,
) -> Vec<u8> {
    ProtoPropagateModelClassificationsResponse {
        diagrams: diagrams
            .iter()
            .map(|(d_id, nodes)| {
                (
                    d_id.clone(),
                    ProtoDiagramClassifications {
                        node_classifications: nodes
                            .iter()
                            .map(|(n_id, cls)| (n_id.clone(), ProtoClassification::from(cls)))
                            .collect(),
                    },
                )
            })
            .collect(),
    }
    .encode_to_vec()
}

pub fn decode_evaluate_model_request(
    bytes: &[u8],
) -> Result<DecodedEvaluateModelRequest, ProtoError> {
    let req = ProtoEvaluateModelRequest::decode(bytes)?;
    let model = Model::try_from(
        req.model
            .ok_or(ProtoError::MissingField("evaluate_model_request.model"))?,
    )?;
    let metadata_catalog = req
        .metadata_catalog
        .map(RuleMetadataCatalog::try_from)
        .transpose()?;
    Ok(DecodedEvaluateModelRequest {
        model,
        include_builtins: req.include_builtins,
        extra_policies: req.extra_policies,
        metadata_catalog,
    })
}

pub fn decode_evaluate_diagram_request(
    bytes: &[u8],
) -> Result<DecodedEvaluateDiagramRequest, ProtoError> {
    let req = ProtoEvaluateDiagramRequest::decode(bytes)?;
    let diagram = Diagram::try_from(
        req.diagram
            .ok_or(ProtoError::MissingField("evaluate_diagram_request.diagram"))?,
    )?;
    let metadata_catalog = req
        .metadata_catalog
        .map(RuleMetadataCatalog::try_from)
        .transpose()?;
    Ok(DecodedEvaluateDiagramRequest {
        diagram,
        include_builtins: req.include_builtins,
        extra_policies: req.extra_policies,
        metadata_catalog,
    })
}

pub fn decode_compile_policies_request(
    bytes: &[u8],
) -> Result<DecodedCompilePoliciesRequest, ProtoError> {
    let req = ProtoCompilePoliciesRequest::decode(bytes)?;
    let metadata_catalog = req
        .metadata_catalog
        .map(RuleMetadataCatalog::try_from)
        .transpose()?;
    Ok(DecodedCompilePoliciesRequest {
        include_builtins: req.include_builtins,
        extra_policies: req.extra_policies,
        metadata_catalog,
    })
}
