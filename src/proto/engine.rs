//! Tag-matched Protocol Buffers wire envelopes for `src/model/engine.proto` (`sozu.engine.v1`).

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "config")]
use std::path::PathBuf;

use prost::Message;

#[cfg(feature = "config")]
use crate::config::{
    ConfigKeyDescriptor, ConfigLayerPaths, ConfigValue, ConfigValueType, NoExtension,
    ResolveOptions, ResolvedConfig, ResolvedConfigEntry, SourceKind,
};
use crate::core::classification::Classification;
use crate::core::finding::{
    ApplicationMeta, ComplianceMeta, GovernanceRiskMeta, LinddunCategory, PastaStage,
    PolicyViolation, PrivacyMeta, RuleMetadataCatalog, Severity, StrideCategory, ViolationMetadata,
};
use crate::graph::{GraphIssue, IssueCode};
use crate::model::{Diagram, Model};
use crate::proto::{ProtoClassification, ProtoDiagram, ProtoError, ProtoModel};

// --- Enumerations (tag-matched to src/model/engine.proto) ---

define_proto_enum! {
    non_zero(pub ProtoIssueCode <=> IssueCode, field = "issue.code") {
        Unspecified = 0 => ("ISSUE_CODE_UNSPECIFIED", "UNSPECIFIED"),
        DagCycleDetected = 1 => ("ISSUE_CODE_DAG_CYCLE_DETECTED", "DAG_CYCLE_DETECTED"),
        MissingTargetDiagram = 2 => ("ISSUE_CODE_MISSING_TARGET_DIAGRAM", "MISSING_TARGET_DIAGRAM"),
        InvalidEntryPoint = 3 => ("ISSUE_CODE_INVALID_ENTRY_POINT", "INVALID_ENTRY_POINT"),
        DuplicateNodeId = 4 => ("ISSUE_CODE_DUPLICATE_NODE_ID", "DUPLICATE_NODE_ID"),
        DuplicateFlowId = 5 => ("ISSUE_CODE_DUPLICATE_FLOW_ID", "DUPLICATE_FLOW_ID"),
        DuplicateBoundaryId = 6 => ("ISSUE_CODE_DUPLICATE_BOUNDARY_ID", "DUPLICATE_BOUNDARY_ID"),
        DuplicateContainerId = 7 => ("ISSUE_CODE_DUPLICATE_CONTAINER_ID", "DUPLICATE_CONTAINER_ID"),
        MissingFlowSource = 8 => ("ISSUE_CODE_MISSING_FLOW_SOURCE", "MISSING_FLOW_SOURCE"),
        MissingFlowTarget = 9 => ("ISSUE_CODE_MISSING_FLOW_TARGET", "MISSING_FLOW_TARGET"),
        DanglingFlowSource = 10 => ("ISSUE_CODE_DANGLING_FLOW_SOURCE", "DANGLING_FLOW_SOURCE"),
        DanglingFlowTarget = 11 => ("ISSUE_CODE_DANGLING_FLOW_TARGET", "DANGLING_FLOW_TARGET"),
        SelfLoopFlow = 12 => ("ISSUE_CODE_SELF_LOOP_FLOW", "SELF_LOOP_FLOW"),
        EmptyContainerTarget = 13 => ("ISSUE_CODE_EMPTY_CONTAINER_TARGET", "EMPTY_CONTAINER_TARGET"),
        DanglingPortNode = 14 => ("ISSUE_CODE_DANGLING_PORT_NODE", "DANGLING_PORT_NODE"),
        MissingTargetPort = 15 => ("ISSUE_CODE_MISSING_TARGET_PORT", "MISSING_TARGET_PORT"),
        PortDirectionMismatch = 16 => ("ISSUE_CODE_PORT_DIRECTION_MISMATCH", "PORT_DIRECTION_MISMATCH"),
        MissingParentBoundary = 17 => ("ISSUE_CODE_MISSING_PARENT_BOUNDARY", "MISSING_PARENT_BOUNDARY"),
        BoundaryCycleDetected = 18 => ("ISSUE_CODE_BOUNDARY_CYCLE_DETECTED", "BOUNDARY_CYCLE_DETECTED"),
        DuplicatePortId = 19 => ("ISSUE_CODE_DUPLICATE_PORT_ID", "DUPLICATE_PORT_ID"),
        UnboundContainerFlow = 20 => ("ISSUE_CODE_UNBOUND_CONTAINER_FLOW", "UNBOUND_CONTAINER_FLOW"),
        DanglingPortFlow = 21 => ("ISSUE_CODE_DANGLING_PORT_FLOW", "DANGLING_PORT_FLOW"),
        MissingEnclosingBoundary = 22 => ("ISSUE_CODE_MISSING_ENCLOSING_BOUNDARY", "MISSING_ENCLOSING_BOUNDARY"),
        EntityIdCollision = 23 => ("ISSUE_CODE_ENTITY_ID_COLLISION", "ENTITY_ID_COLLISION"),
    }
}

define_proto_enum! {
    default_zero(pub ProtoSeverity <=> Severity, default = Error, field = "severity") {
        Unspecified = 0 => ("SEVERITY_UNSPECIFIED", "UNSPECIFIED"),
        Info = 1 => ("SEVERITY_INFO", "INFO"),
        Warning = 2 => ("SEVERITY_WARNING", "WARNING"),
        Error = 3 => ("SEVERITY_ERROR", "ERROR"),
        Critical = 4 => ("SEVERITY_CRITICAL", "CRITICAL"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoPastaStage <=> PastaStage, field = "pasta_stage") {
        Unspecified = 0 => ("PASTA_STAGE_UNSPECIFIED", "UNSPECIFIED"),
        DefineObjectives = 1 => ("PASTA_STAGE_DEFINE_OBJECTIVES", "DEFINE_OBJECTIVES"),
        DefineTechnicalScope = 2 => ("PASTA_STAGE_DEFINE_TECHNICAL_SCOPE", "DEFINE_TECHNICAL_SCOPE"),
        ApplicationDecomposition = 3 => ("PASTA_STAGE_APPLICATION_DECOMPOSITION", "APPLICATION_DECOMPOSITION"),
        ThreatAnalysis = 4 => ("PASTA_STAGE_THREAT_ANALYSIS", "THREAT_ANALYSIS"),
        WeaknessAnalysis = 5 => ("PASTA_STAGE_WEAKNESS_ANALYSIS", "WEAKNESS_ANALYSIS"),
        AttackModeling = 6 => ("PASTA_STAGE_ATTACK_MODELING", "ATTACK_MODELING"),
        RiskImpactAnalysis = 7 => ("PASTA_STAGE_RISK_IMPACT_ANALYSIS", "RISK_IMPACT_ANALYSIS"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoStrideCategory <=> StrideCategory, field = "stride") {
        Unspecified = 0 => ("STRIDE_CATEGORY_UNSPECIFIED", "UNSPECIFIED"),
        Spoofing = 1 => ("STRIDE_CATEGORY_SPOOFING", "SPOOFING"),
        Tampering = 2 => ("STRIDE_CATEGORY_TAMPERING", "TAMPERING"),
        Repudiation = 3 => ("STRIDE_CATEGORY_REPUDIATION", "REPUDIATION"),
        InformationDisclosure = 4 => ("STRIDE_CATEGORY_INFORMATION_DISCLOSURE", "INFORMATION_DISCLOSURE"),
        DenialOfService = 5 => ("STRIDE_CATEGORY_DENIAL_OF_SERVICE", "DENIAL_OF_SERVICE"),
        ElevationOfPrivilege = 6 => ("STRIDE_CATEGORY_ELEVATION_OF_PRIVILEGE", "ELEVATION_OF_PRIVILEGE"),
    }
}

define_proto_enum! {
    with_unspecified(pub ProtoLinddunCategory <=> LinddunCategory, field = "linddun") {
        Unspecified = 0 => ("LINDDUN_CATEGORY_UNSPECIFIED", "UNSPECIFIED"),
        Linking = 1 => ("LINDDUN_CATEGORY_LINKING", "LINKING"),
        Identifying = 2 => ("LINDDUN_CATEGORY_IDENTIFYING", "IDENTIFYING"),
        NonRepudiation = 3 => ("LINDDUN_CATEGORY_NON_REPUDIATION", "NON_REPUDIATION"),
        Detecting = 4 => ("LINDDUN_CATEGORY_DETECTING", "DETECTING"),
        DataDisclosure = 5 => ("LINDDUN_CATEGORY_DATA_DISCLOSURE", "DATA_DISCLOSURE"),
        UnawarenessUnintervenability = 6 => ("LINDDUN_CATEGORY_UNAWARENESS_UNINTERVENABILITY", "UNAWARENESS_UNINTERVENABILITY"),
        NonCompliance = 7 => ("LINDDUN_CATEGORY_NON_COMPLIANCE", "NON_COMPLIANCE"),
    }
}

#[cfg(feature = "config")]
define_proto_enum! {
    non_zero(pub ProtoConfigValueType <=> ConfigValueType, field = "config.value_type") {
        Unspecified = 0 => ("CONFIG_VALUE_TYPE_UNSPECIFIED", "UNSPECIFIED"),
        Bool = 1 => ("CONFIG_VALUE_TYPE_BOOL", "BOOL"),
        Int = 2 => ("CONFIG_VALUE_TYPE_INT", "INT"),
        Float = 3 => ("CONFIG_VALUE_TYPE_FLOAT", "FLOAT"),
        String = 4 => ("CONFIG_VALUE_TYPE_STRING", "STRING"),
        StringList = 5 => ("CONFIG_VALUE_TYPE_STRING_LIST", "STRING_LIST"),
    }
}

#[cfg(not(feature = "config"))]
define_proto_enum! {
    proto_only(pub ProtoConfigValueType) {
        Unspecified = 0 => ("CONFIG_VALUE_TYPE_UNSPECIFIED", "UNSPECIFIED"),
        Bool = 1 => ("CONFIG_VALUE_TYPE_BOOL", "BOOL"),
        Int = 2 => ("CONFIG_VALUE_TYPE_INT", "INT"),
        Float = 3 => ("CONFIG_VALUE_TYPE_FLOAT", "FLOAT"),
        String = 4 => ("CONFIG_VALUE_TYPE_STRING", "STRING"),
        StringList = 5 => ("CONFIG_VALUE_TYPE_STRING_LIST", "STRING_LIST"),
    }
}

define_proto_enum! {
    proto_only(pub ProtoConfigSourceKind) {
        Unspecified = 0 => ("CONFIG_SOURCE_KIND_UNSPECIFIED", "UNSPECIFIED"),
        Default = 1 => ("CONFIG_SOURCE_KIND_DEFAULT", "DEFAULT"),
        Inherited = 2 => ("CONFIG_SOURCE_KIND_INHERITED", "INHERITED"),
        System = 3 => ("CONFIG_SOURCE_KIND_SYSTEM", "SYSTEM"),
        Workspace = 4 => ("CONFIG_SOURCE_KIND_WORKSPACE", "WORKSPACE"),
        UserBase = 5 => ("CONFIG_SOURCE_KIND_USER_BASE", "USER_BASE"),
        UserUiDelta = 6 => ("CONFIG_SOURCE_KIND_USER_UI_DELTA", "USER_UI_DELTA"),
        Env = 7 => ("CONFIG_SOURCE_KIND_ENV", "ENV"),
    }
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

// --- Configuration Wire Messages (`sozu.engine.v1`) ---

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoConfigStringList {
    #[prost(string, repeated, tag = "1")]
    pub values: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ProtoConfigValueKind {
    #[prost(bool, tag = "1")]
    BoolVal(bool),
    #[prost(int64, tag = "2")]
    IntVal(i64),
    #[prost(double, tag = "3")]
    FloatVal(f64),
    #[prost(string, tag = "4")]
    StringVal(String),
    #[prost(message, tag = "5")]
    StringListVal(ProtoConfigStringList),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoConfigValue {
    #[prost(oneof = "ProtoConfigValueKind", tags = "1, 2, 3, 4, 5")]
    pub kind: Option<ProtoConfigValueKind>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoConfigKeyDescriptor {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(enumeration = "ProtoConfigValueType", tag = "2")]
    pub value_type: i32,
    #[prost(message, optional, tag = "3")]
    pub default_value: Option<ProtoConfigValue>,
    #[prost(string, tag = "4")]
    pub env_var: String,
    #[prost(bool, tag = "5")]
    pub ui_editable: bool,
    #[prost(bool, tag = "6")]
    pub secret: bool,
    #[prost(string, tag = "7")]
    pub description: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoResolvedConfigEntry {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(enumeration = "ProtoConfigValueType", tag = "2")]
    pub value_type: i32,
    #[prost(message, optional, tag = "3")]
    pub effective_value: Option<ProtoConfigValue>,
    #[prost(message, optional, tag = "4")]
    pub inherited_value: Option<ProtoConfigValue>,
    #[prost(enumeration = "ProtoConfigSourceKind", tag = "5")]
    pub source_kind: i32,
    #[prost(string, tag = "6")]
    pub source_detail: String,
    #[prost(bool, tag = "7")]
    pub env_locked: bool,
    #[prost(bool, tag = "8")]
    pub ui_editable: bool,
    #[prost(bool, tag = "9")]
    pub secret: bool,
    #[prost(string, tag = "10")]
    pub description: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoConfigLayerPaths {
    #[prost(string, tag = "1")]
    pub system_path: String,
    #[prost(string, tag = "2")]
    pub workspace_path: String,
    #[prost(string, tag = "3")]
    pub user_base_path: String,
    #[prost(string, tag = "4")]
    pub user_delta_path: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoResolveConfigRequest {
    #[prost(string, tag = "1")]
    pub workspace_dir: String,
    #[prost(string, tag = "2")]
    pub base_config_path: String,
    #[prost(string, tag = "3")]
    pub user_base_path: String,
    #[prost(string, tag = "4")]
    pub user_delta_path: String,
    #[prost(message, repeated, tag = "5")]
    pub extension_descriptors: Vec<ProtoConfigKeyDescriptor>,
    #[prost(bool, tag = "6")]
    pub disable_env_overrides: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoResolveConfigResponse {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<ProtoResolvedConfigEntry>,
    #[prost(message, optional, tag = "2")]
    pub layer_paths: Option<ProtoConfigLayerPaths>,
    #[prost(string, repeated, tag = "3")]
    pub diagnostics: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoPatchUserConfigRequest {
    #[prost(message, optional, tag = "1")]
    pub context: Option<ProtoResolveConfigRequest>,
    #[prost(btree_map = "string, message", tag = "2")]
    pub updates: BTreeMap<String, ProtoConfigValue>,
    #[prost(string, repeated, tag = "3")]
    pub reset_keys: Vec<String>,
}

// --- Conversions ---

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
            code: ProtoIssueCode::decode_domain(p.code)?,
            diagram_id: (!p.diagram_id.is_empty()).then_some(p.diagram_id),
            entity_id: (!p.entity_id.is_empty()).then_some(p.entity_id),
            message: p.message,
        })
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
            let cat = ProtoStrideCategory::decode_domain(s)?;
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
            let cat = ProtoLinddunCategory::decode_domain(l)?;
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
            pasta_stage: ProtoPastaStage::decode_domain(p.pasta_stage)?,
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
            severity: ProtoSeverity::decode_domain(p.severity)?,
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

// --- Config Conversions (`feature = "config"`) ---

#[cfg(feature = "config")]
impl From<&ConfigValue> for ProtoConfigValue {
    fn from(v: &ConfigValue) -> Self {
        let kind = match v {
            ConfigValue::Bool(b) => ProtoConfigValueKind::BoolVal(*b),
            ConfigValue::Int(i) => ProtoConfigValueKind::IntVal(*i),
            ConfigValue::Float(f) => ProtoConfigValueKind::FloatVal(*f),
            ConfigValue::String(s) => ProtoConfigValueKind::StringVal(s.clone()),
            ConfigValue::StringList(items) => {
                ProtoConfigValueKind::StringListVal(ProtoConfigStringList {
                    values: items.clone(),
                })
            }
        };
        Self { kind: Some(kind) }
    }
}

#[cfg(feature = "config")]
impl TryFrom<ProtoConfigValue> for ConfigValue {
    type Error = ProtoError;

    fn try_from(p: ProtoConfigValue) -> Result<Self, Self::Error> {
        match p
            .kind
            .ok_or(ProtoError::MissingField("config_value.kind"))?
        {
            ProtoConfigValueKind::BoolVal(b) => Ok(Self::Bool(b)),
            ProtoConfigValueKind::IntVal(i) => Ok(Self::Int(i)),
            ProtoConfigValueKind::FloatVal(f) => Ok(Self::Float(f)),
            ProtoConfigValueKind::StringVal(s) => Ok(Self::String(s)),
            ProtoConfigValueKind::StringListVal(list) => Ok(Self::StringList(list.values)),
        }
    }
}

#[cfg(feature = "config")]
impl From<&ConfigKeyDescriptor> for ProtoConfigKeyDescriptor {
    fn from(d: &ConfigKeyDescriptor) -> Self {
        Self {
            key: d.key.clone(),
            value_type: ProtoConfigValueType::from(d.value_type) as i32,
            default_value: Some(ProtoConfigValue::from(&d.default_value)),
            env_var: d.env_var.clone().unwrap_or_default(),
            ui_editable: d.ui_editable,
            secret: d.secret,
            description: d.description.clone(),
        }
    }
}

#[cfg(feature = "config")]
impl TryFrom<ProtoConfigKeyDescriptor> for ConfigKeyDescriptor {
    type Error = ProtoError;

    fn try_from(p: ProtoConfigKeyDescriptor) -> Result<Self, Self::Error> {
        let value_type = ProtoConfigValueType::decode_domain(p.value_type)?;
        let default_value = ConfigValue::try_from(p.default_value.ok_or(
            ProtoError::MissingField("config_key_descriptor.default_value"),
        )?)?;
        Ok(Self {
            key: p.key,
            value_type,
            default_value,
            env_var: (!p.env_var.trim().is_empty()).then_some(p.env_var),
            ui_editable: p.ui_editable && !p.secret,
            secret: p.secret,
            description: p.description,
        })
    }
}

#[cfg(feature = "config")]
fn source_to_proto(source: &SourceKind) -> (ProtoConfigSourceKind, String) {
    match source {
        SourceKind::Default => (ProtoConfigSourceKind::Default, String::new()),
        SourceKind::Inherited(p) => (
            ProtoConfigSourceKind::Inherited,
            p.to_string_lossy().into_owned(),
        ),
        SourceKind::System(p) => (
            ProtoConfigSourceKind::System,
            p.to_string_lossy().into_owned(),
        ),
        SourceKind::Workspace(p) => (
            ProtoConfigSourceKind::Workspace,
            p.to_string_lossy().into_owned(),
        ),
        SourceKind::UserBase(p) => (
            ProtoConfigSourceKind::UserBase,
            p.to_string_lossy().into_owned(),
        ),
        SourceKind::UserUiDelta(p) => (
            ProtoConfigSourceKind::UserUiDelta,
            p.to_string_lossy().into_owned(),
        ),
        SourceKind::Env(var) => (ProtoConfigSourceKind::Env, var.clone()),
    }
}

#[cfg(feature = "config")]
fn proto_to_source(kind_i32: i32, detail: String) -> Result<SourceKind, ProtoError> {
    match ProtoConfigSourceKind::try_from(kind_i32) {
        Ok(ProtoConfigSourceKind::Default) => Ok(SourceKind::Default),
        Ok(ProtoConfigSourceKind::Inherited) => Ok(SourceKind::Inherited(PathBuf::from(detail))),
        Ok(ProtoConfigSourceKind::System) => Ok(SourceKind::System(PathBuf::from(detail))),
        Ok(ProtoConfigSourceKind::Workspace) => Ok(SourceKind::Workspace(PathBuf::from(detail))),
        Ok(ProtoConfigSourceKind::UserBase) => Ok(SourceKind::UserBase(PathBuf::from(detail))),
        Ok(ProtoConfigSourceKind::UserUiDelta) => {
            Ok(SourceKind::UserUiDelta(PathBuf::from(detail)))
        }
        Ok(ProtoConfigSourceKind::Env) => Ok(SourceKind::Env(detail)),
        _ => Err(ProtoError::InvalidEnum {
            field: "config.source_kind",
            value: kind_i32,
        }),
    }
}

#[cfg(feature = "config")]
impl From<&ResolvedConfigEntry> for ProtoResolvedConfigEntry {
    fn from(e: &ResolvedConfigEntry) -> Self {
        let safe = e.redacted_clone();
        let (src_kind, src_detail) = source_to_proto(&safe.source);
        Self {
            key: safe.key,
            value_type: ProtoConfigValueType::from(safe.value_type) as i32,
            effective_value: Some(ProtoConfigValue::from(&safe.effective_value)),
            inherited_value: Some(ProtoConfigValue::from(&safe.inherited_value)),
            source_kind: src_kind as i32,
            source_detail: src_detail,
            env_locked: safe.env_locked,
            ui_editable: safe.ui_editable,
            secret: safe.secret,
            description: safe.description,
        }
    }
}

#[cfg(feature = "config")]
impl TryFrom<ProtoResolvedConfigEntry> for ResolvedConfigEntry {
    type Error = ProtoError;

    fn try_from(p: ProtoResolvedConfigEntry) -> Result<Self, Self::Error> {
        Ok(Self {
            key: p.key,
            value_type: ProtoConfigValueType::decode_domain(p.value_type)?,
            effective_value: ConfigValue::try_from(p.effective_value.ok_or(
                ProtoError::MissingField("resolved_config_entry.effective_value"),
            )?)?,
            inherited_value: ConfigValue::try_from(p.inherited_value.ok_or(
                ProtoError::MissingField("resolved_config_entry.inherited_value"),
            )?)?,
            source: proto_to_source(p.source_kind, p.source_detail)?,
            env_locked: p.env_locked,
            ui_editable: p.ui_editable,
            secret: p.secret,
            description: p.description,
        })
    }
}

#[cfg(feature = "config")]
impl From<&ConfigLayerPaths> for ProtoConfigLayerPaths {
    fn from(paths: &ConfigLayerPaths) -> Self {
        Self {
            system_path: paths
                .system_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            workspace_path: paths
                .workspace_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            user_base_path: paths
                .user_base_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            user_delta_path: paths
                .user_delta_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }
}

#[cfg(feature = "config")]
impl From<ProtoConfigLayerPaths> for ConfigLayerPaths {
    fn from(p: ProtoConfigLayerPaths) -> Self {
        let non_empty = |s: String| (!s.is_empty()).then(|| PathBuf::from(s));
        Self {
            system_path: non_empty(p.system_path),
            workspace_path: non_empty(p.workspace_path),
            user_base_path: non_empty(p.user_base_path),
            user_delta_path: non_empty(p.user_delta_path),
        }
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

#[cfg(feature = "config")]
pub struct DecodedResolveConfigRequest {
    pub options: ResolveOptions,
    pub extension_descriptors: Vec<ConfigKeyDescriptor>,
}

#[cfg(feature = "config")]
pub struct DecodedPatchUserConfigRequest {
    pub options: ResolveOptions,
    pub extension_descriptors: Vec<ConfigKeyDescriptor>,
    pub updates: BTreeMap<String, ConfigValue>,
    pub reset_keys: Vec<String>,
}

#[cfg(feature = "config")]
pub struct DecodedResolveConfigResponse {
    pub entries: Vec<ResolvedConfigEntry>,
    pub layer_paths: ConfigLayerPaths,
    pub diagnostics: Vec<String>,
}

pub fn encode_graph_issues(issues: &[GraphIssue]) -> Vec<u8> {
    ProtoGraphIssueList {
        issues: issues.iter().map(ProtoGraphIssue::from).collect(),
    }
    .encode_to_vec()
}

pub fn decode_graph_issues(bytes: &[u8]) -> Result<Vec<GraphIssue>, ProtoError> {
    let list = ProtoGraphIssueList::decode(bytes)?;
    list.issues.into_iter().map(GraphIssue::try_from).collect()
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

#[cfg(feature = "config")]
fn decode_resolve_proto(
    req: ProtoResolveConfigRequest,
) -> Result<DecodedResolveConfigRequest, ProtoError> {
    let non_empty = |s: String| (!s.trim().is_empty()).then(|| PathBuf::from(s));
    let options = ResolveOptions {
        workspace_dir: non_empty(req.workspace_dir),
        base_config_path: non_empty(req.base_config_path),
        user_base_path: non_empty(req.user_base_path),
        user_delta_path: non_empty(req.user_delta_path),
        disable_env_overrides: req.disable_env_overrides,
        env_override_map: None,
    };
    let extension_descriptors = req
        .extension_descriptors
        .into_iter()
        .map(ConfigKeyDescriptor::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(DecodedResolveConfigRequest {
        options,
        extension_descriptors,
    })
}

#[cfg(feature = "config")]
pub fn decode_resolve_config_request(
    bytes: &[u8],
) -> Result<DecodedResolveConfigRequest, ProtoError> {
    decode_resolve_proto(ProtoResolveConfigRequest::decode(bytes)?)
}

#[cfg(feature = "config")]
pub fn decode_patch_user_config_request(
    bytes: &[u8],
) -> Result<DecodedPatchUserConfigRequest, ProtoError> {
    let req = ProtoPatchUserConfigRequest::decode(bytes)?;
    let ctx = decode_resolve_proto(req.context.unwrap_or_default())?;
    let mut updates = BTreeMap::new();
    for (k, v) in req.updates {
        updates.insert(k, ConfigValue::try_from(v)?);
    }
    Ok(DecodedPatchUserConfigRequest {
        options: ctx.options,
        extension_descriptors: ctx.extension_descriptors,
        updates,
        reset_keys: req.reset_keys,
    })
}

#[cfg(feature = "config")]
pub fn encode_resolve_config_response(resolved: &ResolvedConfig<NoExtension>) -> Vec<u8> {
    let entries = resolved
        .public_entries()
        .iter()
        .map(ProtoResolvedConfigEntry::from)
        .collect();
    ProtoResolveConfigResponse {
        entries,
        layer_paths: Some(ProtoConfigLayerPaths::from(&resolved.layer_paths)),
        diagnostics: resolved.diagnostics.clone(),
    }
    .encode_to_vec()
}

#[cfg(feature = "config")]
pub fn decode_resolve_config_response(
    bytes: &[u8],
) -> Result<DecodedResolveConfigResponse, ProtoError> {
    let resp = ProtoResolveConfigResponse::decode(bytes)?;
    let entries = resp
        .entries
        .into_iter()
        .map(ResolvedConfigEntry::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    let layer_paths = resp
        .layer_paths
        .map(ConfigLayerPaths::from)
        .unwrap_or_default();
    Ok(DecodedResolveConfigResponse {
        entries,
        layer_paths,
        diagnostics: resp.diagnostics,
    })
}
