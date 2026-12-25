//! Policy finding primitives, four-axis `ViolationMetadata`, `RuleMetadataCatalog`,
//! and canonical FIPS 180-4 SHA-256 `PolicyViolation.fingerprint` computation.
//!
//! Kept independent of `regorus` so wire envelopes, fingerprints, and metadata catalogs
//! compile cleanly across `no_std`-friendly / `--no-default-features` builds.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Severity level for a policy violation.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Severity {
    Info = 1,
    Warning = 2,
    #[default]
    Error = 3,
    Critical = 4,
}

impl Severity {
    pub fn from_str_loose(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" | "severity_info" => Self::Info,
            "warning" | "warn" | "severity_warning" => Self::Warning,
            "critical" | "severity_critical" => Self::Critical,
            _ => Self::Error,
        }
    }
}

/// Continuous PASTA lifecycle stage for Governance & Risk Axis (C).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PastaStage {
    #[default]
    Unspecified = 0,
    DefineObjectives = 1,
    DefineTechnicalScope = 2,
    ApplicationDecomposition = 3,
    ThreatAnalysis = 4,
    WeaknessAnalysis = 5,
    AttackModeling = 6,
    RiskImpactAnalysis = 7,
}

impl PastaStage {
    pub fn from_str_loose(raw: &str) -> Self {
        let norm = raw
            .trim()
            .to_ascii_lowercase()
            .replace('-', "_");
        let stripped = norm.strip_prefix("pasta_stage_").unwrap_or(&norm);
        match stripped {
            "1" | "stage_1" | "define_objectives" => Self::DefineObjectives,
            "2" | "stage_2" | "define_technical_scope" => Self::DefineTechnicalScope,
            "3" | "stage_3" | "application_decomposition" => Self::ApplicationDecomposition,
            "4" | "stage_4" | "threat_analysis" => Self::ThreatAnalysis,
            "5" | "stage_5" | "weakness_analysis" => Self::WeaknessAnalysis,
            "6" | "stage_6" | "attack_modeling" => Self::AttackModeling,
            "7" | "stage_7" | "risk_impact_analysis" => Self::RiskImpactAnalysis,
            _ => Self::Unspecified,
        }
    }
}

/// STRIDE threat category for Application Axis (A).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum StrideCategory {
    #[default]
    Unspecified = 0,
    Spoofing = 1,
    Tampering = 2,
    Repudiation = 3,
    InformationDisclosure = 4,
    DenialOfService = 5,
    ElevationOfPrivilege = 6,
}

impl StrideCategory {
    pub fn from_str_loose(raw: &str) -> Option<Self> {
        let norm = raw
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_");
        let stripped = norm.strip_prefix("stride_category_").unwrap_or(&norm);
        match stripped {
            "s" | "spoofing" => Some(Self::Spoofing),
            "t" | "tampering" => Some(Self::Tampering),
            "r" | "repudiation" => Some(Self::Repudiation),
            "i" | "information_disclosure" => Some(Self::InformationDisclosure),
            "d" | "denial_of_service" | "dos" => Some(Self::DenialOfService),
            "e" | "elevation_of_privilege" | "eop" => Some(Self::ElevationOfPrivilege),
            _ => None,
        }
    }
}

/// LINDDUN privacy threat category for Privacy Axis (B).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum LinddunCategory {
    #[default]
    Unspecified = 0,
    Linking = 1,
    Identifying = 2,
    NonRepudiation = 3,
    Detecting = 4,
    DataDisclosure = 5,
    UnawarenessUnintervenability = 6,
    NonCompliance = 7,
}

impl LinddunCategory {
    pub fn from_str_loose(raw: &str) -> Option<Self> {
        let norm = raw
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' ', '/'], "_");
        let stripped = norm.strip_prefix("linddun_category_").unwrap_or(&norm);
        match stripped {
            "linking" => Some(Self::Linking),
            "identifying" => Some(Self::Identifying),
            "non_repudiation" => Some(Self::NonRepudiation),
            "detecting" => Some(Self::Detecting),
            "data_disclosure" => Some(Self::DataDisclosure),
            "unawareness" | "unintervenability" | "unawareness_unintervenability" => {
                Some(Self::UnawarenessUnintervenability)
            }
            "non_compliance" => Some(Self::NonCompliance),
            _ => None,
        }
    }
}

/// Application Axis (A): developer-facing & threat-engineering metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ApplicationMeta {
    #[serde(default)]
    pub stride: BTreeSet<StrideCategory>,
    #[serde(default)]
    pub png_personas: BTreeSet<String>,
    #[serde(default)]
    pub cwe: BTreeSet<String>,
    #[serde(default)]
    pub mitre_attack: BTreeSet<String>,
    #[serde(default)]
    pub capec: BTreeSet<String>,
    #[serde(default)]
    pub remediation: String,
}

impl ApplicationMeta {
    pub fn is_empty(&self) -> bool {
        self.stride.is_empty()
            && self.png_personas.is_empty()
            && self.cwe.is_empty()
            && self.mitre_attack.is_empty()
            && self.capec.is_empty()
            && self.remediation.is_empty()
    }

    pub fn merge_from_catalog(&mut self, catalog: &Self) {
        self.stride.extend(catalog.stride.iter().copied());
        self.png_personas.extend(catalog.png_personas.iter().cloned());
        self.cwe.extend(catalog.cwe.iter().cloned());
        self.mitre_attack.extend(catalog.mitre_attack.iter().cloned());
        self.capec.extend(catalog.capec.iter().cloned());
        if self.remediation.is_empty() && !catalog.remediation.is_empty() {
            self.remediation = catalog.remediation.clone();
        }
    }
}

/// Privacy Axis (B): LINDDUN & data-protection metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrivacyMeta {
    #[serde(default)]
    pub linddun: BTreeSet<LinddunCategory>,
    #[serde(default)]
    pub jurisdictions: BTreeSet<String>,
    #[serde(default)]
    pub ttl_impact: String,
}

impl PrivacyMeta {
    pub fn is_empty(&self) -> bool {
        self.linddun.is_empty() && self.jurisdictions.is_empty() && self.ttl_impact.is_empty()
    }

    pub fn merge_from_catalog(&mut self, catalog: &Self) {
        self.linddun.extend(catalog.linddun.iter().copied());
        self.jurisdictions
            .extend(catalog.jurisdictions.iter().cloned());
        if self.ttl_impact.is_empty() && !catalog.ttl_impact.is_empty() {
            self.ttl_impact = catalog.ttl_impact.clone();
        }
    }
}

/// Governance & Risk Axis (C): Continuous PASTA spine metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GovernanceRiskMeta {
    #[serde(default)]
    pub pasta_stage: PastaStage,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub objectives: BTreeSet<String>,
}

impl GovernanceRiskMeta {
    pub fn is_empty(&self) -> bool {
        self.pasta_stage == PastaStage::Unspecified
            && self.domain.is_empty()
            && self.objectives.is_empty()
    }

    pub fn merge_from_catalog(&mut self, catalog: &Self) {
        if self.pasta_stage == PastaStage::Unspecified
            && catalog.pasta_stage != PastaStage::Unspecified
        {
            self.pasta_stage = catalog.pasta_stage;
        }
        if self.domain.is_empty() && !catalog.domain.is_empty() {
            self.domain = catalog.domain.clone();
        }
        self.objectives.extend(catalog.objectives.iter().cloned());
    }
}

/// Compliance Axis (D): government regulations & industry standards.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ComplianceMeta {
    #[serde(default)]
    pub controls: BTreeSet<String>,
}

impl ComplianceMeta {
    pub fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }

    pub fn merge_from_catalog(&mut self, catalog: &Self) {
        self.controls.extend(catalog.controls.iter().cloned());
    }
}

/// Four-axis metadata projection attached to a `PolicyViolation`
/// (merged deterministically from inline Rego rules and `RuleMetadataCatalog`).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ViolationMetadata {
    #[serde(default)]
    pub application: Option<ApplicationMeta>,
    #[serde(default)]
    pub privacy: Option<PrivacyMeta>,
    #[serde(default)]
    pub governance_risk: Option<GovernanceRiskMeta>,
    #[serde(default)]
    pub compliance: Option<ComplianceMeta>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

impl ViolationMetadata {
    pub fn is_empty(&self) -> bool {
        self.application.as_ref().is_none_or(ApplicationMeta::is_empty)
            && self.privacy.as_ref().is_none_or(PrivacyMeta::is_empty)
            && self
                .governance_risk
                .as_ref()
                .is_none_or(GovernanceRiskMeta::is_empty)
            && self
                .compliance
                .as_ref()
                .is_none_or(ComplianceMeta::is_empty)
            && self.tags.is_empty()
    }

    /// Overlays `catalog` defaults underneath `self` (inline set values union with catalog;
    /// inline non-empty scalar fields and tag keys take precedence over catalog defaults).
    pub fn merge_from_catalog(&mut self, catalog: &Self) {
        if let Some(cat_app) = &catalog.application {
            if !cat_app.is_empty() {
                self.application
                    .get_or_insert_with(ApplicationMeta::default)
                    .merge_from_catalog(cat_app);
            }
        }
        if let Some(cat_priv) = &catalog.privacy {
            if !cat_priv.is_empty() {
                self.privacy
                    .get_or_insert_with(PrivacyMeta::default)
                    .merge_from_catalog(cat_priv);
            }
        }
        if let Some(cat_gov) = &catalog.governance_risk {
            if !cat_gov.is_empty() {
                self.governance_risk
                    .get_or_insert_with(GovernanceRiskMeta::default)
                    .merge_from_catalog(cat_gov);
            }
        }
        if let Some(cat_comp) = &catalog.compliance {
            if !cat_comp.is_empty() {
                self.compliance
                    .get_or_insert_with(ComplianceMeta::default)
                    .merge_from_catalog(cat_comp);
            }
        }
        for (k, v) in &catalog.tags {
            self.tags.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
}

/// Declarative overlay mapping `rule_id -> ViolationMetadata` so compliance & governance
/// teams can attach/remap SOC2/PCI-DSS/PASTA/LINDDUN metadata without editing Rego logic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetadataCatalog {
    #[serde(default)]
    pub rules: BTreeMap<String, ViolationMetadata>,
}

impl RuleMetadataCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, rule_id: impl Into<String>, metadata: ViolationMetadata) {
        self.rules.insert(rule_id.into(), metadata);
    }

    pub fn get(&self, rule_id: &str) -> Option<&ViolationMetadata> {
        self.rules.get(rule_id)
    }
}

/// Structured policy violation produced by Rego `deny` / `deny_model` rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub rule_id: String,
    pub package: String,
    #[serde(default)]
    pub diagram_id: Option<String>,
    #[serde(default)]
    pub entity_id: Option<String>,
    #[serde(default)]
    pub severity: Severity,
    pub message: String,
    /// Canonical semantic identity key (`sha256:<64-lowercase-hex>`).
    #[serde(default)]
    pub fingerprint: String,
    /// Optional four-axis surface metadata merged from inline Rego + `RuleMetadataCatalog`.
    #[serde(default)]
    pub metadata: Option<ViolationMetadata>,
    /// Ordered attack-path or multi-entity involved HRIs.
    #[serde(default)]
    pub related_entity_ids: Vec<String>,
    /// Crossed trust/scope boundary HRIs.
    #[serde(default)]
    pub crossed_boundary_ids: Vec<String>,
}

impl PolicyViolation {
    /// Recomputes and populates `self.fingerprint` from the canonical semantic identity fields.
    pub fn refresh_fingerprint(&mut self) {
        self.fingerprint = compute_finding_fingerprint(
            &self.package,
            &self.rule_id,
            self.diagram_id.as_deref(),
            self.entity_id.as_deref(),
            &self.related_entity_ids,
            &self.crossed_boundary_ids,
        );
    }
}

/// Computes the canonical `"sozu:finding:v1\0"` length-prefixed FIPS 180-4 SHA-256 fingerprint:
/// `"sha256:<64-lowercase-hex>"`.
///
/// Explicitly excludes `message`, `severity`, `ViolationMetadata`, display names, and layout coordinates.
pub fn compute_finding_fingerprint(
    package: &str,
    rule_id: &str,
    diagram_id: Option<&str>,
    entity_id: Option<&str>,
    related_entity_ids: &[String],
    crossed_boundary_ids: &[String],
) -> String {
    let normalized_package = package.strip_prefix("data.").unwrap_or(package);
    let effective_rule_id = if rule_id.is_empty() {
        normalized_package
    } else {
        rule_id
    };

    let clean_related: Vec<&str> = related_entity_ids
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let sorted_boundaries: BTreeSet<&str> = crossed_boundary_ids
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();

    let mut hasher = Sha256::new();
    hasher.update(b"sozu:finding:v1\0");
    hasher.update_length_prefixed_str(normalized_package);
    hasher.update_length_prefixed_str(effective_rule_id);
    hasher.update_length_prefixed_str(diagram_id.unwrap_or(""));
    hasher.update_length_prefixed_str(entity_id.unwrap_or(""));

    hasher.update(&(clean_related.len() as u32).to_be_bytes());
    for item in clean_related {
        hasher.update_length_prefixed_str(item);
    }

    hasher.update(&(sorted_boundaries.len() as u32).to_be_bytes());
    for item in sorted_boundaries {
        hasher.update_length_prefixed_str(item);
    }

    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Self-contained FIPS 180-4 SHA-256 implementation (`no_std`/WASM-portable, zero external deps).
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bits: 0,
        }
    }

    fn update_length_prefixed_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        self.update(&(bytes.len() as u32).to_be_bytes());
        self.update(bytes);
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((input.len() as u64) * 8);

        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            if input.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + input.len()].copy_from_slice(input);
                self.buffer_len += input.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&input[..need]);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
            input = &input[need..];
        }

        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }

        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bits;
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            for b in &mut self.buffer[self.buffer_len..64] {
                *b = 0;
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }

        for b in &mut self.buffer[self.buffer_len..56] {
            *b = 0;
        }
        self.buffer[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let final_block = self.buffer;
        self.compress(&final_block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for (&wi, &ki) in w.iter().zip(Self::K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(input: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(input);
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn fingerprint_normalizes_data_prefix_and_avoids_delimiter_collisions() {
        let fp1 = compute_finding_fingerprint(
            "data.policies.classification_security",
            "classification_security.unauthenticated_sensitive_flow",
            Some("d1"),
            Some("f1"),
            &["n1".into(), "n2".into()],
            &["b2".into(), "b1".into()],
        );
        let fp2 = compute_finding_fingerprint(
            "policies.classification_security",
            "classification_security.unauthenticated_sensitive_flow",
            Some("d1"),
            Some("f1"),
            &["n1".into(), "n2".into()],
            &["b1".into(), "b2".into(), "b1".into()],
        );
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("sha256:"));
        assert_eq!(fp1.len(), 71);

        // Length-prefixed framing prevents ("ab", "c") == ("a", "bc") collision
        let left = compute_finding_fingerprint("pkg", "rule", Some("ab"), Some("c"), &[], &[]);
        let right = compute_finding_fingerprint("pkg", "rule", Some("a"), Some("bc"), &[], &[]);
        assert_ne!(left, right);

        // Directional attack path order preserved in related_entity_ids
        let path_ab = compute_finding_fingerprint(
            "pkg",
            "attack_path",
            None,
            Some("sink"),
            &["n1".into(), "n2".into()],
            &[],
        );
        let path_ba = compute_finding_fingerprint(
            "pkg",
            "attack_path",
            None,
            Some("sink"),
            &["n2".into(), "n1".into()],
            &[],
        );
        assert_ne!(path_ab, path_ba);
    }
}
