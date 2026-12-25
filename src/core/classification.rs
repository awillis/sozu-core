use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// Provenance tracking how an architecture entity was authored or verified.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EntityProvenance {
    #[default]
    Unspecified = 0,
    Manual = 1,
    IacExtracted = 2,
    AiProposed = 3,
    HumanVerified = 4,
}

impl EntityProvenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Manual => "manual",
            Self::IacExtracted => "iac_extracted",
            Self::AiProposed => "ai_proposed",
            Self::HumanVerified => "human_verified",
        }
    }
}

impl fmt::Display for EntityProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sensitivity / Classification tier (`0 = unspecified` identity element).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Sensitivity {
    #[default]
    Unspecified = 0,
    Unclassified = 1,
    Internal = 2,
    Confidential = 3,
    Restricted = 4,
    Compartmented = 5,
    TopSecret = 6,
}

impl Sensitivity {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Unclassified => "unclassified",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
            Self::Compartmented => "compartmented",
            Self::TopSecret => "top_secret",
        }
    }

    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, x) | (x, Self::Unspecified) => x,
            (a, b) => {
                if (a as u8) >= (b as u8) {
                    a
                } else {
                    b
                }
            }
        }
    }
}

/// Integrity & assurance tier (`0 = unspecified` identity; weakest explicit assurance dominates).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Integrity {
    #[default]
    Unspecified = 0,
    Unverified = 1,
    TransportVerified = 2,
    SignedImmutable = 3,
    HardwareSealed = 4,
}

impl Integrity {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Unverified => "unverified",
            Self::TransportVerified => "transport_verified",
            Self::SignedImmutable => "signed_immutable",
            Self::HardwareSealed => "hardware_sealed",
        }
    }

    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, x) | (x, Self::Unspecified) => x,
            (a, b) => {
                if (a as u8) <= (b as u8) {
                    a
                } else {
                    b
                }
            }
        }
    }
}

/// Availability / business impact tier (`0 = unspecified` identity).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Impact {
    #[default]
    Unspecified = 0,
    None = 1,
    Low = 2,
    Moderate = 3,
    High = 4,
}

impl Impact {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::None => "none",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
        }
    }

    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, x) | (x, Self::Unspecified) => x,
            (a, b) => {
                if (a as u8) >= (b as u8) {
                    a
                } else {
                    b
                }
            }
        }
    }
}

/// Origin / trust provenance tier (`0 = unspecified` identity; least-trusted explicit origin dominates).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Origin {
    #[default]
    Unspecified = 0,
    UntrustedExternal = 1,
    ThirdPartyExternal = 2,
    InternalUser = 3,
    InternalService = 4,
    ControlPlane = 5,
    HardwareAttested = 6,
}

impl Origin {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::UntrustedExternal => "untrusted_external",
            Self::ThirdPartyExternal => "third_party_external",
            Self::InternalUser => "internal_user",
            Self::InternalService => "internal_service",
            Self::ControlPlane => "control_plane",
            Self::HardwareAttested => "hardware_attested",
        }
    }

    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, x) | (x, Self::Unspecified) => x,
            (a, b) => {
                if (a as u8) <= (b as u8) {
                    a
                } else {
                    b
                }
            }
        }
    }
}

/// Well-known regulatory & special handling caveat presets.
///
/// Stored on the wire and in `Classification` as normalized lowercase slugs alongside
/// arbitrary custom organizational caveats (`"gdpr"`, `"sox"`, `"mnpi"`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Caveat {
    Pii,
    SpiPhi,
    FinancialPci,
    AuthSecret,
    ExportControl,
    LegalHold,
    SafetyCritical,
    AuditEvidence,
}

impl Caveat {
    pub const ALL: [Self; 8] = [
        Self::Pii,
        Self::SpiPhi,
        Self::FinancialPci,
        Self::AuthSecret,
        Self::ExportControl,
        Self::LegalHold,
        Self::SafetyCritical,
        Self::AuditEvidence,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Pii => "pii",
            Self::SpiPhi => "spi_phi",
            Self::FinancialPci => "financial_pci",
            Self::AuthSecret => "auth_secret",
            Self::ExportControl => "export_control",
            Self::LegalHold => "legal_hold",
            Self::SafetyCritical => "safety_critical",
            Self::AuditEvidence => "audit_evidence",
        }
    }

    pub const fn legacy_bit(self) -> u32 {
        match self {
            Self::Pii => LegacyClassificationBits::CAVEAT_PII,
            Self::SpiPhi => LegacyClassificationBits::CAVEAT_SPI_PHI,
            Self::FinancialPci => LegacyClassificationBits::CAVEAT_FINANCIAL_PCI,
            Self::AuthSecret => LegacyClassificationBits::CAVEAT_AUTH_SECRET,
            Self::ExportControl => LegacyClassificationBits::CAVEAT_EXPORT_CONTROL,
            Self::LegalHold => LegacyClassificationBits::CAVEAT_LEGAL_HOLD,
            Self::SafetyCritical => LegacyClassificationBits::CAVEAT_SAFETY_CRITICAL,
            Self::AuditEvidence => LegacyClassificationBits::CAVEAT_AUDIT_EVIDENCE,
        }
    }
}

/// Traffic Light Protocol (TLP) dissemination tier (`0 = unspecified` identity).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Tlp {
    #[default]
    Unspecified = 0,
    Clear = 1,
    Green = 2,
    Amber = 3,
    AmberStrict = 4,
    Red = 5,
}

impl Tlp {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Clear => "clear",
            Self::Green => "green",
            Self::Amber => "amber",
            Self::AmberStrict => "amber_strict",
            Self::Red => "red",
        }
    }

    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, x) | (x, Self::Unspecified) => x,
            (a, b) => {
                if (a as u8) >= (b as u8) {
                    a
                } else {
                    b
                }
            }
        }
    }
}

/// Retention / Time-To-Live (TTL) category (`0 = unspecified` identity; `Unknown = 8` conservative ceiling).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Ttl {
    #[default]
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

impl Ttl {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Ephemeral => "ephemeral",
            Self::ShortSession => "short_session",
            Self::Operational => "operational",
            Self::MediumTerm => "medium_term",
            Self::MultiYear => "multi_year",
            Self::Perpetual => "perpetual",
            Self::Historical => "historical",
            Self::Unknown => "unknown",
        }
    }

    /// Join-semilattice merge:
    /// - `Unspecified (0)` is the neutral identity element.
    /// - Active tiers (`1..=6`) and `Unknown (8)` dominate `Historical (7)`.
    /// - Otherwise `max(a, b)` wins (`Unknown (8)` acts as conservative worst-case retention).
    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unspecified, x) | (x, Self::Unspecified) => x,
            (Self::Historical, Self::Historical) => Self::Historical,
            (Self::Historical, x) | (x, Self::Historical) => x,
            (a, b) => {
                if (a as u8) >= (b as u8) {
                    a
                } else {
                    b
                }
            }
        }
    }
}

/// Normalizes a caveat or jurisdiction tag into a canonical lowercase ASCII slug (`[a-z0-9_-]+`).
/// Returns `None` if no valid slug characters remain.
pub fn normalize_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut prev_sep = false;

    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if ch == '-' || ch == '_' {
            if !out.is_empty() && !prev_sep {
                out.push(ch);
                prev_sep = true;
            }
        } else if (ch.is_whitespace() || ch == '.' || ch == '/' || ch == ':')
            && !out.is_empty()
            && !prev_sep
        {
            out.push('_');
            prev_sep = true;
        }
    }

    while out.ends_with('_') || out.ends_with('-') {
        out.pop();
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Human-readable, extensible bounded join-semilattice classification model.
///
/// Every scalar dimension treats `Unspecified (0)` as the neutral identity element,
/// while `caveats` and `jurisdictions` merge via normalized `BTreeSet` union.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Classification {
    #[serde(default)]
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub integrity: Integrity,
    #[serde(default)]
    pub impact: Impact,
    #[serde(default)]
    pub origin: Origin,
    #[serde(default)]
    pub tlp: Tlp,
    #[serde(default)]
    pub ttl: Ttl,
    #[serde(default)]
    pub caveats: BTreeSet<String>,
    #[serde(default)]
    pub jurisdictions: BTreeSet<String>,
}

/// Type alias preserving ergonomics across domain callers migrating from v0.1.
pub type DataClassification = Classification;

impl Classification {
    pub const ZERO: Self = Self {
        sensitivity: Sensitivity::Unspecified,
        integrity: Integrity::Unspecified,
        impact: Impact::Unspecified,
        origin: Origin::Unspecified,
        tlp: Tlp::Unspecified,
        ttl: Ttl::Unspecified,
        caveats: BTreeSet::new(),
        jurisdictions: BTreeSet::new(),
    };

    pub const fn new() -> Self {
        Self::ZERO
    }

    pub fn is_unspecified(&self) -> bool {
        self.sensitivity == Sensitivity::Unspecified
            && self.integrity == Integrity::Unspecified
            && self.impact == Impact::Unspecified
            && self.origin == Origin::Unspecified
            && self.tlp == Tlp::Unspecified
            && self.ttl == Ttl::Unspecified
            && self.caveats.is_empty()
            && self.jurisdictions.is_empty()
    }

    /// Canonicalizes `caveats` and `jurisdictions` slugs in-place.
    pub fn normalized(mut self) -> Self {
        self.caveats = self
            .caveats
            .into_iter()
            .filter_map(|s| normalize_slug(&s))
            .collect();
        self.jurisdictions = self
            .jurisdictions
            .into_iter()
            .filter_map(|s| normalize_slug(&s))
            .collect();
        self
    }

    // ---Typed Accessors ---

    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }

    pub const fn integrity(&self) -> Integrity {
        self.integrity
    }

    pub const fn impact(&self) -> Impact {
        self.impact
    }

    pub const fn origin(&self) -> Origin {
        self.origin
    }

    pub const fn tlp(&self) -> Tlp {
        self.tlp
    }

    pub const fn ttl(&self) -> Ttl {
        self.ttl
    }

    // --- Immutable Builders ---

    pub fn with_sensitivity(mut self, sensitivity: Sensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    pub fn with_integrity(mut self, integrity: Integrity) -> Self {
        self.integrity = integrity;
        self
    }

    pub fn with_impact(mut self, impact: Impact) -> Self {
        self.impact = impact;
        self
    }

    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    pub fn with_tlp(mut self, tlp: Tlp) -> Self {
        self.tlp = tlp;
        self
    }

    pub fn with_ttl(mut self, ttl: Ttl) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn with_caveat(mut self, caveat: Caveat) -> Self {
        self.caveats.insert(caveat.slug().to_string());
        self
    }

    pub fn with_caveat_slug(mut self, slug: impl AsRef<str>) -> Self {
        if let Some(norm) = normalize_slug(slug.as_ref()) {
            self.caveats.insert(norm);
        }
        self
    }

    pub fn without_caveat_slug(mut self, slug: impl AsRef<str>) -> Self {
        if let Some(norm) = normalize_slug(slug.as_ref()) {
            self.caveats.remove(&norm);
        }
        self
    }

    pub fn has_caveat(&self, caveat: Caveat) -> bool {
        self.caveats.contains(caveat.slug())
    }

    pub fn has_caveat_slug(&self, slug: &str) -> bool {
        normalize_slug(slug).is_some_and(|norm| self.caveats.contains(&norm))
    }

    pub fn with_jurisdiction(mut self, jurisdiction: impl AsRef<str>) -> Self {
        if let Some(norm) = normalize_slug(jurisdiction.as_ref()) {
            self.jurisdictions.insert(norm);
        }
        self
    }

    pub fn has_jurisdiction(&self, jurisdiction: &str) -> bool {
        normalize_slug(jurisdiction).is_some_and(|norm| self.jurisdictions.contains(&norm))
    }

    /// Bounded join-semilattice High-Water-Mark (HWM) merge:
    /// - `Unspecified (0)` acts as the neutral identity element on all scalar dimensions.
    /// - `max()` for explicit `Sensitivity`, `Impact`, and `Tlp`.
    /// - `min()` for explicit `Integrity` and `Origin` (weakest assurance / trust dominates).
    /// - `Ttl`: active (`1..=6`) and `Unknown (8)` dominate `Historical (7)`, else `max()`.
    /// - Set union (`BTreeSet`) over normalized `caveats` and `jurisdictions`.
    pub fn merge(&self, other: &Self) -> Self {
        let mut caveats = self.caveats.clone();
        for c in &other.caveats {
            if let Some(norm) = normalize_slug(c) {
                caveats.insert(norm);
            }
        }

        let mut jurisdictions = self.jurisdictions.clone();
        for j in &other.jurisdictions {
            if let Some(norm) = normalize_slug(j) {
                jurisdictions.insert(norm);
            }
        }

        Self {
            sensitivity: self.sensitivity.merge(other.sensitivity),
            integrity: self.integrity.merge(other.integrity),
            impact: self.impact.merge(other.impact),
            origin: self.origin.merge(other.origin),
            tlp: self.tlp.merge(other.tlp),
            ttl: self.ttl.merge(other.ttl),
            caveats,
            jurisdictions,
        }
    }

    /// Decodes a legacy v0.1 32-bit packed `uint32` vector into structured `Classification`.
    /// `0` maps cleanly to `Classification::ZERO` (all `Unspecified`).
    pub fn from_legacy_u32(raw: u32) -> Self {
        LegacyClassificationBits(raw).to_classification()
    }

    /// Projects into a human- and Rego-friendly view with both symbolic enum names and numeric ranks.
    pub fn decode(&self) -> DecodedClassification {
        DecodedClassification::from(self)
    }
}

impl fmt::Display for Classification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Classification(sensitivity: {}, integrity: {}, impact: {}, origin: {}, tlp: {}, ttl: {}, caveats: {:?}, jurisdictions: {:?})",
            self.sensitivity.as_str(),
            self.integrity.as_str(),
            self.impact.as_str(),
            self.origin.as_str(),
            self.tlp.as_str(),
            self.ttl.as_str(),
            self.caveats,
            self.jurisdictions,
        )
    }
}

impl<'de> Deserialize<'de> for Classification {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct StructuredHelper {
            #[serde(default)]
            sensitivity: Sensitivity,
            #[serde(default)]
            integrity: Integrity,
            #[serde(default)]
            impact: Impact,
            #[serde(default)]
            origin: Origin,
            #[serde(default)]
            tlp: Tlp,
            #[serde(default)]
            ttl: Ttl,
            #[serde(default)]
            caveats: Vec<String>,
            #[serde(default)]
            jurisdictions: Vec<String>,
            #[serde(default)]
            value: Option<u32>,
        }

        struct ClassificationVisitor;

        impl<'de> Visitor<'de> for ClassificationVisitor {
            type Value = Classification;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a structured Classification object, a legacy u32 bitfield, [u32], or null",
                )
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(Classification::from_legacy_u32)
                    .map_err(|_| E::custom(format!("classification value out of u32 range: {v}")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(Classification::from_legacy_u32)
                    .map_err(|_| E::custom(format!("classification value out of u32 range: {v}")))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Classification::ZERO)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Classification::ZERO)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first: Option<u32> = seq.next_element()?;
                while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                Ok(Classification::from_legacy_u32(first.unwrap_or(0)))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let helper =
                    StructuredHelper::deserialize(de::value::MapAccessDeserializer::new(map))?;
                let structured = Classification {
                    sensitivity: helper.sensitivity,
                    integrity: helper.integrity,
                    impact: helper.impact,
                    origin: helper.origin,
                    tlp: helper.tlp,
                    ttl: helper.ttl,
                    caveats: helper
                        .caveats
                        .into_iter()
                        .filter_map(|s| normalize_slug(&s))
                        .collect(),
                    jurisdictions: helper
                        .jurisdictions
                        .into_iter()
                        .filter_map(|s| normalize_slug(&s))
                        .collect(),
                };
                if let Some(legacy_raw) = helper.value {
                    Ok(Classification::from_legacy_u32(legacy_raw).merge(&structured))
                } else {
                    Ok(structured)
                }
            }
        }

        deserializer.deserialize_any(ClassificationVisitor)
    }
}

/// Symbolic + rank-indexed projection of `Classification` for ergonomic Rego v1 policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedClassification {
    pub sensitivity: String,
    pub sensitivity_rank: u8,
    pub integrity: String,
    pub integrity_rank: u8,
    pub impact: String,
    pub impact_rank: u8,
    pub origin: String,
    pub origin_rank: u8,
    pub tlp: String,
    pub tlp_rank: u8,
    pub ttl: String,
    pub ttl_rank: u8,
    pub caveats: Vec<String>,
    pub jurisdictions: Vec<String>,
}

impl From<&Classification> for DecodedClassification {
    fn from(c: &Classification) -> Self {
        Self {
            sensitivity: c.sensitivity.as_str().to_string(),
            sensitivity_rank: c.sensitivity.rank(),
            integrity: c.integrity.as_str().to_string(),
            integrity_rank: c.integrity.rank(),
            impact: c.impact.as_str().to_string(),
            impact_rank: c.impact.rank(),
            origin: c.origin.as_str().to_string(),
            origin_rank: c.origin.rank(),
            tlp: c.tlp.as_str().to_string(),
            tlp_rank: c.tlp.rank(),
            ttl: c.ttl.as_str().to_string(),
            ttl_rank: c.ttl.rank(),
            caveats: c.caveats.iter().cloned().collect(),
            jurisdictions: c.jurisdictions.iter().cloned().collect(),
        }
    }
}

impl From<Classification> for DecodedClassification {
    fn from(c: Classification) -> Self {
        Self::from(&c)
    }
}

/// Legacy v0.1 32-bit packed bitfield decoder/merger retained solely for backward-compatible
/// wire migration and deprecated v0.1 FFI helpers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LegacyClassificationBits(pub u32);

impl LegacyClassificationBits {
    pub const CAVEAT_PII: u32 = 1 << 10;
    pub const CAVEAT_SPI_PHI: u32 = 1 << 11;
    pub const CAVEAT_FINANCIAL_PCI: u32 = 1 << 12;
    pub const CAVEAT_AUTH_SECRET: u32 = 1 << 13;
    pub const CAVEAT_EXPORT_CONTROL: u32 = 1 << 14;
    pub const CAVEAT_LEGAL_HOLD: u32 = 1 << 15;
    pub const CAVEAT_SAFETY_CRITICAL: u32 = 1 << 16;
    pub const CAVEAT_AUDIT_EVIDENCE: u32 = 1 << 17;

    pub const fn merge_raw(a: u32, b: u32) -> u32 {
        let sa = (a & 0x7) as u8;
        let sb = (b & 0x7) as u8;
        let s = if sa > sb { sa } else { sb } as u32;

        let ia = ((a >> 3) & 0x3) as u8;
        let ib = ((b >> 3) & 0x3) as u8;
        let i = if ia < ib { ia } else { ib } as u32;

        let ima = ((a >> 5) & 0x3) as u8;
        let imb = ((b >> 5) & 0x3) as u8;
        let im = if ima > imb { ima } else { imb } as u32;

        let oa = ((a >> 7) & 0x7) as u8;
        let ob = ((b >> 7) & 0x7) as u8;
        let o = if oa < ob { oa } else { ob } as u32;

        let c = ((a >> 10) & 0xFF) | ((b >> 10) & 0xFF);

        let ta = ((a >> 18) & 0x7) as u8;
        let tb = ((b >> 18) & 0x7) as u8;
        let t = if ta > tb { ta } else { tb } as u32;

        let tta = ((a >> 21) & 0x7) as u8;
        let ttb = ((b >> 21) & 0x7) as u8;
        let tt = if tta == 6 && ttb == 6 {
            6
        } else if tta == 6 {
            ttb
        } else if ttb == 6 || tta > ttb {
            tta
        } else {
            ttb
        } as u32;

        (s & 0x7)
            | ((i & 0x3) << 3)
            | ((im & 0x3) << 5)
            | ((o & 0x7) << 7)
            | ((c & 0xFF) << 10)
            | ((t & 0x7) << 18)
            | ((tt & 0x7) << 21)
    }

    pub fn to_classification(self) -> Classification {
        let raw = self.0;
        if raw == 0 {
            return Classification::ZERO;
        }

        let sensitivity = match raw & 0x7 {
            1 => Sensitivity::Internal,
            2 => Sensitivity::Confidential,
            3 => Sensitivity::Restricted,
            4 => Sensitivity::Compartmented,
            5 => Sensitivity::TopSecret,
            _ => Sensitivity::Unspecified,
        };
        let integrity = match (raw >> 3) & 0x3 {
            1 => Integrity::TransportVerified,
            2 => Integrity::SignedImmutable,
            3 => Integrity::HardwareSealed,
            _ => Integrity::Unspecified,
        };
        let impact = match (raw >> 5) & 0x3 {
            1 => Impact::Low,
            2 => Impact::Moderate,
            3 => Impact::High,
            _ => Impact::Unspecified,
        };
        let origin = match (raw >> 7) & 0x7 {
            1 => Origin::ThirdPartyExternal,
            2 => Origin::InternalUser,
            3 => Origin::InternalService,
            4 => Origin::ControlPlane,
            5 => Origin::HardwareAttested,
            _ => Origin::Unspecified,
        };
        let tlp = match (raw >> 18) & 0x7 {
            1 => Tlp::Green,
            2 => Tlp::Amber,
            3 => Tlp::AmberStrict,
            4 => Tlp::Red,
            _ => Tlp::Unspecified,
        };
        let ttl = match (raw >> 21) & 0x7 {
            1 => Ttl::ShortSession,
            2 => Ttl::Operational,
            3 => Ttl::MediumTerm,
            4 => Ttl::MultiYear,
            5 => Ttl::Perpetual,
            6 => Ttl::Historical,
            7 => Ttl::Unknown,
            _ => Ttl::Unspecified,
        };

        let mut caveats = BTreeSet::new();
        for caveat in Caveat::ALL {
            if (raw & caveat.legacy_bit()) != 0 {
                caveats.insert(caveat.slug().to_string());
            }
        }

        Classification {
            sensitivity,
            integrity,
            impact,
            origin,
            tlp,
            ttl,
            caveats,
            jurisdictions: BTreeSet::new(),
        }
    }

    /// Best-effort projection back to legacy v0.1 32-bit layout for deprecated JSON FFI shims.
    pub fn from_classification(c: &Classification) -> u32 {
        if c.is_unspecified() {
            return 0;
        }
        let s = match c.sensitivity {
            Sensitivity::Unspecified | Sensitivity::Unclassified => 0u32,
            Sensitivity::Internal => 1,
            Sensitivity::Confidential => 2,
            Sensitivity::Restricted => 3,
            Sensitivity::Compartmented => 4,
            Sensitivity::TopSecret => 5,
        };
        let i = match c.integrity {
            Integrity::Unspecified | Integrity::Unverified => 0u32,
            Integrity::TransportVerified => 1,
            Integrity::SignedImmutable => 2,
            Integrity::HardwareSealed => 3,
        };
        let im = match c.impact {
            Impact::Unspecified | Impact::None => 0u32,
            Impact::Low => 1,
            Impact::Moderate => 2,
            Impact::High => 3,
        };
        let o = match c.origin {
            Origin::Unspecified | Origin::UntrustedExternal => 0u32,
            Origin::ThirdPartyExternal => 1,
            Origin::InternalUser => 2,
            Origin::InternalService => 3,
            Origin::ControlPlane => 4,
            Origin::HardwareAttested => 5,
        };
        let t = match c.tlp {
            Tlp::Unspecified | Tlp::Clear => 0u32,
            Tlp::Green => 1,
            Tlp::Amber => 2,
            Tlp::AmberStrict => 3,
            Tlp::Red => 4,
        };
        let tt = match c.ttl {
            Ttl::Unspecified | Ttl::Ephemeral => 0u32,
            Ttl::ShortSession => 1,
            Ttl::Operational => 2,
            Ttl::MediumTerm => 3,
            Ttl::MultiYear => 4,
            Ttl::Perpetual => 5,
            Ttl::Historical => 6,
            Ttl::Unknown => 7,
        };
        let mut cav_bits = 0u32;
        for caveat in Caveat::ALL {
            if c.has_caveat(caveat) {
                cav_bits |= caveat.legacy_bit();
            }
        }
        s | (i << 3) | (im << 5) | (o << 7) | cav_bits | (t << 18) | (tt << 21)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_is_identity_across_all_dimensions() {
        let explicit = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::HardwareSealed)
            .with_impact(Impact::High)
            .with_origin(Origin::ControlPlane)
            .with_tlp(Tlp::AmberStrict)
            .with_ttl(Ttl::MultiYear)
            .with_caveat(Caveat::Pii)
            .with_caveat_slug("GDPR")
            .with_jurisdiction("EU")
            .with_jurisdiction("US-CA");

        let empty = Classification::ZERO;
        assert_eq!(empty.merge(&explicit), explicit);
        assert_eq!(explicit.merge(&empty), explicit);
        assert_eq!(explicit.merge(&explicit), explicit);
    }

    #[test]
    fn hwm_join_semilattice_semantics() {
        let a = Classification::new()
            .with_sensitivity(Sensitivity::Internal)
            .with_integrity(Integrity::HardwareSealed)
            .with_impact(Impact::Low)
            .with_origin(Origin::ControlPlane)
            .with_caveat(Caveat::Pii)
            .with_caveat_slug("SOX")
            .with_jurisdiction("eu")
            .with_tlp(Tlp::Green)
            .with_ttl(Ttl::Operational);

        let b = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::TransportVerified)
            .with_impact(Impact::High)
            .with_origin(Origin::ThirdPartyExternal)
            .with_caveat(Caveat::FinancialPci)
            .with_caveat_slug("gdpr")
            .with_jurisdiction("US-CA")
            .with_tlp(Tlp::Red)
            .with_ttl(Ttl::MediumTerm);

        let merged = a.merge(&b);
        assert_eq!(merged, b.merge(&a));
        assert_eq!(merged.sensitivity(), Sensitivity::Restricted);
        assert_eq!(merged.integrity(), Integrity::TransportVerified);
        assert_eq!(merged.impact(), Impact::High);
        assert_eq!(merged.origin(), Origin::ThirdPartyExternal);
        assert!(merged.has_caveat(Caveat::Pii));
        assert!(merged.has_caveat(Caveat::FinancialPci));
        assert!(merged.has_caveat_slug("sox"));
        assert!(merged.has_caveat_slug("GDPR"));
        assert!(merged.has_jurisdiction("EU"));
        assert!(merged.has_jurisdiction("us-ca"));
        assert_eq!(merged.tlp(), Tlp::Red);
        assert_eq!(merged.ttl(), Ttl::MediumTerm);
    }

    #[test]
    fn hwm_merge_ttl_historical_and_unknown_rules() {
        let unspecified = Classification::ZERO;
        let historical = Classification::new().with_ttl(Ttl::Historical);
        let ephemeral = Classification::new().with_ttl(Ttl::Ephemeral);
        let perpetual = Classification::new().with_ttl(Ttl::Perpetual);
        let unknown = Classification::new().with_ttl(Ttl::Unknown);

        assert_eq!(unspecified.merge(&historical).ttl(), Ttl::Historical);
        assert_eq!(historical.merge(&historical).ttl(), Ttl::Historical);
        assert_eq!(historical.merge(&ephemeral).ttl(), Ttl::Ephemeral);
        assert_eq!(ephemeral.merge(&historical).ttl(), Ttl::Ephemeral);
        assert_eq!(historical.merge(&unknown).ttl(), Ttl::Unknown);
        assert_eq!(perpetual.merge(&unknown).ttl(), Ttl::Unknown);
    }

    #[test]
    fn json_deserialization_supports_structured_and_legacy_shapes() {
        let structured_json = r#"{
            "sensitivity": "restricted",
            "integrity": "unverified",
            "caveats": ["PII", "GDPR"],
            "jurisdictions": ["EU"]
        }"#;
        let parsed: Classification = serde_json::from_str(structured_json).unwrap();
        assert_eq!(parsed.sensitivity(), Sensitivity::Restricted);
        assert_eq!(parsed.integrity(), Integrity::Unverified);
        assert!(parsed.has_caveat(Caveat::Pii));
        assert!(parsed.has_caveat_slug("gdpr"));
        assert!(parsed.has_jurisdiction("eu"));

        let legacy_num: Classification = serde_json::from_str("1027").unwrap();
        assert_eq!(legacy_num.sensitivity(), Sensitivity::Restricted);
        assert!(legacy_num.has_caveat(Caveat::Pii));
        assert_eq!(legacy_num.integrity(), Integrity::Unspecified);

        let null_val: Classification = serde_json::from_str("null").unwrap();
        assert!(null_val.is_unspecified());
    }
}
