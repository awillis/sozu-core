use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

macro_rules! define_repr_u8_enum {
    (
        $(#[$meta:meta])*
        pub enum $Name:ident {
            #[default]
            Unspecified = 0 => $unspec_str:literal,
            $($Variant:ident = $disc:literal => $as_str:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize,
            Deserialize,
        )]
        #[serde(rename_all = "snake_case")]
        #[repr(u8)]
        pub enum $Name {
            #[default]
            Unspecified = 0,
            $($Variant = $disc,)+
        }

        impl $Name {
            pub const fn rank(self) -> u8 {
                self as u8
            }

            pub const fn as_str(self) -> &'static str {
                match self {
                    Self::Unspecified => $unspec_str,
                    $(Self::$Variant => $as_str,)+
                }
            }
        }

        impl fmt::Display for $Name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

macro_rules! impl_lattice_merge {
    (max: $($Ty:ty),+ $(,)?) => {
        $(
            impl $Ty {
                pub const fn merge(self, other: Self) -> Self {
                    match (self, other) {
                        (Self::Unspecified, x) | (x, Self::Unspecified) => x,
                        (a, b) => if (a as u8) >= (b as u8) { a } else { b },
                    }
                }
            }
        )+
    };
    (min: $($Ty:ty),+ $(,)?) => {
        $(
            impl $Ty {
                pub const fn merge(self, other: Self) -> Self {
                    match (self, other) {
                        (Self::Unspecified, x) | (x, Self::Unspecified) => x,
                        (a, b) => if (a as u8) <= (b as u8) { a } else { b },
                    }
                }
            }
        )+
    };
}

define_repr_u8_enum! {
    /// Provenance tracking how an architecture entity was authored or verified.
    pub enum EntityProvenance {
        #[default]
        Unspecified = 0 => "unspecified",
        Manual = 1 => "manual",
        IacExtracted = 2 => "iac_extracted",
        AiProposed = 3 => "ai_proposed",
        HumanVerified = 4 => "human_verified",
    }
}

define_repr_u8_enum! {
    /// Sensitivity / Classification tier (`0 = unspecified` identity element).
    pub enum Sensitivity {
        #[default]
        Unspecified = 0 => "unspecified",
        Unclassified = 1 => "unclassified",
        Internal = 2 => "internal",
        Confidential = 3 => "confidential",
        Restricted = 4 => "restricted",
        Compartmented = 5 => "compartmented",
        TopSecret = 6 => "top_secret",
    }
}

define_repr_u8_enum! {
    /// Integrity & assurance tier (`0 = unspecified` identity; weakest explicit assurance dominates).
    pub enum Integrity {
        #[default]
        Unspecified = 0 => "unspecified",
        Unverified = 1 => "unverified",
        TransportVerified = 2 => "transport_verified",
        SignedImmutable = 3 => "signed_immutable",
        HardwareSealed = 4 => "hardware_sealed",
    }
}

define_repr_u8_enum! {
    /// Availability / business impact tier (`0 = unspecified` identity).
    pub enum Impact {
        #[default]
        Unspecified = 0 => "unspecified",
        None = 1 => "none",
        Low = 2 => "low",
        Moderate = 3 => "moderate",
        High = 4 => "high",
    }
}

define_repr_u8_enum! {
    /// Origin / trust provenance tier (`0 = unspecified` identity; least-trusted explicit origin dominates).
    pub enum Origin {
        #[default]
        Unspecified = 0 => "unspecified",
        UntrustedExternal = 1 => "untrusted_external",
        ThirdPartyExternal = 2 => "third_party_external",
        InternalUser = 3 => "internal_user",
        InternalService = 4 => "internal_service",
        ControlPlane = 5 => "control_plane",
        HardwareAttested = 6 => "hardware_attested",
    }
}

define_repr_u8_enum! {
    /// Traffic Light Protocol (TLP) dissemination tier (`0 = unspecified` identity).
    pub enum Tlp {
        #[default]
        Unspecified = 0 => "unspecified",
        Clear = 1 => "clear",
        Green = 2 => "green",
        Amber = 3 => "amber",
        AmberStrict = 4 => "amber_strict",
        Red = 5 => "red",
    }
}

define_repr_u8_enum! {
    /// Retention / Time-To-Live (TTL) category (`0 = unspecified` identity; `Unknown = 8` conservative ceiling).
    pub enum Ttl {
        #[default]
        Unspecified = 0 => "unspecified",
        Ephemeral = 1 => "ephemeral",
        ShortSession = 2 => "short_session",
        Operational = 3 => "operational",
        MediumTerm = 4 => "medium_term",
        MultiYear = 5 => "multi_year",
        Perpetual = 6 => "perpetual",
        Historical = 7 => "historical",
        Unknown = 8 => "unknown",
    }
}

impl_lattice_merge!(max: Sensitivity, Impact, Tlp);
impl_lattice_merge!(min: Integrity, Origin);

impl Ttl {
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

macro_rules! define_caveats {
    ($($Variant:ident => ($slug:literal, $const_name:ident, $bit:expr)),+ $(,)?) => {
        /// Well-known regulatory & special handling caveat presets.
        ///
        /// Stored on the wire and in `Classification` as normalized lowercase slugs alongside
        /// arbitrary custom organizational caveats (`"gdpr"`, `"sox"`, `"mnpi"`, etc.).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Caveat {
            $($Variant,)+
        }

        impl Caveat {
            pub const ALL: [Self; 8] = [$(Self::$Variant,)+];

            pub const fn slug(self) -> &'static str {
                match self {
                    $(Self::$Variant => $slug,)+
                }
            }

            pub const fn legacy_bit(self) -> u32 {
                match self {
                    $(Self::$Variant => LegacyClassificationBits::$const_name,)+
                }
            }
        }

        impl LegacyClassificationBits {
            $(pub const $const_name: u32 = 1 << $bit;)+
        }
    };
}

define_caveats! {
    Pii => ("pii", CAVEAT_PII, 10),
    SpiPhi => ("spi_phi", CAVEAT_SPI_PHI, 11),
    FinancialPci => ("financial_pci", CAVEAT_FINANCIAL_PCI, 12),
    AuthSecret => ("auth_secret", CAVEAT_AUTH_SECRET, 13),
    ExportControl => ("export_control", CAVEAT_EXPORT_CONTROL, 14),
    LegalHold => ("legal_hold", CAVEAT_LEGAL_HOLD, 15),
    SafetyCritical => ("safety_critical", CAVEAT_SAFETY_CRITICAL, 16),
    AuditEvidence => ("audit_evidence", CAVEAT_AUDIT_EVIDENCE, 17),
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

    (!out.is_empty()).then_some(out)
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

/// Type alias preserving ergonomics across domain callers.
pub type DataClassification = Classification;

macro_rules! impl_classification_scalars {
    ($($field:ident : $Ty:ty => $with_fn:ident),+ $(,)?) => {
        $(
            pub const fn $field(&self) -> $Ty {
                self.$field
            }

            pub fn $with_fn(mut self, val: $Ty) -> Self {
                self.$field = val;
                self
            }
        )+
    };
}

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

    impl_classification_scalars! {
        sensitivity: Sensitivity => with_sensitivity,
        integrity: Integrity => with_integrity,
        impact: Impact => with_impact,
        origin: Origin => with_origin,
        tlp: Tlp => with_tlp,
        ttl: Ttl => with_ttl,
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

    /// Bounded join-semilattice High-Water-Mark (HWM) merge.
    pub fn merge(&self, other: &Self) -> Self {
        let mut caveats = self.caveats.clone();
        caveats.extend(other.caveats.iter().filter_map(|c| normalize_slug(c)));

        let mut jurisdictions = self.jurisdictions.clone();
        jurisdictions.extend(other.jurisdictions.iter().filter_map(|j| normalize_slug(j)));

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
            self.sensitivity,
            self.integrity,
            self.impact,
            self.origin,
            self.tlp,
            self.ttl,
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
                match helper.value {
                    Some(legacy_raw) => {
                        Ok(Classification::from_legacy_u32(legacy_raw).merge(&structured))
                    }
                    None => Ok(structured),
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

/// Legacy v0.1 32-bit packed bitfield decoder retained solely for backward-compatible wire migration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LegacyClassificationBits(pub u32);

impl LegacyClassificationBits {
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

        let caveats = Caveat::ALL
            .into_iter()
            .filter(|c| (raw & c.legacy_bit()) != 0)
            .map(|c| c.slug().to_string())
            .collect();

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
