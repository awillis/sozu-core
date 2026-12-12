use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Sensitivity / Classification level (bits 0..=2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Sensitivity {
    Unclassified = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
    Compartmented = 4,
    TopSecret = 5,
}

impl Sensitivity {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Unclassified),
            1 => Some(Self::Internal),
            2 => Some(Self::Confidential),
            3 => Some(Self::Restricted),
            4 => Some(Self::Compartmented),
            5 => Some(Self::TopSecret),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Integrity & Assurance level (bits 3..=4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Integrity {
    Unverified = 0,
    TransportVerified = 1,
    SignedImmutable = 2,
    HardwareSealed = 3,
}

impl Integrity {
    pub const fn from_u8(value: u8) -> Self {
        match value & 0x3 {
            0 => Self::Unverified,
            1 => Self::TransportVerified,
            2 => Self::SignedImmutable,
            _ => Self::HardwareSealed,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Availability / Impact level (bits 5..=6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Impact {
    None = 0,
    Low = 1,
    Moderate = 2,
    High = 3,
}

impl Impact {
    pub const fn from_u8(value: u8) -> Self {
        match value & 0x3 {
            0 => Self::None,
            1 => Self::Low,
            2 => Self::Moderate,
            _ => Self::High,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Origin / Provenance level (bits 7..=9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Origin {
    UntrustedExternal = 0,
    ThirdPartyExternal = 1,
    InternalUser = 2,
    InternalService = 3,
    ControlPlane = 4,
    HardwareAttested = 5,
}

impl Origin {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::UntrustedExternal),
            1 => Some(Self::ThirdPartyExternal),
            2 => Some(Self::InternalUser),
            3 => Some(Self::InternalService),
            4 => Some(Self::ControlPlane),
            5 => Some(Self::HardwareAttested),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Regulatory & special handling caveat flags (bits 10..=17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum Caveat {
    Pii = DataClassification::CAVEAT_PII,
    SpiPhi = DataClassification::CAVEAT_SPI_PHI,
    FinancialPci = DataClassification::CAVEAT_FINANCIAL_PCI,
    AuthSecret = DataClassification::CAVEAT_AUTH_SECRET,
    ExportControl = DataClassification::CAVEAT_EXPORT_CONTROL,
    LegalHold = DataClassification::CAVEAT_LEGAL_HOLD,
    SafetyCritical = DataClassification::CAVEAT_SAFETY_CRITICAL,
    AuditEvidence = DataClassification::CAVEAT_AUDIT_EVIDENCE,
}

impl Caveat {
    pub const fn bit(self) -> u32 {
        self as u32
    }
}

/// Traffic Light Protocol (TLP) dissemination level (bits 18..=20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Tlp {
    Clear = 0,
    Green = 1,
    Amber = 2,
    AmberStrict = 3,
    Red = 4,
}

impl Tlp {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Clear),
            1 => Some(Self::Green),
            2 => Some(Self::Amber),
            3 => Some(Self::AmberStrict),
            4 => Some(Self::Red),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Temporal decay / Time-To-Live (TTL) category (bits 21..=23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Ttl {
    Ephemeral = 0,
    ShortSession = 1,
    Operational = 2,
    MediumTerm = 3,
    MultiYear = 4,
    Perpetual = 5,
    Historical = 6,
    Unknown = 7,
}

impl Ttl {
    pub const fn from_u8(value: u8) -> Self {
        match value & 0x7 {
            0 => Self::Ephemeral,
            1 => Self::ShortSession,
            2 => Self::Operational,
            3 => Self::MediumTerm,
            4 => Self::MultiYear,
            5 => Self::Perpetual,
            6 => Self::Historical,
            _ => Self::Unknown,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 32-bit Data Classification Vector for Threat Modeling.
///
/// Encapsulates sensitivity, integrity, impact, origin (provenance),
/// caveats, dissemination (TLP), and temporal decay (TTL) into a single `u32`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DataClassification(pub u32);

impl DataClassification {
    pub const ZERO: Self = Self(0);

    // --- Bitmasks ---
    pub const SENSITIVITY_MASK: u32 = 0x7; // Bits 0-2
    pub const INTEGRITY_MASK: u32 = 0x18; // Bits 3-4 (0x3 << 3)
    pub const IMPACT_MASK: u32 = 0x60; // Bits 5-6 (0x3 << 5)
    pub const ORIGIN_MASK: u32 = 0x380; // Bits 7-9 (0x7 << 7)
    pub const CAVEATS_MASK: u32 = 0x3FC00; // Bits 10-17 (0xFF << 10)
    pub const TLP_MASK: u32 = 0x1C0000; // Bits 18-20 (0x7 << 18)
    pub const TTL_MASK: u32 = 0xE00000; // Bits 21-23 (0x7 << 21)

    // --- Caveat Bit Constants (aligned to bit positions in the raw u32) ---
    pub const CAVEAT_PII: u32 = 1 << 10;
    pub const CAVEAT_SPI_PHI: u32 = 1 << 11;
    pub const CAVEAT_FINANCIAL_PCI: u32 = 1 << 12;
    pub const CAVEAT_AUTH_SECRET: u32 = 1 << 13;
    pub const CAVEAT_EXPORT_CONTROL: u32 = 1 << 14;
    pub const CAVEAT_LEGAL_HOLD: u32 = 1 << 15;
    pub const CAVEAT_SAFETY_CRITICAL: u32 = 1 << 16;
    pub const CAVEAT_AUDIT_EVIDENCE: u32 = 1 << 17;

    /// Construct from a raw 32-bit vector value.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Return the raw 32-bit integer vector.
    pub const fn value(self) -> u32 {
        self.0
    }

    // --- Raw Dimension Accessors (exact parity with Dart bit layout) ---

    /// Sensitivity (bits 0..=2).
    pub const fn sensitivity_raw(self) -> u8 {
        (self.0 & 0x7) as u8
    }

    /// Integrity (bits 3..=4).
    pub const fn integrity_raw(self) -> u8 {
        ((self.0 >> 3) & 0x3) as u8
    }

    /// Impact (bits 5..=6).
    pub const fn impact_raw(self) -> u8 {
        ((self.0 >> 5) & 0x3) as u8
    }

    /// Origin / Provenance (bits 7..=9).
    pub const fn origin_raw(self) -> u8 {
        ((self.0 >> 7) & 0x7) as u8
    }

    /// Caveats shifted down to 0..=7 (bits 10..=17).
    pub const fn caveats_raw(self) -> u8 {
        ((self.0 >> 10) & 0xFF) as u8
    }

    /// TLP dissemination protocol (bits 18..=20).
    pub const fn tlp_raw(self) -> u8 {
        ((self.0 >> 18) & 0x7) as u8
    }

    /// TTL temporal decay (bits 21..=23).
    pub const fn ttl_raw(self) -> u8 {
        ((self.0 >> 21) & 0x7) as u8
    }

    // --- Typed Dimension Accessors ---

    pub const fn sensitivity(self) -> Option<Sensitivity> {
        Sensitivity::from_u8(self.sensitivity_raw())
    }

    pub const fn integrity(self) -> Integrity {
        Integrity::from_u8(self.integrity_raw())
    }

    pub const fn impact(self) -> Impact {
        Impact::from_u8(self.impact_raw())
    }

    pub const fn origin(self) -> Option<Origin> {
        Origin::from_u8(self.origin_raw())
    }

    pub const fn tlp(self) -> Option<Tlp> {
        Tlp::from_u8(self.tlp_raw())
    }

    pub const fn ttl(self) -> Ttl {
        Ttl::from_u8(self.ttl_raw())
    }

    // --- Immutable Builders ---

    pub const fn with_sensitivity_raw(self, sensitivity: u8) -> Self {
        Self((self.0 & !Self::SENSITIVITY_MASK) | ((sensitivity as u32) & 0x7))
    }

    pub const fn with_sensitivity(self, sensitivity: Sensitivity) -> Self {
        self.with_sensitivity_raw(sensitivity.as_u8())
    }

    pub const fn with_integrity_raw(self, integrity: u8) -> Self {
        Self((self.0 & !Self::INTEGRITY_MASK) | (((integrity as u32) & 0x3) << 3))
    }

    pub const fn with_integrity(self, integrity: Integrity) -> Self {
        self.with_integrity_raw(integrity.as_u8())
    }

    pub const fn with_impact_raw(self, impact: u8) -> Self {
        Self((self.0 & !Self::IMPACT_MASK) | (((impact as u32) & 0x3) << 5))
    }

    pub const fn with_impact(self, impact: Impact) -> Self {
        self.with_impact_raw(impact.as_u8())
    }

    pub const fn with_origin_raw(self, origin: u8) -> Self {
        Self((self.0 & !Self::ORIGIN_MASK) | (((origin as u32) & 0x7) << 7))
    }

    pub const fn with_origin(self, origin: Origin) -> Self {
        self.with_origin_raw(origin.as_u8())
    }

    /// Replaces the 8-bit caveats field (bits 10..=17) using an unshifted `u8` mask.
    pub const fn with_caveats_raw(self, caveats: u8) -> Self {
        Self((self.0 & !Self::CAVEATS_MASK) | (((caveats as u32) & 0xFF) << 10))
    }

    /// Sets one or more caveat bits using aligned masks (e.g. `DataClassification::CAVEAT_PII`).
    pub const fn with_caveat_mask(self, caveat_mask: u32) -> Self {
        Self(self.0 | (caveat_mask & Self::CAVEATS_MASK))
    }

    /// Sets a typed caveat flag.
    pub const fn with_caveat(self, caveat: Caveat) -> Self {
        self.with_caveat_mask(caveat.bit())
    }

    /// Clears a caveat bit mask.
    pub const fn without_caveat_mask(self, caveat_mask: u32) -> Self {
        Self(self.0 & !(caveat_mask & Self::CAVEATS_MASK))
    }

    /// Checks whether any bit in `caveat_mask` (aligned to bits 10..=17) is set.
    pub const fn has_caveat_mask(self, caveat_mask: u32) -> bool {
        (self.0 & caveat_mask & Self::CAVEATS_MASK) != 0
    }

    /// Checks whether a typed caveat flag is set.
    pub const fn has_caveat(self, caveat: Caveat) -> bool {
        self.has_caveat_mask(caveat.bit())
    }

    pub const fn with_tlp_raw(self, tlp: u8) -> Self {
        Self((self.0 & !Self::TLP_MASK) | (((tlp as u32) & 0x7) << 18))
    }

    pub const fn with_tlp(self, tlp: Tlp) -> Self {
        self.with_tlp_raw(tlp.as_u8())
    }

    pub const fn with_ttl_raw(self, ttl: u8) -> Self {
        Self((self.0 & !Self::TTL_MASK) | (((ttl as u32) & 0x7) << 21))
    }

    pub const fn with_ttl(self, ttl: Ttl) -> Self {
        self.with_ttl_raw(ttl.as_u8())
    }

    /// High-Water-Mark (HWM) merge logic:
    /// - `MAX()` for Sensitivity, Impact, TLP, and TTL (active 0..=5 dominates Historical 6)
    /// - `MIN()` for Origin and Integrity (lowest assurance dominates)
    /// - Bitwise `OR` for Caveats
    pub const fn merge(self, other: Self) -> Self {
        let s = max_u8(self.sensitivity_raw(), other.sensitivity_raw()) as u32;
        let i = min_u8(self.integrity_raw(), other.integrity_raw()) as u32;
        let im = max_u8(self.impact_raw(), other.impact_raw()) as u32;
        let o = min_u8(self.origin_raw(), other.origin_raw()) as u32;
        let c = (self.caveats_raw() | other.caveats_raw()) as u32;
        let t = max_u8(self.tlp_raw(), other.tlp_raw()) as u32;

        let self_ttl = self.ttl_raw();
        let other_ttl = other.ttl_raw();
        let tt = if self_ttl == 6 && other_ttl == 6 {
            6
        } else if self_ttl == 6 {
            other_ttl
        } else if other_ttl == 6 {
            self_ttl
        } else {
            max_u8(self_ttl, other_ttl)
        } as u32;

        let result = (s & 0x7)
            | ((i & 0x3) << 3)
            | ((im & 0x3) << 5)
            | ((o & 0x7) << 7)
            | ((c & 0xFF) << 10)
            | ((t & 0x7) << 18)
            | ((tt & 0x7) << 21);

        Self(result)
    }
}

const fn max_u8(a: u8, b: u8) -> u8 {
    if a > b { a } else { b }
}

const fn min_u8(a: u8, b: u8) -> u8 {
    if a < b { a } else { b }
}

impl DataClassification {
    /// Decodes all 7 dimensions and caveat flags into a serializable view
    /// suitable for Rego policy evaluation and cross-language FFI/WASM bridges.
    pub fn decode(self) -> DecodedClassification {
        DecodedClassification::from(self)
    }
}

/// Decoded, human- and Rego-friendly representation of a 32-bit `DataClassification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedClassification {
    pub raw: u32,
    pub sensitivity: u8,
    pub integrity: u8,
    pub impact: u8,
    pub origin: u8,
    pub caveats: u8,
    pub caveat_flags: Vec<String>,
    pub tlp: u8,
    pub ttl: u8,
}

impl From<DataClassification> for DecodedClassification {
    fn from(dc: DataClassification) -> Self {
        let mut caveat_flags = Vec::new();
        if dc.has_caveat(Caveat::Pii) {
            caveat_flags.push("pii".to_string());
        }
        if dc.has_caveat(Caveat::SpiPhi) {
            caveat_flags.push("spi_phi".to_string());
        }
        if dc.has_caveat(Caveat::FinancialPci) {
            caveat_flags.push("financial_pci".to_string());
        }
        if dc.has_caveat(Caveat::AuthSecret) {
            caveat_flags.push("auth_secret".to_string());
        }
        if dc.has_caveat(Caveat::ExportControl) {
            caveat_flags.push("export_control".to_string());
        }
        if dc.has_caveat(Caveat::LegalHold) {
            caveat_flags.push("legal_hold".to_string());
        }
        if dc.has_caveat(Caveat::SafetyCritical) {
            caveat_flags.push("safety_critical".to_string());
        }
        if dc.has_caveat(Caveat::AuditEvidence) {
            caveat_flags.push("audit_evidence".to_string());
        }

        Self {
            raw: dc.value(),
            sensitivity: dc.sensitivity_raw(),
            integrity: dc.integrity_raw(),
            impact: dc.impact_raw(),
            origin: dc.origin_raw(),
            caveats: dc.caveats_raw(),
            caveat_flags,
            tlp: dc.tlp_raw(),
            ttl: dc.ttl_raw(),
        }
    }
}

impl From<u32> for DataClassification {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<DataClassification> for u32 {
    fn from(value: DataClassification) -> Self {
        value.0
    }
}

impl fmt::Display for DataClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DataClassification(value: {}, sensitivity: {}, origin: {}, integrity: {}, impact: {}, caveats: 0x{:X}, tlp: {}, ttl: {})",
            self.0,
            self.sensitivity_raw(),
            self.origin_raw(),
            self.integrity_raw(),
            self.impact_raw(),
            self.caveats_raw(),
            self.tlp_raw(),
            self.ttl_raw(),
        )
    }
}

impl Serialize for DataClassification {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for DataClassification {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ClassificationVisitor;

        impl<'de> Visitor<'de> for ClassificationVisitor {
            type Value = DataClassification;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a u32, a {\"value\": u32} map, a [u32] list, or null")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(DataClassification)
                    .map_err(|_| E::custom(format!("classification value out of u32 range: {v}")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u32::try_from(v)
                    .map(DataClassification)
                    .map_err(|_| E::custom(format!("classification value out of u32 range: {v}")))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(DataClassification::ZERO)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(DataClassification::ZERO)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first: Option<u32> = seq.next_element()?;
                while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                Ok(DataClassification(first.unwrap_or(0)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut value = 0u32;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "value" {
                        value = map.next_value()?;
                    } else {
                        let _: de::IgnoredAny = map.next_value()?;
                    }
                }
                Ok(DataClassification(value))
            }
        }

        deserializer.deserialize_any(ClassificationVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_layout_matches_dart_vector() {
        let dc = DataClassification::ZERO
            .with_sensitivity(Sensitivity::TopSecret) // 5 -> bits 0..2
            .with_integrity(Integrity::SignedImmutable) // 2 -> bits 3..4
            .with_impact(Impact::High) // 3 -> bits 5..6
            .with_origin(Origin::ControlPlane) // 4 -> bits 7..9
            .with_caveat(Caveat::Pii) // bit 10
            .with_caveat(Caveat::AuditEvidence) // bit 17
            .with_tlp(Tlp::AmberStrict) // 3 -> bits 18..20
            .with_ttl(Ttl::MultiYear); // 4 -> bits 21..23

        let expected: u32 = 5
            | (2 << 3)
            | (3 << 5)
            | (4 << 7)
            | (1 << 10)
            | (1 << 17)
            | (3 << 18)
            | (4 << 21);

        assert_eq!(dc.value(), expected);
        assert_eq!(dc.sensitivity(), Some(Sensitivity::TopSecret));
        assert_eq!(dc.integrity(), Integrity::SignedImmutable);
        assert_eq!(dc.impact(), Impact::High);
        assert_eq!(dc.origin(), Some(Origin::ControlPlane));
        assert!(dc.has_caveat(Caveat::Pii));
        assert!(dc.has_caveat(Caveat::AuditEvidence));
        assert!(!dc.has_caveat(Caveat::FinancialPci));
        assert_eq!(dc.caveats_raw(), 0x81);
        assert_eq!(dc.tlp(), Some(Tlp::AmberStrict));
        assert_eq!(dc.ttl(), Ttl::MultiYear);
    }

    #[test]
    fn hwm_merge_semantics() {
        let a = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Internal)
            .with_integrity(Integrity::HardwareSealed)
            .with_impact(Impact::Low)
            .with_origin(Origin::ControlPlane)
            .with_caveat(Caveat::Pii)
            .with_tlp(Tlp::Green)
            .with_ttl(Ttl::Operational);

        let b = DataClassification::ZERO
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::TransportVerified)
            .with_impact(Impact::High)
            .with_origin(Origin::ThirdPartyExternal)
            .with_caveat(Caveat::FinancialPci)
            .with_tlp(Tlp::Red)
            .with_ttl(Ttl::MediumTerm);

        let merged = a.merge(b);
        assert_eq!(merged.sensitivity(), Some(Sensitivity::Restricted));
        assert_eq!(merged.integrity(), Integrity::TransportVerified);
        assert_eq!(merged.impact(), Impact::High);
        assert_eq!(merged.origin(), Some(Origin::ThirdPartyExternal));
        assert!(merged.has_caveat(Caveat::Pii));
        assert!(merged.has_caveat(Caveat::FinancialPci));
        assert_eq!(merged.tlp(), Some(Tlp::Red));
        assert_eq!(merged.ttl(), Ttl::MediumTerm);
    }

    #[test]
    fn hwm_merge_ttl_historical_rules() {
        let historical = DataClassification::ZERO.with_ttl(Ttl::Historical);
        let ephemeral = DataClassification::ZERO.with_ttl(Ttl::Ephemeral);
        let unknown = DataClassification::ZERO.with_ttl(Ttl::Unknown);

        assert_eq!(historical.merge(historical).ttl(), Ttl::Historical);
        assert_eq!(historical.merge(ephemeral).ttl(), Ttl::Ephemeral);
        assert_eq!(ephemeral.merge(historical).ttl(), Ttl::Ephemeral);
        assert_eq!(historical.merge(unknown).ttl(), Ttl::Unknown);
        assert_eq!(ephemeral.merge(unknown).ttl(), Ttl::Unknown);
    }

    #[test]
    fn json_deserialization_supports_canonical_and_legacy_shapes() {
        let canonical: DataClassification = serde_json::from_str("42").unwrap();
        let legacy_map: DataClassification = serde_json::from_str(r#"{"value": 42}"#).unwrap();
        let legacy_list: DataClassification = serde_json::from_str("[42]").unwrap();
        let null_val: DataClassification = serde_json::from_str("null").unwrap();

        assert_eq!(canonical.value(), 42);
        assert_eq!(legacy_map.value(), 42);
        assert_eq!(legacy_list.value(), 42);
        assert_eq!(null_val, DataClassification::ZERO);
        assert_eq!(serde_json::to_string(&canonical).unwrap(), "42");
    }
}
