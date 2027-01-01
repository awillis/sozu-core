//! Normalized behavioral `Interaction` model types (0.1.4+):
//! `Interaction`, `IntendedPath`, `IntendedStep`, `InteractionLink`, `InteractionSizeTier`,
//! `HwmIsolationMode`, `InteractionReviewStatus`, `StencilRef`, and lossless v1→v2 upgrade.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::core::classification::{Classification, EntityProvenance};
use crate::core::governance::Governance;

/// Working-memory-bounded size tier for an `Interaction`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum InteractionSizeTier {
    #[default]
    Unspecified = 0,
    Small = 1,     // 2..=4 nodes
    Medium = 2,    // 5..=7 nodes
    Large = 3,     // 8..=10 nodes
    Oversized = 4, // >10 nodes (soft warning)
}

impl InteractionSizeTier {
    pub const fn from_node_count(count: usize) -> Self {
        match count {
            0..=4 => Self::Small,
            5..=7 => Self::Medium,
            8..=10 => Self::Large,
            _ => Self::Oversized,
        }
    }
}

/// Shared-node high-water-mark (HWM) isolation mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum HwmIsolationMode {
    #[default]
    Unspecified = 0,
    PassThrough = 1,
    Isolated = 2,
}

/// Systematic review queue status for an `Interaction`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum InteractionReviewStatus {
    #[default]
    Unspecified = 0,
    Unreviewed = 1,
    InReview = 2,
    Reviewed = 3,
    Stale = 4,
}

/// Reference to a stencil definition in an attached stencil library.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StencilRef {
    pub library_id: String,
    pub stencil_id: String,
    #[serde(default)]
    pub version: String,
}

/// Ordered step inside a named `IntendedPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntendedStep {
    pub step_order: u32,
    pub flow_id: String,
    #[serde(default)]
    pub annotation: String,
    #[serde(default)]
    pub provenance: EntityProvenance,
}

/// Named behavioral path annotated by human or AI over an `Interaction`'s structural `flow_ids`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntendedPath {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub steps: Vec<IntendedStep>,
}

/// Directed link between two `Interaction`s forming a cycle-checked Interaction DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionLink {
    pub id: String,
    pub source_interaction_id: String,
    pub target_interaction_id: String,
    #[serde(default)]
    pub shared_entity_ids: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// Bite-sized behavioral view over normalized model-canonical `Node`s and `Flow`s.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interaction {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub flow_ids: Vec<String>,
    #[serde(default)]
    pub intended_paths: Vec<IntendedPath>,
    #[serde(default)]
    pub suppress_size_warning: bool,
    #[serde(default)]
    pub review_status: InteractionReviewStatus,
    #[serde(default)]
    pub reviewed_content_sha256: String,
    #[serde(default)]
    pub classification: Classification,
    #[serde(default)]
    pub governance: Vec<Governance>,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
}

impl Interaction {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            ..Default::default()
        }
    }

    /// Computes the working-memory size tier from unique `node_ids`.
    pub fn size_tier(&self) -> InteractionSizeTier {
        let unique: BTreeSet<&str> = self.node_ids.iter().map(String::as_str).collect();
        InteractionSizeTier::from_node_count(unique.len())
    }

    /// Returns the sorted canonical set of unique `flow_ids` defining this `Interaction`'s identity.
    pub fn canonical_flow_set(&self) -> BTreeSet<String> {
        self.flow_ids.iter().cloned().collect()
    }
}
