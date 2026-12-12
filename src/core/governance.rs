use serde::{Deserialize, Serialize};

use super::level::Level;
use crate::core::boundary::BoundaryType;
use crate::core::classification::DataClassification;
use crate::core::flow::FlowType;

/// Governance defines the policy rules that apply to stencil objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Governance {
    pub level: Level,
    #[serde(default)]
    pub rules: Vec<GovernanceRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceRule {
    pub rule_type: RuleType,
    pub target: RuleTarget,
    pub policy: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleType {
    Confidentiality,
    Provenance,
    Context,
    Flow,
    Boundary,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    Node(DataClassification),
    Flow(FlowType),
    FlowCategory(i32),
    Boundary(BoundaryType),
}

impl Governance {
    pub fn new(level: Level) -> Self {
        Self {
            level,
            rules: Vec::new(),
        }
    }

    pub fn add_rule(&mut self, rule: GovernanceRule) {
        self.rules.push(rule);
    }
}
