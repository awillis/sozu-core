use super::level::Level;
use crate::core::node::DataClassification;
use crate::core::flow::FlowType;
use crate::core::boundary::BoundaryType;

/// Governance defines the policy rules that apply to stencil objects.
#[derive(Debug, Clone)]
pub struct Governance {
    pub level: Level,
    pub rules: Vec<GovernanceRule>,
}

#[derive(Debug, Clone)]
pub struct GovernanceRule {
    pub rule_type: RuleType,
    pub target: RuleTarget,
    pub policy: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuleType {
    Confidentiality,
    Provenance,
    Context,
    Flow,
    Boundary,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuleTarget {
    Node(DataClassification),
    Flow(FlowType),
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
