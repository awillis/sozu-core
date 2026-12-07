use std::fmt;

/// A flow describes a communication path between two nodes.
/// If data is bidirectional, two separate flows should be instantiated.
#[derive(Debug, Clone)]
pub struct Flow {
    pub id: String,
    pub name: String,
    pub flow_type: FlowType,
    pub source: String,
    pub target: String,
    pub attributes: FlowAttributes,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FlowType {
    Data,
    Control,
}

impl fmt::Display for FlowType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowType::Data => write!(f, "data"),
            FlowType::Control => write!(f, "control"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FlowAttributes {
    pub direction: Direction,
    pub auth_required: bool,
    pub authorized_users: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Direction {
    #[default]
    Inbound,
    Outbound,
    Bidirectional,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Inbound => write!(f, "inbound"),
            Direction::Outbound => write!(f, "outbound"),
            Direction::Bidirectional => write!(f, "bidirectional"),
        }
    }
}

impl Flow {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        flow_type: FlowType,
        source: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            flow_type,
            source: source.into(),
            target: target.into(),
            attributes: FlowAttributes::default(),
        }
    }
}
