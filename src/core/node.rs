use std::fmt;

/// A node represents a system component in the diagram.
/// Nodes are the entities that produce, consume, or transform data.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub node_type: NodeType,
    pub attributes: NodeAttributes,
}

#[derive(Debug, Clone, PartialEq)]
pub enum NodeType {
    Compute,
    Data,
    Application,
    Service,
    Other(String),
}

impl fmt::Display for NodeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeType::Compute => write!(f, "compute"),
            NodeType::Data => write!(f, "data"),
            NodeType::Application => write!(f, "application"),
            NodeType::Service => write!(f, "service"),
            NodeType::Other(s) => write!(f, "{}", s),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NodeAttributes {
    pub data_classification: Option<DataClassification>,
    pub data_provenance: Option<DataProvenance>,
    pub data_context: Option<DataContext>,
    pub data_sensitivity: Option<DataSensitivity>,
    pub authorized_users: Option<String>,
    pub description: String,
}

impl Default for NodeAttributes {
    fn default() -> Self {
        Self {
            data_classification: None,
            data_provenance: None,
            data_context: None,
            data_sensitivity: None,
            authorized_users: None,
            description: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DataClassification {
    Unknown,
    Configuration,
    Credential,
    Content,
    Metadata,
    Log,
}

impl fmt::Display for DataClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DataClassification::Unknown => write!(f, "unknown"),
            DataClassification::Configuration => write!(f, "configuration"),
            DataClassification::Credential => write!(f, "credential"),
            DataClassification::Content => write!(f, "content"),
            DataClassification::Metadata => write!(f, "metadata"),
            DataClassification::Log => write!(f, "log"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DataProvenance {
    Unknown,
    OwnerOperator,
    ThirdParty,
    Public,
    User,
}

impl fmt::Display for DataProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DataProvenance::Unknown => write!(f, "unknown"),
            DataProvenance::OwnerOperator => write!(f, "owner-operator"),
            DataProvenance::ThirdParty => write!(f, "third-party"),
            DataProvenance::Public => write!(f, "public"),
            DataProvenance::User => write!(f, "user"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DataSensitivity {
    Unknown,
    Public,
    Internal,
    Confidential,
    Secret(u8),
}

impl Default for DataSensitivity {
    fn default() -> Self {
        DataSensitivity::Unknown
    }
}

impl fmt::Display for DataSensitivity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DataSensitivity::Unknown => write!(f, "unknown"),
            DataSensitivity::Public => write!(f, "public"),
            DataSensitivity::Internal => write!(f, "internal"),
            DataSensitivity::Confidential => write!(f, "confidential"),
            DataSensitivity::Secret(n) => write!(f, "secret({})", n),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DataContext {
    Unknown,
    Configuration,
    Credential,
    Content,
    Metadata,
    Log,
}

impl Default for DataContext {
    fn default() -> Self {
        DataContext::Unknown
    }
}

impl fmt::Display for DataContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DataContext::Unknown => write!(f, "unknown"),
            DataContext::Configuration => write!(f, "configuration"),
            DataContext::Credential => write!(f, "credential"),
            DataContext::Content => write!(f, "content"),
            DataContext::Metadata => write!(f, "metadata"),
            DataContext::Log => write!(f, "log"),
        }
    }
}

impl Node {
    pub fn new(id: impl Into<String>, name: impl Into<String>, node_type: NodeType) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            node_type,
            attributes: NodeAttributes::default(),
        }
    }
}
