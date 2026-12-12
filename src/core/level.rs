use std::fmt;

use serde::{Deserialize, Serialize};

/// Context, component and process level for governance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Context,
    Component,
    Process,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Level::Context => write!(f, "context"),
            Level::Component => write!(f, "component"),
            Level::Process => write!(f, "process"),
        }
    }
}
