/// Context, component and process level for governance
#[derive(Debug, Clone, PartialEq)]
pub enum Level {
    Context,
    Component,
    Process,
}

use std::fmt;

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Level::Context => write!(f, "context"),
            Level::Component => write!(f, "component"),
            Level::Process => write!(f, "process"),
        }
    }
}
