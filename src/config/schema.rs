//! Typed configuration values, schema descriptors, single-underscore `SOZU_*`
//! environment variable bindings, provenance metadata, and minimal `[core]` primitives.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

/// Redaction placeholder emitted in UI/diagnostic views for `secret = true` keys.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Supported scalar and homogeneous list types in Sozu TOML configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigValueType {
    Bool,
    Int,
    Float,
    String,
    StringList,
}

/// Dynamically typed configuration value used across schema descriptors, provenance, and FFI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConfigValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    StringList(Vec<String>),
}

impl ConfigValue {
    pub const fn value_type(&self) -> ConfigValueType {
        match self {
            Self::Bool(_) => ConfigValueType::Bool,
            Self::Int(_) => ConfigValueType::Int,
            Self::Float(_) => ConfigValueType::Float,
            Self::String(_) => ConfigValueType::String,
            Self::StringList(_) => ConfigValueType::StringList,
        }
    }

    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub const fn as_float(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            Self::Int(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_string_list(&self) -> Option<&[String]> {
        match self {
            Self::StringList(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn redacted() -> Self {
        Self::String(REDACTED_PLACEHOLDER.to_string())
    }

    /// Converts a `toml::Value` into a `ConfigValue` matching `expected`.
    pub fn from_toml_typed(
        val: &toml::Value,
        expected: ConfigValueType,
        key: &str,
        source_desc: &str,
    ) -> Result<Self, ConfigError> {
        match (expected, val) {
            (ConfigValueType::Bool, toml::Value::Boolean(b)) => Ok(Self::Bool(*b)),
            (ConfigValueType::Int, toml::Value::Integer(i)) => Ok(Self::Int(*i)),
            (ConfigValueType::Float, toml::Value::Float(f)) => Ok(Self::Float(*f)),
            (ConfigValueType::Float, toml::Value::Integer(i)) => Ok(Self::Float(*i as f64)),
            (ConfigValueType::String, toml::Value::String(s)) => Ok(Self::String(s.clone())),
            (ConfigValueType::StringList, toml::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    match item {
                        toml::Value::String(s) => out.push(s.clone()),
                        other => {
                            return Err(ConfigError::TypeMismatch {
                                key: key.to_string(),
                                source_desc: source_desc.to_string(),
                                expected,
                                actual: format!("array element {}", other.type_str()),
                            });
                        }
                    }
                }
                Ok(Self::StringList(out))
            }
            (_, other) => Err(ConfigError::TypeMismatch {
                key: key.to_string(),
                source_desc: source_desc.to_string(),
                expected,
                actual: other.type_str().to_string(),
            }),
        }
    }

    pub fn to_toml_value(&self) -> toml::Value {
        match self {
            Self::Bool(b) => toml::Value::Boolean(*b),
            Self::Int(i) => toml::Value::Integer(*i),
            Self::Float(f) => toml::Value::Float(*f),
            Self::String(s) => toml::Value::String(s.clone()),
            Self::StringList(list) => {
                toml::Value::Array(list.iter().cloned().map(toml::Value::String).collect())
            }
        }
    }

    /// Coerces a raw environment variable string according to `expected`.
    pub fn coerce_env_str(
        expected: ConfigValueType,
        raw: &str,
        env_var: &str,
        key: &str,
    ) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        match expected {
            ConfigValueType::Bool => match trimmed.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => Ok(Self::Bool(true)),
                "false" | "0" | "no" | "off" => Ok(Self::Bool(false)),
                _ => Err(ConfigError::InvalidEnvValue {
                    env_var: env_var.to_string(),
                    key: key.to_string(),
                    expected,
                    raw: raw.to_string(),
                    reason: "expected true/false/1/0/yes/no/on/off".into(),
                }),
            },
            ConfigValueType::Int => {
                trimmed
                    .parse::<i64>()
                    .map(Self::Int)
                    .map_err(|e| ConfigError::InvalidEnvValue {
                        env_var: env_var.to_string(),
                        key: key.to_string(),
                        expected,
                        raw: raw.to_string(),
                        reason: e.to_string(),
                    })
            }
            ConfigValueType::Float => {
                trimmed
                    .parse::<f64>()
                    .map(Self::Float)
                    .map_err(|e| ConfigError::InvalidEnvValue {
                        env_var: env_var.to_string(),
                        key: key.to_string(),
                        expected,
                        raw: raw.to_string(),
                        reason: e.to_string(),
                    })
            }
            ConfigValueType::String => Ok(Self::String(raw.to_string())),
            ConfigValueType::StringList => {
                let items = if trimmed.is_empty() {
                    Vec::new()
                } else {
                    trimmed
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                };
                Ok(Self::StringList(items))
            }
        }
    }
}

/// Validates that an environment variable follows the strict single-underscore `SOZU_*` rule:
/// - Must start with `SOZU_`
/// - Must contain only uppercase ASCII `[A-Z0-9_]`
/// - Must NEVER contain double underscores (`__`) or trailing underscores
pub fn validate_env_var_name(name: &str) -> Result<(), ConfigError> {
    if !name.starts_with("SOZU_") || name.len() <= 5 {
        return Err(ConfigError::InvalidEnvVarName {
            name: name.to_string(),
            reason: "must start with 'SOZU_' followed by at least one character",
        });
    }
    if name.contains("__") {
        return Err(ConfigError::InvalidEnvVarName {
            name: name.to_string(),
            reason: "double underscores ('__') are forbidden; use single-underscore SNAKE_CASE",
        });
    }
    if name.ends_with('_') {
        return Err(ConfigError::InvalidEnvVarName {
            name: name.to_string(),
            reason: "must not end with an underscore",
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ConfigError::InvalidEnvVarName {
            name: name.to_string(),
            reason: "must contain only uppercase ASCII letters, digits, and single underscores",
        });
    }
    Ok(())
}

/// Explicit schema-driven binding from a single-underscore `SOZU_*` env var to a dotted TOML key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvBinding {
    pub env_var: String,
    pub key: String,
    pub value_type: ConfigValueType,
}

/// Provenance layer identifying where a resolved configuration value originated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum SourceKind {
    Default,
    Inherited(PathBuf),
    System(PathBuf),
    Workspace(PathBuf),
    UserBase(PathBuf),
    UserUiDelta(PathBuf),
    Env(String),
}

impl SourceKind {
    pub fn detail_str(&self) -> String {
        match self {
            Self::Default => String::new(),
            Self::Inherited(p)
            | Self::System(p)
            | Self::Workspace(p)
            | Self::UserBase(p)
            | Self::UserUiDelta(p) => p.to_string_lossy().into_owned(),
            Self::Env(var) => var.clone(),
        }
    }
}

/// Declarative metadata for a single dotted configuration key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigKeyDescriptor {
    pub key: String,
    pub value_type: ConfigValueType,
    pub default_value: ConfigValue,
    pub env_var: Option<String>,
    pub ui_editable: bool,
    pub secret: bool,
    pub description: String,
}

impl ConfigKeyDescriptor {
    pub fn new(key: impl Into<String>, default_value: ConfigValue) -> Self {
        let value_type = default_value.value_type();
        Self {
            key: key.into(),
            value_type,
            default_value,
            env_var: None,
            ui_editable: false,
            secret: false,
            description: String::new(),
        }
    }

    pub fn with_env(mut self, env_var: impl Into<String>) -> Self {
        self.env_var = Some(env_var.into());
        self
    }

    pub fn ui_editable(mut self, editable: bool) -> Self {
        self.ui_editable = editable && !self.secret;
        self
    }

    pub fn secret(mut self, is_secret: bool) -> Self {
        self.secret = is_secret;
        if is_secret {
            self.ui_editable = false;
        }
        self
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }
}

/// Resolved value, inherited fallback, and provenance metadata for a single key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedConfigEntry {
    pub key: String,
    pub value_type: ConfigValueType,
    pub effective_value: ConfigValue,
    pub inherited_value: ConfigValue,
    pub source: SourceKind,
    pub env_locked: bool,
    pub ui_editable: bool,
    pub secret: bool,
    pub description: String,
}

impl ResolvedConfigEntry {
    pub fn redacted_clone(&self) -> Self {
        let mut out = self.clone();
        if out.secret {
            out.effective_value = ConfigValue::redacted();
            out.inherited_value = ConfigValue::redacted();
        }
        out
    }
}

/// Active resolved file paths across the configuration precedence stack.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigLayerPaths {
    pub system_path: Option<PathBuf>,
    pub workspace_path: Option<PathBuf>,
    pub user_base_path: Option<PathBuf>,
    pub user_delta_path: Option<PathBuf>,
}

/// Minimal generic `[core.policy]` settings shared across all Sozu products.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorePolicyConfig {
    pub include_builtins: bool,
    pub severity_threshold: String,
}

impl Default for CorePolicyConfig {
    fn default() -> Self {
        Self {
            include_builtins: true,
            severity_threshold: "info".into(),
        }
    }
}

/// Minimal generic `[core.format]` settings shared across all Sozu products.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreFormatConfig {
    pub canonical_sort: bool,
}

impl Default for CoreFormatConfig {
    fn default() -> Self {
        Self {
            canonical_sort: true,
        }
    }
}

/// Minimal generic `[core]` configuration primitives (`LGPL-3.0-only`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreConfig {
    pub log_level: String,
    pub profile: String,
    pub policy: CorePolicyConfig,
    pub format: CoreFormatConfig,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            profile: "default".into(),
            policy: CorePolicyConfig::default(),
            format: CoreFormatConfig::default(),
        }
    }
}

impl CoreConfig {
    pub fn descriptors() -> Vec<ConfigKeyDescriptor> {
        vec![
            ConfigKeyDescriptor::new("core.log_level", ConfigValue::String("info".into()))
                .with_env("SOZU_LOG_LEVEL")
                .with_description("Diagnostic log verbosity (trace, debug, info, warn, error)"),
            ConfigKeyDescriptor::new("core.profile", ConfigValue::String("default".into()))
                .with_env("SOZU_PROFILE")
                .with_description("Active configuration profile name"),
            ConfigKeyDescriptor::new("core.policy.include_builtins", ConfigValue::Bool(true))
                .ui_editable(true)
                .with_env("SOZU_POLICY_INCLUDE_BUILTINS")
                .with_description("Include bundled starter Rego v1 security policies"),
            ConfigKeyDescriptor::new(
                "core.policy.severity_threshold",
                ConfigValue::String("info".into()),
            )
            .ui_editable(true)
            .with_env("SOZU_POLICY_SEVERITY_THRESHOLD")
            .with_description("Minimum violation severity surfaced by default"),
            ConfigKeyDescriptor::new("core.format.canonical_sort", ConfigValue::Bool(true))
                .ui_editable(true)
                .with_env("SOZU_FORMAT_CANONICAL_SORT")
                .with_description("Canonically sort entities and slugs when formatting textproto"),
        ]
    }

    pub fn apply_values(&mut self, values: &BTreeMap<String, ConfigValue>) {
        if let Some(v) = values.get("core.log_level").and_then(ConfigValue::as_str) {
            self.log_level = v.to_string();
        }
        if let Some(v) = values.get("core.profile").and_then(ConfigValue::as_str) {
            self.profile = v.to_string();
        }
        if let Some(v) = values
            .get("core.policy.include_builtins")
            .and_then(ConfigValue::as_bool)
        {
            self.policy.include_builtins = v;
        }
        if let Some(v) = values
            .get("core.policy.severity_threshold")
            .and_then(ConfigValue::as_str)
        {
            self.policy.severity_threshold = v.to_string();
        }
        if let Some(v) = values
            .get("core.format.canonical_sort")
            .and_then(ConfigValue::as_bool)
        {
            self.format.canonical_sort = v;
        }
    }
}

/// Extension hook implemented by downstream application crates
/// so application-specific schemas and secrets remain strictly in their owning repositories.
pub trait ConfigExtension: Default + Clone {
    fn descriptors() -> Vec<ConfigKeyDescriptor>;

    fn env_bindings() -> Vec<EnvBinding> {
        Self::descriptors()
            .into_iter()
            .filter_map(|d| {
                d.env_var.map(|env_var| EnvBinding {
                    env_var,
                    key: d.key,
                    value_type: d.value_type,
                })
            })
            .collect()
    }

    fn apply_values(&mut self, values: &BTreeMap<String, ConfigValue>) -> Result<(), ConfigError>;

    /// Optional custom post-binding environment hook allowing extensions to record custom
    /// single-underscore `SOZU_*` overrides directly onto `entries`.
    fn apply_env(
        &mut self,
        _env: &BTreeMap<String, String>,
        _entries: &mut BTreeMap<String, ResolvedConfigEntry>,
    ) -> Result<(), ConfigError> {
        Ok(())
    }
}

/// Unit extension for callers resolving `[core.*]` primitives without a product extension.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoExtension;

impl ConfigExtension for NoExtension {
    fn descriptors() -> Vec<ConfigKeyDescriptor> {
        Vec::new()
    }

    fn apply_values(&mut self, _values: &BTreeMap<String, ConfigValue>) -> Result<(), ConfigError> {
        Ok(())
    }
}

/// Generic layered configuration container pairing `[core]` primitives with extension `E`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SozuConfig<E = NoExtension> {
    pub core: CoreConfig,
    pub extension: E,
}

/// Complete resolution result including typed `SozuConfig<E>`, per-key provenance, layer paths,
/// and non-fatal diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedConfig<E = NoExtension> {
    pub config: SozuConfig<E>,
    pub entries: BTreeMap<String, ResolvedConfigEntry>,
    pub layer_paths: ConfigLayerPaths,
    pub diagnostics: Vec<String>,
}

impl<E> ResolvedConfig<E> {
    /// Returns deterministically ordered provenance entries with all `secret = true` values redacted.
    pub fn public_entries(&self) -> Vec<ResolvedConfigEntry> {
        self.entries
            .values()
            .map(ResolvedConfigEntry::redacted_clone)
            .collect()
    }
}
