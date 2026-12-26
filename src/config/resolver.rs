//! Layered configuration resolver, per-key provenance tracker, and sparse UI delta patcher.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::path::PathBuf;

use crate::config::loader::{
    apply_sparse_toml_edits, discover_config_paths, load_toml_layer_with_extends,
    ConfigSourceLoader, MemoryConfigLoader,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::config::loader::{write_sparse_user_delta_atomic, FsConfigLoader};
use crate::config::schema::{
    validate_env_var_name, ConfigExtension, ConfigKeyDescriptor, ConfigValue, CoreConfig,
    NoExtension, ResolvedConfig, ResolvedConfigEntry, SourceKind, SozuConfig,
};
use crate::config::ConfigError;

/// Reserved process/loader environment variables recognized outside per-key schema descriptors.
const RESERVED_LOADER_ENV_VARS: &[&str] =
    &["SOZU_CONFIG", "SOZU_FFI_PATH", "SOZU_FFI_LIBRARY_PATH"];

/// Resolution context controlling workspace discovery, explicit file overrides, and env overlays.
#[derive(Debug, Clone, Default)]
pub struct ResolveOptions {
    pub workspace_dir: Option<PathBuf>,
    pub base_config_path: Option<PathBuf>,
    pub user_base_path: Option<PathBuf>,
    pub user_delta_path: Option<PathBuf>,
    pub disable_env_overrides: bool,
    /// Optional explicit environment map (used in unit tests and WASM; defaults to `std::env::vars()` on host).
    pub env_override_map: Option<BTreeMap<String, String>>,
}

impl ResolveOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_workspace_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.workspace_dir = Some(dir.into());
        self
    }

    pub fn with_base_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.base_config_path = Some(path.into());
        self
    }

    pub fn with_user_base_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.user_base_path = Some(path.into());
        self
    }

    pub fn with_user_delta_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.user_delta_path = Some(path.into());
        self
    }

    pub fn without_env_overrides(mut self) -> Self {
        self.disable_env_overrides = true;
        self
    }

    pub fn with_env_map(mut self, env: BTreeMap<String, String>) -> Self {
        self.env_override_map = Some(env);
        self
    }

    pub(crate) fn effective_env(&self) -> BTreeMap<String, String> {
        if let Some(ref map) = self.env_override_map {
            return map.clone();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::env::vars().collect()
        }
        #[cfg(target_arch = "wasm32")]
        {
            BTreeMap::new()
        }
    }
}

fn build_descriptor_map(
    extension_descriptors: &[ConfigKeyDescriptor],
) -> Result<BTreeMap<String, ConfigKeyDescriptor>, ConfigError> {
    let mut map = BTreeMap::new();
    for desc in CoreConfig::descriptors()
        .into_iter()
        .chain(extension_descriptors.iter().cloned())
    {
        if let Some(ref env_var) = desc.env_var {
            validate_env_var_name(env_var)?;
        }
        if map.insert(desc.key.clone(), desc.clone()).is_some() {
            return Err(ConfigError::DuplicateDescriptor(desc.key));
        }
    }
    Ok(map)
}

/// Resolves `[core.*]` + `extension_descriptors` against an injectable [`ConfigSourceLoader`].
pub fn resolve_with_descriptors_and_loader<L: ConfigSourceLoader>(
    extension_descriptors: &[ConfigKeyDescriptor],
    options: &ResolveOptions,
    loader: &L,
) -> Result<ResolvedConfig<NoExtension>, ConfigError> {
    let descriptors = build_descriptor_map(extension_descriptors)?;
    let env = options.effective_env();

    let (layers, layer_paths) = discover_config_paths(
        options.workspace_dir.as_deref(),
        options.base_config_path.as_deref(),
        options.user_base_path.as_deref(),
        options.user_delta_path.as_deref(),
        &env,
    )?;

    let mut diagnostics = Vec::new();

    // Layer 1: Default
    let mut entries: BTreeMap<String, ResolvedConfigEntry> = descriptors
        .iter()
        .map(|(k, d)| {
            (
                k.clone(),
                ResolvedConfigEntry {
                    key: k.clone(),
                    value_type: d.value_type,
                    effective_value: d.default_value.clone(),
                    inherited_value: d.default_value.clone(),
                    source: SourceKind::Default,
                    env_locked: false,
                    ui_editable: d.ui_editable && !d.secret,
                    secret: d.secret,
                    description: d.description.clone(),
                },
            )
        })
        .collect();

    // Layers 2..=6: File layers (with recursive `extends` evaluated depth-first per file)
    let mut snapshotted_inherited = false;
    for (layer_kind, path) in &layers {
        let is_ui_delta = matches!(layer_kind, SourceKind::UserUiDelta(_));
        if is_ui_delta && !snapshotted_inherited {
            for entry in entries.values_mut() {
                entry.inherited_value = entry.effective_value.clone();
            }
            snapshotted_inherited = true;
        }

        let atoms = load_toml_layer_with_extends(loader, path, layer_kind.clone())?;
        for atom in atoms {
            let Some(desc) = descriptors.get(&atom.key) else {
                diagnostics.push(format!(
                    "ignoring unknown key '{}' in '{}'",
                    atom.key,
                    atom.source.detail_str()
                ));
                continue;
            };

            if is_ui_delta && desc.secret {
                diagnostics.push(format!(
                    "ignoring secret key '{}' found in UI delta '{}'",
                    atom.key,
                    path.display()
                ));
                continue;
            }

            let typed = ConfigValue::from_toml_typed(
                &atom.value,
                desc.value_type,
                &atom.key,
                &atom.source.detail_str(),
            )?;
            if let Some(entry) = entries.get_mut(&atom.key) {
                entry.effective_value = typed;
                entry.source = atom.source;
            }
        }
    }

    if !snapshotted_inherited {
        for entry in entries.values_mut() {
            entry.inherited_value = entry.effective_value.clone();
        }
    }

    // Layer 7: Schema-driven single-underscore `SOZU_*` environment variables
    if !options.disable_env_overrides {
        let mut known_env_vars: BTreeSet<&str> = RESERVED_LOADER_ENV_VARS.iter().copied().collect();

        for desc in descriptors.values() {
            let Some(ref var_name) = desc.env_var else {
                continue;
            };
            known_env_vars.insert(var_name.as_str());
            if let Some(raw_val) = env.get(var_name) {
                let coerced =
                    ConfigValue::coerce_env_str(desc.value_type, raw_val, var_name, &desc.key)?;
                if let Some(entry) = entries.get_mut(&desc.key) {
                    entry.effective_value = coerced;
                    entry.source = SourceKind::Env(var_name.clone());
                    entry.env_locked = true;
                }
            }
        }

        // Surface mistyped or forbidden double-underscore `SOZU_*` env vars in diagnostics
        for env_key in env.keys() {
            if env_key.starts_with("SOZU_") && !known_env_vars.contains(env_key.as_str()) {
                if env_key.contains("__") {
                    diagnostics.push(format!(
                        "environment variable '{env_key}' uses forbidden double underscores ('__'); use single-underscore SNAKE_CASE"
                    ));
                } else {
                    diagnostics.push(format!(
                        "unrecognized SOZU_* environment variable '{env_key}' ignored"
                    ));
                }
            }
        }
    }

    let values_map: BTreeMap<String, ConfigValue> = entries
        .iter()
        .map(|(k, e)| (k.clone(), e.effective_value.clone()))
        .collect();

    let mut core = CoreConfig::default();
    core.apply_values(&values_map);

    Ok(ResolvedConfig {
        config: SozuConfig {
            core,
            extension: NoExtension,
        },
        entries,
        layer_paths,
        diagnostics,
    })
}

/// Resolves `[core.*]` + `extension_descriptors` against the host filesystem (`std::fs`) on native targets
/// or pure defaults/env on `wasm32`.
pub fn resolve_with_descriptors(
    extension_descriptors: &[ConfigKeyDescriptor],
    options: &ResolveOptions,
) -> Result<ResolvedConfig<NoExtension>, ConfigError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        resolve_with_descriptors_and_loader(extension_descriptors, options, &FsConfigLoader)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let loader = MemoryConfigLoader::new();
        resolve_with_descriptors_and_loader(extension_descriptors, options, &loader)
    }
}

fn validate_patch_requests(
    descriptors: &BTreeMap<String, ConfigKeyDescriptor>,
    updates: &BTreeMap<String, ConfigValue>,
    reset_keys: &[String],
) -> Result<(), ConfigError> {
    for (key, val) in updates {
        let desc = descriptors
            .get(key)
            .ok_or_else(|| ConfigError::UnknownKey(key.clone()))?;
        if desc.secret {
            return Err(ConfigError::NonEditableKey {
                key: key.clone(),
                reason: "secret keys cannot be modified or persisted via UI settings",
            });
        }
        if !desc.ui_editable {
            return Err(ConfigError::NonEditableKey {
                key: key.clone(),
                reason: "key is not marked ui_editable",
            });
        }
        if val.value_type() != desc.value_type {
            return Err(ConfigError::TypeMismatch {
                key: key.clone(),
                source_desc: "patch_user_config".into(),
                expected: desc.value_type,
                actual: format!("{:?}", val.value_type()),
            });
        }
    }

    for key in reset_keys {
        let desc = descriptors
            .get(key)
            .ok_or_else(|| ConfigError::UnknownKey(key.clone()))?;
        if desc.secret {
            return Err(ConfigError::NonEditableKey {
                key: key.clone(),
                reason: "secret keys cannot be modified via UI settings",
            });
        }
        if !desc.ui_editable {
            return Err(ConfigError::NonEditableKey {
                key: key.clone(),
                reason: "key is not marked ui_editable",
            });
        }
    }

    Ok(())
}

/// Applies sparse UI delta updates/resets onto a [`MemoryConfigLoader`] and returns the re-resolved config.
pub fn patch_user_config_with_loader(
    extension_descriptors: &[ConfigKeyDescriptor],
    options: &ResolveOptions,
    loader: &mut MemoryConfigLoader,
    updates: &BTreeMap<String, ConfigValue>,
    reset_keys: &[String],
) -> Result<ResolvedConfig<NoExtension>, ConfigError> {
    let descriptors = build_descriptor_map(extension_descriptors)?;
    validate_patch_requests(&descriptors, updates, reset_keys)?;

    let env = options.effective_env();
    let (_layers, layer_paths) = discover_config_paths(
        options.workspace_dir.as_deref(),
        options.base_config_path.as_deref(),
        options.user_base_path.as_deref(),
        options.user_delta_path.as_deref(),
        &env,
    )?;

    let target_path = layer_paths
        .user_delta_path
        .ok_or(ConfigError::MissingHomeDirectory)?;

    let existing = loader.get(&target_path).map(str::to_string);
    let rendered = apply_sparse_toml_edits(existing.as_deref(), &target_path, updates, reset_keys)?;
    loader.insert(&target_path, rendered);

    resolve_with_descriptors_and_loader(extension_descriptors, options, loader)
}

/// Performs an atomic sparse write to `$HOME/.config/sozu/user.toml` (or explicit `user_delta_path`)
/// and returns the freshly re-resolved configuration.
pub fn patch_user_config_with_descriptors(
    extension_descriptors: &[ConfigKeyDescriptor],
    options: &ResolveOptions,
    updates: &BTreeMap<String, ConfigValue>,
    reset_keys: &[String],
) -> Result<ResolvedConfig<NoExtension>, ConfigError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let descriptors = build_descriptor_map(extension_descriptors)?;
        validate_patch_requests(&descriptors, updates, reset_keys)?;

        let env = options.effective_env();
        let (_layers, layer_paths) = discover_config_paths(
            options.workspace_dir.as_deref(),
            options.base_config_path.as_deref(),
            options.user_base_path.as_deref(),
            options.user_delta_path.as_deref(),
            &env,
        )?;

        let target_path = layer_paths
            .user_delta_path
            .ok_or(ConfigError::MissingHomeDirectory)?;

        // When using discovered `$HOME` (no explicit override path), enforce strict `$HOME` containment.
        let required_home = if options.user_delta_path.is_none() {
            env.get("HOME")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(Path::new)
        } else {
            None
        };

        write_sparse_user_delta_atomic(&target_path, required_home, updates, reset_keys)?;
        resolve_with_descriptors_and_loader(extension_descriptors, options, &FsConfigLoader)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (extension_descriptors, options, updates, reset_keys);
        Err(ConfigError::UnsupportedTarget("wasm32"))
    }
}

impl<E: ConfigExtension> SozuConfig<E> {
    /// Resolves `[core]` + typed extension `E` against an injectable [`ConfigSourceLoader`].
    pub fn resolve_with_loader<L: ConfigSourceLoader>(
        options: &ResolveOptions,
        loader: &L,
    ) -> Result<ResolvedConfig<E>, ConfigError> {
        let ext_descriptors = E::descriptors();
        // Validate any custom `E::env_bindings()` names upfront
        for binding in E::env_bindings() {
            validate_env_var_name(&binding.env_var)?;
        }

        let mut base = resolve_with_descriptors_and_loader(&ext_descriptors, options, loader)?;
        let mut ext = E::default();

        if !options.disable_env_overrides {
            let env = options.effective_env();
            ext.apply_env(&env, &mut base.entries)?;
        }

        let values_map: BTreeMap<String, ConfigValue> = base
            .entries
            .iter()
            .map(|(k, e)| (k.clone(), e.effective_value.clone()))
            .collect();

        let mut core = CoreConfig::default();
        core.apply_values(&values_map);
        ext.apply_values(&values_map)?;

        Ok(ResolvedConfig {
            config: SozuConfig {
                core,
                extension: ext,
            },
            entries: base.entries,
            layer_paths: base.layer_paths,
            diagnostics: base.diagnostics,
        })
    }

    /// Resolves `[core]` + typed extension `E` from host filesystem layers and `SOZU_*` environment variables.
    pub fn resolve(options: &ResolveOptions) -> Result<ResolvedConfig<E>, ConfigError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self::resolve_with_loader(options, &FsConfigLoader)
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self::resolve_with_loader(options, &MemoryConfigLoader::new())
        }
    }

    /// Atomically patches `$HOME/.config/sozu/user.toml` for UI-editable keys and returns the re-resolved `ResolvedConfig<E>`.
    pub fn patch_user_config(
        options: &ResolveOptions,
        updates: &BTreeMap<String, ConfigValue>,
        reset_keys: &[String],
    ) -> Result<ResolvedConfig<E>, ConfigError> {
        let ext_descriptors = E::descriptors();
        let _ = patch_user_config_with_descriptors(&ext_descriptors, options, updates, reset_keys)?;
        Self::resolve(options)
    }
}
