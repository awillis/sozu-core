//! Generic layered TOML configuration framework (`sozu-core::config`).
//!
//! Provides pure-Rust TOML layering, `extends` relative-path inheritance (with canonical
//! cycle detection and depth cap `16`), Linux `$HOME/.config/sozu/` write-safety,
//! schema-driven single-underscore `SOZU_*` environment variable overrides, per-key
//! provenance tracking (`effective`, `inherited`, `source`, `env_locked`), and atomic
//! sparse UI delta write-back.
//!
//! Strictly generic `LGPL-3.0-only` primitives: product-specific schemas are registered
//! by downstream consumers via [`ConfigExtension`] or Protobuf `ConfigKeyDescriptor`s.

pub mod loader;
pub mod resolver;
pub mod schema;

use std::path::PathBuf;

use thiserror::Error;

pub use loader::{
    discover_config_paths, is_strictly_inside_home, ConfigSourceLoader, MemoryConfigLoader,
    MAX_INHERITANCE_DEPTH,
};
#[cfg(not(target_arch = "wasm32"))]
pub use loader::{write_sparse_user_delta_atomic, FsConfigLoader};
pub use resolver::{
    patch_user_config_with_descriptors, patch_user_config_with_loader, resolve_with_descriptors,
    resolve_with_descriptors_and_loader, ResolveOptions,
};
pub use schema::{
    validate_env_var_name, ConfigExtension, ConfigKeyDescriptor, ConfigLayerPaths, ConfigValue,
    ConfigValueType, CoreConfig, CoreFormatConfig, CorePolicyConfig, EnvBinding, NoExtension,
    ResolvedConfig, ResolvedConfigEntry, SourceKind, SozuConfig, REDACTED_PLACEHOLDER,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {message}")]
    Io { path: PathBuf, message: String },
    #[error("failed to parse TOML in '{path}': {message}")]
    TomlParse { path: PathBuf, message: String },
    #[error("failed to serialize TOML: {0}")]
    TomlSerialize(String),
    #[error("invalid `extends` directive in '{path}': {message}")]
    InvalidExtends { path: PathBuf, message: String },
    #[error("config `extends` cycle detected: {}", format_chain(.chain))]
    InheritanceCycle { chain: Vec<PathBuf> },
    #[error("config `extends` depth exceeded maximum of {max_depth} at '{path}'")]
    MaxInheritanceDepthExceeded { max_depth: usize, path: PathBuf },
    #[error("duplicate config key descriptor '{0}'")]
    DuplicateDescriptor(String),
    #[error("invalid environment variable name '{name}': {reason}")]
    InvalidEnvVarName { name: String, reason: &'static str },
    #[error("invalid value '{raw}' for env var '{env_var}' (key '{key}', expected {expected:?}): {reason}")]
    InvalidEnvValue {
        env_var: String,
        key: String,
        expected: ConfigValueType,
        raw: String,
        reason: String,
    },
    #[error("type mismatch for config key '{key}' in '{source_desc}': expected {expected:?}, got {actual}")]
    TypeMismatch {
        key: String,
        source_desc: String,
        expected: ConfigValueType,
        actual: String,
    },
    #[error("unknown config key '{0}'")]
    UnknownKey(String),
    #[error("cannot modify config key '{key}' via UI delta: {reason}")]
    NonEditableKey { key: String, reason: &'static str },
    #[error("unable to determine writable user config directory ($HOME is unset or empty)")]
    MissingHomeDirectory,
    #[error("refusing to write user config delta outside $HOME: '{path}'")]
    UnsafeWriteTarget { path: PathBuf },
    #[error("operation unsupported on target '{0}'")]
    UnsupportedTarget(&'static str),
}

fn format_chain(chain: &[PathBuf]) -> String {
    chain
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(" -> ")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::*;

    #[derive(Debug, Clone, PartialEq)]
    struct SampleAppConfig {
        pub bind_addr: String,
        pub workers: i64,
        pub theme: String,
        pub api_token: String,
    }

    impl Default for SampleAppConfig {
        fn default() -> Self {
            Self {
                bind_addr: "127.0.0.1:8080".into(),
                workers: 4,
                theme: "dark".into(),
                api_token: String::new(),
            }
        }
    }

    impl ConfigExtension for SampleAppConfig {
        fn descriptors() -> Vec<ConfigKeyDescriptor> {
            vec![
                ConfigKeyDescriptor::new(
                    "app.bind_addr",
                    ConfigValue::String("127.0.0.1:8080".into()),
                )
                .with_env("SOZU_APP_BIND_ADDR")
                .with_description("HTTP listen address"),
                ConfigKeyDescriptor::new("app.workers", ConfigValue::Int(4))
                    .with_env("SOZU_APP_WORKERS")
                    .with_description("Worker count"),
                ConfigKeyDescriptor::new("app.theme", ConfigValue::String("dark".into()))
                    .ui_editable(true)
                    .with_env("SOZU_UI_THEME")
                    .with_description("Color theme"),
                ConfigKeyDescriptor::new("app.api_token", ConfigValue::String(String::new()))
                    .secret(true)
                    .with_env("SOZU_APP_API_TOKEN")
                    .with_description("Secret token"),
            ]
        }

        fn apply_values(
            &mut self,
            values: &BTreeMap<String, ConfigValue>,
        ) -> Result<(), ConfigError> {
            if let Some(v) = values.get("app.bind_addr").and_then(ConfigValue::as_str) {
                self.bind_addr = v.to_string();
            }
            if let Some(v) = values.get("app.workers").and_then(ConfigValue::as_int) {
                self.workers = v;
            }
            if let Some(v) = values.get("app.theme").and_then(ConfigValue::as_str) {
                self.theme = v.to_string();
            }
            if let Some(v) = values.get("app.api_token").and_then(ConfigValue::as_str) {
                self.api_token = v.to_string();
            }
            Ok(())
        }
    }

    #[test]
    fn precedence_inheritance_provenance_and_secret_redaction() {
        let mut loader = MemoryConfigLoader::new();
        loader.insert(
            "/etc/sozu/base.toml",
            r#"
            [core]
            log_level = "warn"
            [app]
            workers = 8
            "#,
        );
        loader.insert(
            "/etc/sozu/config.toml",
            r#"
            extends = "base.toml"
            [app]
            bind_addr = "0.0.0.0:8080"
            "#,
        );
        loader.insert(
            "/work/proj/.sozu/config.toml",
            r#"
            [app]
            theme = "light"
            workers = 12
            "#,
        );
        loader.insert(
            "/home/alice/.config/sozu/config.toml",
            r#"
            [core.policy]
            severity_threshold = "warning"
            "#,
        );
        loader.insert(
            "/home/alice/.config/sozu/user.toml",
            r#"
            [app]
            theme = "system"
            "#,
        );

        let mut env = BTreeMap::new();
        env.insert("HOME".into(), "/home/alice".into());
        env.insert("SOZU_UI_THEME".into(), "high_contrast".into());
        env.insert("SOZU_APP_API_TOKEN".into(), "super-secret-xyz".into());

        let opts = ResolveOptions::new()
            .with_workspace_dir("/work/proj")
            .with_env_map(env);

        let resolved =
            SozuConfig::<SampleAppConfig>::resolve_with_loader(&opts, &loader).expect("resolve");

        // Layer 2 (Inherited from /etc/sozu/base.toml)
        assert_eq!(resolved.config.core.log_level, "warn");
        assert_eq!(
            resolved.entries["core.log_level"].source,
            SourceKind::Inherited(PathBuf::from("/etc/sozu/base.toml"))
        );

        // Layer 3 (System /etc/sozu/config.toml)
        assert_eq!(resolved.config.extension.bind_addr, "0.0.0.0:8080");
        assert_eq!(
            resolved.entries["app.bind_addr"].source,
            SourceKind::System(PathBuf::from("/etc/sozu/config.toml"))
        );

        // Layer 4 (Workspace) overrode Layer 2
        assert_eq!(resolved.config.extension.workers, 12);
        assert_eq!(
            resolved.entries["app.workers"].source,
            SourceKind::Workspace(PathBuf::from("/work/proj/.sozu/config.toml"))
        );

        // Layer 5 (UserBase)
        assert_eq!(resolved.config.core.policy.severity_threshold, "warning");
        assert_eq!(
            resolved.entries["core.policy.severity_threshold"].source,
            SourceKind::UserBase(PathBuf::from("/home/alice/.config/sozu/config.toml"))
        );

        // Layer 7 (Env) wins over Layer 6 (UserUiDelta) and Layer 4 (Workspace),
        // while `inherited_value` preserves Layer 1..=5 ("light") for Reset-to-Inherited!
        assert_eq!(resolved.config.extension.theme, "high_contrast");
        let theme_entry = &resolved.entries["app.theme"];
        assert!(theme_entry.env_locked);
        assert_eq!(theme_entry.source, SourceKind::Env("SOZU_UI_THEME".into()));
        assert_eq!(
            theme_entry.inherited_value,
            ConfigValue::String("light".into())
        );

        // Runtime struct holds secret, while `public_entries()` redacts it!
        assert_eq!(resolved.config.extension.api_token, "super-secret-xyz");
        let public = resolved.public_entries();
        let secret_pub = public
            .iter()
            .find(|e| e.key == "app.api_token")
            .expect("secret entry");
        assert_eq!(
            secret_pub.effective_value,
            ConfigValue::String(REDACTED_PLACEHOLDER.into())
        );
    }

    #[test]
    fn external_xdg_config_home_is_read_only_system_layer_never_write_target() {
        let mut env = BTreeMap::new();
        env.insert("HOME".into(), "/home/alice".into());
        env.insert("XDG_CONFIG_HOME".into(), "/etc/xdg-managed".into());

        let (layers, paths) =
            discover_config_paths(Some(Path::new("/repo")), None, None, None, &env)
                .expect("discover paths");

        // Writable User Base & User UI Delta MUST stay inside $HOME/.config/sozu/
        assert_eq!(
            paths.user_base_path,
            Some(PathBuf::from("/home/alice/.config/sozu/config.toml"))
        );
        assert_eq!(
            paths.user_delta_path,
            Some(PathBuf::from("/home/alice/.config/sozu/user.toml"))
        );

        // External $XDG_CONFIG_HOME/sozu/config.toml is treated strictly as a System layer
        assert!(layers.contains(&(
            SourceKind::System(PathBuf::from("/etc/xdg-managed/sozu/config.toml")),
            PathBuf::from("/etc/xdg-managed/sozu/config.toml"),
        )));

        // Whereas an inside-$HOME XDG_CONFIG_HOME is permitted
        env.insert("XDG_CONFIG_HOME".into(), "/home/alice/.custom_xdg".into());
        let (_layers_in, paths_in) =
            discover_config_paths(None, None, None, None, &env).expect("inside home");
        assert_eq!(
            paths_in.user_delta_path,
            Some(PathBuf::from("/home/alice/.custom_xdg/sozu/user.toml"))
        );
    }

    #[test]
    fn extends_detects_cycles_and_enforces_depth_cap_16() {
        let mut cycle_loader = MemoryConfigLoader::new();
        cycle_loader.insert("/cfg/a.toml", r#"extends = "b.toml""#);
        cycle_loader.insert("/cfg/b.toml", r#"extends = "../cfg/a.toml""#);

        let mut env = BTreeMap::new();
        env.insert("HOME".into(), "/home/alice".into());
        let opts = ResolveOptions::new()
            .with_base_config_path("/cfg/a.toml")
            .with_env_map(env.clone());

        let err = SozuConfig::<NoExtension>::resolve_with_loader(&opts, &cycle_loader)
            .expect_err("cycle must error");
        assert!(matches!(err, ConfigError::InheritanceCycle { .. }));

        // Build a 17-hop linear chain exceeding MAX_INHERITANCE_DEPTH = 16
        let mut deep_loader = MemoryConfigLoader::new();
        for i in 0..=17 {
            let content = if i < 17 {
                format!("extends = \"c{}.toml\"\n", i + 1)
            } else {
                "[core]\nlog_level = \"debug\"\n".to_string()
            };
            deep_loader.insert(format!("/deep/c{i}.toml"), content);
        }
        let deep_opts = ResolveOptions::new()
            .with_base_config_path("/deep/c0.toml")
            .with_env_map(env);
        let deep_err = SozuConfig::<NoExtension>::resolve_with_loader(&deep_opts, &deep_loader)
            .expect_err("depth > 16 must fail");
        assert!(matches!(
            deep_err,
            ConfigError::MaxInheritanceDepthExceeded { max_depth: 16, .. }
        ));
    }

    #[test]
    fn rejects_double_underscore_env_bindings_and_non_editable_or_secret_ui_patches() {
        assert!(matches!(
            validate_env_var_name("SOZU__BAD_DOUBLE"),
            Err(ConfigError::InvalidEnvVarName { .. })
        ));
        assert!(matches!(
            validate_env_var_name("OTHER_PREFIX"),
            Err(ConfigError::InvalidEnvVarName { .. })
        ));
        assert!(validate_env_var_name("SOZU_POLICY_SEVERITY_THRESHOLD").is_ok());

        let mut loader = MemoryConfigLoader::new();
        let mut env = BTreeMap::new();
        env.insert("HOME".into(), "/home/alice".into());
        let opts = ResolveOptions::new().with_env_map(env);

        // Secret key refused
        let mut bad_secret = BTreeMap::new();
        bad_secret.insert("app.api_token".into(), ConfigValue::String("leak".into()));
        let err = patch_user_config_with_loader(
            &SampleAppConfig::descriptors(),
            &opts,
            &mut loader,
            &bad_secret,
            &[],
        )
        .expect_err("secret patch must fail");
        assert!(matches!(err, ConfigError::NonEditableKey { .. }));

        // Non-UI-editable key refused
        let mut bad_non_ui = BTreeMap::new();
        bad_non_ui.insert(
            "app.bind_addr".into(),
            ConfigValue::String("0.0.0.0:9090".into()),
        );
        let err2 = patch_user_config_with_loader(
            &SampleAppConfig::descriptors(),
            &opts,
            &mut loader,
            &bad_non_ui,
            &[],
        )
        .expect_err("non-ui key patch must fail");
        assert!(matches!(err2, ConfigError::NonEditableKey { .. }));

        // UI-editable key succeeds, writes sparse delta, and resets cleanly
        let mut ok_patch = BTreeMap::new();
        ok_patch.insert("app.theme".into(), ConfigValue::String("light".into()));
        let after_set = patch_user_config_with_loader(
            &SampleAppConfig::descriptors(),
            &opts,
            &mut loader,
            &ok_patch,
            &[],
        )
        .expect("editable patch");
        assert_eq!(
            after_set.entries["app.theme"].effective_value,
            ConfigValue::String("light".into())
        );
        assert!(matches!(
            after_set.entries["app.theme"].source,
            SourceKind::UserUiDelta(_)
        ));

        // Reset removes from user.toml so default ("dark") resurfaces
        let after_reset = patch_user_config_with_loader(
            &SampleAppConfig::descriptors(),
            &opts,
            &mut loader,
            &BTreeMap::new(),
            &["app.theme".to_string()],
        )
        .expect("reset patch");
        assert_eq!(
            after_reset.entries["app.theme"].effective_value,
            ConfigValue::String("dark".into())
        );
        assert_eq!(after_reset.entries["app.theme"].source, SourceKind::Default);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn atomic_filesystem_sparse_user_delta_roundtrip() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let fake_home = std::env::temp_dir().join(format!("sozu_cfg_test_{unique}"));
        let workspace_dir = fake_home.join("workspace");
        std::fs::create_dir_all(workspace_dir.join(".sozu")).expect("mkdir workspace");
        std::fs::write(
            workspace_dir.join(".sozu/config.toml"),
            "[core.policy]\nseverity_threshold = \"error\"\n",
        )
        .expect("write workspace config");

        let mut env = BTreeMap::new();
        env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());

        let opts = ResolveOptions::new()
            .with_workspace_dir(&workspace_dir)
            .with_env_map(env);

        let mut updates = BTreeMap::new();
        updates.insert(
            "core.policy.severity_threshold".into(),
            ConfigValue::String("critical".into()),
        );

        let patched =
            SozuConfig::<NoExtension>::patch_user_config(&opts, &updates, &[]).expect("patch fs");
        assert_eq!(patched.config.core.policy.severity_threshold, "critical");
        assert_eq!(
            patched.entries["core.policy.severity_threshold"].inherited_value,
            ConfigValue::String("error".into())
        );

        let user_toml = fake_home.join(".config/sozu/user.toml");
        assert!(user_toml.exists());
        let raw_delta = std::fs::read_to_string(&user_toml).expect("read user.toml");
        assert!(raw_delta.contains("severity_threshold = \"critical\""));
        assert!(!raw_delta.contains("log_level"));

        // Reset key and confirm sparse user.toml drops the overridden entry and resurfaces workspace value
        let reset = SozuConfig::<NoExtension>::patch_user_config(
            &opts,
            &BTreeMap::new(),
            &["core.policy.severity_threshold".into()],
        )
        .expect("reset fs");
        assert_eq!(reset.config.core.policy.severity_threshold, "error");
        let raw_after_reset = std::fs::read_to_string(&user_toml).expect("read reset user.toml");
        assert!(!raw_after_reset.contains("severity_threshold"));

        let _ = std::fs::remove_dir_all(&fake_home);
    }
}
