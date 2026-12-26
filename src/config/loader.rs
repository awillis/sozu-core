//! Path discovery (`$HOME/.config/sozu/` Linux write-safety rule), recursive `extends`
//! TOML loading with cycle/depth guards, injectable WASM-safe loaders, and atomic sparse writes.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use crate::config::schema::{ConfigLayerPaths, ConfigValue, SourceKind};
use crate::config::ConfigError;

/// Hard maximum recursion depth for `extends = ...` file chains.
pub const MAX_INHERITANCE_DEPTH: usize = 16;

/// Abstract TOML source reader so pure merge/inheritance logic runs identically on
/// native filesystems and in-memory / `wasm32-unknown-unknown` environments.
pub trait ConfigSourceLoader {
    fn read_to_string(&self, path: &Path) -> Result<Option<String>, ConfigError>;

    fn canonicalize_key(&self, path: &Path) -> PathBuf {
        lexical_normalize(path)
    }
}

/// Pure in-memory `ConfigSourceLoader` usable across unit tests and `wasm32` targets.
#[derive(Debug, Clone, Default)]
pub struct MemoryConfigLoader {
    files: BTreeMap<PathBuf, String>,
}

impl MemoryConfigLoader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl AsRef<Path>, content: impl Into<String>) {
        self.files
            .insert(lexical_normalize(path.as_ref()), content.into());
    }

    pub fn get(&self, path: impl AsRef<Path>) -> Option<&str> {
        self.files
            .get(&lexical_normalize(path.as_ref()))
            .map(String::as_str)
    }
}

impl ConfigSourceLoader for MemoryConfigLoader {
    fn read_to_string(&self, path: &Path) -> Result<Option<String>, ConfigError> {
        Ok(self.files.get(&lexical_normalize(path)).cloned())
    }
}

/// Host filesystem `ConfigSourceLoader` (`std::fs`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct FsConfigLoader;

#[cfg(not(target_arch = "wasm32"))]
impl ConfigSourceLoader for FsConfigLoader {
    fn read_to_string(&self, path: &Path) -> Result<Option<String>, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ConfigError::Io {
                path: path.to_path_buf(),
                message: e.to_string(),
            }),
        }
    }

    fn canonicalize_key(&self, path: &Path) -> PathBuf {
        resolve_canonical_or_lexical(path)
    }
}

/// Lexically normalizes `.` and `..` components without touching the filesystem.
pub(crate) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_)) | None
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_canonical_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    // Walk up until an existing ancestor can be canonicalized, then append remaining tail.
    let norm = lexical_normalize(path);
    let mut tail = Vec::new();
    let mut cur: &Path = &norm;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                    let mut rebuilt = canon_parent;
                    for seg in tail.into_iter().rev() {
                        rebuilt.push(seg);
                    }
                    return lexical_normalize(&rebuilt);
                }
                cur = parent;
            }
            _ => break,
        }
    }
    norm
}

#[cfg(target_arch = "wasm32")]
fn resolve_canonical_or_lexical(path: &Path) -> PathBuf {
    lexical_normalize(path)
}

/// Returns `true` iff `candidate` resolves strictly inside `home` (never equal to `/` or outside `$HOME`).
pub fn is_strictly_inside_home(candidate: &Path, home: &Path) -> bool {
    if !candidate.is_absolute() || !home.is_absolute() {
        return false;
    }
    let norm_home = resolve_canonical_or_lexical(home);
    let norm_cand = resolve_canonical_or_lexical(candidate);
    norm_cand.starts_with(&norm_home) && norm_cand != norm_home
}

/// Discovers ordered `(SourceKind, PathBuf)` file layers and reported `ConfigLayerPaths`,
/// enforcing the Linux `$HOME/.config/sozu/` write-safety rule over external `$XDG_CONFIG_HOME`.
pub fn discover_config_paths(
    workspace_dir: Option<&Path>,
    explicit_base: Option<&Path>,
    explicit_user_base: Option<&Path>,
    explicit_user_delta: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<(Vec<(SourceKind, PathBuf)>, ConfigLayerPaths), ConfigError> {
    let mut layers: Vec<(SourceKind, PathBuf)> = Vec::new();
    let mut layer_paths = ConfigLayerPaths::default();

    let home_opt = env
        .get("HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let xdg_opt = env
        .get("XDG_CONFIG_HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    // Layer 3: System / Base config
    let default_etc = PathBuf::from("/etc/sozu/config.toml");
    layers.push((SourceKind::System(default_etc.clone()), default_etc.clone()));
    layer_paths.system_path = Some(default_etc);

    // Determine whether $XDG_CONFIG_HOME is inside $HOME or an external system-wide mount
    let mut writable_user_dir: Option<PathBuf> = None;
    if let Some(ref home) = home_opt {
        if let Some(ref xdg) = xdg_opt {
            let xdg_sozu = xdg.join("sozu");
            if is_strictly_inside_home(&xdg_sozu, home) {
                writable_user_dir = Some(xdg_sozu);
            } else {
                // External non-$HOME $XDG_CONFIG_HOME: read-only System layer ONLY!
                let ext_cfg = xdg_sozu.join("config.toml");
                layers.push((SourceKind::System(ext_cfg.clone()), ext_cfg.clone()));
                layer_paths.system_path = Some(ext_cfg);
                writable_user_dir = Some(home.join(".config").join("sozu"));
            }
        } else {
            writable_user_dir = Some(home.join(".config").join("sozu"));
        }
    }

    if let Some(base) = explicit_base {
        let p = base.to_path_buf();
        layers.push((SourceKind::System(p.clone()), p.clone()));
        layer_paths.system_path = Some(p);
    } else if let Some(env_cfg) = env
        .get("SOZU_CONFIG")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(env_cfg);
        layers.push((SourceKind::System(p.clone()), p.clone()));
        layer_paths.system_path = Some(p);
    }

    // Layer 4: Workspace (.sozu/config.toml)
    if let Some(ws) = workspace_dir.filter(|p| !p.as_os_str().is_empty()) {
        let ws_cfg = ws.join(".sozu").join("config.toml");
        layers.push((SourceKind::Workspace(ws_cfg.clone()), ws_cfg.clone()));
        layer_paths.workspace_path = Some(ws_cfg);
    }

    // Layer 5: User Base ($HOME/.config/sozu/config.toml)
    let user_base = explicit_user_base
        .map(Path::to_path_buf)
        .or_else(|| writable_user_dir.as_ref().map(|d| d.join("config.toml")));
    if let Some(ub) = user_base {
        layers.push((SourceKind::UserBase(ub.clone()), ub.clone()));
        layer_paths.user_base_path = Some(ub);
    }

    // Layer 6: User UI Delta ($HOME/.config/sozu/user.toml — sole UI write target)
    let user_delta = explicit_user_delta
        .map(Path::to_path_buf)
        .or_else(|| writable_user_dir.as_ref().map(|d| d.join("user.toml")));
    if let Some(ud) = user_delta {
        layers.push((SourceKind::UserUiDelta(ud.clone()), ud.clone()));
        layer_paths.user_delta_path = Some(ud);
    }

    Ok((layers, layer_paths))
}

/// Flattened `(dotted_key, toml::Value, SourceKind)` entry produced by recursive `extends` loading.
pub(crate) struct LoadedTomlAtom {
    pub key: String,
    pub value: toml::Value,
    pub source: SourceKind,
}

/// Loads `path` (if it exists) along with any recursive `extends` ancestors depth-first,
/// enforcing cycle detection and `MAX_INHERITANCE_DEPTH` (`16`).
pub(crate) fn load_toml_layer_with_extends<L: ConfigSourceLoader>(
    loader: &L,
    path: &Path,
    layer_source: SourceKind,
) -> Result<Vec<LoadedTomlAtom>, ConfigError> {
    let mut stack = Vec::new();
    let mut out = Vec::new();
    load_recursive(loader, path, layer_source, 0, &mut stack, &mut out)?;
    Ok(out)
}

fn load_recursive<L: ConfigSourceLoader>(
    loader: &L,
    path: &Path,
    source_for_self: SourceKind,
    depth: usize,
    active_stack: &mut Vec<PathBuf>,
    out: &mut Vec<LoadedTomlAtom>,
) -> Result<(), ConfigError> {
    if depth > MAX_INHERITANCE_DEPTH {
        return Err(ConfigError::MaxInheritanceDepthExceeded {
            max_depth: MAX_INHERITANCE_DEPTH,
            path: path.to_path_buf(),
        });
    }

    let canon = loader.canonicalize_key(path);
    if active_stack.contains(&canon) {
        let mut chain = active_stack.clone();
        chain.push(canon);
        return Err(ConfigError::InheritanceCycle { chain });
    }

    let Some(raw) = loader.read_to_string(path)? else {
        // Missing optional layer file is a clean no-op; missing explicit `extends` target inside
        // an existing file is checked by `require_exists` below.
        return Ok(());
    };

    let mut table: toml::Table =
        raw.parse()
            .map_err(|e: toml::de::Error| ConfigError::TomlParse {
                path: path.to_path_buf(),
                message: e.to_string(),
            })?;

    active_stack.push(canon.clone());

    if let Some(extends_val) = table.remove("extends") {
        let targets = parse_extends_targets(&extends_val, path)?;
        let parent_dir = path.parent().unwrap_or_else(|| Path::new("."));
        for rel_or_abs in targets {
            let resolved_parent = if Path::new(&rel_or_abs).is_absolute() {
                PathBuf::from(&rel_or_abs)
            } else {
                lexical_normalize(&parent_dir.join(&rel_or_abs))
            };
            // An explicitly declared `extends` target MUST exist (unless empty).
            if loader.read_to_string(&resolved_parent)?.is_none() {
                let next_depth = depth + 1;
                if next_depth > MAX_INHERITANCE_DEPTH {
                    active_stack.pop();
                    return Err(ConfigError::MaxInheritanceDepthExceeded {
                        max_depth: MAX_INHERITANCE_DEPTH,
                        path: resolved_parent,
                    });
                }
                let target_canon = loader.canonicalize_key(&resolved_parent);
                if active_stack.contains(&target_canon) {
                    let mut chain = active_stack.clone();
                    chain.push(target_canon);
                    active_stack.pop();
                    return Err(ConfigError::InheritanceCycle { chain });
                }
                active_stack.pop();
                return Err(ConfigError::Io {
                    path: resolved_parent,
                    message: "referenced `extends` config file does not exist".into(),
                });
            }
            let inherited_src = SourceKind::Inherited(lexical_normalize(&resolved_parent));
            load_recursive(
                loader,
                &resolved_parent,
                inherited_src,
                depth + 1,
                active_stack,
                out,
            )?;
        }
    }

    active_stack.pop();

    flatten_toml_table("", &table, &source_for_self, out);
    Ok(())
}

fn parse_extends_targets(val: &toml::Value, path: &Path) -> Result<Vec<String>, ConfigError> {
    match val {
        toml::Value::String(s) => Ok(vec![s.clone()]),
        toml::Value::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    toml::Value::String(s) => list.push(s.clone()),
                    other => {
                        return Err(ConfigError::InvalidExtends {
                            path: path.to_path_buf(),
                            message: format!(
                                "`extends` array must contain strings, got {}",
                                other.type_str()
                            ),
                        });
                    }
                }
            }
            Ok(list)
        }
        other => Err(ConfigError::InvalidExtends {
            path: path.to_path_buf(),
            message: format!(
                "`extends` must be a string or array of strings, got {}",
                other.type_str()
            ),
        }),
    }
}

fn flatten_toml_table(
    prefix: &str,
    table: &toml::Table,
    source: &SourceKind,
    out: &mut Vec<LoadedTomlAtom>,
) {
    for (k, v) in table {
        let dotted = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            toml::Value::Table(sub) => flatten_toml_table(&dotted, sub, source, out),
            leaf => out.push(LoadedTomlAtom {
                key: dotted,
                value: leaf.clone(),
                source: source.clone(),
            }),
        }
    }
}

/// Applies sparse dotted-key updates and key removals onto an existing TOML document string,
/// pruning empty intermediate tables so `user.toml` stays minimal.
pub(crate) fn apply_sparse_toml_edits(
    existing_raw: Option<&str>,
    target_path: &Path,
    updates: &BTreeMap<String, ConfigValue>,
    reset_keys: &[String],
) -> Result<String, ConfigError> {
    let mut root: toml::Table = match existing_raw {
        Some(raw) if !raw.trim().is_empty() => {
            raw.parse()
                .map_err(|e: toml::de::Error| ConfigError::TomlParse {
                    path: target_path.to_path_buf(),
                    message: e.to_string(),
                })?
        }
        _ => toml::Table::new(),
    };

    for key in reset_keys {
        let parts: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
        remove_dotted_key(&mut root, &parts);
    }

    for (key, val) in updates {
        let parts: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
        insert_dotted_key(&mut root, &parts, val.to_toml_value());
    }

    toml::to_string_pretty(&root).map_err(|e| ConfigError::TomlSerialize(e.to_string()))
}

fn insert_dotted_key(table: &mut toml::Table, parts: &[&str], value: toml::Value) {
    let Some((&first, rest)) = parts.split_first() else {
        return;
    };
    if rest.is_empty() {
        table.insert(first.to_string(), value);
        return;
    }
    let entry = table
        .entry(first.to_string())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    if !entry.is_table() {
        *entry = toml::Value::Table(toml::Table::new());
    }
    if let toml::Value::Table(sub) = entry {
        insert_dotted_key(sub, rest, value);
    }
}

fn remove_dotted_key(table: &mut toml::Table, parts: &[&str]) -> bool {
    let Some((&first, rest)) = parts.split_first() else {
        return table.is_empty();
    };
    if rest.is_empty() {
        table.remove(first);
        return table.is_empty();
    }
    let mut prune_child = false;
    if let Some(toml::Value::Table(sub)) = table.get_mut(first) {
        prune_child = remove_dotted_key(sub, rest);
    }
    if prune_child {
        table.remove(first);
    }
    table.is_empty()
}

/// Performs an atomic sparse write (`temp file` + `sync_all` + `rename`) to `target_path`.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_sparse_user_delta_atomic(
    target_path: &Path,
    required_home: Option<&Path>,
    updates: &BTreeMap<String, ConfigValue>,
    reset_keys: &[String],
) -> Result<(), ConfigError> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    if let Some(home) = required_home {
        if !is_strictly_inside_home(target_path, home) {
            return Err(ConfigError::UnsafeWriteTarget {
                path: target_path.to_path_buf(),
            });
        }
    }

    let parent = target_path.parent().ok_or_else(|| ConfigError::Io {
        path: target_path.to_path_buf(),
        message: "user delta path has no parent directory".into(),
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(parent).map_err(|e| ConfigError::Io {
            path: parent.to_path_buf(),
            message: e.to_string(),
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(parent).map_err(|e| ConfigError::Io {
            path: parent.to_path_buf(),
            message: e.to_string(),
        })?;
    }

    let existing = FsConfigLoader.read_to_string(target_path)?;
    let rendered = apply_sparse_toml_edits(existing.as_deref(), target_path, updates, reset_keys)?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("user.toml");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(rendered.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: target_path.to_path_buf(),
            message: err.to_string(),
        });
    }

    Ok(())
}
