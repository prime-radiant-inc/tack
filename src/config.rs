use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use toml_edit::{Array, DocumentMut, Item, Table, TableLike, Value};

use crate::fs_atomic::BackupSession;
use crate::paths::{expand_tilde, validate_identifier};
use crate::{Result, TackError};

const SUPPORTED_CONFIG_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

/// Supported coding-agent harness kinds managed by `tack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Agy,
    Claude,
    Codex,
    Evener,
    Kimi,
    Qwen,
}

impl TargetKind {
    /// Return the canonical lowercase TOML/CLI identifier for this harness kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Evener => "evener",
            Self::Kimi => "kimi",
            Self::Qwen => "qwen",
        }
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetKind {
    type Err = TackError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "agy" => Ok(Self::Agy),
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "evener" => Ok(Self::Evener),
            "kimi" => Ok(Self::Kimi),
            "qwen" => Ok(Self::Qwen),
            _ => Err(TackError::Config {
                path: None,
                message: format!(
                    "unknown target kind {s:?} (expected one of: agy, claude, codex, evener, kimi, qwen)"
                ),
            }),
        }
    }
}

/// Role determining whether a target exports adoptions and receives all plugins or uses an allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetRole {
    Primary,
    Secondary,
}

impl TargetRole {
    /// Return the canonical lowercase role identifier.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
        }
    }
}

impl fmt::Display for TargetRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configured harness target profile entry in `[targets.<target_id>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub kind: TargetKind,
    pub home: String,
    pub role: TargetRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_plugins: Vec<String>,
}

impl TargetConfig {
    /// Expand leading `~/` in `home` against `user_home`.
    pub fn expanded_home(&self, user_home: &Path) -> PathBuf {
        expand_tilde(&self.home, user_home)
    }
}

/// Desired-state specification for a managed plugin in `[plugins.<tack_id>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum PluginSpec {
    Source {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git: Option<String>,
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        rev: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subpath: Option<String>,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_targets: Vec<String>,
    },
    Catalog {
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default)]
        catalog: BTreeMap<TargetKind, String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_targets: Vec<String>,
    },
}

impl PluginSpec {
    /// Return whether this plugin should be enabled across eligible targets.
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Source { enabled, .. } | Self::Catalog { enabled, .. } => *enabled,
        }
    }

    /// Return target IDs explicitly excluded from receiving this plugin.
    pub fn exclude_targets(&self) -> &[String] {
        match self {
            Self::Source {
                exclude_targets, ..
            }
            | Self::Catalog {
                exclude_targets, ..
            } => exclude_targets,
        }
    }

    /// Expand a local `Source { path: Some(..), .. }` checkout path against `user_home`.
    pub fn expanded_path(&self, user_home: &Path) -> Option<PathBuf> {
        match self {
            Self::Source { path: Some(p), .. } => Some(expand_tilde(p, user_home)),
            _ => None,
        }
    }
}

/// Permanently ignored plugin IDs and target-specific native selectors under `[ignore]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IgnoreConfig {
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default)]
    pub targets: BTreeMap<String, Vec<String>>,
}

/// Validated desired-state schema parsed from `tack.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TackConfig {
    pub version: u32,
    #[serde(default)]
    pub local_search_roots: Vec<String>,
    #[serde(default)]
    pub ignore: IgnoreConfig,
    #[serde(default)]
    pub targets: BTreeMap<String, TargetConfig>,
    #[serde(default)]
    pub plugins: BTreeMap<String, PluginSpec>,
}

impl Default for TackConfig {
    fn default() -> Self {
        Self {
            version: SUPPORTED_CONFIG_VERSION,
            local_search_roots: Vec::new(),
            ignore: IgnoreConfig::default(),
            targets: BTreeMap::new(),
            plugins: BTreeMap::new(),
        }
    }
}

impl TackConfig {
    /// Expand leading `~/` in `local_search_roots` against `user_home`.
    pub fn expanded_local_search_roots(&self, user_home: &Path) -> Vec<PathBuf> {
        self.local_search_roots
            .iter()
            .map(|raw| expand_tilde(raw, user_home))
            .collect()
    }

    /// Return `true` if `target_id` is configured, `tack_id` is not globally ignored or
    /// target-excluded, and (for secondary targets) `tack_id` appears in `allow_plugins`.
    pub fn target_accepts_plugin(&self, target_id: &str, tack_id: &str) -> bool {
        let Some(target) = self.targets.get(target_id) else {
            return false;
        };
        if self.ignore.plugins.iter().any(|ignored| ignored == tack_id) {
            return false;
        }
        if let Some(spec) = self.plugins.get(tack_id)
            && spec
                .exclude_targets()
                .iter()
                .any(|excluded| excluded == target_id)
        {
            return false;
        }
        match target.role {
            TargetRole::Primary => true,
            TargetRole::Secondary => target
                .allow_plugins
                .iter()
                .any(|allowed| allowed == tack_id),
        }
    }
}

/// Comment-preserving `tack.toml` wrapper backed by `toml_edit::DocumentMut` and a validated `TackConfig`.
#[derive(Debug, Clone)]
pub struct ConfigDoc {
    doc: DocumentMut,
    parsed: TackConfig,
    source_path: Option<PathBuf>,
}

impl ConfigDoc {
    /// Read and validate `tack.toml` from `path`, annotating I/O and parse/validation errors with `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|source| TackError::IoAt {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_with_path(&raw, Some(path))
    }

    /// Parse and validate `tack.toml` from an in-memory TOML string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(raw: &str) -> Result<Self> {
        Self::parse_with_path(raw, None)
    }

    fn parse_with_path(raw: &str, path: Option<&Path>) -> Result<Self> {
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|err| TackError::Config {
                path: path.map(Path::to_path_buf),
                message: err.to_string(),
            })?;
        let parsed = parse_and_validate(raw, path)?;
        Ok(Self {
            doc,
            parsed,
            source_path: path.map(Path::to_path_buf),
        })
    }

    /// Borrow the validated `TackConfig` view kept synchronized with `DocumentMut`.
    pub fn parsed(&self) -> &TackConfig {
        &self.parsed
    }

    /// Insert or update `[plugins.<tack_id>]` while preserving surrounding comments and formatting.
    pub fn upsert_plugin(&mut self, tack_id: &str, spec: &PluginSpec) -> Result<()> {
        self.validate_id(tack_id, "plugin id")?;
        validate_plugin_spec(tack_id, spec, self.source_path.as_deref())?;

        self.apply_mutation(|doc| {
            let plugins_tbl = ensure_table_mut(doc.as_table_mut(), "plugins", true)?;
            match plugins_tbl.get_mut(tack_id) {
                Some(existing) => {
                    if let Some(tbl) = existing.as_table_mut() {
                        tbl.set_implicit(false);
                        apply_plugin_spec_to_table(tbl, spec)?;
                    } else if let Some(inline) = existing.as_inline_table() {
                        let mut tbl = inline.clone().into_table();
                        tbl.set_implicit(false);
                        apply_plugin_spec_to_table(&mut tbl, spec)?;
                        *existing = Item::Table(tbl);
                    } else {
                        return Err(TackError::Config {
                            path: None,
                            message: format!("[plugins.{tack_id}] must be a TOML table"),
                        });
                    }
                }
                None => {
                    let mut tbl = Table::new();
                    apply_plugin_spec_to_table(&mut tbl, spec)?;
                    plugins_tbl.insert(tack_id, Item::Table(tbl));
                }
            }
            Ok(())
        })
    }

    /// Remove `[plugins.<tack_id>]`, returning `true` if the plugin was present and removed.
    pub fn remove_plugin(&mut self, tack_id: &str) -> Result<bool> {
        self.validate_id(tack_id, "plugin id")?;
        if !self.parsed.plugins.contains_key(tack_id) {
            return Ok(false);
        }

        self.apply_mutation(|doc| {
            let Some(plugins_tbl) = doc.get_mut("plugins").and_then(Item::as_table_like_mut) else {
                return Ok(false);
            };
            Ok(plugins_tbl.remove(tack_id).is_some())
        })
    }

    /// Set `enabled` on `[plugins.<tack_id>]`, returning `true` if the value changed.
    pub fn set_plugin_enabled(&mut self, tack_id: &str, enabled: bool) -> Result<bool> {
        self.validate_id(tack_id, "plugin id")?;
        let Some(spec) = self.parsed.plugins.get(tack_id) else {
            return Ok(false);
        };
        if spec.is_enabled() == enabled {
            return Ok(false);
        }

        self.apply_mutation(|doc| {
            let plugin_tbl = get_plugin_table_like_mut(doc, tack_id)?;
            set_or_insert_value(plugin_tbl, "enabled", Value::from(enabled));
            Ok(true)
        })
    }

    /// Append `target_id` to `[plugins.<tack_id>].exclude_targets`, returning `true` if newly added.
    pub fn add_exclude_target(&mut self, tack_id: &str, target_id: &str) -> Result<bool> {
        self.validate_id(tack_id, "plugin id")?;
        self.validate_id(target_id, "target id")?;
        let Some(spec) = self.parsed.plugins.get(tack_id) else {
            return Ok(false);
        };
        if spec.exclude_targets().iter().any(|t| t == target_id) {
            return Ok(false);
        }

        self.apply_mutation(|doc| {
            let plugin_tbl = get_plugin_table_like_mut(doc, tack_id)?;
            push_unique_array_item(plugin_tbl, "exclude_targets", target_id)
        })
    }

    /// Append `selector` to `[ignore.targets].<target_id>` (creating tables if needed) without duplicates.
    pub fn add_target_ignore(&mut self, target_id: &str, selector: &str) -> Result<()> {
        self.validate_id(target_id, "target id")?;
        if selector.trim().is_empty() {
            return Err(TackError::Config {
                path: self.source_path.clone(),
                message: "ignore selector must not be empty".to_string(),
            });
        }
        if self
            .parsed
            .ignore
            .targets
            .get(target_id)
            .is_some_and(|existing| existing.iter().any(|s| s == selector))
        {
            return Ok(());
        }

        self.apply_mutation(|doc| {
            let ignore_tbl = ensure_table_mut(doc.as_table_mut(), "ignore", true)?;
            if ignore_tbl.get("targets").is_none() {
                let mut targets_tbl = Table::new();
                targets_tbl.set_implicit(false);
                ignore_tbl.insert("targets", Item::Table(targets_tbl));
            }
            let targets_tbl = ignore_tbl
                .get_mut("targets")
                .and_then(Item::as_table_like_mut)
                .ok_or_else(|| TackError::Config {
                    path: None,
                    message: "[ignore.targets] must be a TOML table".to_string(),
                })?;
            push_unique_array_item(targets_tbl, target_id, selector)?;
            Ok(())
        })
    }

    /// Back up any existing `path` referent and atomically write the rendered `tack.toml` (default mode `0600`).
    pub fn save(&self, backups: &mut BackupSession, path: &Path) -> Result<PathBuf> {
        if let Err(err) = std::fs::symlink_metadata(path)
            && err.kind() == std::io::ErrorKind::NotFound
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let rendered = self.to_string();
        backups.atomic_write(path, rendered.as_bytes(), 0o600)
    }

    fn validate_id(&self, id: &str, label: &str) -> Result<()> {
        validate_identifier(id, label).map_err(|err| attach_path(err, self.source_path.as_deref()))
    }

    fn apply_mutation<T>(
        &mut self,
        mutator: impl FnOnce(&mut DocumentMut) -> Result<T>,
    ) -> Result<T> {
        let mut next_doc = self.doc.clone();
        let outcome =
            mutator(&mut next_doc).map_err(|err| attach_path(err, self.source_path.as_deref()))?;
        let rendered = next_doc.to_string();
        let next_parsed = parse_and_validate(&rendered, self.source_path.as_deref())?;
        self.doc = next_doc;
        self.parsed = next_parsed;
        Ok(outcome)
    }
}

impl FromStr for ConfigDoc {
    type Err = TackError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_with_path(s, None)
    }
}

impl fmt::Display for ConfigDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.doc.to_string())
    }
}

fn attach_path(err: TackError, path: Option<&Path>) -> TackError {
    match (err, path) {
        (
            TackError::Config {
                path: None,
                message,
            },
            Some(p),
        ) => TackError::Config {
            path: Some(p.to_path_buf()),
            message,
        },
        (other @ TackError::InvalidIdentifier { .. }, Some(p)) => TackError::Config {
            path: Some(p.to_path_buf()),
            message: other.to_string(),
        },
        (other, _) => other,
    }
}

fn parse_and_validate(raw: &str, path: Option<&Path>) -> Result<TackConfig> {
    let parsed: TackConfig = toml_edit::de::from_str(raw).map_err(|err| TackError::Config {
        path: path.map(Path::to_path_buf),
        message: err.to_string(),
    })?;
    validate_config(&parsed, path)?;
    Ok(parsed)
}

fn validate_config(cfg: &TackConfig, path: Option<&Path>) -> Result<()> {
    if cfg.version != SUPPORTED_CONFIG_VERSION {
        return Err(TackError::Config {
            path: path.map(Path::to_path_buf),
            message: format!(
                "unsupported tack.toml version {} (expected {})",
                cfg.version, SUPPORTED_CONFIG_VERSION
            ),
        });
    }

    for root in &cfg.local_search_roots {
        if root.trim().is_empty() {
            return Err(TackError::Config {
                path: path.map(Path::to_path_buf),
                message: "local_search_roots entries must not be empty".to_string(),
            });
        }
    }

    for ignored in &cfg.ignore.plugins {
        if ignored.trim().is_empty() {
            return Err(TackError::Config {
                path: path.map(Path::to_path_buf),
                message: "ignore.plugins entries must not be empty".to_string(),
            });
        }
    }

    for (target_id, selectors) in &cfg.ignore.targets {
        validate_identifier(target_id, "target id").map_err(|err| attach_path(err, path))?;
        for selector in selectors {
            if selector.trim().is_empty() {
                return Err(TackError::Config {
                    path: path.map(Path::to_path_buf),
                    message: format!("ignore.targets.{target_id} selectors must not be empty"),
                });
            }
        }
    }

    for (target_id, target) in &cfg.targets {
        validate_identifier(target_id, "target id").map_err(|err| attach_path(err, path))?;
        if target.home.trim().is_empty() {
            return Err(TackError::Config {
                path: path.map(Path::to_path_buf),
                message: format!("target `{target_id}` home must not be empty"),
            });
        }
        for allowed in &target.allow_plugins {
            validate_identifier(allowed, "plugin id").map_err(|err| attach_path(err, path))?;
        }
    }

    for (tack_id, spec) in &cfg.plugins {
        validate_identifier(tack_id, "plugin id").map_err(|err| attach_path(err, path))?;
        validate_plugin_spec(tack_id, spec, path)?;
    }

    Ok(())
}

fn validate_plugin_spec(tack_id: &str, spec: &PluginSpec, path: Option<&Path>) -> Result<()> {
    for target_id in spec.exclude_targets() {
        validate_identifier(target_id, "target id").map_err(|err| attach_path(err, path))?;
    }

    match spec {
        PluginSpec::Source {
            path: local_path,
            git,
            rev,
            subpath,
            ..
        } => {
            if local_path.is_some() == git.is_some() {
                return Err(TackError::Config {
                    path: path.map(Path::to_path_buf),
                    message: format!(
                        "source plugin `{tack_id}` must set exactly one of `path` or `git`"
                    ),
                });
            }
            if let Some(p) = local_path
                && p.trim().is_empty()
            {
                return Err(TackError::Config {
                    path: path.map(Path::to_path_buf),
                    message: format!("source plugin `{tack_id}` `path` must not be empty"),
                });
            }
            if let Some(g) = git
                && g.trim().is_empty()
            {
                return Err(TackError::Config {
                    path: path.map(Path::to_path_buf),
                    message: format!("source plugin `{tack_id}` `git` must not be empty"),
                });
            }
            if let Some(r) = rev
                && r.trim().is_empty()
            {
                return Err(TackError::Config {
                    path: path.map(Path::to_path_buf),
                    message: format!("source plugin `{tack_id}` `ref` must not be empty"),
                });
            }
            if let Some(sub) = subpath {
                validate_subpath(tack_id, sub, path)?;
            }
        }
        PluginSpec::Catalog { catalog, .. } => {
            for (kind, selector) in catalog {
                if selector.trim().is_empty() {
                    return Err(TackError::Config {
                        path: path.map(Path::to_path_buf),
                        message: format!(
                            "catalog plugin `{tack_id}` selector for `{kind}` must not be empty"
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}

fn validate_subpath(tack_id: &str, subpath: &str, path: Option<&Path>) -> Result<()> {
    if subpath.trim().is_empty() || subpath.contains('\0') || subpath.contains('\\') {
        return Err(TackError::Config {
            path: path.map(Path::to_path_buf),
            message: format!("source plugin `{tack_id}` has invalid `subpath` {subpath:?}"),
        });
    }
    for comp in Path::new(subpath).components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(TackError::Config {
                    path: path.map(Path::to_path_buf),
                    message: format!(
                        "source plugin `{tack_id}` `subpath` {subpath:?} must be relative without `..`"
                    ),
                });
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn ensure_table_mut<'a>(
    parent: &'a mut Table,
    key: &str,
    implicit_when_created: bool,
) -> Result<&'a mut Table> {
    if parent.get(key).is_none() {
        let mut tbl = Table::new();
        tbl.set_implicit(implicit_when_created);
        parent.insert(key, Item::Table(tbl));
    }
    parent
        .get_mut(key)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| TackError::Config {
            path: None,
            message: format!("[{key}] must be a TOML table"),
        })
}

fn get_plugin_table_like_mut<'a>(
    doc: &'a mut DocumentMut,
    tack_id: &str,
) -> Result<&'a mut dyn TableLike> {
    let plugins_tbl = doc
        .get_mut("plugins")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| TackError::Config {
            path: None,
            message: format!("[plugins.{tack_id}] not found"),
        })?;
    plugins_tbl
        .get_mut(tack_id)
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| TackError::Config {
            path: None,
            message: format!("[plugins.{tack_id}] must be a TOML table"),
        })
}

fn set_or_insert_value(tbl: &mut dyn TableLike, key: &str, mut val: Value) {
    if let Some(Item::Value(existing)) = tbl.get_mut(key) {
        *val.decor_mut() = existing.decor().clone();
        *existing = val;
    } else {
        tbl.insert(key, Item::Value(val));
    }
}

fn set_or_remove_opt_str(tbl: &mut Table, key: &str, opt: &Option<String>) {
    match opt {
        Some(val) => set_or_insert_value(tbl, key, Value::from(val.as_str())),
        None => {
            tbl.remove(key);
        }
    }
}

fn string_array(items: &[String]) -> Array {
    let mut arr = Array::new();
    for item in items {
        arr.push(item.as_str());
    }
    arr
}

fn push_unique_array_item(tbl: &mut dyn TableLike, key: &str, item_val: &str) -> Result<bool> {
    if let Some(existing) = tbl.get_mut(key) {
        let arr = existing.as_array_mut().ok_or_else(|| TackError::Config {
            path: None,
            message: format!("field `{key}` must be a TOML array"),
        })?;
        if arr.iter().any(|v| v.as_str() == Some(item_val)) {
            return Ok(false);
        }
        arr.push(item_val);
        return Ok(true);
    }

    let mut arr = Array::new();
    arr.push(item_val);
    tbl.insert(key, Item::Value(Value::Array(arr)));
    Ok(true)
}

fn apply_plugin_spec_to_table(tbl: &mut Table, spec: &PluginSpec) -> Result<()> {
    match spec {
        PluginSpec::Source {
            path,
            git,
            rev,
            subpath,
            ..
        } => {
            tbl.remove("catalog");
            set_or_insert_value(tbl, "kind", Value::from("source"));
            set_or_remove_opt_str(tbl, "path", path);
            set_or_remove_opt_str(tbl, "git", git);
            set_or_remove_opt_str(tbl, "ref", rev);
            set_or_remove_opt_str(tbl, "subpath", subpath);
        }
        PluginSpec::Catalog { .. } => {
            for stale_key in ["path", "git", "ref", "subpath"] {
                tbl.remove(stale_key);
            }
            set_or_insert_value(tbl, "kind", Value::from("catalog"));
        }
    }

    set_or_insert_value(tbl, "enabled", Value::from(spec.is_enabled()));
    if spec.exclude_targets().is_empty() {
        tbl.remove("exclude_targets");
    } else {
        set_or_insert_value(
            tbl,
            "exclude_targets",
            Value::Array(string_array(spec.exclude_targets())),
        );
    }

    if let PluginSpec::Catalog { catalog, .. } = spec {
        match tbl.get_mut("catalog") {
            Some(existing) => {
                if let Some(cat_tbl) = existing.as_table_mut() {
                    cat_tbl.set_implicit(false);
                    sync_catalog_table(cat_tbl, catalog);
                } else if let Some(cat_inline) = existing.as_inline_table_mut() {
                    sync_catalog_table(cat_inline, catalog);
                } else {
                    return Err(TackError::Config {
                        path: None,
                        message: "catalog field must be a TOML table".to_string(),
                    });
                }
            }
            None => {
                let mut cat_tbl = Table::new();
                cat_tbl.set_implicit(false);
                sync_catalog_table(&mut cat_tbl, catalog);
                tbl.insert("catalog", Item::Table(cat_tbl));
            }
        }
    }
    Ok(())
}

fn sync_catalog_table(tbl: &mut dyn TableLike, catalog: &BTreeMap<TargetKind, String>) {
    let existing_keys: Vec<String> = tbl.iter().map(|(k, _)| k.to_string()).collect();
    for key in existing_keys {
        if key
            .parse::<TargetKind>()
            .map(|kind| !catalog.contains_key(&kind))
            .unwrap_or(true)
        {
            tbl.remove(&key);
        }
    }
    for (kind, selector) in catalog {
        set_or_insert_value(tbl, kind.as_str(), Value::from(selector.as_str()));
    }
}
