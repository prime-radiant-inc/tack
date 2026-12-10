use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::config::TargetKind;
pub use crate::paths::validate_identifier;
use crate::{Result, TackError};

const EXCLUDE_TOKEN_CLAUDE_CODE: &str = "claude-code";
const EXCLUDE_TOKEN_CODEX: &str = "codex";
const EXCLUDE_TOKEN_EVENER: &str = "evener";
const EXCLUDE_TOKEN_KIMI: &str = "kimi";
const EXCLUDE_TOKEN_GEMINI: &str = "gemini";
const EXCLUDE_TOKEN_AGENT_PLUGINS_1_0: &str = "agent-plugins-1.0";

const EVENER_RESERVED_MARKETPLACE_NAMES: [&str; 2] = [".staging", ".old"];

const GEMINI_TRANSLATED_FIELDS: [&str; 6] = [
    "name",
    "version",
    "description",
    "mcpServers",
    "contextFileName",
    "settings",
];

/// Wiring mode supported for Codex CLI plugins.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CodexMode {
    /// Pure skills plugin that can be live-symlinked at `<CODEX_HOME>/skills/<native_name>`.
    SkillsLink { skills_rel: PathBuf },
    /// Plugin requiring local marketplace staging (hooks, MCP servers, apps, or non-single skills).
    StagedPlugin,
}

/// Detected Antigravity (`agy`) native manifest capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgySupport {
    pub manifest_name: String,
    pub dir_basename: String,
    pub default_disabled: bool,
    pub warnings: Vec<String>,
}

/// Detected Claude Code (`claude`) native manifest capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeSupport {
    pub native_name: String,
    pub version: Option<String>,
    pub local_marketplace_name: Option<String>,
}

/// Detected Codex CLI (`codex`) native manifest capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexSupport {
    pub native_name: String,
    pub version: Option<String>,
    pub mode: CodexMode,
}

/// Manifest flavor used for Evener (`claude` preferred; `codex` fallback only when `.claude-plugin/plugin.json` is absent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvenerManifestFlavor {
    Claude,
    Codex,
}

/// Detected Evener (`evener`) native manifest capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvenerSupport {
    pub native_name: String,
    pub version: Option<String>,
    pub flavor: EvenerManifestFlavor,
    pub local_marketplace_name: Option<String>,
}

/// Detected Kimi Code (`kimi`) native manifest capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KimiSupport {
    pub native_name: String,
    pub version: Option<String>,
}

/// Detected Qwen Code (`qwen`) native manifest capabilities and translated manifest/workflows digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QwenSupport {
    pub native_name: String,
    pub version: Option<String>,
    pub qwen_manifest_json: Value,
    pub manifest_and_workflows_digest: String,
    pub has_workflows: bool,
}

/// Strict per-harness native capability detection result for a single `plugin_root` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedPlugin {
    pub plugin_root: PathBuf,
    pub agy: Option<AgySupport>,
    pub claude: Option<ClaudeSupport>,
    pub codex: Option<CodexSupport>,
    pub evener: Option<EvenerSupport>,
    pub kimi: Option<KimiSupport>,
    pub qwen: Option<QwenSupport>,
    pub tree_digest: String,
}

impl DetectedPlugin {
    /// Return `true` when `plugin_root` natively supports `kind` (and is not excluded).
    pub fn supports(&self, kind: TargetKind) -> bool {
        match kind {
            TargetKind::Agy => self.agy.is_some(),
            TargetKind::Claude => self.claude.is_some(),
            TargetKind::Codex => self.codex.is_some(),
            TargetKind::Evener => self.evener.is_some(),
            TargetKind::Kimi => self.kimi.is_some(),
            TargetKind::Qwen => self.qwen.is_some(),
        }
    }

    /// Return the native manifest identifier for `kind`, if supported.
    pub fn native_id(&self, kind: TargetKind) -> Option<&str> {
        match kind {
            TargetKind::Agy => self.agy.as_ref().map(|a| a.manifest_name.as_str()),
            TargetKind::Claude => self.claude.as_ref().map(|c| c.native_name.as_str()),
            TargetKind::Codex => self.codex.as_ref().map(|c| c.native_name.as_str()),
            TargetKind::Evener => self.evener.as_ref().map(|e| e.native_name.as_str()),
            TargetKind::Kimi => self.kimi.as_ref().map(|k| k.native_name.as_str()),
            TargetKind::Qwen => self.qwen.as_ref().map(|q| q.native_name.as_str()),
        }
    }
}

/// Detect strict native harness manifests, `everyharness.yaml` exclusions, and content digest for `plugin_root`.
pub fn detect_plugin(plugin_root: &Path) -> Result<DetectedPlugin> {
    let canon_root = std::fs::canonicalize(plugin_root).map_err(|source| TackError::IoAt {
        path: plugin_root.to_path_buf(),
        source,
    })?;
    if !canon_root.is_dir() {
        return Err(TackError::InvalidPath {
            path: canon_root,
            reason: "plugin root must be a directory".to_string(),
        });
    }

    let dir_basename = canon_root
        .file_name()
        .and_then(|os| os.to_str())
        .ok_or_else(|| TackError::InvalidPath {
            path: canon_root.clone(),
            reason: "plugin root must have a valid UTF-8 directory name".to_string(),
        })?
        .to_string();
    validate_identifier(&dir_basename, "plugin directory basename")?;

    let excludes = read_everyharness_excludes(&canon_root)?;

    let agy = detect_agy(&canon_root, &dir_basename, &excludes)?;
    let claude = detect_claude(&canon_root, &excludes)?;
    let codex = detect_codex(&canon_root, &excludes)?;
    let evener = detect_evener(&canon_root, &excludes)?;
    let kimi = detect_kimi(&canon_root, &excludes)?;
    let qwen = detect_qwen(&canon_root, &excludes)?;
    let tree_digest = compute_tree_digest(&canon_root)?;

    Ok(DetectedPlugin {
        plugin_root: canon_root,
        agy,
        claude,
        codex,
        evener,
        kimi,
        qwen,
        tree_digest,
    })
}

/// Lightweight manifest-only probe returning all declared native plugin names (and `agy`
/// `dir_basename`) without hashing the repository tree.
pub(crate) fn detect_manifest_names(plugin_root: &Path) -> Result<Vec<String>> {
    let canon_root = std::fs::canonicalize(plugin_root).map_err(|source| TackError::IoAt {
        path: plugin_root.to_path_buf(),
        source,
    })?;
    if !canon_root.is_dir() {
        return Err(TackError::InvalidPath {
            path: canon_root,
            reason: "plugin root must be a directory".to_string(),
        });
    }

    let dir_basename = canon_root
        .file_name()
        .and_then(|os| os.to_str())
        .ok_or_else(|| TackError::InvalidPath {
            path: canon_root.clone(),
            reason: "plugin root must have a valid UTF-8 directory name".to_string(),
        })?
        .to_string();
    validate_identifier(&dir_basename, "plugin directory basename")?;

    let excludes = read_everyharness_excludes(&canon_root)?;
    let mut names = Vec::new();
    if let Some(agy) = detect_agy(&canon_root, &dir_basename, &excludes)? {
        names.push(agy.manifest_name);
        names.push(agy.dir_basename);
    }
    if let Some(claude) = detect_claude(&canon_root, &excludes)? {
        names.push(claude.native_name);
    }
    if let Some(codex) = detect_codex(&canon_root, &excludes)? {
        names.push(codex.native_name);
    }
    if let Some(evener) = detect_evener(&canon_root, &excludes)? {
        names.push(evener.native_name);
    }
    if let Some(kimi) = detect_kimi(&canon_root, &excludes)? {
        names.push(kimi.native_name);
    }
    if let Some(qwen_name) = detect_qwen_name_only(&canon_root, &excludes)? {
        names.push(qwen_name);
    }
    Ok(names)
}

fn detect_qwen_name_only(canon_root: &Path, excludes: &HashSet<String>) -> Result<Option<String>> {
    let qwen_path = canon_root.join("qwen-extension.json");
    let gemini_path = canon_root.join("gemini-extension.json");
    if qwen_path.is_file() {
        let map = read_json_object(&qwen_path)?;
        Ok(Some(required_name(&map, &qwen_path, "qwen manifest name")?))
    } else if gemini_path.is_file() {
        if excludes.contains(EXCLUDE_TOKEN_GEMINI) {
            return Ok(None);
        }
        let map = read_json_object(&gemini_path)?;
        Ok(Some(required_name(
            &map,
            &gemini_path,
            "qwen manifest name",
        )?))
    } else {
        Ok(None)
    }
}

fn detect_agy(
    canon_root: &Path,
    dir_basename: &str,
    excludes: &HashSet<String>,
) -> Result<Option<AgySupport>> {
    let agy_specific = first_existing_file(
        canon_root,
        &[
            ".antigravity-plugin/plugin.json",
            ".gemini-plugin/plugin.json",
        ],
    );
    let root_plugin = canon_root.join("plugin.json");

    let manifest_path = match agy_specific {
        Some(path) => path,
        None if root_plugin.is_file() => {
            if excludes.contains(EXCLUDE_TOKEN_AGENT_PLUGINS_1_0) {
                return Ok(None);
            }
            root_plugin
        }
        None => return Ok(None),
    };

    let map = read_json_object(&manifest_path)?;
    let manifest_name = match map.get("name") {
        None | Some(Value::Null) => dir_basename.to_string(),
        Some(Value::String(raw)) => {
            validate_manifest_name(raw, "agy manifest name")?;
            raw.clone()
        }
        Some(_) => {
            return Err(TackError::Config {
                path: Some(manifest_path),
                message: "field `name` must be a string".to_string(),
            });
        }
    };

    let default_disabled = map
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut warnings = Vec::new();
    if canon_root.join("hooks/hooks.json").is_file() && !canon_root.join("hooks.json").is_file() {
        warnings.push(
            "hooks/hooks.json exists without root hooks.json; Antigravity only loads root hooks.json"
                .to_string(),
        );
    }
    if (canon_root.join("AGENTS.md").is_file() || canon_root.join("GEMINI.md").is_file())
        && !canon_root.join("rules").is_dir()
    {
        warnings.push(
            "root AGENTS.md or GEMINI.md exists without rules/ directory; Antigravity loads rules from rules/"
                .to_string(),
        );
    }

    Ok(Some(AgySupport {
        manifest_name,
        dir_basename: dir_basename.to_string(),
        default_disabled,
        warnings,
    }))
}

fn detect_claude(canon_root: &Path, excludes: &HashSet<String>) -> Result<Option<ClaudeSupport>> {
    if excludes.contains(EXCLUDE_TOKEN_CLAUDE_CODE) {
        return Ok(None);
    }
    let manifest_path = canon_root.join(".claude-plugin/plugin.json");
    if !manifest_path.is_file() {
        return Ok(None);
    }

    let map = read_json_object(&manifest_path)?;
    let native_name = required_name(&map, &manifest_path, "claude manifest name")?;
    let version = optional_nonempty_string(&map, "version");

    let local_marketplace_name = read_local_claude_marketplace(canon_root, &native_name)?;

    Ok(Some(ClaudeSupport {
        native_name,
        version,
        local_marketplace_name,
    }))
}

/// Return `true` when `name` matches Evener's strict kebab-case identifier rule (`^[a-z0-9]+(-[a-z0-9]+)*$`).
pub fn is_evener_kebab_case(name: &str) -> bool {
    !name.is_empty()
        && name.split('-').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Validate that `name` is a safe, non-reserved Evener marketplace identifier without `@`.
pub fn validate_evener_marketplace_name(name: &str, label: &str) -> Result<()> {
    validate_identifier(name, label)?;
    if name.trim().is_empty() {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: name.to_string(),
            reason: "must not be whitespace-only".to_string(),
        });
    }
    if name.contains('@') {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: name.to_string(),
            reason: "must not contain '@'".to_string(),
        });
    }
    if EVENER_RESERVED_MARKETPLACE_NAMES.contains(&name) {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: name.to_string(),
            reason: format!("must not equal reserved name {name:?}"),
        });
    }
    Ok(())
}

fn read_local_marketplace_if(
    canon_root: &Path,
    native_name: &str,
    validate_name: fn(&str) -> Result<bool>,
    source_matches: fn(&Value) -> bool,
) -> Result<Option<String>> {
    let mp_path = canon_root.join(".claude-plugin/marketplace.json");
    if !mp_path.is_file() {
        return Ok(None);
    }

    let mp_map = read_json_object(&mp_path)?;
    let Some(mp_name) = optional_nonempty_string(&mp_map, "name") else {
        return Ok(None);
    };
    if !validate_name(&mp_name)? {
        return Ok(None);
    }

    let has_local_entry = mp_map
        .get("plugins")
        .and_then(Value::as_array)
        .is_some_and(|plugins| {
            plugins.iter().any(|entry| {
                entry.get("name").and_then(Value::as_str) == Some(native_name)
                    && entry.get("source").is_some_and(source_matches)
            })
        });

    Ok(has_local_entry.then_some(mp_name))
}

fn read_local_claude_marketplace(canon_root: &Path, native_name: &str) -> Result<Option<String>> {
    read_local_marketplace_if(
        canon_root,
        native_name,
        |name| {
            validate_identifier(name, "claude marketplace name")?;
            Ok(true)
        },
        is_claude_local_root_source,
    )
}

fn read_local_evener_marketplace(canon_root: &Path, native_name: &str) -> Result<Option<String>> {
    read_local_marketplace_if(
        canon_root,
        native_name,
        |name| Ok(validate_evener_marketplace_name(name, "evener marketplace name").is_ok()),
        is_evener_local_root_source,
    )
}

fn is_claude_local_root_source(val: &Value) -> bool {
    match val {
        Value::String(s) => matches!(s.trim(), "." | "./"),
        Value::Object(obj) => {
            obj.get("source").and_then(Value::as_str) == Some("local")
                && obj
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| matches!(p.trim(), "." | "./"))
        }
        _ => false,
    }
}

fn is_evener_local_root_source(val: &Value) -> bool {
    match val {
        Value::String(s) => matches!(s.trim(), "." | "./"),
        Value::Object(obj) => {
            obj.get("source").and_then(Value::as_str) == Some("directory")
                && obj.get("rel").and_then(Value::as_bool) == Some(true)
                && obj
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| matches!(p.trim(), "." | "./"))
        }
        _ => false,
    }
}

fn detect_evener(canon_root: &Path, excludes: &HashSet<String>) -> Result<Option<EvenerSupport>> {
    if excludes.contains(EXCLUDE_TOKEN_EVENER) {
        return Ok(None);
    }

    let claude_path = canon_root.join(".claude-plugin/plugin.json");
    let (manifest_path, flavor) = match std::fs::symlink_metadata(&claude_path) {
        Ok(_) => {
            if excludes.contains(EXCLUDE_TOKEN_CLAUDE_CODE) {
                return Ok(None);
            }
            (claude_path, EvenerManifestFlavor::Claude)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if excludes.contains(EXCLUDE_TOKEN_CODEX) {
                return Ok(None);
            }
            let codex_path = canon_root.join(".codex-plugin/plugin.json");
            match std::fs::symlink_metadata(&codex_path) {
                Ok(_) => (codex_path, EvenerManifestFlavor::Codex),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => {
                    return Err(TackError::IoAt {
                        path: codex_path,
                        source: err,
                    });
                }
            }
        }
        Err(err) => {
            return Err(TackError::IoAt {
                path: claude_path,
                source: err,
            });
        }
    };

    let map = read_json_object(&manifest_path)?;
    let Some(raw_name) = map.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    if !is_evener_kebab_case(raw_name) {
        return Ok(None);
    }

    let native_name = raw_name.to_string();
    let version = optional_nonempty_string(&map, "version");
    let local_marketplace_name = read_local_evener_marketplace(canon_root, &native_name)?;

    Ok(Some(EvenerSupport {
        native_name,
        version,
        flavor,
        local_marketplace_name,
    }))
}

fn detect_codex(canon_root: &Path, excludes: &HashSet<String>) -> Result<Option<CodexSupport>> {
    if excludes.contains(EXCLUDE_TOKEN_CODEX) {
        return Ok(None);
    }
    let manifest_path = canon_root.join(".codex-plugin/plugin.json");
    if !manifest_path.is_file() {
        return Ok(None);
    }

    let map = read_json_object(&manifest_path)?;
    let native_name = required_name(&map, &manifest_path, "codex manifest name")?;
    let version = optional_nonempty_string(&map, "version");

    // Validate explicit `skills` paths upfront so path traversal / absolute paths are always rejected.
    let single_skills_rel = parse_codex_skills_rel(&map, &manifest_path)?;

    let hooks_ok = match map.get("hooks") {
        None => !path_exists_no_follow(&canon_root.join("hooks/hooks.json")),
        Some(Value::Object(obj)) => obj.is_empty(),
        Some(_) => false,
    };

    let mcp_and_apps_ok = is_absent_or_empty_value(map.get("mcpServers"))
        && is_absent_or_empty_value(map.get("apps"))
        && !path_exists_no_follow(&canon_root.join(".mcp.json"))
        && !path_exists_no_follow(&canon_root.join("mcp.json"))
        && !path_exists_no_follow(&canon_root.join(".app.json"));

    let mode = if hooks_ok
        && mcp_and_apps_ok
        && let Some(skills_rel) = single_skills_rel
        && has_valid_codex_skills_dir(canon_root, &skills_rel)?
    {
        CodexMode::SkillsLink { skills_rel }
    } else {
        CodexMode::StagedPlugin
    };

    Ok(Some(CodexSupport {
        native_name,
        version,
        mode,
    }))
}

fn parse_codex_skills_rel(
    map: &Map<String, Value>,
    manifest_path: &Path,
) -> Result<Option<PathBuf>> {
    match map.get("skills") {
        None | Some(Value::Null) => Ok(Some(PathBuf::from("skills"))),
        Some(Value::String(raw)) => {
            if raw.trim().is_empty() {
                return Ok(None);
            }
            Ok(Some(normalize_safe_rel_path(raw, manifest_path)?))
        }
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(raw) = item.as_str()
                    && !raw.trim().is_empty()
                {
                    let _ = normalize_safe_rel_path(raw, manifest_path)?;
                }
            }
            Ok(None)
        }
        Some(_) => Ok(None),
    }
}

fn normalize_safe_rel_path(raw: &str, manifest_path: &Path) -> Result<PathBuf> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(TackError::InvalidPath {
            path: PathBuf::from(raw),
            reason: format!(
                "skills path in {} must not contain '\\' or NUL bytes",
                manifest_path.display()
            ),
        });
    }
    if raw == "~" || raw.starts_with("~/") {
        return Err(TackError::InvalidPath {
            path: PathBuf::from(raw),
            reason: format!(
                "skills path in {} must be plugin-relative, not tilde-prefixed",
                manifest_path.display()
            ),
        });
    }

    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!(
                "skills path in {} must be relative",
                manifest_path.display()
            ),
        });
    }

    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir => {
                return Err(TackError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: format!(
                        "skills path in {} must not contain '..'",
                        manifest_path.display()
                    ),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(TackError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: format!(
                        "skills path in {} must be relative",
                        manifest_path.display()
                    ),
                });
            }
        }
    }

    if normalized.as_os_str().is_empty() {
        Ok(PathBuf::from("."))
    } else {
        Ok(normalized)
    }
}

fn has_valid_codex_skills_dir(canon_root: &Path, skills_rel: &Path) -> Result<bool> {
    let skills_dir = canon_root.join(skills_rel);
    if !skills_dir.is_dir() {
        return Ok(false);
    }
    let canon_skills = match std::fs::canonicalize(&skills_dir) {
        Ok(path) => path,
        Err(_) => return Ok(false),
    };
    if !canon_skills.starts_with(canon_root) {
        return Ok(false);
    }

    if canon_skills.join("SKILL.md").is_file() {
        return Ok(true);
    }

    let entries = std::fs::read_dir(&canon_skills).map_err(|source| TackError::IoAt {
        path: canon_skills.clone(),
        source,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: canon_skills.clone(),
            source,
        })?;
        let path = entry.path();
        if path.is_dir() && path.join("SKILL.md").is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_absent_or_empty_value(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => map.is_empty(),
        Some(Value::Array(arr)) => arr.is_empty(),
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Bool(b)) => !*b,
        Some(Value::Number(_)) => false,
    }
}

fn path_exists_no_follow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn detect_kimi(canon_root: &Path, excludes: &HashSet<String>) -> Result<Option<KimiSupport>> {
    if excludes.contains(EXCLUDE_TOKEN_KIMI) {
        return Ok(None);
    }
    let Some(manifest_path) = first_existing_file(
        canon_root,
        &[".kimi-plugin/plugin.json", "kimi.plugin.json"],
    ) else {
        return Ok(None);
    };

    let map = read_json_object(&manifest_path)?;
    let raw_name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| TackError::Config {
            path: Some(manifest_path.clone()),
            message: "missing required string field `name`".to_string(),
        })?;
    let native_name = raw_name.trim().to_lowercase();
    validate_identifier(&native_name, "kimi manifest name")?;
    let version = optional_nonempty_string(&map, "version");

    Ok(Some(KimiSupport {
        native_name,
        version,
    }))
}

fn detect_qwen(canon_root: &Path, excludes: &HashSet<String>) -> Result<Option<QwenSupport>> {
    let qwen_path = canon_root.join("qwen-extension.json");
    let gemini_path = canon_root.join("gemini-extension.json");

    let (native_name, version, qwen_manifest_json) = if qwen_path.is_file() {
        let map = read_json_object(&qwen_path)?;
        let native_name = required_name(&map, &qwen_path, "qwen manifest name")?;
        let version = optional_nonempty_string(&map, "version");
        (native_name, version, Value::Object(map))
    } else if gemini_path.is_file() {
        if excludes.contains(EXCLUDE_TOKEN_GEMINI) {
            return Ok(None);
        }
        let map = read_json_object(&gemini_path)?;
        let native_name = required_name(&map, &gemini_path, "qwen manifest name")?;
        let version = optional_nonempty_string(&map, "version");

        let mut translated = Map::new();
        for key in GEMINI_TRANSLATED_FIELDS {
            if let Some(val) = map.get(key)
                && !val.is_null()
            {
                translated.insert(key.to_string(), val.clone());
            }
        }
        (native_name, version, Value::Object(translated))
    } else {
        return Ok(None);
    };

    let workflows_dir = canon_root.join("workflows");
    let has_workflows = workflows_dir.is_dir();
    let manifest_and_workflows_digest = compute_qwen_manifest_and_workflows_digest(
        &qwen_manifest_json,
        has_workflows.then_some(workflows_dir.as_path()),
    )?;

    Ok(Some(QwenSupport {
        native_name,
        version,
        qwen_manifest_json,
        manifest_and_workflows_digest,
        has_workflows,
    }))
}

pub(crate) fn compute_qwen_manifest_and_workflows_digest(
    qwen_manifest_json: &Value,
    workflows_dir: Option<&Path>,
) -> Result<String> {
    let mut manifest_bytes = Vec::new();
    write_canonical_json(qwen_manifest_json, &mut manifest_bytes)?;

    let mut hasher = Sha256::new();
    hasher.update(b"qwen-manifest-v1\0");
    hasher.update((manifest_bytes.len() as u64).to_le_bytes());
    hasher.update(&manifest_bytes);
    if let Some(wf_dir) = workflows_dir.filter(|p| p.is_dir()) {
        let workflows_digest = compute_tree_digest(wf_dir)?;
        hasher.update(b"workflows\0");
        hasher.update(workflows_digest.as_bytes());
    } else {
        hasher.update(b"no-workflows\0");
    }
    Ok(hex::encode(hasher.finalize()))
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            serde_json::to_writer(&mut *out, n).map_err(|err| TackError::Config {
                path: None,
                message: format!("failed to serialize JSON number: {err}"),
            })?;
        }
        Value::String(s) => {
            serde_json::to_writer(&mut *out, s).map_err(|err| TackError::Config {
                path: None,
                message: format!("failed to serialize JSON string: {err}"),
            })?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k).map_err(|err| TackError::Config {
                    path: None,
                    message: format!("failed to serialize JSON key: {err}"),
                })?;
                out.push(b':');
                write_canonical_json(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn first_existing_file(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(|rel| root.join(rel))
        .find(|path| path.is_file())
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>> {
    let raw = std::fs::read_to_string(path).map_err(|source| TackError::IoAt {
        path: path.to_path_buf(),
        source,
    })?;
    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let value: Value = serde_json::from_str(body).map_err(|err| TackError::Config {
        path: Some(path.to_path_buf()),
        message: format!("invalid JSON: {err}"),
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(TackError::Config {
            path: Some(path.to_path_buf()),
            message: "expected top-level JSON object".to_string(),
        }),
    }
}

fn required_name(map: &Map<String, Value>, path: &Path, label: &str) -> Result<String> {
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| TackError::Config {
            path: Some(path.to_path_buf()),
            message: "missing required string field `name`".to_string(),
        })?;
    validate_manifest_name(name, label)?;
    Ok(name.to_string())
}

fn validate_manifest_name(name: &str, label: &str) -> Result<()> {
    validate_identifier(name, label)?;
    if name.trim().is_empty() {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: name.to_string(),
            reason: "must not be whitespace-only".to_string(),
        });
    }
    Ok(())
}

fn optional_nonempty_string(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
}

#[derive(Debug, Clone, Copy)]
enum YamlParseState {
    Outside,
    InHarnesses {
        harnesses_indent: usize,
    },
    InExclude {
        harnesses_indent: usize,
        key_indent: usize,
        item_indent: Option<usize>,
    },
    InFlowExclude {
        harnesses_indent: usize,
    },
}

fn read_everyharness_excludes(plugin_root: &Path) -> Result<HashSet<String>> {
    let yaml_path = plugin_root.join("everyharness.yaml");
    let raw = match std::fs::read_to_string(&yaml_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(HashSet::new()),
        Err(err) => {
            return Err(TackError::IoAt {
                path: yaml_path,
                source: err,
            });
        }
    };

    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let mut excludes = HashSet::new();
    let mut state = YamlParseState::Outside;
    let mut flow_buf = String::new();

    for raw_line in body.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let uncommented = strip_yaml_comment(line);
        let trimmed = uncommented.trim();
        if trimmed.is_empty() {
            continue;
        }

        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            continue;
        }

        if let YamlParseState::InFlowExclude { harnesses_indent } = state {
            flow_buf.push(' ');
            flow_buf.push_str(trimmed);
            if let Some(end_idx) = flow_buf.find(']') {
                let inner = &flow_buf[1..end_idx];
                collect_flow_items(inner, &mut excludes);
                flow_buf.clear();
                state = YamlParseState::InHarnesses { harnesses_indent };
            }
            continue;
        }

        // Unwind nested block states when indentation steps out.
        loop {
            match state {
                YamlParseState::Outside => break,
                YamlParseState::InHarnesses { harnesses_indent } => {
                    if indent <= harnesses_indent {
                        state = YamlParseState::Outside;
                    } else {
                        break;
                    }
                }
                YamlParseState::InExclude {
                    harnesses_indent,
                    key_indent,
                    item_indent,
                } => {
                    let is_seq_item = trimmed == "-" || trimmed.starts_with("- ");
                    let stays_in_exclude = if is_seq_item {
                        indent >= key_indent && item_indent.is_none_or(|exp| indent == exp)
                    } else {
                        item_indent.is_some_and(|exp| indent > exp)
                    };
                    if stays_in_exclude {
                        break;
                    }
                    state = if indent <= harnesses_indent {
                        YamlParseState::Outside
                    } else {
                        YamlParseState::InHarnesses { harnesses_indent }
                    };
                }
                YamlParseState::InFlowExclude { .. } => unreachable!(),
            }
        }

        match state {
            YamlParseState::Outside => {
                if indent == 0
                    && let Some(("harnesses", rest)) = parse_yaml_key(trimmed)
                    && rest.is_empty()
                {
                    state = YamlParseState::InHarnesses {
                        harnesses_indent: indent,
                    };
                }
            }
            YamlParseState::InHarnesses { harnesses_indent } => {
                if let Some(("exclude", rest)) = parse_yaml_key(trimmed) {
                    if rest.starts_with('[') {
                        if let Some(end_idx) = rest.find(']') {
                            collect_flow_items(&rest[1..end_idx], &mut excludes);
                        } else {
                            flow_buf.clear();
                            flow_buf.push_str(rest);
                            state = YamlParseState::InFlowExclude { harnesses_indent };
                        }
                    } else if rest.is_empty() {
                        state = YamlParseState::InExclude {
                            harnesses_indent,
                            key_indent: indent,
                            item_indent: None,
                        };
                    }
                }
            }
            YamlParseState::InExclude {
                harnesses_indent,
                key_indent,
                item_indent,
            } => {
                if let Some(after_dash) = trimmed.strip_prefix('-')
                    && (after_dash.is_empty() || after_dash.starts_with(' '))
                {
                    let token = unquote_yaml_scalar(after_dash.trim());
                    if !token.is_empty() {
                        excludes.insert(token.to_string());
                    }
                    if item_indent.is_none() {
                        state = YamlParseState::InExclude {
                            harnesses_indent,
                            key_indent,
                            item_indent: Some(indent),
                        };
                    }
                }
            }
            YamlParseState::InFlowExclude { .. } => unreachable!(),
        }
    }

    Ok(excludes)
}

fn parse_yaml_key(trimmed: &str) -> Option<(&str, &str)> {
    let colon = trimmed.find(':')?;
    let key = trimmed[..colon].trim();
    let after = &trimmed[colon + 1..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    Some((key, after.trim()))
}

fn collect_flow_items(inner: &str, out: &mut HashSet<String>) {
    for part in inner.split(',') {
        let token = unquote_yaml_scalar(part.trim());
        if !token.is_empty() {
            out.insert(token.to_string());
        }
    }
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev_ws = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev_ws = false;
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' if prev_ws => return &line[..idx],
            _ => {}
        }
        prev_ws = ch.is_whitespace();
    }
    line
}

enum TreeEntryKind {
    Dir,
    File { path: PathBuf, exec: bool },
    Symlink(Vec<u8>),
}

struct TreeEntry {
    rel_bytes: Vec<u8>,
    kind: TreeEntryKind,
}

/// Compute a deterministic SHA-256 hex digest over sorted relative paths, file bytes + exec bit,
/// symlink targets (without following external symlinks), and empty directories, excluding `.git`,
/// `.worktrees` at the root level, and `.DS_Store` at any depth.
pub fn compute_tree_digest(root: &Path) -> Result<String> {
    let meta = std::fs::metadata(root).map_err(|source| TackError::IoAt {
        path: root.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(TackError::InvalidPath {
            path: root.to_path_buf(),
            reason: "tree digest root must be a directory".to_string(),
        });
    }

    let mut entries = Vec::new();
    collect_tree_entries(root, &[], 0, &mut entries)?;
    entries.sort_by(|a, b| a.rel_bytes.cmp(&b.rel_bytes));

    let mut hasher = Sha256::new();
    hasher.update(b"tack-tree-v1\0");
    let mut buf = [0u8; 64 * 1024];

    for entry in entries {
        hasher.update((entry.rel_bytes.len() as u64).to_le_bytes());
        hasher.update(&entry.rel_bytes);
        match entry.kind {
            TreeEntryKind::Dir => {
                hasher.update(b"D");
            }
            TreeEntryKind::Symlink(target) => {
                hasher.update(b"L");
                hasher.update((target.len() as u64).to_le_bytes());
                hasher.update(&target);
            }
            TreeEntryKind::File { path, exec } => {
                let mut file = File::open(&path).map_err(|source| TackError::IoAt {
                    path: path.clone(),
                    source,
                })?;
                let file_len = file
                    .metadata()
                    .map_err(|source| TackError::IoAt {
                        path: path.clone(),
                        source,
                    })?
                    .len();
                hasher.update(b"F");
                hasher.update([u8::from(exec)]);
                hasher.update(file_len.to_le_bytes());

                let mut total_read = 0u64;
                loop {
                    let n = file.read(&mut buf).map_err(|source| TackError::IoAt {
                        path: path.clone(),
                        source,
                    })?;
                    if n == 0 {
                        break;
                    }
                    total_read += n as u64;
                    hasher.update(&buf[..n]);
                }
                if total_read != file_len {
                    return Err(TackError::InvalidPath {
                        path,
                        reason: format!(
                            "file size changed while hashing (expected {file_len} bytes, read {total_read})"
                        ),
                    });
                }
            }
        }
    }

    Ok(hex::encode(hasher.finalize()))
}

fn collect_tree_entries(
    dir: &Path,
    rel_prefix: &[u8],
    depth: usize,
    out: &mut Vec<TreeEntry>,
) -> Result<()> {
    let read_dir = std::fs::read_dir(dir).map_err(|source| TackError::IoAt {
        path: dir.to_path_buf(),
        source,
    })?;

    for entry_res in read_dir {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: dir.to_path_buf(),
            source,
        })?;
        let name_os = entry.file_name();
        let name_bytes = name_os.as_bytes();
        if name_bytes == b".DS_Store" {
            continue;
        }
        if depth == 0 && (name_bytes == b".git" || name_bytes == b".worktrees") {
            continue;
        }
        if rel_prefix == b".claude" && name_bytes == b"worktrees" {
            continue;
        }

        let mut rel_bytes = Vec::with_capacity(rel_prefix.len() + 1 + name_bytes.len());
        if !rel_prefix.is_empty() {
            rel_bytes.extend_from_slice(rel_prefix);
            rel_bytes.push(b'/');
        }
        rel_bytes.extend_from_slice(name_bytes);

        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|source| TackError::IoAt {
            path: path.clone(),
            source,
        })?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            let target = std::fs::read_link(&path).map_err(|source| TackError::IoAt {
                path: path.clone(),
                source,
            })?;
            out.push(TreeEntry {
                rel_bytes,
                kind: TreeEntryKind::Symlink(target.as_os_str().as_bytes().to_vec()),
            });
        } else if ft.is_dir() {
            out.push(TreeEntry {
                rel_bytes: rel_bytes.clone(),
                kind: TreeEntryKind::Dir,
            });
            collect_tree_entries(&path, &rel_bytes, depth + 1, out)?;
        } else if ft.is_file() {
            let exec = (meta.permissions().mode() & 0o111) != 0;
            out.push(TreeEntry {
                rel_bytes,
                kind: TreeEntryKind::File { path, exec },
            });
        } else {
            return Err(TackError::InvalidPath {
                path,
                reason: "unsupported special file type in plugin tree".to_string(),
            });
        }
    }

    Ok(())
}
