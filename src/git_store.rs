use std::collections::{BTreeSet, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::detect::detect_manifest_names;
use crate::paths::{SourceProtection, canonicalize_or_normalize, validate_identifier};
use crate::{Result, TackError};

const REMOTE_SCHEMES: [&str; 6] = ["http", "https", "ssh", "git", "git+ssh", "ssh+git"];

/// Normalized `(host, owner, repo)` coordinates extracted from a git remote URL or shorthand.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitCoords {
    pub host: String,
    pub owner: String,
    pub repo: String,
}

/// Outcome of resolving a plugin against configured local search roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalResolution {
    Bound(PathBuf),
    Ambiguous(Vec<PathBuf>),
    NotFound,
}

/// Outcome of updating a tack-managed git worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    FastForwarded { old: String, new: String },
    UpToDate(String),
    PinnedRef { rev: String },
}

/// Normalize SSH, SCP-style, HTTPS/HTTP, `git://`, and `owner/repo` shorthand remotes into lowercase `GitCoords`.
pub fn normalize_git_remote(url: &str) -> Option<GitCoords> {
    let raw = url.trim();
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.contains('\0')
        || raw.chars().any(char::is_whitespace)
    {
        return None;
    }

    if let Some((scheme_raw, rest)) = raw.split_once("://") {
        let scheme = scheme_raw.to_ascii_lowercase();
        if !REMOTE_SCHEMES.contains(&scheme.as_str()) {
            return None;
        }
        let (authority, path_raw) = rest.split_once('/')?;
        let host = normalize_host(authority)?;
        let (owner, repo) = parse_owner_repo_segments(path_raw)?;
        return Some(GitCoords { host, owner, repo });
    }

    if !raw.starts_with('/')
        && !raw.starts_with("./")
        && !raw.starts_with("../")
        && !raw.starts_with('~')
        && let Some((left, right)) = raw.split_once(':')
    {
        if left.contains('/') || left.contains('\\') || (!left.contains('@') && !left.contains('.'))
        {
            return None;
        }
        let host = normalize_host(left)?;
        let (owner, repo) = parse_owner_repo_segments(right)?;
        return Some(GitCoords { host, owner, repo });
    }

    parse_github_shorthand(raw).map(|(owner, repo)| GitCoords {
        host: "github.com".to_string(),
        owner: owner.to_ascii_lowercase(),
        repo: repo.to_ascii_lowercase(),
    })
}

fn parse_github_shorthand(raw: &str) -> Option<(&str, &str)> {
    if raw.starts_with('/')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains('@')
    {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    let (owner, repo_raw) = trimmed.split_once('/')?;
    if repo_raw.contains('/') {
        return None;
    }
    let repo = strip_dot_git_suffix(repo_raw);
    if !is_shorthand_slug(owner) || !is_shorthand_slug(repo) {
        return None;
    }
    Some((owner, repo))
}

fn is_shorthand_slug(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('-')
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn normalize_host(authority: &str) -> Option<String> {
    let host_port = if let Some((user, after_at)) = authority.rsplit_once('@') {
        if user.is_empty()
            || user.starts_with('-')
            || user.contains('\0')
            || user.chars().any(char::is_whitespace)
        {
            return None;
        }
        after_at
    } else {
        authority
    };

    let host = if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((ipv6, port_part)) = rest.split_once("]:") {
            if port_part.is_empty() || !port_part.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            ipv6
        } else {
            rest.strip_suffix(']')?
        }
    } else if let Some((h, port)) = host_port.rsplit_once(':') {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        host_port
    };

    let normalized = host.to_ascii_lowercase();
    if normalized.is_empty()
        || normalized == "."
        || normalized == ".."
        || normalized.starts_with('-')
        || normalized.contains('/')
        || normalized.contains('\\')
        || normalized.contains('\0')
        || normalized.contains('?')
        || normalized.contains('#')
    {
        return None;
    }
    Some(normalized)
}

fn parse_owner_repo_segments(path_raw: &str) -> Option<(String, String)> {
    let trimmed = path_raw.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 2 {
        return None;
    }
    for &seg in &segments {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains('\\')
            || seg.contains('\0')
            || seg.contains('?')
            || seg.contains('#')
        {
            return None;
        }
    }

    let last = segments[segments.len() - 1];
    let repo_raw = strip_dot_git_suffix(last);
    if repo_raw.is_empty() || repo_raw == "." || repo_raw == ".." {
        return None;
    }

    let owner = segments[..segments.len() - 1]
        .join("/")
        .to_ascii_lowercase();
    let repo = repo_raw.to_ascii_lowercase();
    Some((owner, repo))
}

fn strip_dot_git_suffix(s: &str) -> &str {
    if s.len() >= 4 && s[s.len() - 4..].eq_ignore_ascii_case(".git") {
        &s[..s.len() - 4]
    } else {
        s
    }
}

#[derive(Debug, Clone)]
struct LocalCandidate {
    plugin_dir: PathBuf,
    checkout_basename: Option<String>,
    is_linked_worktree: bool,
    origin: Option<String>,
}

/// Resolve a plugin against local checkouts using §5's strict 1 -> 2 -> 3 deterministic precedence.
pub fn resolve_local_checkout(
    search_roots: &[PathBuf],
    guard: &SourceProtection,
    already_live_paths: &[PathBuf],
    remote_url: Option<&str>,
    subpath: Option<&str>,
    plugin_name: &str,
) -> Result<LocalResolution> {
    let normalized_subpath = normalize_optional_subpath(subpath)?;

    // Step 1: Exact canonical local directory already live-wired by a primary target.
    for live_path in already_live_paths {
        if let Some(bound) =
            check_live_path(live_path, guard, normalized_subpath.as_deref(), plugin_name)?
        {
            return Ok(LocalResolution::Bound(bound));
        }
    }

    let candidates = collect_local_candidates(search_roots, guard, normalized_subpath.as_deref())?;

    // Step 2: Normalized git `origin` remote URL + `subpath` match.
    if let Some(target_remote) = remote_url {
        let mut remote_matches = Vec::new();
        let mut seen_dirs = BTreeSet::new();
        for cand in &candidates {
            if remotes_match(cand.origin.as_deref(), target_remote)
                && seen_dirs.insert(cand.plugin_dir.clone())
            {
                remote_matches.push(cand);
            }
        }

        if remote_matches.len() == 1 {
            return Ok(LocalResolution::Bound(remote_matches[0].plugin_dir.clone()));
        }
        if remote_matches.len() > 1 {
            if let Some(target_coords) = normalize_git_remote(target_remote) {
                let primary: Vec<&LocalCandidate> = remote_matches
                    .iter()
                    .copied()
                    .filter(|cand| {
                        !cand.is_linked_worktree
                            && cand
                                .checkout_basename
                                .as_deref()
                                .is_some_and(|base| base.eq_ignore_ascii_case(&target_coords.repo))
                    })
                    .collect();
                if primary.len() == 1 {
                    return Ok(LocalResolution::Bound(primary[0].plugin_dir.clone()));
                }
            }
            let mut paths: Vec<PathBuf> = remote_matches
                .into_iter()
                .map(|cand| cand.plugin_dir.clone())
                .collect();
            paths.sort();
            paths.dedup();
            return Ok(LocalResolution::Ambiguous(paths));
        }
    }

    // Step 3: Manifest name scan fallback; never auto-bind when `remote_url` is set.
    let mut manifest_matches: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|cand| dir_matches_plugin(&cand.plugin_dir, plugin_name))
        .map(|cand| cand.plugin_dir)
        .collect();
    manifest_matches.sort();
    manifest_matches.dedup();

    if manifest_matches.is_empty() {
        return Ok(LocalResolution::NotFound);
    }
    if remote_url.is_some() {
        return Ok(LocalResolution::Ambiguous(manifest_matches));
    }
    if manifest_matches.len() == 1 {
        return Ok(LocalResolution::Bound(
            manifest_matches.into_iter().next().unwrap(),
        ));
    }
    Ok(LocalResolution::Ambiguous(manifest_matches))
}

fn normalize_optional_subpath(subpath: Option<&str>) -> Result<Option<PathBuf>> {
    let Some(raw) = subpath else {
        return Ok(None);
    };
    if raw.contains('\0') || raw.contains('\\') || raw == "~" || raw.starts_with("~/") {
        return Err(TackError::InvalidPath {
            path: PathBuf::from(raw),
            reason: "subpath must be a safe relative path".to_string(),
        });
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: "subpath must be relative".to_string(),
        });
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TackError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "subpath must not contain `..` or root prefixes".to_string(),
                });
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

fn check_live_path(
    live_path: &Path,
    guard: &SourceProtection,
    subpath: Option<&Path>,
    plugin_name: &str,
) -> Result<Option<PathBuf>> {
    let Ok(canon) = std::fs::canonicalize(live_path) else {
        return Ok(None);
    };
    if !canon.is_dir() || guard.is_inside_harness_managed(&canon)? {
        return Ok(None);
    }

    match subpath {
        None => {
            if dir_matches_plugin(&canon, plugin_name) {
                Ok(Some(canon))
            } else {
                Ok(None)
            }
        }
        Some(sub) => {
            if canon.ends_with(sub) && dir_matches_plugin(&canon, plugin_name) {
                return Ok(Some(canon));
            }
            let joined = canon.join(sub);
            if joined.is_dir()
                && let Ok(canon_sub) = std::fs::canonicalize(&joined)
                && canon_sub.starts_with(&canon)
                && !guard.is_inside_harness_managed(&canon_sub)?
                && dir_matches_plugin(&canon_sub, plugin_name)
            {
                return Ok(Some(canon_sub));
            }
            Ok(None)
        }
    }
}

fn collect_local_candidates(
    search_roots: &[PathBuf],
    guard: &SourceProtection,
    subpath: Option<&Path>,
) -> Result<Vec<LocalCandidate>> {
    let mut seen_checkouts = BTreeSet::new();
    let mut candidates = Vec::new();

    for root in search_roots {
        if !root.is_dir() || guard.is_inside_harness_managed(root)? {
            continue;
        }
        let entries = std::fs::read_dir(root).map_err(|source| TackError::IoAt {
            path: root.clone(),
            source,
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|source| TackError::IoAt {
                path: root.clone(),
                source,
            })?;
            let entry_path = entry.path();
            if !entry_path.is_dir() {
                continue;
            }
            let Ok(checkout_root) = std::fs::canonicalize(&entry_path) else {
                continue;
            };
            if guard.is_inside_harness_managed(&checkout_root)?
                || !seen_checkouts.insert(checkout_root.clone())
                || !is_git_checkout(&checkout_root)
                || is_multi_plugin_catalog_monorepo(&checkout_root)
            {
                continue;
            }

            let plugin_dir = if let Some(sub) = subpath {
                let candidate_sub = checkout_root.join(sub);
                if !candidate_sub.is_dir() {
                    continue;
                }
                let Ok(canon_sub) = std::fs::canonicalize(&candidate_sub) else {
                    continue;
                };
                if !canon_sub.starts_with(&checkout_root)
                    || guard.is_inside_harness_managed(&canon_sub)?
                {
                    continue;
                }
                canon_sub
            } else {
                checkout_root.clone()
            };

            let checkout_basename = checkout_root
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToString::to_string);
            let is_linked_worktree = checkout_root.join(".git").is_file();
            let origin = read_git_origin_url(&checkout_root);

            candidates.push(LocalCandidate {
                plugin_dir,
                checkout_basename,
                is_linked_worktree,
                origin,
            });
        }
    }

    Ok(candidates)
}

fn is_git_checkout(dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    dot_git.is_dir() || dot_git.is_file()
}

fn is_multi_plugin_catalog_monorepo(repo_root: &Path) -> bool {
    for rel in [
        ".claude-plugin/marketplace.json",
        ".agents/plugins/marketplace.json",
    ] {
        let mp_path = repo_root.join(rel);
        if !mp_path.is_file() {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&mp_path) else {
            continue;
        };
        let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(body) else {
            continue;
        };
        let Some(plugins) = obj.get("plugins").and_then(Value::as_array) else {
            continue;
        };

        let mut distinct_non_root = HashSet::new();
        for entry in plugins {
            let Some(source) = entry.get("source") else {
                continue;
            };
            match source {
                Value::String(s) => {
                    if !s.contains("://")
                        && let Some(norm) = normalize_rel_plugin_path(s)
                    {
                        distinct_non_root.insert(norm);
                    }
                }
                Value::Object(map) => {
                    let src_kind = map.get("source").and_then(Value::as_str);
                    if matches!(src_kind, None | Some("local" | "directory"))
                        && let Some(path_str) = map.get("path").and_then(Value::as_str)
                        && let Some(norm) = normalize_rel_plugin_path(path_str)
                    {
                        distinct_non_root.insert(norm);
                    }
                }
                _ => {}
            }
            if distinct_non_root.len() > 1 {
                return true;
            }
        }
    }
    false
}

fn normalize_rel_plugin_path(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let s = s.trim_end_matches('/');
    if s.is_empty() || s == "." {
        None
    } else {
        Some(s.to_string())
    }
}

fn read_git_origin_url(repo_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .args(["-C", repo_root.to_str()?, "remote", "get-url", "origin"])
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if url.is_empty() { None } else { Some(url) }
}

fn remotes_match(candidate_origin: Option<&str>, target_remote: &str) -> bool {
    let Some(origin) = candidate_origin else {
        return false;
    };
    match (
        normalize_git_remote(origin),
        normalize_git_remote(target_remote),
    ) {
        (Some(a), Some(b)) => a == b,
        (None, None) => normalize_local_remote(origin) == normalize_local_remote(target_remote),
        _ => false,
    }
}

fn normalize_local_remote(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let stripped = if let Some(after) = trimmed.strip_prefix("file://") {
        after.strip_prefix("localhost").unwrap_or(after)
    } else {
        trimmed
    };
    canonicalize_or_normalize(Path::new(stripped))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| stripped.to_string())
}

fn dir_matches_plugin(plugin_dir: &Path, plugin_name: &str) -> bool {
    if plugin_name.trim().is_empty() {
        return false;
    }
    let Ok(names) = detect_manifest_names(plugin_dir) else {
        return false;
    };
    names
        .iter()
        .any(|name| name.eq_ignore_ascii_case(plugin_name))
}

#[derive(Debug, Clone)]
struct RepoLocation {
    clone_url: String,
    bare_repo: PathBuf,
    worktree_base: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TargetRefKind {
    Branch,
    Pinned { rev: String },
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    commit_sha: String,
    kind: TargetRefKind,
}

/// Bare-repository object store paired with isolated per-ref detached worktrees.
#[derive(Debug, Clone)]
pub struct GitStore {
    repos_dir: PathBuf,
    worktrees_dir: PathBuf,
    non_interactive: bool,
}

impl GitStore {
    /// Construct a `GitStore` rooted at `repos_dir` and `worktrees_dir`.
    pub fn new(repos_dir: PathBuf, worktrees_dir: PathBuf, non_interactive: bool) -> Self {
        Self {
            repos_dir,
            worktrees_dir,
            non_interactive,
        }
    }

    /// Return whether SSH/terminal prompts are suppressed when invoking `git`.
    pub fn is_non_interactive(&self) -> bool {
        self.non_interactive
    }

    /// Compute the deterministic worktree path for `(git_url, rev)` without performing I/O mutations.
    pub fn expected_worktree_path(&self, git_url: &str, rev: Option<&str>) -> Result<PathBuf> {
        let loc = self.resolve_repo_location(git_url)?;
        let ref_key = encode_ref_key(rev)?;
        Ok(loc.worktree_base.join(ref_key))
    }

    /// Return the canonical path of an existing valid worktree for `(git_url, rev)` without cloning or writing.
    pub fn existing_worktree_path(
        &self,
        git_url: &str,
        rev: Option<&str>,
    ) -> Result<Option<PathBuf>> {
        let wt_path = self.expected_worktree_path(git_url, rev)?;
        if is_valid_worktree(&wt_path) {
            let canon = std::fs::canonicalize(&wt_path).map_err(|source| TackError::IoAt {
                path: wt_path,
                source,
            })?;
            return Ok(Some(canon));
        }
        Ok(None)
    }

    /// Ensure a bare repository and detached worktree exist for `(git_url, rev)`, returning the canonical worktree path.
    pub fn ensure_worktree(&self, git_url: &str, rev: Option<&str>) -> Result<PathBuf> {
        let loc = self.resolve_repo_location(git_url)?;
        let ref_key = encode_ref_key(rev)?;
        let wt_path = loc.worktree_base.join(&ref_key);
        let freshly_cloned = self.ensure_bare_repo(&loc)?;

        if wt_path.exists() {
            if is_valid_worktree(&wt_path) {
                return std::fs::canonicalize(&wt_path).map_err(|source| TackError::IoAt {
                    path: wt_path,
                    source,
                });
            }
            std::fs::remove_dir_all(&wt_path).map_err(|source| TackError::IoAt {
                path: wt_path.clone(),
                source,
            })?;
            let _ = self.run_git(&loc.bare_repo, &["worktree", "prune"]);
        }

        let target =
            self.resolve_target_ref_with_fallback(&loc.bare_repo, git_url, rev, !freshly_cloned)?;

        std::fs::create_dir_all(&loc.worktree_base).map_err(|source| TackError::IoAt {
            path: loc.worktree_base.clone(),
            source,
        })?;
        let _ = self.run_git(&loc.bare_repo, &["worktree", "prune"]);

        let wt_str = wt_path.to_str().ok_or_else(|| TackError::InvalidPath {
            path: wt_path.clone(),
            reason: "worktree path is not valid UTF-8".to_string(),
        })?;
        self.run_git(
            &loc.bare_repo,
            &[
                "worktree",
                "add",
                "--detach",
                "--",
                wt_str,
                &target.commit_sha,
            ],
        )?;

        std::fs::canonicalize(&wt_path).map_err(|source| TackError::IoAt {
            path: wt_path,
            source,
        })
    }

    /// Fetch upstream refs and fast-forward/reset branch worktrees while reporting pinned tags/commits unchanged.
    pub fn update_worktree(&self, git_url: &str, rev: Option<&str>) -> Result<UpdateOutcome> {
        let wt_path = self.ensure_worktree(git_url, rev)?;
        let old_sha = self.rev_parse_head(&wt_path)?;
        let loc = self.resolve_repo_location(git_url)?;

        self.fetch_bare(&loc.bare_repo)?;
        if rev.is_none() {
            let _ = self.run_git(&loc.bare_repo, &["remote", "set-head", "origin", "-a"]);
        }
        let target = self.resolve_target_ref_with_fallback(&loc.bare_repo, git_url, rev, false)?;

        match target.kind {
            TargetRefKind::Pinned { rev: pinned_rev } => {
                Ok(UpdateOutcome::PinnedRef { rev: pinned_rev })
            }
            TargetRefKind::Branch => {
                if old_sha == target.commit_sha {
                    return Ok(UpdateOutcome::UpToDate(old_sha));
                }
                self.run_git(&wt_path, &["reset", "--hard", &target.commit_sha])?;
                Ok(UpdateOutcome::FastForwarded {
                    old: old_sha,
                    new: target.commit_sha,
                })
            }
        }
    }

    /// Remove unreferenced worktrees (not in `active_worktrees`) and remove bare repos with zero remaining worktrees.
    pub fn prune_unreferenced(&self, active_worktrees: &BTreeSet<PathBuf>) -> Result<Vec<PathBuf>> {
        let mut active_canon = BTreeSet::new();
        for wt in active_worktrees {
            active_canon.insert(canonicalize_or_normalize(wt)?);
        }

        let mut pruned_worktrees = Vec::new();
        if self.worktrees_dir.is_dir() {
            let discovered = collect_worktree_leaves(&self.worktrees_dir)?;
            for wt in discovered {
                let wt_canon = canonicalize_or_normalize(&wt)?;
                if !active_canon.contains(&wt_canon) {
                    std::fs::remove_dir_all(&wt).map_err(|source| TackError::IoAt {
                        path: wt.clone(),
                        source,
                    })?;
                    pruned_worktrees.push(wt_canon);
                    prune_empty_ancestors(wt.parent(), &self.worktrees_dir)?;
                }
            }
        }

        if self.repos_dir.is_dir() {
            let bare_repos = collect_bare_repos(&self.repos_dir)?;
            for bare in bare_repos {
                let _ = self.run_git(&bare, &["worktree", "prune"]);
                if self.bare_repo_has_zero_worktrees(&bare)? {
                    std::fs::remove_dir_all(&bare).map_err(|source| TackError::IoAt {
                        path: bare.clone(),
                        source,
                    })?;
                    prune_empty_ancestors(bare.parent(), &self.repos_dir)?;
                }
            }
        }

        pruned_worktrees.sort();
        Ok(pruned_worktrees)
    }

    fn resolve_repo_location(&self, git_url: &str) -> Result<RepoLocation> {
        let trimmed = git_url.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(TackError::InvalidPath {
                path: PathBuf::from(git_url),
                reason: "git URL must not be empty or contain NUL bytes".to_string(),
            });
        }
        if trimmed.starts_with('-') {
            return Err(TackError::InvalidPath {
                path: PathBuf::from(git_url),
                reason: "git URL or path must not start with '-'".to_string(),
            });
        }

        if let Some(after_scheme) = trimmed.strip_prefix("file://") {
            let raw_path = after_scheme
                .strip_prefix("localhost")
                .unwrap_or(after_scheme);
            let canon = canonicalize_or_normalize(Path::new(raw_path))?;
            return Ok(self.local_repo_location(trimmed.to_string(), &canon));
        }

        if trimmed.starts_with('/') || trimmed.starts_with("./") || trimmed.starts_with("../") {
            let canon = canonicalize_or_normalize(Path::new(trimmed))?;
            let clone_url = canon.to_string_lossy().into_owned();
            return Ok(self.local_repo_location(clone_url, &canon));
        }

        if let Some((owner, repo)) = parse_github_shorthand(trimmed) {
            let local_candidate = Path::new(trimmed);
            if local_candidate.join(".git").exists() || local_candidate.join("HEAD").is_file() {
                let canon = canonicalize_or_normalize(local_candidate)?;
                let clone_url = canon.to_string_lossy().into_owned();
                return Ok(self.local_repo_location(clone_url, &canon));
            }
            let clone_url = format!("https://github.com/{owner}/{repo}.git");
            let owner_lc = owner.to_ascii_lowercase();
            let repo_lc = repo.to_ascii_lowercase();
            return Ok(self.remote_repo_location(
                clone_url,
                &GitCoords {
                    host: "github.com".to_string(),
                    owner: owner_lc,
                    repo: repo_lc,
                },
            ));
        }

        if let Some(coords) = normalize_git_remote(trimmed) {
            return Ok(self.remote_repo_location(trimmed.to_string(), &coords));
        }

        if Path::new(trimmed).is_dir() {
            let canon = canonicalize_or_normalize(Path::new(trimmed))?;
            let clone_url = canon.to_string_lossy().into_owned();
            return Ok(self.local_repo_location(clone_url, &canon));
        }

        Err(TackError::InvalidPath {
            path: PathBuf::from(trimmed),
            reason: "unrecognized git remote URL or missing local repository".to_string(),
        })
    }

    fn local_repo_location(&self, clone_url: String, canon_local_path: &Path) -> RepoLocation {
        let base_name = canon_local_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo");
        let slug = sanitize_slug(base_name, 32);
        let hash = short_sha256(canon_local_path.to_string_lossy().as_bytes());
        let key = format!("{slug}-{hash}");
        RepoLocation {
            clone_url,
            bare_repo: self.repos_dir.join("local").join(format!("{key}.git")),
            worktree_base: self.worktrees_dir.join("local").join(key),
        }
    }

    fn remote_repo_location(&self, clone_url: String, coords: &GitCoords) -> RepoLocation {
        let mut bare_repo = self.repos_dir.join(&coords.host);
        let mut worktree_base = self.worktrees_dir.join(&coords.host);
        for seg in coords.owner.split('/') {
            bare_repo.push(seg);
            worktree_base.push(seg);
        }
        bare_repo.push(format!("{}.git", coords.repo));
        worktree_base.push(&coords.repo);
        RepoLocation {
            clone_url,
            bare_repo,
            worktree_base,
        }
    }

    fn ensure_bare_repo(&self, loc: &RepoLocation) -> Result<bool> {
        if loc.bare_repo.join("HEAD").is_file() && loc.bare_repo.join("objects").is_dir() {
            return Ok(false);
        }
        if loc.bare_repo.exists() {
            std::fs::remove_dir_all(&loc.bare_repo).map_err(|source| TackError::IoAt {
                path: loc.bare_repo.clone(),
                source,
            })?;
        }
        let parent = loc
            .bare_repo
            .parent()
            .ok_or_else(|| TackError::InvalidPath {
                path: loc.bare_repo.clone(),
                reason: "bare repo path must have a parent directory".to_string(),
            })?;
        std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
            path: parent.to_path_buf(),
            source,
        })?;

        let bare_str = loc
            .bare_repo
            .to_str()
            .ok_or_else(|| TackError::InvalidPath {
                path: loc.bare_repo.clone(),
                reason: "bare repo path is not valid UTF-8".to_string(),
            })?;
        self.run_git(parent, &["clone", "--bare", "--", &loc.clone_url, bare_str])?;
        self.fetch_bare(&loc.bare_repo)?;
        let _ = self.run_git(&loc.bare_repo, &["remote", "set-head", "origin", "-a"]);
        Ok(true)
    }

    fn fetch_bare(&self, bare_repo: &Path) -> Result<()> {
        self.run_git(
            bare_repo,
            &[
                "fetch",
                "--prune",
                "origin",
                "+refs/heads/*:refs/remotes/origin/*",
                "+refs/tags/*:refs/tags/*",
            ],
        )?;
        Ok(())
    }

    fn resolve_target_ref_with_fallback(
        &self,
        bare_repo: &Path,
        git_url: &str,
        rev: Option<&str>,
        allow_full_fetch: bool,
    ) -> Result<ResolvedTarget> {
        let mut resolved = self.try_resolve_target_ref(bare_repo, rev)?;
        if resolved.is_none() && allow_full_fetch {
            self.fetch_bare(bare_repo)?;
            resolved = self.try_resolve_target_ref(bare_repo, rev)?;
        }
        if resolved.is_none()
            && let Some(raw_rev) = rev
            && looks_like_commit_sha(raw_rev)
        {
            let _ = self.run_git(bare_repo, &["fetch", "origin", raw_rev]);
            resolved = self.try_resolve_target_ref(bare_repo, rev)?;
        }
        resolved.ok_or_else(|| TackError::CommandFailed {
            program: "git".to_string(),
            message: format!("unable to resolve ref {rev:?} in {git_url}"),
        })
    }

    fn try_resolve_target_ref(
        &self,
        bare_repo: &Path,
        rev: Option<&str>,
    ) -> Result<Option<ResolvedTarget>> {
        match rev {
            None => self.resolve_default_branch(bare_repo),
            Some(r) => {
                if r.trim().is_empty() || r.contains('\0') {
                    return Err(TackError::InvalidIdentifier {
                        label: "git ref".to_string(),
                        value: r.to_string(),
                        reason: "must not be empty or contain NUL bytes".to_string(),
                    });
                }

                let remote_ref = format!("refs/remotes/origin/{r}");
                if self.show_ref_exists(bare_repo, &remote_ref)
                    && let Some(sha) = self.rev_parse_commit(bare_repo, &remote_ref)
                {
                    return Ok(Some(ResolvedTarget {
                        commit_sha: sha,
                        kind: TargetRefKind::Branch,
                    }));
                }

                let tag_ref = format!("refs/tags/{r}");
                if self.show_ref_exists(bare_repo, &tag_ref)
                    && let Some(sha) = self.rev_parse_commit(bare_repo, &tag_ref)
                {
                    return Ok(Some(ResolvedTarget {
                        commit_sha: sha,
                        kind: TargetRefKind::Pinned { rev: r.to_string() },
                    }));
                }

                let head_ref = format!("refs/heads/{r}");
                if !self.has_origin_remote(bare_repo)
                    && self.show_ref_exists(bare_repo, &head_ref)
                    && let Some(sha) = self.rev_parse_commit(bare_repo, &head_ref)
                {
                    return Ok(Some(ResolvedTarget {
                        commit_sha: sha,
                        kind: TargetRefKind::Branch,
                    }));
                }

                if looks_like_commit_sha(r)
                    && let Some(sha) = self.rev_parse_commit(bare_repo, r)
                    && sha.starts_with(&r.to_ascii_lowercase())
                {
                    return Ok(Some(ResolvedTarget {
                        commit_sha: sha,
                        kind: TargetRefKind::Pinned { rev: r.to_string() },
                    }));
                }

                Ok(None)
            }
        }
    }

    fn resolve_default_branch(&self, bare_repo: &Path) -> Result<Option<ResolvedTarget>> {
        if let Ok(origin_head) =
            self.run_git(bare_repo, &["symbolic-ref", "refs/remotes/origin/HEAD"])
        {
            let target = origin_head.trim();
            if let Some(sha) = self.rev_parse_commit(bare_repo, target) {
                return Ok(Some(ResolvedTarget {
                    commit_sha: sha,
                    kind: TargetRefKind::Branch,
                }));
            }
        }

        let has_origin = self.has_origin_remote(bare_repo);
        if let Ok(sym_head) = self.run_git(bare_repo, &["symbolic-ref", "HEAD"]) {
            let trimmed = sym_head.trim();
            if let Some(branch) = trimmed.strip_prefix("refs/heads/") {
                let remote_ref = format!("refs/remotes/origin/{branch}");
                if let Some(sha) = self.rev_parse_commit(bare_repo, &remote_ref) {
                    return Ok(Some(ResolvedTarget {
                        commit_sha: sha,
                        kind: TargetRefKind::Branch,
                    }));
                }
            }
            if !has_origin && let Some(sha) = self.rev_parse_commit(bare_repo, trimmed) {
                return Ok(Some(ResolvedTarget {
                    commit_sha: sha,
                    kind: TargetRefKind::Branch,
                }));
            }
        }

        for fallback in ["refs/remotes/origin/main", "refs/remotes/origin/master"] {
            if let Some(sha) = self.rev_parse_commit(bare_repo, fallback) {
                return Ok(Some(ResolvedTarget {
                    commit_sha: sha,
                    kind: TargetRefKind::Branch,
                }));
            }
        }
        if !has_origin && let Some(sha) = self.rev_parse_commit(bare_repo, "HEAD") {
            return Ok(Some(ResolvedTarget {
                commit_sha: sha,
                kind: TargetRefKind::Branch,
            }));
        }

        Ok(None)
    }

    fn show_ref_exists(&self, bare_repo: &Path, full_ref: &str) -> bool {
        self.run_git(bare_repo, &["show-ref", "--verify", "--quiet", full_ref])
            .is_ok()
    }

    fn has_origin_remote(&self, bare_repo: &Path) -> bool {
        self.run_git(bare_repo, &["remote"])
            .map(|out| out.lines().any(|line| line.trim() == "origin"))
            .unwrap_or(false)
    }

    fn rev_parse_commit(&self, repo: &Path, spec: &str) -> Option<String> {
        let query = format!("{spec}^{{commit}}");
        self.run_git(repo, &["rev-parse", "--verify", &query])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn rev_parse_head(&self, wt_path: &Path) -> Result<String> {
        let out = self.run_git(wt_path, &["rev-parse", "--verify", "HEAD"])?;
        Ok(out.trim().to_string())
    }

    fn bare_repo_has_zero_worktrees(&self, bare_repo: &Path) -> Result<bool> {
        let output = self.run_git(bare_repo, &["worktree", "list", "--porcelain"])?;
        let mut active_linked = 0usize;
        for stanza in output.split("\n\n") {
            let trimmed = stanza.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut is_bare = false;
            let mut is_prunable = false;
            let mut wt_path: Option<&str> = None;
            for line in trimmed.lines() {
                if let Some(p) = line.strip_prefix("worktree ") {
                    wt_path = Some(p.trim());
                } else if line.trim() == "bare" {
                    is_bare = true;
                } else if line == "prunable" || line.starts_with("prunable ") {
                    is_prunable = true;
                }
            }
            if !is_bare && !is_prunable && wt_path.is_some_and(|p| Path::new(p).exists()) {
                active_linked += 1;
            }
        }
        Ok(active_linked == 0)
    }

    fn run_git(&self, cwd: &Path, args: &[&str]) -> Result<String> {
        let mut cmd = Command::new("git");
        cmd.args(args);
        cmd.current_dir(cwd);
        cmd.stdin(Stdio::null());
        if self.non_interactive {
            cmd.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
            cmd.env("GIT_TERMINAL_PROMPT", "0");
        }
        let output = cmd.output().map_err(|err| TackError::CommandFailed {
            program: "git".to_string(),
            message: err.to_string(),
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(TackError::CommandFailed {
                program: "git".to_string(),
                message: format!("git {} failed: {detail}", args.join(" ")),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn encode_ref_key(rev: Option<&str>) -> Result<String> {
    match rev {
        None => Ok("default".to_string()),
        Some(raw) => {
            if raw.trim().is_empty() || raw.contains('\0') {
                return Err(TackError::InvalidIdentifier {
                    label: "git ref".to_string(),
                    value: raw.to_string(),
                    reason: "must not be empty or contain NUL bytes".to_string(),
                });
            }
            let slug = sanitize_slug(raw, 40);
            let hash = short_sha256(raw.as_bytes());
            let key = format!("{slug}-{hash}");
            validate_identifier(&key, "git ref key")?;
            Ok(key)
        }
    }
}

fn sanitize_slug(raw: &str, max_len: usize) -> String {
    let mut mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while mapped.contains("--") {
        mapped = mapped.replace("--", "-");
    }
    let trimmed = mapped.trim_matches(['-', '.']);
    let base = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "ref"
    } else {
        trimmed
    };
    base.chars().take(max_len).collect()
}

fn short_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hex::encode(hasher.finalize());
    digest[..12].to_string()
}

fn looks_like_commit_sha(raw: &str) -> bool {
    (4..=40).contains(&raw.len()) && raw.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_valid_worktree(wt_path: &Path) -> bool {
    if !wt_path.is_dir() || !wt_path.join(".git").exists() {
        return false;
    }
    let Some(wt_str) = wt_path.to_str() else {
        return false;
    };
    Command::new("git")
        .args(["-C", wt_str, "rev-parse", "--verify", "HEAD"])
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn collect_worktree_leaves(root: &Path) -> Result<Vec<PathBuf>> {
    collect_matching_dirs(root, &|path| {
        std::fs::symlink_metadata(path.join(".git")).is_ok()
    })
}

fn collect_bare_repos(root: &Path) -> Result<Vec<PathBuf>> {
    collect_matching_dirs(root, &|path| {
        path.join("HEAD").is_file() && path.join("objects").is_dir()
    })
}

fn collect_matching_dirs(root: &Path, is_leaf: &dyn Fn(&Path) -> bool) -> Result<Vec<PathBuf>> {
    let mut matches = Vec::new();
    collect_matching_dirs_rec(root, is_leaf, &mut matches)?;
    Ok(matches)
}

fn collect_matching_dirs_rec(
    dir: &Path,
    is_leaf: &dyn Fn(&Path) -> bool,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = std::fs::read_dir(dir).map_err(|source| TackError::IoAt {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|source| TackError::IoAt {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if is_leaf(&path) {
            out.push(path);
        } else {
            collect_matching_dirs_rec(&path, is_leaf, out)?;
        }
    }
    Ok(())
}

fn prune_empty_ancestors(start: Option<&Path>, stop_root: &Path) -> Result<()> {
    let mut current = start.map(Path::to_path_buf);
    while let Some(dir) = current {
        if dir == stop_root || !dir.starts_with(stop_root) {
            break;
        }
        let mut entries = std::fs::read_dir(&dir).map_err(|source| TackError::IoAt {
            path: dir.clone(),
            source,
        })?;
        if entries.next().is_some() {
            break;
        }
        std::fs::remove_dir(&dir).map_err(|source| TackError::IoAt {
            path: dir.clone(),
            source,
        })?;
        current = dir.parent().map(Path::to_path_buf);
    }
    Ok(())
}
