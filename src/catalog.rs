use std::collections::{BTreeMap, BTreeSet};

use crate::config::TargetKind;

const OFFICIAL_CATALOG_IDS: [&str; 5] = [
    "claude-plugins-official",
    "openai-curated",
    "openai-curated-remote",
    "antigravity-plugins-official",
    "antigravity-plugins-partners",
];

/// Return `true` when `marketplace_id` identifies an official vendor SaaS plugin catalog.
pub fn is_official_catalog(marketplace_id: &str) -> bool {
    OFFICIAL_CATALOG_IDS.contains(&marketplace_id)
}

/// Return seeded per-harness official catalog selectors for known SaaS plugins (`linear`, `slack`, `github`).
pub fn curated_equivalents(plugin_name: &str) -> Option<BTreeMap<TargetKind, &'static str>> {
    let entries: &[(TargetKind, &'static str)] =
        match plugin_name.trim().to_ascii_lowercase().as_str() {
            "linear" => &[
                (TargetKind::Claude, "linear@claude-plugins-official"),
                (TargetKind::Codex, "linear@openai-curated"),
                (TargetKind::Agy, "linear@antigravity-plugins-partners"),
                (TargetKind::Evener, "linear@claude-plugins-official"),
            ],
            "slack" => &[
                (TargetKind::Claude, "slack@claude-plugins-official"),
                (TargetKind::Codex, "slack@openai-curated"),
                (TargetKind::Evener, "slack@claude-plugins-official"),
            ],
            "github" => &[
                (TargetKind::Claude, "github@claude-plugins-official"),
                (TargetKind::Codex, "github@openai-curated"),
                (TargetKind::Evener, "github@claude-plugins-official"),
            ],
            _ => return None,
        };
    Some(entries.iter().copied().collect())
}

/// Suggest catalog equivalents restricted to `configured_kinds`, merged with `(known_kind, known_selector)`.
pub fn suggest_catalog_equivalents(
    plugin_name: &str,
    known_kind: TargetKind,
    known_selector: &str,
    configured_kinds: &BTreeSet<TargetKind>,
) -> BTreeMap<TargetKind, String> {
    let mut suggested = BTreeMap::new();
    if let Some(curated) = curated_equivalents(plugin_name) {
        for (kind, selector) in curated {
            if configured_kinds.contains(&kind) {
                suggested.insert(kind, selector.to_string());
            }
        }
    }
    suggested.insert(known_kind, known_selector.to_string());
    suggested
}
