//! Zero-dependency generator for `docs/keycloak-parity.html` and
//! `docs/keycloak-parity.js` from `docs/keycloak-parity.md` and all 10 files
//! under `docs/keycloak-parity/*.md`.
//!
//! Usage:
//!   cargo run --quiet --manifest-path tools/parity-page/Cargo.toml --          # write files
//!   cargo run --quiet --manifest-path tools/parity-page/Cargo.toml -- --check  # verify up to date

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSION: &str = "v0.9.0";
const KEYCLOAK_VERSION: &str = "26.8.4";
const GITHUB_BLOB_BASE: &str = "https://github.com/hekatekey/hekatekey/blob/main/docs";

struct AreaSpec {
    id: &'static str,
    file: &'static str,
    short_name: &'static str,
    chip_label: &'static str,
    title: &'static str,
}

const CORE_AREAS: &[AreaSpec] = &[
    AreaSpec {
        id: "oidc",
        file: "oidc.md",
        short_name: "OAuth 2.0, OIDC & Tokens",
        chip_label: "OIDC",
        title: "OAuth 2.0, OpenID Connect, tokens and client policies",
    },
    AreaSpec {
        id: "admin-api",
        file: "admin-api.md",
        short_name: "Admin REST API & Import",
        chip_label: "Admin API",
        title: "Admin REST API, representations and realm import",
    },
    AreaSpec {
        id: "authentication",
        file: "authentication.md",
        short_name: "Sign-in, Account & Locales",
        chip_label: "Authentication",
        title: "Sign-in, account, credentials, pages and languages",
    },
    AreaSpec {
        id: "federation",
        file: "federation.md",
        short_name: "SAML, Brokering, LDAP & SCIM",
        chip_label: "Federation",
        title: "SAML, identity brokering, LDAP, organizations and SCIM",
    },
    AreaSpec {
        id: "authorization",
        file: "authorization.md",
        short_name: "UMA 2.0, Roles & Sessions",
        chip_label: "Authorization",
        title: "Authorization Services, admin permissions, workflows, events and sessions",
    },
    AreaSpec {
        id: "operations",
        file: "operations.md",
        short_name: "Ops, CLI, K8s & Console",
        chip_label: "Operations",
        title: "Configuration, CLI, clustering, Kubernetes, console and extensions",
    },
];

const COMPLEMENTARY_AREAS: &[AreaSpec] = &[
    AreaSpec {
        id: "console-web",
        file: "console-web.md",
        short_name: "Console Web",
        chip_label: "Console Web",
        title: "Embedded web console (/console) — 29-row view inside Operations",
    },
    AreaSpec {
        id: "desktop",
        file: "desktop.md",
        short_name: "Desktop",
        chip_label: "Desktop",
        title: "Cross-platform Electron administration client (hekatekey-desktop)",
    },
    AreaSpec {
        id: "mobile",
        file: "mobile.md",
        short_name: "Mobile",
        chip_label: "Mobile",
        title: "Native iOS/iPadOS SwiftUI and Android Kotlin clients",
    },
    AreaSpec {
        id: "storage-backends",
        file: "storage-backends.md",
        short_name: "Storage Backends",
        chip_label: "Storage Backends",
        title: "PostgreSQL, MongoDB, Google Cloud Firestore Native, and Amazon DynamoDB",
    },
];

const OFFICIAL_CLIENTS: &[(&str, &str, &str)] = &[
    (
        "kcadm.sh (Keycloak 26.8.4)",
        "42 / 42",
        "Official CLI: password grant, set-password, client_credentials + RBAC",
    ),
    (
        "Java Admin Client (26.0.13)",
        "91 / 91",
        "Official org.keycloak:keycloak-admin-client incl. strict Jackson DTOs",
    ),
    (
        "Node Admin Client",
        "118 / 118",
        "Official @keycloak/keycloak-admin-client Admin REST suite",
    ),
    (
        "python-keycloak",
        "88 / 88",
        "KeycloakAdmin realm, client, user, role, group, and scope flows",
    ),
    (
        "Java Authz & Policy Enforcer",
        "9 / 9",
        "Official keycloak-authz-client & policy-enforcer UMA 2.0 flows",
    ),
    (
        "keycloak-connect (26.1.1)",
        "17 / 17",
        "Express enforcer(), RS256 JWKS verification, ML-DSA-65 RPT & Protection API",
    ),
    (
        "Terraform Provider",
        "22 / 22",
        "Official keycloak/keycloak provider: 22 apply, 0 drift plan, 22 destroy",
    ),
];

/// Inline 24x24 Lucide-style stroke SVG markup for static HTML elements.
fn svg_icon(name: &str, size: u8, extra_class: &str) -> String {
    let body = match name {
        // 10 Area icons
        "oidc" => {
            r#"<circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>"#
        }
        "admin-api" => {
            r#"<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="2" y1="14" x2="6" y2="14"/><line x1="10" y1="8" x2="14" y2="8"/><line x1="18" y1="16" x2="22" y2="16"/>"#
        }
        "authentication" => {
            r#"<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/>"#
        }
        "federation" => {
            r#"<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>"#
        }
        "authorization" => {
            r#"<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#
        }
        "operations" => {
            r#"<rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>"#
        }
        "console-web" => {
            r#"<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/>"#
        }
        "desktop" => {
            r#"<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>"#
        }
        "mobile" => {
            r#"<rect x="5" y="2" width="14" height="20" rx="2" ry="2"/><line x1="12" y1="18" x2="12.01" y2="18"/>"#
        }
        "storage-backends" => {
            r#"<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>"#
        }
        // Status icons
        "implemented" => r#"<circle cx="12" cy="12" r="9"/><path d="m9 12 2 2 4-4"/>"#,
        "different" => {
            r#"<path d="M8 3 4 7l4 4"/><path d="M4 7h16"/><path d="m16 21 4-4-4-4"/><path d="M20 17H4"/>"#
        }
        "partial" => {
            r#"<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/>"#
        }
        "missing" => r#"<circle cx="12" cy="12" r="9"/>"#,
        // UI controls
        "search" => r#"<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>"#,
        "filter" => r#"<polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>"#,
        "reset" => r#"<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>"#,
        "link" => {
            r#"<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>"#
        }
        "check" => r#"<path d="M20 6 9 17l-5-5"/>"#,
        "external" => {
            r#"<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>"#
        }
        "x" => r#"<path d="M18 6 6 18"/><path d="m6 6 12 12"/>"#,
        "layers" => {
            r#"<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>"#
        }
        _ => r#"<circle cx="12" cy="12" r="9"/>"#,
    };
    let cls = if extra_class.is_empty() {
        "ico".to_string()
    } else {
        format!("ico {extra_class}")
    };
    format!(
        r#"<svg class="{cls}" width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{body}</svg>"#
    )
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct Counts {
    rows: usize,
    implemented: usize,
    different: usize,
    partial: usize,
    missing: usize,
    p0: usize,
    p1: usize,
    p2: usize,
}

impl Counts {
    fn as_array(&self) -> [usize; 8] {
        [
            self.rows,
            self.implemented,
            self.different,
            self.partial,
            self.missing,
            self.p0,
            self.p1,
            self.p2,
        ]
    }

    fn add_assign(&mut self, other: &Counts) {
        self.rows += other.rows;
        self.implemented += other.implemented;
        self.different += other.different;
        self.partial += other.partial;
        self.missing += other.missing;
        self.p0 += other.p0;
        self.p1 += other.p1;
        self.p2 += other.p2;
    }

    fn record(&mut self, status: &str, pri: &str) {
        self.rows += 1;
        match status {
            "implemented" => self.implemented += 1,
            "different" => self.different += 1,
            "partial" => self.partial += 1,
            "missing" => self.missing += 1,
            _ => {}
        }
        if matches!(status, "partial" | "missing") {
            match pri {
                "P0" => self.p0 += 1,
                "P1" => self.p1 += 1,
                "P2" => self.p2 += 1,
                _ => {}
            }
        }
    }

    fn pct(&self, part: usize) -> f64 {
        if self.rows == 0 {
            0.0
        } else {
            (part as f64) * 100.0 / (self.rows as f64)
        }
    }
}

fn render_progress_bar(counts: &Counts, tall: bool) -> String {
    let cls = if tall { "pbar pbar-lg" } else { "pbar pbar-sm" };
    let p_impl = counts.pct(counts.implemented);
    let p_diff = counts.pct(counts.different);
    let p_part = counts.pct(counts.partial);
    let p_miss = counts.pct(counts.missing);
    format!(
        "<div class=\"{cls}\" role=\"img\" aria-label=\"{} implemented, {} different by design, {} partial, {} missing\">\
         <span class=\"pseg pseg-impl\" style=\"width:{p_impl:.2}%\"></span>\
         <span class=\"pseg pseg-diff\" style=\"width:{p_diff:.2}%\"></span>\
         <span class=\"pseg pseg-part\" style=\"width:{p_part:.2}%\"></span>\
         <span class=\"pseg pseg-miss\" style=\"width:{p_miss:.2}%\"></span>\
         </div>",
        counts.implemented, counts.different, counts.partial, counts.missing
    )
}

#[derive(Clone, Debug)]
struct BaselineItem {
    item: String,
    evidence: String,
}

#[derive(Clone, Debug)]
struct AreaMeta {
    id: String,
    file: String,
    short_name: String,
    chip_label: String,
    title: String,
    core: bool,
    counts: Counts,
    github_url: String,
    raw_url: String,
    note: Option<String>,
    baseline: Vec<BaselineItem>,
}

#[derive(Clone, Debug)]
struct ParityRow {
    area: String,
    section: String,
    status: String,
    pri: String,
    effort: String,
    feature: String,
    details: String,
    kc: String,
    hk: String,
    scope: String,
    core: bool,
}

struct Dataset {
    core_totals: Counts,
    domain_count: usize,
    areas: Vec<AreaMeta>,
    rows: Vec<ParityRow>,
}

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "cannot resolve repository root from {}",
                manifest_dir.display()
            )
        })
}

fn is_md_separator(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') {
        return false;
    }
    let rest = trimmed[1..].trim_start();
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    rest.starts_with("---")
}

/// Split a Markdown table row on unescaped `|` characters and unescape `\|`.
fn split_md_row(line: &str) -> Vec<String> {
    let mut s = line.trim();
    if let Some(stripped) = s.strip_prefix('|') {
        s = stripped;
    }
    if s.ends_with('|') && !s.ends_with(r"\|") {
        s = &s[..s.len() - 1];
    }

    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            chars.next();
            cur.push('|');
        } else if ch == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Simplify `[label](url)` markdown links to `label` and strip `**` while
/// preserving inline backticks for safe DOM `<code>` rendering.
fn clean_md_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(rel_close) = input[i + 1..].find(']') {
                let close_bracket = i + 1 + rel_close;
                if close_bracket + 1 < bytes.len() && bytes[close_bracket + 1] == b'(' {
                    if let Some(rel_paren) = input[close_bracket + 2..].find(')') {
                        let close_paren = close_bracket + 2 + rel_paren;
                        out.push_str(&input[i + 1..close_bracket]);
                        i = close_paren + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    out.replace("**", "").trim().to_string()
}

fn normalize_priority(raw: &str) -> String {
    let val = raw.trim().trim_matches('`').trim().to_ascii_uppercase();
    match val.as_str() {
        "P0" | "P1" | "P2" | "P3" => val,
        _ => "—".to_string(),
    }
}

fn parse_core_file(parity_dir: &Path, spec: &AreaSpec) -> Result<(Vec<ParityRow>, Counts), String> {
    let path = parity_dir.join(spec.file);
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    parse_core_str(spec.id, spec.file, &text)
}

fn parse_core_str(
    area_id: &str,
    filename: &str,
    text: &str,
) -> Result<(Vec<ParityRow>, Counts), String> {
    let lines: Vec<&str> = text.lines().collect();

    let mut rows = Vec::new();
    let mut counts = Counts::default();
    let mut section = String::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if let Some(heading) = line.strip_prefix("## ") {
            section = heading.trim().to_string();
            i += 1;
            continue;
        }
        if line.starts_with('|') && i + 1 < lines.len() && is_md_separator(lines[i + 1]) {
            let headers: Vec<String> = split_md_row(line)
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            if headers.iter().any(|h| h == "status") && headers.iter().any(|h| h == "feature") {
                i += 2;
                while i < lines.len() && lines[i].starts_with('|') {
                    let mut cells = split_md_row(lines[i]);
                    if cells.len() > headers.len() {
                        return Err(format!(
                            "{}:{}: row has {} cells, expected at most {} (unescaped `|` in a cell?)",
                            filename,
                            i + 1,
                            cells.len(),
                            headers.len()
                        ));
                    }
                    if cells.len() < headers.len() {
                        cells.resize(headers.len(), String::new());
                    }
                    let mut col: HashMap<&str, &str> = HashMap::with_capacity(headers.len());
                    for (idx, h) in headers.iter().enumerate() {
                        col.insert(h.as_str(), cells[idx].as_str());
                    }
                    let status = col
                        .get("status")
                        .copied()
                        .unwrap_or("")
                        .trim_matches('`')
                        .trim()
                        .to_ascii_lowercase();
                    if !matches!(
                        status.as_str(),
                        "implemented" | "different" | "partial" | "missing"
                    ) {
                        return Err(format!(
                            "{}:{}: unexpected status {:?}",
                            filename,
                            i + 1,
                            status
                        ));
                    }
                    let pri = normalize_priority(col.get("pri").copied().unwrap_or("—"));
                    let effort_raw = col.get("effort").copied().unwrap_or("—").trim();
                    let effort = if effort_raw.is_empty() {
                        "—".to_string()
                    } else {
                        effort_raw.to_string()
                    };
                    let feature = clean_md_inline(col.get("feature").copied().unwrap_or(""));
                    let details =
                        clean_md_inline(col.get("what is missing").copied().unwrap_or(""));
                    let kc = clean_md_inline(col.get("keycloak").copied().unwrap_or(""));
                    let hk = clean_md_inline(col.get("hekatekey").copied().unwrap_or(""));
                    let mut scope = clean_md_inline(col.get("scope").copied().unwrap_or(""));
                    if scope == "—" {
                        scope.clear();
                    }

                    counts.record(&status, &pri);
                    rows.push(ParityRow {
                        area: area_id.to_string(),
                        section: section.clone(),
                        status,
                        pri,
                        effort,
                        feature,
                        details,
                        kc,
                        hk,
                        scope,
                        core: true,
                    });
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }

    Ok((rows, counts))
}

fn parse_summary_numbers(line: &str) -> Result<[usize; 8], String> {
    let cells = split_md_row(line);
    if cells.len() < 9 {
        return Err(format!(
            "summary row has fewer than 9 cells ({}): {line}",
            cells.len()
        ));
    }
    let mut out = [0usize; 8];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = cells[idx + 1]
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("failed to parse number {:?} in {line}: {e}", cells[idx + 1]))?;
    }
    Ok(out)
}

fn verify_against_root_md(
    parity_md: &Path,
    core_counts: &HashMap<&str, Counts>,
) -> Result<(), String> {
    let root_text = fs::read_to_string(parity_md)
        .map_err(|e| format!("failed to read {}: {e}", parity_md.display()))?;
    let mut totals = Counts::default();

    for spec in CORE_AREAS {
        let needle = format!("keycloak-parity/{})", spec.file);
        let row_line = root_text
            .lines()
            .find(|l| l.starts_with('|') && l.contains(&needle))
            .ok_or_else(|| {
                format!(
                    "missing summary row for {} in docs/keycloak-parity.md",
                    spec.file
                )
            })?;
        let recorded = parse_summary_numbers(row_line)?;
        let expected = core_counts[spec.id].as_array();
        if recorded != expected {
            return Err(format!(
                "summary mismatch for {}: docs/keycloak-parity.md has {:?}, parsed {:?}",
                spec.file, recorded, expected
            ));
        }
        totals.add_assign(&core_counts[spec.id]);
    }

    let total_line = root_text
        .lines()
        .find(|l| l.starts_with("| **Total**"))
        .ok_or_else(|| "missing **Total** row in docs/keycloak-parity.md".to_string())?;
    let rec_tot = parse_summary_numbers(total_line)?;
    let exp_tot = totals.as_array();
    if rec_tot != exp_tot {
        return Err(format!(
            "total mismatch in docs/keycloak-parity.md: recorded {:?}, parsed {:?}",
            rec_tot, exp_tot
        ));
    }
    Ok(())
}

fn parse_console_web(
    parity_dir: &Path,
    operations_rows: &[ParityRow],
) -> Result<(Vec<ParityRow>, Counts, Option<String>), String> {
    let path = parity_dir.join("console-web.md");
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;

    let admin_rows: Vec<&ParityRow> = operations_rows
        .iter()
        .filter(|r| r.section.eq_ignore_ascii_case("admin console"))
        .collect();
    if admin_rows.len() != 29 {
        return Err(format!(
            "expected 29 Admin console rows in operations.md, found {}",
            admin_rows.len()
        ));
    }

    let mut rows = Vec::with_capacity(admin_rows.len());
    let mut counts = Counts::default();
    for r in admin_rows {
        let mut cloned = r.clone();
        cloned.area = "console-web".to_string();
        cloned.core = false;
        counts.record(&cloned.status, &cloned.pri);
        rows.push(cloned);
    }

    let note = text
        .split("\n\n")
        .find(|p| p.trim_start().starts_with("Current evidence"))
        .map(|p| {
            let joined = p.split_whitespace().collect::<Vec<_>>().join(" ");
            clean_md_inline(&joined)
        });

    Ok((rows, counts, note))
}

fn parse_desktop(parity_dir: &Path) -> Result<(Vec<ParityRow>, Counts, Vec<BaselineItem>), String> {
    let path = parity_dir.join("desktop.md");
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let lines: Vec<&str> = text.lines().collect();

    let mut baseline = Vec::new();
    let mut rows = Vec::new();
    let mut counts = Counts::default();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if line.starts_with('|') && i + 1 < lines.len() && is_md_separator(lines[i + 1]) {
            let headers: Vec<String> = split_md_row(line)
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            i += 2;
            while i < lines.len() && lines[i].starts_with('|') {
                let cells = split_md_row(lines[i]);
                if headers == ["item", "current evidence"] && cells.len() >= 2 {
                    baseline.push(BaselineItem {
                        item: clean_md_inline(&cells[0]),
                        evidence: clean_md_inline(&cells[1]),
                    });
                } else if headers.len() >= 3 && headers[0] == "surface" && headers[1] == "status" {
                    let raw_status = cells[1].trim_matches('`').trim();
                    let low = raw_status.to_ascii_lowercase();
                    let status = if low == "implemented" || low.starts_with("implemented ") {
                        "implemented".to_string()
                    } else if matches!(low.as_str(), "different" | "partial" | "missing") {
                        low.clone()
                    } else {
                        return Err(format!(
                            "desktop.md:{}: unexpected status {:?}",
                            i + 1,
                            raw_status
                        ));
                    };
                    let scope = if low != status {
                        raw_status.to_string()
                    } else {
                        String::new()
                    };
                    counts.record(&status, "—");
                    rows.push(ParityRow {
                        area: "desktop".to_string(),
                        section: "Electron Desktop".to_string(),
                        status,
                        pri: "—".to_string(),
                        effort: "—".to_string(),
                        feature: clean_md_inline(&cells[0]),
                        details: clean_md_inline(&cells[2]),
                        kc: "hekatekey/hekatekey-desktop".to_string(),
                        hk: "live-audit-matrix.md".to_string(),
                        scope,
                        core: false,
                    });
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    if rows.is_empty() {
        return Err("no capability rows parsed from desktop.md".to_string());
    }
    Ok((rows, counts, baseline))
}

fn parse_mobile(parity_dir: &Path) -> Result<(Vec<ParityRow>, Counts), String> {
    let path = parity_dir.join("mobile.md");
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let lines: Vec<&str> = text.lines().collect();

    let mut rows = Vec::new();
    let mut counts = Counts::default();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if line.starts_with('|') && i + 1 < lines.len() && is_md_separator(lines[i + 1]) {
            let headers: Vec<String> = split_md_row(line)
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            if headers.len() >= 3 && headers[0] == "surface" {
                i += 2;
                while i < lines.len() && lines[i].starts_with('|') {
                    let cells = split_md_row(lines[i]);
                    if cells.len() >= 3 {
                        counts.record("partial", "—");
                        rows.push(ParityRow {
                            area: "mobile".to_string(),
                            section: "Native iOS & Android".to_string(),
                            status: "partial".to_string(),
                            pri: "—".to_string(),
                            effort: "—".to_string(),
                            feature: clean_md_inline(&cells[0]),
                            details: format!(
                                "{}. Validation boundary: {}",
                                clean_md_inline(&cells[1]),
                                clean_md_inline(&cells[2])
                            ),
                            kc: "hekatekey/hekatekey-desktop".to_string(),
                            hk: "SwiftUI / Kotlin + shared BDD".to_string(),
                            scope: String::new(),
                            core: false,
                        });
                    }
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }

    if rows.is_empty() {
        return Err("no capability rows parsed from mobile.md".to_string());
    }
    Ok((rows, counts))
}

fn parse_storage_backends(parity_dir: &Path) -> Result<(Vec<ParityRow>, Counts), String> {
    let path = parity_dir.join("storage-backends.md");
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let lines: Vec<&str> = text.lines().collect();

    let mut rows = Vec::new();
    let mut counts = Counts::default();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if line.starts_with('|') && i + 1 < lines.len() && is_md_separator(lines[i + 1]) {
            let headers: Vec<String> = split_md_row(line)
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            if headers.len() >= 5 && headers[0] == "backend" {
                i += 2;
                while i < lines.len() && lines[i].starts_with('|') {
                    let cells = split_md_row(lines[i]);
                    if cells.len() >= 5 {
                        let kc_store = clean_md_inline(&cells[1]);
                        let authz = clean_md_inline(&cells[2]);
                        let importer = clean_md_inline(&cells[3]);
                        counts.record("implemented", "—");
                        rows.push(ParityRow {
                            area: "storage-backends".to_string(),
                            section: "Storage Adapters".to_string(),
                            status: "implemented".to_string(),
                            pri: "—".to_string(),
                            effort: "—".to_string(),
                            feature: clean_md_inline(&cells[0]),
                            details: clean_md_inline(&cells[4]),
                            kc: format!(
                                "KeycloakStore: {kc_store} · Authz: {authz} · Importer: {importer}"
                            ),
                            hk: "crates/hekatekey-storage-contract".to_string(),
                            scope: String::new(),
                            core: false,
                        });
                    }
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }

    if rows.is_empty() {
        return Err("no backend rows parsed from storage-backends.md".to_string());
    }
    Ok((rows, counts))
}

fn build_dataset(root: &Path) -> Result<Dataset, String> {
    let docs_dir = root.join("docs");
    let parity_md = docs_dir.join("keycloak-parity.md");
    let parity_dir = docs_dir.join("keycloak-parity");

    let mut core_rows = Vec::new();
    let mut core_counts: HashMap<&str, Counts> = HashMap::new();
    let mut ops_rows = Vec::new();

    for spec in CORE_AREAS {
        let (rows, counts) = parse_core_file(&parity_dir, spec)?;
        if spec.id == "operations" {
            ops_rows = rows.clone();
        }
        core_rows.extend(rows);
        core_counts.insert(spec.id, counts);
    }

    verify_against_root_md(&parity_md, &core_counts)?;

    let (console_rows, console_counts, console_note) = parse_console_web(&parity_dir, &ops_rows)?;
    let (desktop_rows, desktop_counts, desktop_baseline) = parse_desktop(&parity_dir)?;
    let (mobile_rows, mobile_counts) = parse_mobile(&parity_dir)?;
    let (storage_rows, storage_counts) = parse_storage_backends(&parity_dir)?;

    let mut core_totals = Counts::default();
    let mut areas = Vec::with_capacity(CORE_AREAS.len() + COMPLEMENTARY_AREAS.len());

    for spec in CORE_AREAS {
        let c = core_counts[spec.id].clone();
        core_totals.add_assign(&c);
        areas.push(AreaMeta {
            id: spec.id.to_string(),
            file: spec.file.to_string(),
            short_name: spec.short_name.to_string(),
            chip_label: spec.chip_label.to_string(),
            title: spec.title.to_string(),
            core: true,
            counts: c,
            github_url: format!("{GITHUB_BLOB_BASE}/keycloak-parity/{}", spec.file),
            raw_url: format!("keycloak-parity/{}", spec.file),
            note: None,
            baseline: Vec::new(),
        });
    }

    for spec in COMPLEMENTARY_AREAS {
        let (counts, note, baseline) = match spec.id {
            "console-web" => (console_counts.clone(), console_note.clone(), Vec::new()),
            "desktop" => (desktop_counts.clone(), None, desktop_baseline.clone()),
            "mobile" => (mobile_counts.clone(), None, Vec::new()),
            "storage-backends" => (storage_counts.clone(), None, Vec::new()),
            other => return Err(format!("unexpected complementary area {other}")),
        };
        areas.push(AreaMeta {
            id: spec.id.to_string(),
            file: spec.file.to_string(),
            short_name: spec.short_name.to_string(),
            chip_label: spec.chip_label.to_string(),
            title: spec.title.to_string(),
            core: false,
            counts,
            github_url: format!("{GITHUB_BLOB_BASE}/keycloak-parity/{}", spec.file),
            raw_url: format!("keycloak-parity/{}", spec.file),
            note,
            baseline,
        });
    }

    let mut rows = core_rows;
    rows.extend(console_rows);
    rows.extend(desktop_rows);
    rows.extend(mobile_rows);
    rows.extend(storage_rows);

    Ok(Dataset {
        core_totals,
        domain_count: CORE_AREAS.len() + COMPLEMENTARY_AREAS.len(),
        areas,
        rows,
    })
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape a string as a JSON literal, also escaping `<`, `>`, `&`, U+2028, and
/// U+2029 so embedded JavaScript can never break out of a `<script>` context.
fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\u{0008}' => out.push_str(r"\b"),
            '\u{000c}' => out.push_str(r"\f"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            '<' => out.push_str(r"\u003c"),
            '>' => out.push_str(r"\u003e"),
            '&' => out.push_str(r"\u0026"),
            '\u{2028}' => out.push_str(r"\u2028"),
            '\u{2029}' => out.push_str(r"\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn serialize_dataset_json(ds: &Dataset) -> String {
    let mut out = String::with_capacity(920_000);
    let t = &ds.core_totals;
    let _ = write!(
        out,
        "{{\"version\":{},\"keycloakVersion\":{},\"coreTotals\":{{\"rows\":{},\"implemented\":{},\"different\":{},\"partial\":{},\"missing\":{},\"p0\":{},\"p1\":{},\"p2\":{}}},\"domainCount\":{},\"areas\":[",
        json_escape(VERSION),
        json_escape(KEYCLOAK_VERSION),
        t.rows,
        t.implemented,
        t.different,
        t.partial,
        t.missing,
        t.p0,
        t.p1,
        t.p2,
        ds.domain_count
    );

    for (idx, a) in ds.areas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let c = &a.counts;
        let _ = write!(
            out,
            "{{\"id\":{},\"file\":{},\"shortName\":{},\"chipLabel\":{},\"title\":{},\"core\":{},\"rows\":{},\"implemented\":{},\"different\":{},\"partial\":{},\"missing\":{},\"p0\":{},\"p1\":{},\"p2\":{},\"githubUrl\":{},\"rawUrl\":{}",
            json_escape(&a.id),
            json_escape(&a.file),
            json_escape(&a.short_name),
            json_escape(&a.chip_label),
            json_escape(&a.title),
            a.core,
            c.rows,
            c.implemented,
            c.different,
            c.partial,
            c.missing,
            c.p0,
            c.p1,
            c.p2,
            json_escape(&a.github_url),
            json_escape(&a.raw_url)
        );
        if let Some(note) = &a.note {
            let _ = write!(out, ",\"note\":{}", json_escape(note));
        }
        if !a.baseline.is_empty() {
            out.push_str(",\"baseline\":[");
            for (b_idx, item) in a.baseline.iter().enumerate() {
                if b_idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"item\":{},\"evidence\":{}}}",
                    json_escape(&item.item),
                    json_escape(&item.evidence)
                );
            }
            out.push(']');
        }
        out.push('}');
    }

    out.push_str("],\"rows\":[");
    for (idx, r) in ds.rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"area\":{},\"section\":{},\"status\":{},\"pri\":{},\"effort\":{},\"feature\":{},\"details\":{},\"kc\":{},\"hk\":{},\"scope\":{},\"core\":{}}}",
            json_escape(&r.area),
            json_escape(&r.section),
            json_escape(&r.status),
            json_escape(&r.pri),
            json_escape(&r.effort),
            json_escape(&r.feature),
            json_escape(&r.details),
            json_escape(&r.kc),
            json_escape(&r.hk),
            json_escape(&r.scope),
            r.core
        );
    }
    out.push_str("]}");
    out
}

fn render_js(ds: &Dataset) -> String {
    let payload = serialize_dataset_json(ds);
    let mut js = String::with_capacity(payload.len() + 24_576);
    js.push_str(
        "// Generated by tools/parity-page from docs/keycloak-parity.md and docs/keycloak-parity/*.md.\n\
// Do not edit by hand; run `cargo run --quiet --manifest-path tools/parity-page/Cargo.toml --` to regenerate.\n\
(function (global) {\n\
  'use strict';\n\n\
  var DATA = ",
    );
    js.push_str(&payload);
    js.push_str(
        r##";
  global.HEKATEKEY_PARITY = DATA;

  var SVG_NS = 'http://www.w3.org/2000/svg';

  var STATUS_LABEL = Object.assign(Object.create(null), {
    implemented: 'Implemented',
    different: 'Different',
    partial: 'Partial',
    missing: 'Missing'
  });

  var AREA_BY_ID = Object.create(null);
  DATA.areas.forEach(function (a) { AREA_BY_ID[a.id] = a; });

  // Safe DOM SVG icon primitives (createElementNS only).
  var ICON_SHAPES = Object.assign(Object.create(null), {
    oidc: [
      ['circle', { cx: '7.5', cy: '15.5', r: '4.5' }],
      ['path', { d: 'm21 2-9.6 9.6' }],
      ['path', { d: 'm15.5 7.5 3 3L22 7l-3-3' }]
    ],
    'admin-api': [
      ['line', { x1: '4', y1: '21', x2: '4', y2: '14' }],
      ['line', { x1: '4', y1: '10', x2: '4', y2: '3' }],
      ['line', { x1: '12', y1: '21', x2: '12', y2: '12' }],
      ['line', { x1: '12', y1: '8', x2: '12', y2: '3' }],
      ['line', { x1: '20', y1: '21', x2: '20', y2: '16' }],
      ['line', { x1: '20', y1: '12', x2: '20', y2: '3' }],
      ['line', { x1: '2', y1: '14', x2: '6', y2: '14' }],
      ['line', { x1: '10', y1: '8', x2: '14', y2: '8' }],
      ['line', { x1: '18', y1: '16', x2: '22', y2: '16' }]
    ],
    authentication: [
      ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10' }],
      ['path', { d: 'm9 12 2 2 4-4' }]
    ],
    federation: [
      ['circle', { cx: '12', cy: '12', r: '10' }],
      ['path', { d: 'M2 12h20' }],
      ['path', { d: 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' }]
    ],
    authorization: [
      ['rect', { x: '3', y: '11', width: '18', height: '11', rx: '2', ry: '2' }],
      ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }]
    ],
    operations: [
      ['rect', { x: '2', y: '2', width: '20', height: '8', rx: '2', ry: '2' }],
      ['rect', { x: '2', y: '14', width: '20', height: '8', rx: '2', ry: '2' }],
      ['line', { x1: '6', y1: '6', x2: '6.01', y2: '6' }],
      ['line', { x1: '6', y1: '18', x2: '6.01', y2: '18' }]
    ],
    'console-web': [
      ['rect', { x: '3', y: '3', width: '18', height: '18', rx: '2' }],
      ['line', { x1: '3', y1: '9', x2: '21', y2: '9' }],
      ['line', { x1: '9', y1: '21', x2: '9', y2: '9' }]
    ],
    desktop: [
      ['rect', { x: '2', y: '3', width: '20', height: '14', rx: '2' }],
      ['line', { x1: '8', y1: '21', x2: '16', y2: '21' }],
      ['line', { x1: '12', y1: '17', x2: '12', y2: '21' }]
    ],
    mobile: [
      ['rect', { x: '5', y: '2', width: '14', height: '20', rx: '2', ry: '2' }],
      ['line', { x1: '12', y1: '18', x2: '12.01', y2: '18' }]
    ],
    'storage-backends': [
      ['ellipse', { cx: '12', cy: '5', rx: '9', ry: '3' }],
      ['path', { d: 'M21 12c0 1.66-4 3-9 3s-9-1.34-9-3' }],
      ['path', { d: 'M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5' }]
    ],
    implemented: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'm9 12 2 2 4-4' }]
    ],
    different: [
      ['path', { d: 'M8 3 4 7l4 4' }],
      ['path', { d: 'M4 7h16' }],
      ['path', { d: 'm16 21 4-4-4-4' }],
      ['path', { d: 'M20 17H4' }]
    ],
    partial: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'M12 3a9 9 0 0 1 0 18z', fill: 'currentColor' }]
    ],
    missing: [
      ['circle', { cx: '12', cy: '12', r: '9' }]
    ],
    external: [
      ['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }],
      ['polyline', { points: '15 3 21 3 21 9' }],
      ['line', { x1: '10', y1: '14', x2: '21', y2: '3' }]
    ]
  });

  function makeSvgIcon(name, size) {
    var sz = String(size || 14);
    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'ico');
    svg.setAttribute('width', sz);
    svg.setAttribute('height', sz);
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.9');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    var shapes = ICON_SHAPES[name] || ICON_SHAPES.missing;
    for (var i = 0; i < shapes.length; i++) {
      var el = document.createElementNS(SVG_NS, shapes[i][0]);
      var attrs = shapes[i][1];
      var keys = Object.keys(attrs);
      for (var k = 0; k < keys.length; k++) {
        el.setAttribute(keys[k], attrs[keys[k]]);
      }
      svg.appendChild(el);
    }
    return svg;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function appendFormattedText(parent, raw) {
    var text = String(raw || '');
    var parts = text.split(/(`[^`]+`)/g);
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i];
      if (!part) continue;
      if (part.length >= 2 && part.charAt(0) === '`' && part.charAt(part.length - 1) === '`') {
        var code = document.createElement('code');
        code.textContent = part.slice(1, -1);
        parent.appendChild(code);
      } else {
        parent.appendChild(document.createTextNode(part));
      }
    }
  }

  function makeBadge(cls, text, iconName) {
    var span = document.createElement('span');
    span.className = 'badge ' + cls;
    if (iconName) span.appendChild(makeSvgIcon(iconName, 12));
    var lbl = document.createElement('span');
    lbl.textContent = text;
    span.appendChild(lbl);
    return span;
  }

  function init() {
    var areaSelect = document.getElementById('areaSelect');
    var areaTabsCore = document.getElementById('areaTabsCore');
    var areaTabsSurfaces = document.getElementById('areaTabsSurfaces');
    var statusPills = document.getElementById('statusPills');
    var priPills = document.getElementById('priPills');
    var effortPills = document.getElementById('effortPills');
    var searchInput = document.getElementById('paritySearch');
    var searchClearBtn = document.getElementById('searchClearBtn');
    var clearBtn = document.getElementById('clearFiltersBtn');
    var copyLinkBtn = document.getElementById('copyLinkBtn');
    var copyLinkLabel = document.getElementById('copyLinkLabel');
    var matchCountEl = document.getElementById('matchCount');
    var activeNoteEl = document.getElementById('activeAreaNote');
    var tbody = document.getElementById('matrixBody');
    var emptyState = document.getElementById('emptyState');
    var summaryRows = document.querySelectorAll('[data-area-row]');
    var themeBtn = document.getElementById('themeBtn');
    var mobileMenuBtn = document.getElementById('mobileMenuBtn');
    var mobileDrawer = document.getElementById('mobileDrawer');

    if (!tbody) return;

    var state = {
      area: 'all-core',
      status: 'all',
      pri: 'all',
      effort: 'all',
      q: ''
    };

    function readUrlState() {
      try {
        var params = new URLSearchParams(global.location.search);
        var a = params.get('area');
        if (a === 'all-core' || a === 'all' || AREA_BY_ID[a]) state.area = a;
        var s = params.get('status');
        if (s && /^(all|implemented|different|partial|missing|open)$/i.test(s)) state.status = s.toLowerCase();
        var p = params.get('pri');
        if (p && /^(all|P0|P1|P2)$/i.test(p)) state.pri = p.toLowerCase() === 'all' ? 'all' : p.toUpperCase();
        var ef = params.get('effort');
        if (ef && /^(all|S|M|L|XL)$/i.test(ef)) state.effort = ef.toLowerCase() === 'all' ? 'all' : ef.toUpperCase();
        var q = params.get('q');
        if (q) state.q = q;
      } catch (_) {}
      if (global.location.hash) {
        var h = global.location.hash.replace(/^#/, '');
        if (AREA_BY_ID[h]) state.area = h;
      }
    }

    function buildUrl() {
      try {
        var params = new URLSearchParams(global.location.search);
        if (state.area && state.area !== 'all-core') params.set('area', state.area);
        else params.delete('area');
        if (state.status && state.status !== 'all') params.set('status', state.status);
        else params.delete('status');
        if (state.pri && state.pri !== 'all') params.set('pri', state.pri);
        else params.delete('pri');
        if (state.effort && state.effort !== 'all') params.set('effort', state.effort);
        else params.delete('effort');
        if (state.q) params.set('q', state.q);
        else params.delete('q');
        var qs = params.toString();
        return global.location.pathname + (qs ? '?' + qs : '');
      } catch (_) {
        return global.location.pathname;
      }
    }

    function writeUrlState() {
      try {
        global.history.replaceState(null, '', buildUrl());
      } catch (_) {}
    }

    function matchesArea(row) {
      if (state.area === 'all-core') return !!row.core;
      if (state.area === 'all') return true;
      return row.area === state.area;
    }

    function matchesStatus(row, statusFilter) {
      if (statusFilter === 'all') return true;
      if (statusFilter === 'open') return row.status === 'partial' || row.status === 'missing';
      return row.status === statusFilter;
    }

    function matchesPri(row, priFilter) {
      if (priFilter === 'all') return true;
      return row.pri === priFilter;
    }

    function matchesEffort(row, effortFilter) {
      if (effortFilter === 'all') return true;
      return row.effort === effortFilter;
    }

    function matchesQuery(row, queryLower) {
      if (!queryLower) return true;
      var hay = (
        row.area + ' ' +
        row.section + ' ' +
        row.feature + ' ' +
        row.details + ' ' +
        row.kc + ' ' +
        row.hk + ' ' +
        row.scope
      ).toLowerCase();
      return hay.indexOf(queryLower) !== -1;
    }

    function updateDynamicPillCounts(qLower) {
      var stCounts = Object.assign(Object.create(null), {
        all: 0, implemented: 0, different: 0, partial: 0, missing: 0, open: 0
      });
      var priCounts = Object.assign(Object.create(null), { all: 0, P0: 0, P1: 0, P2: 0 });
      var effCounts = Object.assign(Object.create(null), { all: 0, S: 0, M: 0, L: 0, XL: 0 });

      for (var i = 0; i < DATA.rows.length; i++) {
        var r = DATA.rows[i];
        if (!matchesArea(r) || !matchesQuery(r, qLower)) continue;

        if (matchesPri(r, state.pri) && matchesEffort(r, state.effort)) {
          stCounts.all += 1;
          if (stCounts[r.status] !== undefined) stCounts[r.status] += 1;
          if (r.status === 'partial' || r.status === 'missing') stCounts.open += 1;
        }
        if (matchesStatus(r, state.status) && matchesEffort(r, state.effort)) {
          priCounts.all += 1;
          if (priCounts[r.pri] !== undefined) priCounts[r.pri] += 1;
        }
        if (matchesStatus(r, state.status) && matchesPri(r, state.pri)) {
          effCounts.all += 1;
          if (effCounts[r.effort] !== undefined) effCounts[r.effort] += 1;
        }
      }

      if (statusPills) {
        var sBtns = statusPills.querySelectorAll('[data-status]');
        for (var j = 0; j < sBtns.length; j++) {
          var key = sBtns[j].getAttribute('data-status');
          var cntEl = sBtns[j].querySelector('.pill-cnt');
          if (cntEl && stCounts[key] !== undefined) {
            cntEl.textContent = stCounts[key].toLocaleString();
          }
        }
      }
      if (priPills) {
        var pBtns = priPills.querySelectorAll('[data-pri]');
        for (var k = 0; k < pBtns.length; k++) {
          var pKey = pBtns[k].getAttribute('data-pri');
          var pCntEl = pBtns[k].querySelector('.pill-cnt');
          if (pCntEl && priCounts[pKey] !== undefined) {
            pCntEl.textContent = pKey === 'P0' && priCounts.P0 === 0 ? '0 ✓' : priCounts[pKey].toLocaleString();
          }
        }
      }
      if (effortPills) {
        var eBtns = effortPills.querySelectorAll('[data-effort]');
        for (var m = 0; m < eBtns.length; m++) {
          var eKey = eBtns[m].getAttribute('data-effort');
          var eCntEl = eBtns[m].querySelector('.pill-cnt');
          if (eCntEl && effCounts[eKey] !== undefined) {
            eCntEl.textContent = effCounts[eKey].toLocaleString();
          }
        }
      }
    }

    function syncControls() {
      if (areaSelect) areaSelect.value = state.area;
      if (searchInput && searchInput.value !== state.q) searchInput.value = state.q;
      if (searchClearBtn) searchClearBtn.hidden = !state.q;

      var allAreaContainers = [areaTabsCore, areaTabsSurfaces];
      for (var c = 0; c < allAreaContainers.length; c++) {
        var box = allAreaContainers[c];
        if (!box) continue;
        var tabs = box.querySelectorAll('[data-area]');
        for (var i = 0; i < tabs.length; i++) {
          tabs[i].setAttribute('aria-pressed', String(tabs[i].getAttribute('data-area') === state.area));
        }
      }
      if (statusPills) {
        var sp = statusPills.querySelectorAll('[data-status]');
        for (var j = 0; j < sp.length; j++) {
          sp[j].setAttribute('aria-pressed', String(sp[j].getAttribute('data-status') === state.status));
        }
      }
      if (priPills) {
        var pp = priPills.querySelectorAll('[data-pri]');
        for (var k = 0; k < pp.length; k++) {
          pp[k].setAttribute('aria-pressed', String(pp[k].getAttribute('data-pri') === state.pri));
        }
      }
      if (effortPills) {
        var ep = effortPills.querySelectorAll('[data-effort]');
        for (var m = 0; m < ep.length; m++) {
          ep[m].setAttribute('aria-pressed', String(ep[m].getAttribute('data-effort') === state.effort));
        }
      }
      for (var r = 0; r < summaryRows.length; r++) {
        var active = summaryRows[r].getAttribute('data-area-row') === state.area;
        summaryRows[r].classList.toggle('is-active', active);
      }
    }

    function renderAreaNote() {
      if (!activeNoteEl) return;
      clearEl(activeNoteEl);
      var meta = AREA_BY_ID[state.area];
      if (!meta) {
        activeNoteEl.hidden = true;
        return;
      }
      activeNoteEl.hidden = false;

      var head = document.createElement('div');
      head.className = 'area-note-head';
      var titleWrap = document.createElement('span');
      titleWrap.className = 'area-note-title';
      titleWrap.appendChild(makeSvgIcon(meta.id, 16));
      var strong = document.createElement('strong');
      strong.textContent = meta.title;
      titleWrap.appendChild(strong);
      head.appendChild(titleWrap);

      var link = document.createElement('a');
      link.className = 'area-note-link';
      link.href = meta.githubUrl;
      link.target = '_blank';
      link.rel = 'noopener';
      var linkText = document.createElement('span');
      linkText.textContent = 'Raw ' + meta.file;
      link.appendChild(linkText);
      link.appendChild(makeSvgIcon('external', 13));
      head.appendChild(link);
      activeNoteEl.appendChild(head);

      var scopeP = document.createElement('div');
      scopeP.className = 'area-note-meta';
      scopeP.textContent = meta.core
        ? 'Core matrix · ' + meta.rows + ' rows · ' + meta.implemented + ' implemented · ' + meta.different + ' different · ' + meta.partial + ' partial · ' + meta.missing + ' missing · ' + meta.p0 + ' Open P0'
        : meta.id === 'console-web'
          ? '29-row surface view inside Operations · not double-counted in Core total · 0 Open P0'
          : 'Complementary surface · ' + meta.rows + ' tracked rows · tracked independently of the 1,119 Core rows';
      activeNoteEl.appendChild(scopeP);

      if (meta.note) {
        var p = document.createElement('p');
        p.className = 'area-subnote';
        appendFormattedText(p, meta.note);
        activeNoteEl.appendChild(p);
      }
      if (meta.baseline && meta.baseline.length) {
        var dl = document.createElement('div');
        dl.className = 'baseline-strip';
        for (var i = 0; i < meta.baseline.length; i++) {
          var chip = document.createElement('span');
          chip.className = 'baseline-chip';
          var b = document.createElement('strong');
          b.textContent = meta.baseline[i].item + ': ';
          chip.appendChild(b);
          chip.appendChild(document.createTextNode(meta.baseline[i].evidence));
          dl.appendChild(chip);
        }
        activeNoteEl.appendChild(dl);
      }
    }

    function render() {
      syncControls();
      renderAreaNote();
      writeUrlState();

      var qLower = state.q.trim().toLowerCase();
      updateDynamicPillCounts(qLower);

      var matched = [];
      for (var i = 0; i < DATA.rows.length; i++) {
        var row = DATA.rows[i];
        if (
          matchesArea(row) &&
          matchesStatus(row, state.status) &&
          matchesPri(row, state.pri) &&
          matchesEffort(row, state.effort) &&
          matchesQuery(row, qLower)
        ) {
          matched.push(row);
        }
      }

      if (matchCountEl) {
        var scopeLabel = state.area === 'all-core'
          ? 'Core rows'
          : state.area === 'all'
            ? 'rows across all 10 domains'
            : (AREA_BY_ID[state.area] ? AREA_BY_ID[state.area].shortName + ' rows' : 'rows');
        matchCountEl.textContent = 'Showing ' + matched.length.toLocaleString() + ' ' + scopeLabel;
      }

      clearEl(tbody);
      if (emptyState) emptyState.hidden = matched.length > 0;

      var frag = document.createDocumentFragment();
      for (var idx = 0; idx < matched.length; idx++) {
        var r = matched[idx];
        var tr = document.createElement('tr');

        var tdStatus = document.createElement('td');
        tdStatus.className = 'col-status';
        tdStatus.setAttribute('data-label', 'Status');
        var badgeWrap = document.createElement('div');
        badgeWrap.className = 'badge-stack';
        badgeWrap.appendChild(makeBadge('status-' + r.status, STATUS_LABEL[r.status] || r.status, r.status));
        if (r.pri && r.pri !== '—') {
          badgeWrap.appendChild(makeBadge('pri-' + r.pri.toLowerCase(), r.pri, null));
        }
        if (r.effort && r.effort !== '—') {
          badgeWrap.appendChild(makeBadge('effort-badge', r.effort, null));
        }
        tdStatus.appendChild(badgeWrap);
        tr.appendChild(tdStatus);

        var tdArea = document.createElement('td');
        tdArea.className = 'col-area';
        tdArea.setAttribute('data-label', 'Area');
        var areaTag = document.createElement('span');
        areaTag.className = 'area-tag';
        areaTag.appendChild(makeSvgIcon(r.area, 14));
        var areaText = document.createElement('span');
        areaText.textContent = AREA_BY_ID[r.area] ? AREA_BY_ID[r.area].chipLabel : r.area;
        areaTag.appendChild(areaText);
        tdArea.appendChild(areaTag);
        if (r.section) {
          var secEl = document.createElement('span');
          secEl.className = 'section-tag';
          secEl.textContent = r.section;
          tdArea.appendChild(secEl);
        }
        tr.appendChild(tdArea);

        var tdFeature = document.createElement('td');
        tdFeature.className = 'col-feature';
        tdFeature.setAttribute('data-label', 'Feature');
        var featDiv = document.createElement('div');
        featDiv.className = 'feature-title';
        appendFormattedText(featDiv, r.feature);
        tdFeature.appendChild(featDiv);
        if (r.details) {
          var detDiv = document.createElement('div');
          detDiv.className = 'feature-details';
          appendFormattedText(detDiv, r.details);
          tdFeature.appendChild(detDiv);
        }
        if (r.scope) {
          var scDiv = document.createElement('div');
          scDiv.className = 'feature-scope';
          appendFormattedText(scDiv, r.scope);
          tdFeature.appendChild(scDiv);
        }
        tr.appendChild(tdFeature);

        var tdRefs = document.createElement('td');
        tdRefs.className = 'col-refs';
        tdRefs.setAttribute('data-label', 'Source Evidence');
        if (r.kc) {
          var kcRow = document.createElement('div');
          kcRow.className = 'ref-line';
          var kcLbl = document.createElement('span');
          kcLbl.className = 'ref-lbl';
          kcLbl.textContent = 'Keycloak: ';
          kcRow.appendChild(kcLbl);
          var kcCode = document.createElement('code');
          kcCode.textContent = r.kc;
          kcRow.appendChild(kcCode);
          tdRefs.appendChild(kcRow);
        }
        if (r.hk) {
          var hkRow = document.createElement('div');
          hkRow.className = 'ref-line';
          var hkLbl = document.createElement('span');
          hkLbl.className = 'ref-lbl';
          hkLbl.textContent = 'HekateKey: ';
          hkRow.appendChild(hkLbl);
          var hkCode = document.createElement('code');
          hkCode.textContent = r.hk;
          hkRow.appendChild(hkCode);
          tdRefs.appendChild(hkRow);
        }
        tr.appendChild(tdRefs);

        frag.appendChild(tr);
      }
      tbody.appendChild(frag);
    }

    if (areaSelect) {
      areaSelect.addEventListener('change', function () {
        state.area = areaSelect.value;
        render();
      });
    }

    [areaTabsCore, areaTabsSurfaces].forEach(function (box) {
      if (!box) return;
      box.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('[data-area]') : null;
        if (!btn) return;
        state.area = btn.getAttribute('data-area');
        render();
      });
    });

    if (statusPills) {
      statusPills.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('[data-status]') : null;
        if (!btn) return;
        state.status = btn.getAttribute('data-status');
        render();
      });
    }

    if (priPills) {
      priPills.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('[data-pri]') : null;
        if (!btn) return;
        state.pri = btn.getAttribute('data-pri');
        render();
      });
    }

    if (effortPills) {
      effortPills.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('[data-effort]') : null;
        if (!btn) return;
        state.effort = btn.getAttribute('data-effort');
        render();
      });
    }

    if (searchInput) {
      var searchTimer = null;
      searchInput.addEventListener('input', function () {
        if (searchClearBtn) searchClearBtn.hidden = !searchInput.value;
        if (searchTimer) clearTimeout(searchTimer);
        searchTimer = setTimeout(function () {
          state.q = searchInput.value;
          render();
        }, 100);
      });
      document.addEventListener('keydown', function (e) {
        if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
          var tag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
          if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') {
            e.preventDefault();
            searchInput.focus();
          }
        } else if (e.key === 'Escape' && document.activeElement === searchInput) {
          if (state.q) {
            state.q = '';
            render();
          }
          searchInput.blur();
        }
      });
    }

    if (searchClearBtn) {
      searchClearBtn.addEventListener('click', function () {
        state.q = '';
        render();
        if (searchInput) searchInput.focus();
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        state.area = 'all-core';
        state.status = 'all';
        state.pri = 'all';
        state.effort = 'all';
        state.q = '';
        render();
      });
    }

    if (copyLinkBtn) {
      var copyTimer = null;
      copyLinkBtn.addEventListener('click', function () {
        var fullUrl = global.location.origin + buildUrl();
        function showCopyState(ok) {
          copyLinkBtn.classList.toggle('is-copied', ok);
          copyLinkBtn.classList.toggle('is-copy-err', !ok);
          if (copyLinkLabel) copyLinkLabel.textContent = ok ? 'Copied' : 'Copy failed';
          if (copyTimer) clearTimeout(copyTimer);
          copyTimer = setTimeout(function () {
            copyLinkBtn.classList.remove('is-copied');
            copyLinkBtn.classList.remove('is-copy-err');
            if (copyLinkLabel) copyLinkLabel.textContent = 'Copy link';
          }, 1800);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(fullUrl).then(function () {
            showCopyState(true);
          }).catch(function () {
            showCopyState(false);
          });
        } else {
          showCopyState(false);
        }
      });
    }

    for (var sIdx = 0; sIdx < summaryRows.length; sIdx++) {
      (function (rowEl) {
        function selectArea() {
          state.area = rowEl.getAttribute('data-area-row');
          render();
          var explorer = document.getElementById('explorer');
          if (explorer && explorer.scrollIntoView) {
            explorer.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }
        }
        rowEl.addEventListener('click', selectArea);
        rowEl.addEventListener('keydown', function (e) {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            selectArea();
          }
        });
      })(summaryRows[sIdx]);
    }

    if (themeBtn) {
      function syncThemeBtn(mode) {
        themeBtn.textContent = mode === 'dark' ? 'Light Mode' : 'Dark Mode';
        themeBtn.setAttribute('aria-label', mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
      }
      if (global.HekateKeyState) {
        syncThemeBtn(global.HekateKeyState.getTheme());
        global.HekateKeyState.subscribe({ onTheme: syncThemeBtn });
      }
      themeBtn.addEventListener('click', function () {
        var cur = global.HekateKeyState ? global.HekateKeyState.getTheme() : (document.documentElement.getAttribute('data-theme') || 'light');
        var next = cur === 'dark' ? 'light' : 'dark';
        if (global.HekateKeyState) global.HekateKeyState.setTheme(next);
        else {
          document.documentElement.setAttribute('data-theme', next);
          document.documentElement.setAttribute('data-ty-mode', next);
          syncThemeBtn(next);
        }
      });
    }

    if (mobileMenuBtn && mobileDrawer) {
      mobileMenuBtn.addEventListener('click', function () {
        var open = mobileDrawer.hidden;
        mobileDrawer.hidden = !open;
        mobileMenuBtn.setAttribute('aria-expanded', String(open));
      });
    }

    readUrlState();
    render();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})(window);
"##,
    );
    js
}

fn render_html(ds: &Dataset) -> String {
    let t = &ds.core_totals;
    let rows_fmt = format_thousands(t.rows);
    let hero_bar = render_progress_bar(t, true);
    let pct_impl = format!("{:.1}%", t.pct(t.implemented));
    let pct_diff = format!("{:.1}%", t.pct(t.different));
    let pct_part = format!("{:.1}%", t.pct(t.partial));
    let pct_miss = format!("{:.1}%", t.pct(t.missing));

    let mut summary_rows_str = String::new();
    for a in ds.areas.iter().filter(|a| a.core) {
        let c = &a.counts;
        let bar = render_progress_bar(c, false);
        let icon = svg_icon(&a.id, 17, "area-ico");
        let _ = writeln!(
            summary_rows_str,
            "          <tr class=\"summary-click\" tabindex=\"0\" role=\"button\" data-area-row=\"{}\">\n\
            <td class=\"area-name-cell\">\n\
              <div class=\"area-head-row\"><span class=\"area-ico-wrap\">{icon}</span><div><strong>{}</strong><span class=\"area-desc\">{}</span></div></div>\n\
              {bar}\n\
            </td>\n\
            <td class=\"num\">{}</td>\n\
            <td class=\"num num-ok\">{}</td>\n\
            <td class=\"num num-gold\">{}</td>\n\
            <td class=\"num num-amber\">{}</td>\n\
            <td class=\"num num-slate\">{}</td>\n\
            <td class=\"num num-p0\">{}</td>\n\
            <td class=\"num\">{}</td>\n\
            <td class=\"num\">{}</td>\n\
          </tr>",
            html_escape(&a.id),
            html_escape(&a.short_name),
            html_escape(&a.title),
            c.rows,
            c.implemented,
            c.different,
            c.partial,
            c.missing,
            c.p0,
            c.p1,
            c.p2
        );
    }
    let summary_rows_str = summary_rows_str.trim_end_matches('\n');

    let mut comp_cards_str = String::new();
    for a in ds.areas.iter().filter(|a| !a.core) {
        let scope_note = if a.id == "console-web" {
            "29 rows · view inside Operations".to_string()
        } else {
            format!("{} tracked rows · 0 Open P0", a.counts.rows)
        };
        let icon = svg_icon(&a.id, 17, "area-ico");
        let bar = render_progress_bar(&a.counts, false);
        let check_ico = svg_icon("implemented", 12, "");
        let _ = writeln!(
            comp_cards_str,
            "        <button type=\"button\" class=\"surface-card\" data-area-row=\"{}\">\n\
          <div class=\"surface-top\"><span class=\"surface-head\"><span class=\"area-ico-wrap\">{icon}</span><span class=\"surface-title\">{}</span></span><span class=\"badge status-implemented\">{check_ico}<span>0 Open P0</span></span></div>\n\
          <p class=\"surface-desc\">{}</p>\n\
          {bar}\n\
          <span class=\"surface-meta\">{} →</span>\n\
        </button>",
            html_escape(&a.id),
            html_escape(&a.short_name),
            html_escape(&a.title),
            html_escape(&scope_note)
        );
    }
    let comp_cards_str = comp_cards_str.trim_end_matches('\n');

    let mut clients_str = String::new();
    let sdk_check = svg_icon("implemented", 13, "");
    for (name, score, desc) in OFFICIAL_CLIENTS {
        let _ = writeln!(
            clients_str,
            "        <div class=\"client-card\">\n\
          <div class=\"client-top\"><span class=\"client-name\">{}</span><span class=\"client-score\">{sdk_check}<span>{}</span></span></div>\n\
          <p class=\"client-desc\">{}</p>\n\
        </div>",
            html_escape(name),
            html_escape(score),
            html_escape(desc)
        );
    }
    let clients_str = clients_str.trim_end_matches('\n');

    let mut area_options_str = format!(
        "              <option value=\"all-core\">All 6 Core Areas ({rows_fmt} rows)</option>\n\
              <option value=\"all\">All 10 Domains (Core + Surfaces)</option>\n"
    );
    for a in &ds.areas {
        let group = if a.core { "Core" } else { "Surface" };
        let _ = writeln!(
            area_options_str,
            "              <option value=\"{}\">{} ({} · {})</option>",
            html_escape(&a.id),
            html_escape(&a.short_name),
            a.counts.rows,
            group
        );
    }
    let area_options_str = area_options_str.trim_end_matches('\n');

    let layers_ico = svg_icon("layers", 14, "");
    let mut area_tabs_core_str = format!(
        "          <button type=\"button\" class=\"pill pill-area\" data-area=\"all-core\" aria-pressed=\"true\">{layers_ico}<span>All Core</span><span class=\"pill-cnt\">{rows_fmt}</span></button>\n"
    );
    for a in ds.areas.iter().filter(|a| a.core) {
        let ico = svg_icon(&a.id, 14, "");
        let _ = writeln!(
            area_tabs_core_str,
            "          <button type=\"button\" class=\"pill pill-area\" data-area=\"{}\" aria-pressed=\"false\">{ico}<span>{}</span><span class=\"pill-cnt\">{}</span></button>",
            html_escape(&a.id),
            html_escape(&a.chip_label),
            a.counts.rows
        );
    }
    let area_tabs_core_str = area_tabs_core_str.trim_end_matches('\n');

    let mut area_tabs_surfaces_str = String::new();
    for a in ds.areas.iter().filter(|a| !a.core) {
        let ico = svg_icon(&a.id, 14, "");
        let _ = writeln!(
            area_tabs_surfaces_str,
            "          <button type=\"button\" class=\"pill pill-area\" data-area=\"{}\" aria-pressed=\"false\">{ico}<span>{}</span><span class=\"pill-cnt\">{}</span></button>",
            html_escape(&a.id),
            html_escape(&a.chip_label),
            a.counts.rows
        );
    }
    let area_tabs_surfaces_str = area_tabs_surfaces_str.trim_end_matches('\n');

    let ext_ico = svg_icon("external", 13, "");
    let mut raw_links_str = String::new();
    for a in &ds.areas {
        let _ = writeln!(
            raw_links_str,
            "          <a class=\"raw-link\" href=\"{}\" target=\"_blank\" rel=\"noopener\"><span>{}</span>{ext_ico}</a>",
            html_escape(&a.github_url),
            html_escape(&a.file)
        );
    }
    let raw_links_str = raw_links_str.trim_end_matches('\n');

    let ico_search = svg_icon("search", 16, "search-ico");
    let ico_x = svg_icon("x", 14, "");
    let ico_filter = svg_icon("filter", 14, "");
    let ico_reset = svg_icon("reset", 14, "");
    let ico_link = svg_icon("link", 14, "");
    let ico_impl = svg_icon("implemented", 13, "");
    let ico_diff = svg_icon("different", 13, "");
    let ico_part = svg_icon("partial", 13, "");
    let ico_miss = svg_icon("missing", 13, "");
    let ico_pqc = svg_icon("oidc", 18, "");
    let ico_shield = svg_icon("authentication", 18, "");
    let ico_server = svg_icon("operations", 18, "");

    format!(
        r##"<!DOCTYPE html>
<!-- Generated by tools/parity-page from docs/keycloak-parity.md and docs/keycloak-parity/*.md. -->
<!-- Do not edit by hand; run `cargo run --quiet --manifest-path tools/parity-page/Cargo.toml --` to regenerate. -->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HekateKey — Keycloak {kc_ver} Parity Matrix ({ver})</title>
<meta name="description" content="Honest, source-verified Keycloak {kc_ver} parity matrix for HekateKey {ver}: 0 Open P0 across all 10 domains, {rows_fmt} Core rows ({impl_cnt} implemented, {diff_cnt} intentional differences, {part_cnt} partial, {miss_cnt} missing), plus verified official Keycloak SDK suites.">
<link rel="canonical" href="https://hekatekey.dev/keycloak-parity.html">
<meta property="og:type" content="website">
<meta property="og:site_name" content="HekateKey">
<meta property="og:title" content="HekateKey — Keycloak {kc_ver} Parity Matrix ({ver})">
<meta property="og:description" content="0 Open P0 across all 10 domains, {rows_fmt} tracked Core features with source references, interactive implementation filters, and verified official Keycloak client SDK suites.">
<meta property="og:url" content="https://hekatekey.dev/keycloak-parity.html">
<meta property="og:image" content="https://hekatekey.dev/og-card.png">
<link rel="icon" href="logo-mark.svg" type="image/svg+xml">
<script src="site-state.js"></script>
<style>
html {{ overflow-x: clip; scroll-behavior: smooth; }}
@font-face {{ font-family: 'Space Grotesk'; font-style: normal; font-weight: 500; font-display: swap; src: url('fonts/space-grotesk-500.woff2') format('woff2'); }}
@font-face {{ font-family: 'Space Grotesk'; font-style: normal; font-weight: 600; font-display: swap; src: url('fonts/space-grotesk-600.woff2') format('woff2'); }}
@font-face {{ font-family: 'Space Grotesk'; font-style: normal; font-weight: 700; font-display: swap; unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD; src: url('fonts/space-grotesk-700.woff2') format('woff2'); }}
@font-face {{ font-family: 'Space Grotesk'; font-style: normal; font-weight: 700; font-display: swap; unicode-range: U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF; src: url('fonts/space-grotesk-latin-ext-700.woff2') format('woff2'); }}
@font-face {{ font-family: 'Inter'; font-style: normal; font-weight: 400; font-display: swap; src: url('fonts/inter-400.woff2') format('woff2'); }}
@font-face {{ font-family: 'Inter'; font-style: normal; font-weight: 500; font-display: swap; src: url('fonts/inter-500.woff2') format('woff2'); }}
@font-face {{ font-family: 'Inter'; font-style: normal; font-weight: 600; font-display: swap; src: url('fonts/inter-600.woff2') format('woff2'); }}
@font-face {{ font-family: 'Inter'; font-style: normal; font-weight: 700; font-display: swap; src: url('fonts/inter-700.woff2') format('woff2'); }}
@font-face {{ font-family: 'JetBrains Mono'; font-style: normal; font-weight: 400; font-display: swap; src: url('fonts/jetbrains-mono-400.woff2') format('woff2'); }}
@font-face {{ font-family: 'JetBrains Mono'; font-style: normal; font-weight: 600; font-display: swap; src: url('fonts/jetbrains-mono-600.woff2') format('woff2'); }}

:root {{
  --ty-bg: #f7f4ee; --ty-surface: #ffffff; --ty-surface-2: #f1ece2; --ty-surface-3: #e8e1d4;
  --ty-ink: #1c1a17; --ty-ink-2: #4b463f; --ty-ink-3: #767067;
  --ty-line: rgba(28, 26, 23, 0.11); --ty-line-strong: rgba(28, 26, 23, 0.22);
  --ty-brand: #1f3f8f; --ty-brand-soft: rgba(31, 63, 143, 0.10); --ty-on-brand: #ffffff;
  --ty-gold: #8c5e08; --ty-gold-soft: rgba(140, 94, 8, 0.12);
  --ty-ok: #155e38; --ty-ok-soft: rgba(21, 94, 56, 0.11);
  --ty-amber: #b45309; --ty-amber-soft: rgba(180, 83, 9, 0.12);
  --ty-slate: #5c574f; --ty-slate-soft: rgba(92, 87, 79, 0.12);
  --ty-err: #9c2b21; --ty-err-soft: rgba(156, 43, 33, 0.11);
  --ty-shadow-sm: 0 1px 2px rgba(28, 26, 23, 0.05), 0 4px 14px rgba(28, 26, 23, 0.04);
  --ty-shadow-md: 0 6px 24px rgba(28, 26, 23, 0.08);
  --ty-font-display: 'Space Grotesk', 'Inter', system-ui, sans-serif;
  --ty-font-sans: 'Inter', system-ui, sans-serif;
  --ty-font-mono: 'JetBrains Mono', ui-monospace, monospace;
}}
html[data-theme='dark'] {{
  --ty-bg: #0d0d0f; --ty-surface: #15161a; --ty-surface-2: #1c1d22; --ty-surface-3: #25272e;
  --ty-ink: #f7f4ee; --ty-ink-2: #b9b3a8; --ty-ink-3: #8a857c;
  --ty-line: rgba(247, 244, 238, 0.11); --ty-line-strong: rgba(247, 244, 238, 0.22);
  --ty-brand: #9fb6ea; --ty-brand-soft: rgba(159, 182, 234, 0.15); --ty-on-brand: #0d0d0f;
  --ty-gold: #d9a74e; --ty-gold-soft: rgba(217, 167, 78, 0.16);
  --ty-ok: #6dd39b; --ty-ok-soft: rgba(109, 211, 155, 0.14);
  --ty-amber: #f0b35e; --ty-amber-soft: rgba(240, 179, 94, 0.15);
  --ty-slate: #a09a90; --ty-slate-soft: rgba(160, 154, 144, 0.16);
  --ty-err: #f08b82; --ty-err-soft: rgba(240, 139, 130, 0.14);
  --ty-shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35), 0 6px 18px rgba(0, 0, 0, 0.25);
  --ty-shadow-md: 0 10px 30px rgba(0, 0, 0, 0.45);
}}

* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--ty-bg); color: var(--ty-ink); font-family: var(--ty-font-sans); line-height: 1.58; overflow-x: clip; -webkit-font-smoothing: antialiased; }}
a {{ color: var(--ty-brand); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
code {{ font-family: var(--ty-font-mono); font-size: 0.85em; background: var(--ty-surface-2); border: 1px solid var(--ty-line); padding: 1px 6px; border-radius: 5px; overflow-wrap: anywhere; }}
button, select, input {{ font-family: inherit; }}
button:focus-visible, a:focus-visible, select:focus-visible, input:focus-visible, [tabindex='0']:focus-visible {{
  outline: 2px solid var(--ty-brand); outline-offset: 2px;
}}
.ico {{ flex: none; display: inline-block; vertical-align: middle; }}

.container {{ width: min(1220px, calc(100% - 32px)); margin: 0 auto; }}
.topbar {{ position: sticky; top: 0; z-index: 40; border-bottom: 1px solid var(--ty-line); background: color-mix(in srgb, var(--ty-bg) 90%, transparent); backdrop-filter: blur(14px); }}
.topbar-inner {{ display: flex; align-items: center; justify-content: space-between; min-height: 64px; gap: 14px; }}
.brand {{ display: inline-flex; align-items: center; gap: 10px; font-family: var(--ty-font-display); font-weight: 700; font-size: 18px; color: var(--ty-ink); text-decoration: none; flex: none; }}
.brand:hover {{ text-decoration: none; }}
.brand img {{ border-radius: 7px; }}
.brand-ver {{ font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; color: var(--ty-gold); border: 1px solid color-mix(in srgb, var(--ty-gold) 45%, var(--ty-line)); background: var(--ty-gold-soft); padding: 2px 8px; border-radius: 999px; }}
.nav {{ display: flex; align-items: center; gap: 16px; font-size: 14px; font-weight: 600; }}
.nav-links {{ display: flex; align-items: center; gap: 18px; }}
.nav-links a {{ color: var(--ty-ink-2); white-space: nowrap; transition: color 0.14s ease; }}
.nav-links a:hover, .nav-links a.active {{ color: var(--ty-ink); text-decoration: none; }}
.btn {{ display: inline-flex; align-items: center; justify-content: center; gap: 7px; height: 36px; padding: 0 13px; border-radius: 8px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); color: var(--ty-ink); font-size: 13px; font-weight: 600; cursor: pointer; text-decoration: none; white-space: nowrap; transition: border-color 0.15s ease, background 0.15s ease, transform 0.12s ease; }}
.btn:hover {{ text-decoration: none; border-color: var(--ty-brand); background: var(--ty-surface-2); }}
.btn-primary {{ background: var(--ty-brand); color: var(--ty-on-brand); border-color: var(--ty-brand); }}
.btn-primary:hover {{ background: color-mix(in srgb, var(--ty-brand) 88%, #000); border-color: var(--ty-brand); color: var(--ty-on-brand); }}
.btn.is-copied {{ border-color: var(--ty-ok); color: var(--ty-ok); background: var(--ty-ok-soft); }}
.btn.is-copy-err {{ border-color: var(--ty-err); color: var(--ty-err); background: var(--ty-err-soft); }}
.mobile-menu-btn {{ display: none; width: 36px; height: 36px; padding: 0; border-radius: 8px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); color: var(--ty-ink); align-items: center; justify-content: center; cursor: pointer; }}
.mobile-drawer {{ border-top: 1px solid var(--ty-line); background: var(--ty-surface); padding: 12px 16px 16px; }}
.mobile-drawer[hidden] {{ display: none; }}
.mobile-drawer a {{ display: block; padding: 9px 10px; border-radius: 7px; color: var(--ty-ink); font-weight: 600; font-size: 14.5px; }}
.mobile-drawer a:hover {{ background: var(--ty-brand-soft); text-decoration: none; }}

.hero {{ padding: 48px 0 38px; border-bottom: 1px solid var(--ty-line); background: radial-gradient(900px 320px at 15% -10%, color-mix(in srgb, var(--ty-gold) 8%, transparent), transparent 65%); }}
.eyebrow {{ display: inline-flex; align-items: center; gap: 7px; font-family: var(--ty-font-mono); font-size: 11.5px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--ty-gold); margin-bottom: 10px; }}
h1 {{ margin: 0 0 12px; font-family: var(--ty-font-display); font-size: clamp(30px, 4vw, 46px); line-height: 1.08; letter-spacing: -0.02em; text-wrap: balance; }}
.lead {{ margin: 0; max-width: 780px; font-size: 16.5px; color: var(--ty-ink-2); }}
.hero-actions {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 20px; }}

.hero-summary-card {{ margin-top: 28px; border: 1px solid var(--ty-line); border-radius: 12px; background: var(--ty-surface); box-shadow: var(--ty-shadow-sm); padding: 20px; display: flex; flex-direction: column; gap: 18px; }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; }}
.kpi {{ border: 1px solid var(--ty-line); border-radius: 10px; background: var(--ty-bg); padding: 14px 15px; display: flex; flex-direction: column; gap: 4px; min-width: 0; }}
.kpi.kpi-ok {{ border-color: color-mix(in srgb, var(--ty-ok) 45%, var(--ty-line)); background: color-mix(in srgb, var(--ty-ok-soft) 55%, var(--ty-surface)); }}
.kpi-val {{ font-family: var(--ty-font-display); font-size: clamp(22px, 2.3vw, 28px); font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }}
.kpi.kpi-ok .kpi-val {{ color: var(--ty-ok); }}
.kpi.kpi-gold .kpi-val {{ color: var(--ty-gold); }}
.kpi.kpi-amber .kpi-val {{ color: var(--ty-amber); }}
.kpi.kpi-slate .kpi-val {{ color: var(--ty-slate); }}
.kpi-lbl {{ font-size: 12.2px; font-weight: 600; color: var(--ty-ink-2); }}
.kpi-sub {{ font-family: var(--ty-font-mono); font-size: 11px; color: var(--ty-ink-3); font-variant-numeric: tabular-nums; }}

.hero-progress {{ display: flex; flex-direction: column; gap: 10px; padding-top: 4px; border-top: 1px solid var(--ty-line); }}
.hero-progress-hd {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 12.5px; color: var(--ty-ink-2); }}
.hero-progress-hd strong {{ color: var(--ty-ink); font-family: var(--ty-font-display); font-size: 13.5px; }}
.pbar {{ display: flex; width: 100%; overflow: hidden; border-radius: 999px; background: var(--ty-surface-3); }}
.pbar-lg {{ height: 11px; gap: 2px; }}
.pbar-sm {{ height: 5px; gap: 1px; margin-top: 6px; }}
.pseg {{ display: block; height: 100%; transition: width 0.25s ease; }}
.pseg-impl {{ background: var(--ty-ok); }}
.pseg-diff {{ background: var(--ty-gold); }}
.pseg-part {{ background: var(--ty-amber); }}
.pseg-miss {{ background: color-mix(in srgb, var(--ty-slate) 55%, transparent); }}
.legend-row {{ display: flex; flex-wrap: wrap; gap: 14px 20px; font-size: 12.2px; color: var(--ty-ink-2); font-variant-numeric: tabular-nums; }}
.legend-item {{ display: inline-flex; align-items: center; gap: 7px; }}
.legend-dot {{ width: 9px; height: 9px; border-radius: 999px; flex: none; }}
.dot-impl {{ background: var(--ty-ok); }}
.dot-diff {{ background: var(--ty-gold); }}
.dot-part {{ background: var(--ty-amber); }}
.dot-miss {{ background: color-mix(in srgb, var(--ty-slate) 65%, transparent); }}

section {{ padding: 42px 0; border-bottom: 1px solid var(--ty-line); }}
h2 {{ margin: 0 0 8px; font-family: var(--ty-font-display); font-size: clamp(22px, 2.4vw, 28px); line-height: 1.2; letter-spacing: -0.012em; }}
.sub {{ margin: 0 0 22px; color: var(--ty-ink-2); max-width: 760px; font-size: 14.8px; }}

.table-scroll {{ width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--ty-line); border-radius: 12px; background: var(--ty-surface); box-shadow: var(--ty-shadow-sm); }}
.summary-table {{ width: 100%; border-collapse: collapse; font-size: 13.6px; min-width: 720px; }}
.summary-table th, .summary-table td {{ padding: 12px 14px; border-bottom: 1px solid var(--ty-line); text-align: left; vertical-align: middle; }}
.summary-table th {{ background: var(--ty-surface-2); font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ty-ink-2); }}
.summary-table th.num, .summary-table td.num {{ text-align: right; font-family: var(--ty-font-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }}
.summary-table tr.summary-click {{ cursor: pointer; transition: background 0.14s ease; }}
.summary-table tr.summary-click:hover, .summary-table tr.summary-click:focus-visible {{ background: var(--ty-brand-soft); }}
.summary-table tr.summary-click.is-active {{ background: var(--ty-brand-soft); }}
.summary-table tr.total-row td {{ background: var(--ty-surface-2); font-weight: 700; border-bottom: 0; }}
.area-name-cell {{ min-width: 260px; }}
.area-head-row {{ display: flex; align-items: center; gap: 11px; }}
.area-ico-wrap {{ width: 32px; height: 32px; border-radius: 8px; border: 1px solid var(--ty-line); background: var(--ty-surface-2); color: var(--ty-brand); display: inline-flex; align-items: center; justify-content: center; flex: none; }}
.area-desc {{ display: block; font-size: 12px; color: var(--ty-ink-3); margin-top: 1px; }}
.num-ok {{ color: var(--ty-ok); font-weight: 600; }}
.num-gold {{ color: var(--ty-gold); font-weight: 600; }}
.num-amber {{ color: var(--ty-amber); font-weight: 600; }}
.num-slate {{ color: var(--ty-slate); }}
.num-p0 {{ color: var(--ty-ok); font-weight: 700; }}

.surface-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-top: 18px; }}
.surface-card {{ text-align: left; border: 1px solid var(--ty-line); border-radius: 12px; background: var(--ty-surface); box-shadow: var(--ty-shadow-sm); color: inherit; padding: 16px; display: flex; flex-direction: column; gap: 8px; cursor: pointer; transition: border-color 0.16s ease, transform 0.16s ease, box-shadow 0.16s ease; min-width: 0; }}
.surface-card:hover {{ border-color: var(--ty-brand); transform: translateY(-2px); box-shadow: var(--ty-shadow-md); }}
.surface-card.is-active {{ border-color: var(--ty-brand); background: color-mix(in srgb, var(--ty-brand-soft) 55%, var(--ty-surface)); }}
.surface-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
.surface-head {{ display: inline-flex; align-items: center; gap: 9px; min-width: 0; }}
.surface-title {{ font-family: var(--ty-font-display); font-weight: 700; font-size: 15px; }}
.surface-desc {{ margin: 0; font-size: 12.8px; color: var(--ty-ink-2); flex: 1; }}
.surface-meta {{ font-family: var(--ty-font-mono); font-size: 11.4px; color: var(--ty-brand); font-weight: 600; }}

.client-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }}
.client-card {{ border: 1px solid var(--ty-line); border-radius: 11px; background: var(--ty-surface); box-shadow: var(--ty-shadow-sm); padding: 15px; display: flex; flex-direction: column; gap: 7px; min-width: 0; }}
.client-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
.client-name {{ font-weight: 700; font-size: 13.6px; }}
.client-score {{ display: inline-flex; align-items: center; gap: 5px; font-family: var(--ty-font-mono); font-size: 11.8px; font-weight: 700; color: var(--ty-ok); background: var(--ty-ok-soft); padding: 2px 8px; border-radius: 999px; white-space: nowrap; font-variant-numeric: tabular-nums; }}
.client-desc {{ margin: 0; font-size: 12.5px; color: var(--ty-ink-2); }}

.callout-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }}
.callout {{ border: 1px solid var(--ty-line); border-top: 3px solid var(--ty-gold); border-radius: 11px; background: var(--ty-surface); box-shadow: var(--ty-shadow-sm); padding: 19px; min-width: 0; }}
.callout-head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; color: var(--ty-gold); }}
.callout h3 {{ margin: 0; font-family: var(--ty-font-display); font-size: 17px; color: var(--ty-ink); }}
.callout p {{ margin: 0; font-size: 13.8px; color: var(--ty-ink-2); }}

.controls-card {{ position: sticky; top: 68px; z-index: 25; border: 1px solid var(--ty-line-strong); border-radius: 12px; background: color-mix(in srgb, var(--ty-surface) 95%, transparent); backdrop-filter: blur(12px); box-shadow: var(--ty-shadow-md); padding: 16px; display: flex; flex-direction: column; gap: 12px; margin-bottom: 16px; }}
.controls-top {{ display: grid; grid-template-columns: minmax(0, 1fr) minmax(210px, 270px) auto auto; gap: 9px; align-items: center; }}
.search-wrap {{ position: relative; display: flex; align-items: center; min-width: 0; }}
.search-ico {{ position: absolute; left: 12px; color: var(--ty-ink-3); pointer-events: none; }}
.search-input {{ width: 100%; height: 40px; padding: 0 58px 0 38px; border-radius: 8px; border: 1px solid var(--ty-line-strong); background: var(--ty-bg); color: var(--ty-ink); font-size: 14px; }}
.search-kbd {{ position: absolute; right: 10px; font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; color: var(--ty-ink-3); border: 1px solid var(--ty-line-strong); background: var(--ty-surface); border-radius: 5px; padding: 1px 6px; pointer-events: none; }}
.search-clear {{ position: absolute; right: 34px; width: 24px; height: 24px; border: 0; border-radius: 999px; background: var(--ty-surface-2); color: var(--ty-ink-2); display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }}
.search-clear[hidden] {{ display: none; }}
.search-clear:hover {{ background: var(--ty-surface-3); color: var(--ty-ink); }}
.area-select {{ width: 100%; height: 40px; padding: 0 11px; border-radius: 8px; border: 1px solid var(--ty-line-strong); background: var(--ty-bg); color: var(--ty-ink); font-size: 13.5px; font-weight: 500; }}

.filter-grid {{ display: flex; flex-direction: column; gap: 9px; }}
.filter-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }}
.filter-label {{ display: inline-flex; align-items: center; gap: 5px; min-width: 74px; font-family: var(--ty-font-mono); font-size: 10.8px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ty-ink-3); }}
.filter-sep {{ width: 1px; height: 18px; background: var(--ty-line-strong); margin: 0 4px; }}
.pill {{ display: inline-flex; align-items: center; gap: 6px; height: 30px; padding: 0 10px; border-radius: 999px; border: 1px solid var(--ty-line-strong); background: var(--ty-bg); color: var(--ty-ink-2); font-size: 12.2px; font-weight: 600; cursor: pointer; white-space: nowrap; transition: border-color 0.14s ease, background 0.14s ease, color 0.14s ease; }}
.pill:hover {{ border-color: var(--ty-brand); color: var(--ty-ink); background: var(--ty-surface-2); }}
.pill[aria-pressed='true'] {{ background: var(--ty-brand); border-color: var(--ty-brand); color: var(--ty-on-brand); }}
.pill-cnt {{ font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; font-variant-numeric: tabular-nums; padding: 0 5px; border-radius: 999px; background: color-mix(in srgb, var(--ty-ink) 8%, transparent); color: inherit; }}
.pill[aria-pressed='true'] .pill-cnt {{ background: color-mix(in srgb, var(--ty-on-brand) 20%, transparent); }}
.pill-st-impl {{ border-color: color-mix(in srgb, var(--ty-ok) 35%, var(--ty-line-strong)); color: var(--ty-ok); }}
.pill-st-diff {{ border-color: color-mix(in srgb, var(--ty-gold) 35%, var(--ty-line-strong)); color: var(--ty-gold); }}
.pill-st-part {{ border-color: color-mix(in srgb, var(--ty-amber) 35%, var(--ty-line-strong)); color: var(--ty-amber); }}
.pill-st-miss {{ border-color: color-mix(in srgb, var(--ty-slate) 35%, var(--ty-line-strong)); color: var(--ty-slate); }}
.pill-st-open {{ border-color: color-mix(in srgb, var(--ty-err) 35%, var(--ty-line-strong)); color: var(--ty-err); }}
.pill-st-impl[aria-pressed='true'] {{ background: var(--ty-ok); border-color: var(--ty-ok); color: #ffffff; }}
.pill-st-diff[aria-pressed='true'] {{ background: var(--ty-gold); border-color: var(--ty-gold); color: #ffffff; }}
.pill-st-part[aria-pressed='true'] {{ background: var(--ty-amber); border-color: var(--ty-amber); color: #ffffff; }}
.pill-st-miss[aria-pressed='true'] {{ background: var(--ty-slate); border-color: var(--ty-slate); color: #ffffff; }}
.pill-st-open[aria-pressed='true'] {{ background: var(--ty-err); border-color: var(--ty-err); color: #ffffff; }}
html[data-theme='dark'] .pill-st-impl[aria-pressed='true'],
html[data-theme='dark'] .pill-st-diff[aria-pressed='true'],
html[data-theme='dark'] .pill-st-part[aria-pressed='true'],
html[data-theme='dark'] .pill-st-miss[aria-pressed='true'],
html[data-theme='dark'] .pill-st-open[aria-pressed='true'] {{ color: #0d0d0f; }}

.results-bar {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; font-family: var(--ty-font-mono); font-size: 12.4px; color: var(--ty-ink-2); font-variant-numeric: tabular-nums; }}
.area-note {{ margin-bottom: 14px; padding: 14px 16px; border-radius: 10px; border: 1px solid var(--ty-line-strong); border-left: 3px solid var(--ty-brand); background: var(--ty-surface); box-shadow: var(--ty-shadow-sm); font-size: 13.4px; color: var(--ty-ink-2); }}
.area-note[hidden] {{ display: none; }}
.area-note-head {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 4px; }}
.area-note-title {{ display: inline-flex; align-items: center; gap: 8px; color: var(--ty-ink); font-size: 14.5px; }}
.area-note-title .ico {{ color: var(--ty-brand); }}
.area-note-link {{ display: inline-flex; align-items: center; gap: 5px; font-family: var(--ty-font-mono); font-size: 12px; font-weight: 600; }}
.area-note-meta {{ font-family: var(--ty-font-mono); font-size: 11.8px; color: var(--ty-ink-3); font-variant-numeric: tabular-nums; }}
.area-subnote {{ margin: 8px 0 0; font-size: 13px; color: var(--ty-ink-2); }}
.baseline-strip {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
.baseline-chip {{ font-size: 12px; background: var(--ty-surface-2); border: 1px solid var(--ty-line); border-radius: 6px; padding: 4px 8px; }}

.matrix-table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; table-layout: fixed; }}
.matrix-table th, .matrix-table td {{ padding: 13px 14px; border-bottom: 1px solid var(--ty-line); vertical-align: top; text-align: left; overflow-wrap: anywhere; }}
.matrix-table th {{ background: var(--ty-surface-2); font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ty-ink-2); }}
.matrix-table tbody tr {{ transition: background 0.12s ease; }}
.matrix-table tbody tr:hover {{ background: color-mix(in srgb, var(--ty-surface-2) 60%, transparent); }}
.col-status {{ width: 152px; }}
.col-area {{ width: 168px; }}
.col-feature {{ width: auto; }}
.col-refs {{ width: 270px; }}

.badge-stack {{ display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }}
.badge {{ display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 999px; font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; line-height: 1.45; white-space: nowrap; }}
.status-implemented {{ background: var(--ty-ok-soft); color: var(--ty-ok); }}
.status-different {{ background: var(--ty-gold-soft); color: var(--ty-gold); }}
.status-partial {{ background: var(--ty-amber-soft); color: var(--ty-amber); }}
.status-missing {{ background: var(--ty-slate-soft); color: var(--ty-slate); }}
.pri-p0 {{ background: var(--ty-err-soft); color: var(--ty-err); }}
.pri-p1 {{ background: var(--ty-gold-soft); color: var(--ty-gold); }}
.pri-p2 {{ background: var(--ty-surface-2); color: var(--ty-ink-2); border: 1px solid var(--ty-line); }}
.effort-badge {{ background: var(--ty-surface-2); color: var(--ty-ink-3); border: 1px solid var(--ty-line); }}

.area-tag {{ display: inline-flex; align-items: center; gap: 6px; font-weight: 600; font-size: 12.8px; color: var(--ty-ink); }}
.area-tag .ico {{ color: var(--ty-brand); }}
.section-tag {{ display: block; font-size: 11.6px; color: var(--ty-ink-3); margin-top: 3px; }}
.feature-title {{ font-weight: 600; color: var(--ty-ink); margin-bottom: 4px; }}
.feature-details {{ font-size: 13px; color: var(--ty-ink-2); }}
.feature-scope {{ margin-top: 6px; font-size: 12px; color: var(--ty-ink-3); }}
.ref-line {{ font-size: 11.8px; color: var(--ty-ink-3); margin-bottom: 6px; }}
.ref-line:last-child {{ margin-bottom: 0; }}
.ref-lbl {{ display: block; font-weight: 600; color: var(--ty-ink-2); margin-bottom: 2px; }}
.ref-line code {{ display: block; width: 100%; padding: 4px 8px; font-size: 11.3px; line-height: 1.45; }}

.empty-state {{ padding: 40px 16px; text-align: center; color: var(--ty-ink-2); font-size: 14.5px; }}
.empty-state[hidden] {{ display: none; }}

.raw-links {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }}
.raw-link {{ display: inline-flex; align-items: center; gap: 6px; font-family: var(--ty-font-mono); font-size: 12px; padding: 6px 11px; border-radius: 8px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); color: var(--ty-ink-2); transition: border-color 0.14s ease, color 0.14s ease; }}
.raw-link:hover {{ border-color: var(--ty-brand); color: var(--ty-brand); text-decoration: none; }}

footer {{ padding: 34px 0 46px; font-size: 13px; color: var(--ty-ink-3); }}
.ft-row {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 16px; }}
.ft-links {{ display: flex; flex-wrap: wrap; gap: 14px; }}
.trademark-notice {{ margin: 0; padding-top: 16px; border-top: 1px solid var(--ty-line); font-size: 12.2px; line-height: 1.55; color: var(--ty-ink-3); }}

@media (max-width: 1060px) {{
  .kpi-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  .surface-grid, .client-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .callout-grid {{ grid-template-columns: 1fr; }}
  .controls-top {{ grid-template-columns: minmax(0, 1fr) minmax(180px, 240px); }}
  .col-refs {{ width: 220px; }}
}}
@media (max-width: 860px) {{
  .controls-card {{ position: static; }}
  .matrix-table, .matrix-table thead, .matrix-table tbody, .matrix-table tr, .matrix-table td {{ display: block; width: 100%; }}
  .matrix-table thead {{ display: none; }}
  .matrix-table tr {{ padding: 14px; border-bottom: 1px solid var(--ty-line-strong); }}
  .matrix-table td {{ padding: 4px 0; border-bottom: 0; width: 100%; }}
  .col-status, .col-area, .col-feature, .col-refs {{ width: 100%; }}
}}
@media (max-width: 760px) {{
  .nav-links {{ display: none; }}
  .mobile-menu-btn {{ display: inline-flex; }}
  .controls-top {{ grid-template-columns: 1fr; }}
  .filter-label {{ min-width: 100%; margin-bottom: 2px; }}
}}
@media (max-width: 520px) {{
  .container {{ width: min(1220px, calc(100% - 24px)); }}
  .hero-summary-card {{ padding: 14px; }}
  .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .surface-grid, .client-grid {{ grid-template-columns: 1fr; }}
  .brand-ver {{ display: none; }}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="container topbar-inner">
    <a class="brand" href="index.html">
      <img src="logo-mark.svg" alt="HekateKey" width="30" height="30">
      <span>HekateKey</span>
      <span class="brand-ver">{ver}</span>
    </a>
    <nav class="nav" aria-label="Primary">
      <div class="nav-links">
        <a href="index.html">Home</a>
        <a href="docs.html">Docs</a>
        <a href="keycloak-parity.html" class="active">Keycloak Parity</a>
        <a href="token-check.html">Token Verifier</a>
        <a href="brand.html">Brand Kit</a>
        <a href="https://github.com/hekatekey/hekatekey" target="_blank" rel="noopener">GitHub</a>
      </div>
      <button type="button" class="btn" id="themeBtn">Dark Mode</button>
      <button type="button" class="mobile-menu-btn" id="mobileMenuBtn" aria-expanded="false" aria-controls="mobileDrawer" aria-label="Open navigation menu">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
      </button>
    </nav>
  </div>
  <nav class="mobile-drawer" id="mobileDrawer" aria-label="Mobile navigation" hidden>
    <a href="index.html">Home</a>
    <a href="docs.html">Docs</a>
    <a href="keycloak-parity.html">Keycloak Parity</a>
    <a href="token-check.html">Token Verifier</a>
    <a href="brand.html">Brand Kit</a>
    <a href="https://github.com/hekatekey/hekatekey" target="_blank" rel="noopener">GitHub ↗</a>
  </nav>
</header>

<main>
  <section class="hero">
    <div class="container">
      <span class="eyebrow">{ico_impl}<span>HekateKey {ver} · Source-Verified Against Keycloak {kc_ver}</span></span>
      <h1>Keycloak {kc_ver} Parity Matrix</h1>
      <p class="lead">Every REST endpoint, authentication flow, credential type, mapper, representation, and operational surface of <strong>Keycloak {kc_ver}</strong> audited line-by-line against HekateKey’s Rust crates. Generated directly from <code>docs/keycloak-parity.md</code> and all 10 domain files.</p>
      <div class="hero-actions">
        <a class="btn btn-primary" href="#explorer">{ico_filter}<span>Explore All {rows_fmt} Rows</span></a>
        <a class="btn" href="migrating-from-keycloak.md">Migration Guide</a>
        <a class="btn" href="keycloak-parity.md">Raw Markdown</a>
        <a class="btn" href="{gh_base}/keycloak-parity.md" target="_blank" rel="noopener"><span>View on GitHub</span>{ext_ico}</a>
      </div>

      <div class="hero-summary-card">
        <div class="kpi-grid" aria-label="Parity summary metrics">
          <div class="kpi kpi-ok">
            <span class="kpi-val">{p0_cnt}</span>
            <span class="kpi-lbl">Open P0 Blockers</span>
            <span class="kpi-sub">across all {domain_cnt} domains</span>
          </div>
          <div class="kpi">
            <span class="kpi-val">{rows_fmt}</span>
            <span class="kpi-lbl">Tracked Core Rows</span>
            <span class="kpi-sub">6 core areas + 4 surfaces</span>
          </div>
          <div class="kpi kpi-ok">
            <span class="kpi-val">{impl_cnt}</span>
            <span class="kpi-lbl">Implemented</span>
            <span class="kpi-sub">{pct_impl} of Core</span>
          </div>
          <div class="kpi kpi-gold">
            <span class="kpi-val">{diff_cnt}</span>
            <span class="kpi-lbl">Different by Design</span>
            <span class="kpi-sub">{pct_diff} · PQC &amp; OAuth 2.1</span>
          </div>
          <div class="kpi kpi-amber">
            <span class="kpi-val">{part_cnt}</span>
            <span class="kpi-lbl">Partial</span>
            <span class="kpi-sub">{pct_part} · P1 &amp; P2</span>
          </div>
          <div class="kpi kpi-slate">
            <span class="kpi-val">{miss_cnt}</span>
            <span class="kpi-lbl">Missing</span>
            <span class="kpi-sub">{pct_miss} · {p1_cnt} P1 · {p2_cnt} P2</span>
          </div>
        </div>

        <div class="hero-progress">
          <div class="hero-progress-hd">
            <strong>Core Feature Distribution ({rows_fmt} tracked rows)</strong>
            <span>{p0_cnt} Open P0 · {p1_cnt} Open P1 · {p2_cnt} Open P2</span>
          </div>
          {hero_bar}
          <div class="legend-row">
            <span class="legend-item"><span class="legend-dot dot-impl"></span><strong>Implemented</strong> {impl_cnt} ({pct_impl})</span>
            <span class="legend-item"><span class="legend-dot dot-diff"></span><strong>Different by design</strong> {diff_cnt} ({pct_diff})</span>
            <span class="legend-item"><span class="legend-dot dot-part"></span><strong>Partial</strong> {part_cnt} ({pct_part})</span>
            <span class="legend-item"><span class="legend-dot dot-miss"></span><strong>Missing</strong> {miss_cnt} ({pct_miss})</span>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section id="summary">
    <div class="container">
      <h2>Area Summary</h2>
      <p class="sub">Each Core area and complementary surface includes a proportional status breakdown. Click any row or card to filter the interactive explorer below.</p>

      <div class="table-scroll">
        <table class="summary-table">
          <thead>
            <tr>
              <th>Core Area &amp; Distribution</th>
              <th class="num">Rows</th>
              <th class="num">Impl</th>
              <th class="num">Diff</th>
              <th class="num">Partial</th>
              <th class="num">Missing</th>
              <th class="num">Open P0</th>
              <th class="num">Open P1</th>
              <th class="num">Open P2</th>
            </tr>
          </thead>
          <tbody>
{summary_rows_str}
            <tr class="total-row">
              <td>Total (6 Core Areas)</td>
              <td class="num">{rows_raw}</td>
              <td class="num num-ok">{impl_cnt}</td>
              <td class="num num-gold">{diff_cnt}</td>
              <td class="num num-amber">{part_cnt}</td>
              <td class="num num-slate">{miss_cnt}</td>
              <td class="num num-p0">{p0_cnt}</td>
              <td class="num">{p1_cnt}</td>
              <td class="num">{p2_cnt}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="surface-grid" aria-label="Complementary parity surfaces">
{comp_cards_str}
      </div>
    </div>
  </section>

  <section id="clients">
    <div class="container">
      <h2>Verified Official Keycloak Client &amp; Interop Suites ({ver})</h2>
      <p class="sub">Alongside static source comparison, HekateKey runs automated compatibility suites against upstream Keycloak CLIs, Java/Node/Python SDKs, Express middleware, and Terraform.</p>
      <div class="client-grid">
{clients_str}
      </div>
    </div>
  </section>

  <section id="differences">
    <div class="container">
      <h2>Intentional Differences by Design</h2>
      <p class="sub">Rows marked <code>different</code> reflect deliberate security, post-quantum, architectural, or Keycloak-deprecated exclusions rather than open gaps.</p>
      <div class="callout-grid">
        <div class="callout">
          <div class="callout-head">{ico_pqc}<h3>Post-Quantum Default (ML-DSA-65)</h3></div>
          <p>HekateKey signs tokens with NIST FIPS 204 <code>ML-DSA-65</code> (<code>kty: AKP</code>) and supports Strict PQC-Only mode (<code>tokens.pqcOnly</code>, <code>--tls-pqc-only</code>). Realms or deployments running classical Keycloak libraries can switch per-realm or globally to <code>RS256</code>, <code>ES256</code>, or <code>PS256</code>.</p>
        </div>
        <div class="callout">
          <div class="callout-head">{ico_shield}<h3>Strict OAuth 2.1 Security Baseline</h3></div>
          <p>No implicit grant, no <code>plain</code> PKCE, and no wildcard redirect URIs. Legacy password grants are off by default and must be explicitly enabled per realm client when migrating existing workloads.</p>
        </div>
        <div class="callout">
          <div class="callout-head">{ico_server}<h3>Pure-Rust Single Binary Architecture</h3></div>
          <p>No JVM, Java SPIs, Quarkus extensions, Freemarker templates, or legacy Kerberos dependencies. Storage adapters share a single Rust trait contract across PostgreSQL, MongoDB, Amazon DynamoDB, and Google Cloud Firestore Native.</p>
        </div>
      </div>
    </div>
  </section>

  <section id="explorer">
    <div class="container">
      <h2>Interactive Parity Explorer</h2>
      <p class="sub">Filter by implementation status, priority, effort, area, or full-text search across Keycloak Java classes and HekateKey Rust modules. Filter state syncs to the URL for sharing.</p>

      <div class="controls-card">
        <div class="controls-top">
          <div class="search-wrap">
            {ico_search}
            <input type="search" id="paritySearch" class="search-input" placeholder="Search features, endpoints, RFCs, Java/Rust files…" aria-label="Search parity matrix">
            <button type="button" id="searchClearBtn" class="search-clear" aria-label="Clear search" hidden>{ico_x}</button>
            <kbd class="search-kbd" aria-hidden="true">/</kbd>
          </div>
          <select id="areaSelect" class="area-select" aria-label="Filter by area">
{area_options_str}
          </select>
          <button type="button" class="btn" id="copyLinkBtn">{ico_link}<span id="copyLinkLabel">Copy link</span></button>
          <button type="button" class="btn" id="clearFiltersBtn">{ico_reset}<span>Reset filters</span></button>
        </div>

        <div class="filter-grid">
          <div class="filter-row" id="statusPills" role="group" aria-label="Implementation status filters">
            <span class="filter-label">{ico_filter}<span>Status</span></span>
            <button type="button" class="pill" data-status="all" aria-pressed="true"><span>All</span><span class="pill-cnt">{rows_fmt}</span></button>
            <button type="button" class="pill pill-st-impl" data-status="implemented" aria-pressed="false">{ico_impl}<span>Implemented</span><span class="pill-cnt">{impl_cnt}</span></button>
            <button type="button" class="pill pill-st-diff" data-status="different" aria-pressed="false">{ico_diff}<span>Different</span><span class="pill-cnt">{diff_cnt}</span></button>
            <button type="button" class="pill pill-st-part" data-status="partial" aria-pressed="false">{ico_part}<span>Partial</span><span class="pill-cnt">{part_cnt}</span></button>
            <button type="button" class="pill pill-st-miss" data-status="missing" aria-pressed="false">{ico_miss}<span>Missing</span><span class="pill-cnt">{miss_cnt}</span></button>
            <button type="button" class="pill pill-st-open" data-status="open" aria-pressed="false"><span>Open Gaps</span><span class="pill-cnt">{open_cnt}</span></button>
          </div>

          <div class="filter-row" role="group" aria-label="Priority and effort filters">
            <span class="filter-label">Priority</span>
            <div class="filter-row" id="priPills">
              <button type="button" class="pill" data-pri="all" aria-pressed="true"><span>All</span><span class="pill-cnt">{rows_fmt}</span></button>
              <button type="button" class="pill" data-pri="P0" aria-pressed="false"><span>P0</span><span class="pill-cnt">0 ✓</span></button>
              <button type="button" class="pill" data-pri="P1" aria-pressed="false"><span>P1</span><span class="pill-cnt">{p1_cnt}</span></button>
              <button type="button" class="pill" data-pri="P2" aria-pressed="false"><span>P2</span><span class="pill-cnt">{p2_cnt}</span></button>
            </div>
            <span class="filter-sep" aria-hidden="true"></span>
            <span class="filter-label">Effort</span>
            <div class="filter-row" id="effortPills">
              <button type="button" class="pill" data-effort="all" aria-pressed="true"><span>All</span><span class="pill-cnt">{rows_fmt}</span></button>
              <button type="button" class="pill" data-effort="S" aria-pressed="false"><span>S</span><span class="pill-cnt">0</span></button>
              <button type="button" class="pill" data-effort="M" aria-pressed="false"><span>M</span><span class="pill-cnt">0</span></button>
              <button type="button" class="pill" data-effort="L" aria-pressed="false"><span>L</span><span class="pill-cnt">0</span></button>
              <button type="button" class="pill" data-effort="XL" aria-pressed="false"><span>XL</span><span class="pill-cnt">0</span></button>
            </div>
          </div>

          <div class="filter-row" id="areaTabsCore" role="group" aria-label="Core area quick filters">
            <span class="filter-label">Core (6)</span>
{area_tabs_core_str}
          </div>

          <div class="filter-row" id="areaTabsSurfaces" role="group" aria-label="Complementary surface quick filters">
            <span class="filter-label">Surfaces (4)</span>
{area_tabs_surfaces_str}
          </div>
        </div>
      </div>

      <div class="results-bar">
        <span id="matchCount">Loading matrix…</span>
        <span>Source of truth: <a href="keycloak-parity.md">keycloak-parity.md</a></span>
      </div>

      <div class="area-note" id="activeAreaNote" hidden></div>

      <div class="table-scroll">
        <table class="matrix-table">
          <thead>
            <tr>
              <th class="col-status">Status / Pri / Effort</th>
              <th class="col-area">Area</th>
              <th class="col-feature">Feature &amp; Notes</th>
              <th class="col-refs">Source Evidence</th>
            </tr>
          </thead>
          <tbody id="matrixBody"></tbody>
        </table>
        <div class="empty-state" id="emptyState" hidden>No parity rows match the current filter combination.</div>
      </div>
    </div>
  </section>

  <section id="sources">
    <div class="container">
      <h2>Raw Markdown Sources (Developers &amp; LLMs)</h2>
      <p class="sub">Every row on this page is generated deterministically from the version-controlled Markdown files in <code>docs/keycloak-parity/</code> by <code>tools/parity-page</code> and verified in CI.</p>
      <div class="raw-links">
        <a class="raw-link" href="keycloak-parity.md"><span>keycloak-parity.md</span></a>
        <a class="raw-link" href="{gh_base}/keycloak-parity.md" target="_blank" rel="noopener"><span>keycloak-parity.md (GitHub)</span>{ext_ico}</a>
{raw_links_str}
      </div>
    </div>
  </section>
</main>

<footer>
  <div class="container">
    <div class="ft-row">
      <span><strong>HekateKey</strong> · Apache-2.0 source · <code>hekatekey.dev</code></span>
      <div class="ft-links">
        <a href="index.html">Home</a>
        <a href="docs.html">Docs</a>
        <a href="keycloak-parity.html">Keycloak Parity</a>
        <a href="token-check.html">Token Verifier</a>
        <a href="brand.html">Brand Kit</a>
        <a href="llms.txt">llms.txt</a>
        <a href="https://github.com/hekatekey/hekatekey" target="_blank" rel="noopener">GitHub</a>
      </div>
    </div>
    <p class="trademark-notice"><em>Keycloak® is a registered trademark of the Linux Foundation / CNCF. All other product names, logos, and trademarks are the property of their respective owners. HekateKey is an independent open-source project and is not affiliated with, endorsed by, or sponsored by the Keycloak project or the Linux Foundation.</em></p>
  </div>
</footer>

<script src="keycloak-parity.js"></script>
</body>
</html>
"##,
        kc_ver = html_escape(KEYCLOAK_VERSION),
        ver = html_escape(VERSION),
        gh_base = GITHUB_BLOB_BASE,
        rows_fmt = rows_fmt,
        rows_raw = t.rows,
        impl_cnt = t.implemented,
        diff_cnt = t.different,
        part_cnt = t.partial,
        miss_cnt = t.missing,
        open_cnt = t.partial + t.missing,
        p0_cnt = t.p0,
        p1_cnt = t.p1,
        p2_cnt = t.p2,
        pct_impl = pct_impl,
        pct_diff = pct_diff,
        pct_part = pct_part,
        pct_miss = pct_miss,
        hero_bar = hero_bar,
        domain_cnt = ds.domain_count,
        summary_rows_str = summary_rows_str,
        comp_cards_str = comp_cards_str,
        clients_str = clients_str,
        area_options_str = area_options_str,
        area_tabs_core_str = area_tabs_core_str,
        area_tabs_surfaces_str = area_tabs_surfaces_str,
        raw_links_str = raw_links_str,
        ext_ico = ext_ico,
        ico_search = ico_search,
        ico_x = ico_x,
        ico_filter = ico_filter,
        ico_reset = ico_reset,
        ico_link = ico_link,
        ico_impl = ico_impl,
        ico_diff = ico_diff,
        ico_part = ico_part,
        ico_miss = ico_miss,
        ico_pqc = ico_pqc,
        ico_shield = ico_shield,
        ico_server = ico_server,
    )
}

fn run() -> Result<(), String> {
    let mut check = false;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--check" => check = true,
            "--help" | "-h" => {
                println!(
                    "Usage: parity-page [--check]\n\n\
                     Generate or verify docs/keycloak-parity.html and docs/keycloak-parity.js."
                );
                return Ok(());
            }
            other => return Err(format!("unexpected argument: {other}")),
        }
    }

    let root = repo_root()?;
    let ds = build_dataset(&root)?;
    let expected_html = render_html(&ds);
    let expected_js = render_js(&ds);

    let out_html = root.join("docs/keycloak-parity.html");
    let out_js = root.join("docs/keycloak-parity.js");

    if check {
        let mut stale = Vec::new();
        if fs::read_to_string(&out_html).ok().as_deref() != Some(expected_html.as_str()) {
            stale.push("docs/keycloak-parity.html");
        }
        if fs::read_to_string(&out_js).ok().as_deref() != Some(expected_js.as_str()) {
            stale.push("docs/keycloak-parity.js");
        }
        if !stale.is_empty() {
            return Err(format!(
                "Generated parity page files are stale or missing: {}.\n\
                 Run `cargo run --quiet --manifest-path tools/parity-page/Cargo.toml --` and commit the result.",
                stale.join(", ")
            ));
        }
        let t = &ds.core_totals;
        println!(
            "OK: docs/keycloak-parity.html and docs/keycloak-parity.js are up to date \
             (Core: {} rows, {} impl, {} diff, {} partial, {} missing, {} Open P0; \
             Total rendered records across {} domains: {}).",
            t.rows,
            t.implemented,
            t.different,
            t.partial,
            t.missing,
            t.p0,
            ds.domain_count,
            ds.rows.len()
        );
        return Ok(());
    }

    fs::write(&out_html, &expected_html)
        .map_err(|e| format!("failed to write {}: {e}", out_html.display()))?;
    fs::write(&out_js, &expected_js)
        .map_err(|e| format!("failed to write {}: {e}", out_js.display()))?;
    let t = &ds.core_totals;
    println!(
        "Generated docs/keycloak-parity.html ({} bytes) and docs/keycloak-parity.js ({} bytes) — \
         Core: {} rows ({} Open P0), total across {} domains: {} rows.",
        expected_html.len(),
        expected_js.len(),
        t.rows,
        t.p0,
        ds.domain_count,
        ds.rows.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_md_row_preserves_escaped_pipes() {
        let cells = split_md_row(r"| implemented | — | S | `a \| b` | foo \| bar | kc | hk |");
        assert_eq!(
            cells,
            vec!["implemented", "—", "S", "`a | b`", "foo | bar", "kc", "hk"]
        );
    }

    #[test]
    fn json_escape_neutralizes_script_and_line_separators() {
        let escaped = json_escape("</script><img src=\"x\" & '\u{2028}\u{2029}\n\x07");
        assert!(!escaped.contains("</script>"));
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
        assert!(escaped.contains(r"\u003c/script\u003e"));
        assert!(escaped.contains(r"\u0026"));
        assert!(escaped.contains(r"\u2028\u2029"));
        assert!(escaped.contains(r"\n\u0007"));
    }

    #[test]
    fn html_escape_neutralizes_markup_and_quotes() {
        assert_eq!(
            html_escape(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );
    }

    #[test]
    fn clean_md_inline_strips_links_and_bold_keeps_code() {
        assert_eq!(
            clean_md_inline("See **[Matrix](../keycloak-parity.md)** and `ML-DSA-65`."),
            "See Matrix and `ML-DSA-65`."
        );
    }

    #[test]
    fn parse_core_str_rejects_rows_with_extra_unescaped_pipes() {
        let md = "\
| Status | Pri | Effort | Feature | What is missing | Keycloak | Hekatekey | Scope |
| --- | --- | --- | --- | --- | --- | --- | --- |
| implemented | — | — | Feat | `id|uri` unescaped | kc | hk | — |
";
        let err = parse_core_str("oidc", "oidc.md", md).expect_err("must reject extra cells");
        assert!(err.contains("oidc.md:3"), "unexpected error: {err}");
        assert!(err.contains("9 cells"), "unexpected error: {err}");
    }

    #[test]
    fn dataset_matches_all_ten_parity_markdown_files_and_safe_dom() {
        let root = repo_root().expect("repo root");
        let ds = build_dataset(&root).expect("build_dataset must succeed");
        assert_eq!(ds.domain_count, 10);
        assert!(ds.core_totals.rows > 0);
        assert_eq!(
            ds.core_totals.implemented
                + ds.core_totals.different
                + ds.core_totals.partial
                + ds.core_totals.missing,
            ds.core_totals.rows
        );
        assert_eq!(ds.core_totals.p0, 0);
        assert_eq!(
            ds.core_totals.p0 + ds.core_totals.p1 + ds.core_totals.p2,
            ds.core_totals.partial + ds.core_totals.missing
        );

        let by_id: HashMap<&str, &AreaMeta> = ds.areas.iter().map(|a| (a.id.as_str(), a)).collect();
        let complementary_rows = by_id["console-web"].counts.rows
            + by_id["desktop"].counts.rows
            + by_id["mobile"].counts.rows
            + by_id["storage-backends"].counts.rows;
        assert_eq!(by_id["console-web"].counts.rows, 29);
        assert!(by_id["desktop"].counts.rows > 0);
        assert!(by_id["mobile"].counts.rows > 0);
        assert!(by_id["storage-backends"].counts.rows > 0);
        assert_eq!(ds.rows.len(), ds.core_totals.rows + complementary_rows);

        let js = render_js(&ds);
        assert!(js.contains("var AREA_BY_ID = Object.create(null);"));
        assert!(js.contains("createElementNS"));
        assert!(!js.contains("innerHTML"));
        assert!(!js.contains("outerHTML"));
        assert!(!js.contains("insertAdjacentHTML"));
        assert!(!js.contains("document.write"));
    }
}
