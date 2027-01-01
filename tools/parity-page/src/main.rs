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
    title: &'static str,
}

const CORE_AREAS: &[AreaSpec] = &[
    AreaSpec {
        id: "oidc",
        file: "oidc.md",
        short_name: "OAuth 2.0, OIDC & Tokens",
        title: "OAuth 2.0, OpenID Connect, tokens and client policies",
    },
    AreaSpec {
        id: "admin-api",
        file: "admin-api.md",
        short_name: "Admin REST API & Import",
        title: "Admin REST API, representations and realm import",
    },
    AreaSpec {
        id: "authentication",
        file: "authentication.md",
        short_name: "Sign-in, Account & Locales",
        title: "Sign-in, account, credentials, pages and languages",
    },
    AreaSpec {
        id: "federation",
        file: "federation.md",
        short_name: "SAML, Brokering, LDAP & SCIM",
        title: "SAML, identity brokering, LDAP, organizations and SCIM",
    },
    AreaSpec {
        id: "authorization",
        file: "authorization.md",
        short_name: "UMA 2.0, Roles & Sessions",
        title: "Authorization Services, admin permissions, workflows, events and sessions",
    },
    AreaSpec {
        id: "operations",
        file: "operations.md",
        short_name: "Ops, CLI, K8s & Console",
        title: "Configuration, CLI, clustering, Kubernetes, console and extensions",
    },
];

const COMPLEMENTARY_AREAS: &[AreaSpec] = &[
    AreaSpec {
        id: "console-web",
        file: "console-web.md",
        short_name: "Console Web",
        title: "Embedded web console (/console) — 29-row view inside Operations",
    },
    AreaSpec {
        id: "desktop",
        file: "desktop.md",
        short_name: "Desktop",
        title: "Cross-platform Electron administration client (hekatekey-desktop)",
    },
    AreaSpec {
        id: "mobile",
        file: "mobile.md",
        short_name: "Mobile",
        title: "Native iOS/iPadOS SwiftUI and Android Kotlin clients",
    },
    AreaSpec {
        id: "storage-backends",
        file: "storage-backends.md",
        short_name: "Storage Backends",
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
                            spec.file,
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
                        area: spec.id.to_string(),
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
                } else if headers.len() >= 3
                    && headers[0] == "surface"
                    && headers[1] == "status"
                    && cells.len() >= 3
                {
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
    let mut out = String::with_capacity(900_000);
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
            "{{\"id\":{},\"file\":{},\"shortName\":{},\"title\":{},\"core\":{},\"rows\":{},\"implemented\":{},\"different\":{},\"partial\":{},\"missing\":{},\"p0\":{},\"p1\":{},\"p2\":{},\"githubUrl\":{},\"rawUrl\":{}",
            json_escape(&a.id),
            json_escape(&a.file),
            json_escape(&a.short_name),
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
    let mut js = String::with_capacity(payload.len() + 16_384);
    js.push_str(
        "// Generated by tools/parity-page from docs/keycloak-parity.md and docs/keycloak-parity/*.md.\n\
// Do not edit by hand; run `cargo run --quiet --manifest-path tools/parity-page/Cargo.toml --` to regenerate.\n\
(function (global) {\n\
  'use strict';\n\n\
  var DATA = ",
    );
    js.push_str(&payload);
    js.push_str(
        r#";
  global.HEKATEKEY_PARITY = DATA;

  var STATUS_LABEL = Object.assign(Object.create(null), {
    implemented: 'Implemented',
    different: 'Different',
    partial: 'Partial',
    missing: 'Missing'
  });

  var AREA_BY_ID = Object.create(null);
  DATA.areas.forEach(function (a) { AREA_BY_ID[a.id] = a; });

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

  function makeBadge(cls, text) {
    var span = document.createElement('span');
    span.className = 'badge ' + cls;
    span.textContent = text;
    return span;
  }

  function init() {
    var areaSelect = document.getElementById('areaSelect');
    var areaTabs = document.getElementById('areaTabs');
    var statusPills = document.getElementById('statusPills');
    var priPills = document.getElementById('priPills');
    var searchInput = document.getElementById('paritySearch');
    var clearBtn = document.getElementById('clearFiltersBtn');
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
      q: ''
    };

    function readUrlState() {
      try {
        var params = new URLSearchParams(global.location.search);
        var a = params.get('area');
        if (a === 'all-core' || a === 'all' || AREA_BY_ID[a]) state.area = a;
        var s = params.get('status');
        if (s && /^(all|implemented|different|partial|missing|open)$/.test(s)) state.status = s;
        var p = params.get('pri');
        if (p && /^(all|P0|P1|P2)$/i.test(p)) state.pri = p === 'all' ? 'all' : p.toUpperCase();
        var q = params.get('q');
        if (q) state.q = q;
      } catch (_) {}
      if (global.location.hash) {
        var h = global.location.hash.replace(/^#/, '');
        if (AREA_BY_ID[h]) state.area = h;
      }
    }

    function writeUrlState() {
      try {
        var params = new URLSearchParams(global.location.search);
        if (state.area && state.area !== 'all-core') params.set('area', state.area);
        else params.delete('area');
        if (state.status && state.status !== 'all') params.set('status', state.status);
        else params.delete('status');
        if (state.pri && state.pri !== 'all') params.set('pri', state.pri);
        else params.delete('pri');
        if (state.q) params.set('q', state.q);
        else params.delete('q');
        var qs = params.toString();
        var next = global.location.pathname + (qs ? '?' + qs : '');
        global.history.replaceState(null, '', next);
      } catch (_) {}
    }

    function syncControls() {
      if (areaSelect) areaSelect.value = state.area;
      if (searchInput && searchInput.value !== state.q) searchInput.value = state.q;
      if (areaTabs) {
        var tabs = areaTabs.querySelectorAll('[data-area]');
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

      var title = document.createElement('strong');
      title.textContent = meta.title + ' ';
      activeNoteEl.appendChild(title);

      var scopeText = meta.core
        ? '(Core matrix · ' + meta.rows + ' rows · ' + meta.p0 + ' Open P0)'
        : meta.id === 'console-web'
          ? '(29-row surface view inside Operations · not double-counted in Core total)'
          : '(Complementary surface · tracked independently of the 1,119 Core rows)';
      activeNoteEl.appendChild(document.createTextNode(scopeText + ' · '));

      var link = document.createElement('a');
      link.href = meta.githubUrl;
      link.target = '_blank';
      link.rel = 'noopener';
      link.textContent = 'View raw ' + meta.file + ' on GitHub ↗';
      activeNoteEl.appendChild(link);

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

    function rowMatches(row, queryLower) {
      if (state.area === 'all-core') {
        if (!row.core) return false;
      } else if (state.area !== 'all') {
        if (row.area !== state.area) return false;
      }
      if (state.status === 'open') {
        if (row.status !== 'partial' && row.status !== 'missing') return false;
      } else if (state.status !== 'all') {
        if (row.status !== state.status) return false;
      }
      if (state.pri !== 'all') {
        if (row.pri !== state.pri) return false;
      }
      if (queryLower) {
        var hay = (
          row.area + ' ' +
          row.section + ' ' +
          row.feature + ' ' +
          row.details + ' ' +
          row.kc + ' ' +
          row.hk + ' ' +
          row.scope
        ).toLowerCase();
        if (hay.indexOf(queryLower) === -1) return false;
      }
      return true;
    }

    function render() {
      syncControls();
      renderAreaNote();
      writeUrlState();

      var qLower = state.q.trim().toLowerCase();
      var matched = [];
      for (var i = 0; i < DATA.rows.length; i++) {
        if (rowMatches(DATA.rows[i], qLower)) matched.push(DATA.rows[i]);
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
        tdStatus.appendChild(makeBadge('status-' + r.status, STATUS_LABEL[r.status] || r.status));
        if (r.pri && r.pri !== '—') {
          tdStatus.appendChild(makeBadge('pri-' + r.pri.toLowerCase(), r.pri));
        }
        if (r.effort && r.effort !== '—') {
          tdStatus.appendChild(makeBadge('effort-badge', r.effort));
        }
        tr.appendChild(tdStatus);

        var tdArea = document.createElement('td');
        tdArea.className = 'col-area';
        tdArea.setAttribute('data-label', 'Area');
        var areaSpan = document.createElement('span');
        areaSpan.className = 'area-tag';
        areaSpan.textContent = AREA_BY_ID[r.area] ? AREA_BY_ID[r.area].shortName : r.area;
        tdArea.appendChild(areaSpan);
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

    if (areaTabs) {
      areaTabs.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('[data-area]') : null;
        if (!btn) return;
        state.area = btn.getAttribute('data-area');
        render();
      });
    }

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

    if (searchInput) {
      var searchTimer = null;
      searchInput.addEventListener('input', function () {
        if (searchTimer) clearTimeout(searchTimer);
        searchTimer = setTimeout(function () {
          state.q = searchInput.value;
          render();
        }, 120);
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        state.area = 'all-core';
        state.status = 'all';
        state.pri = 'all';
        state.q = '';
        render();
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
"#,
    );
    js
}

fn render_html(ds: &Dataset) -> String {
    let t = &ds.core_totals;
    let rows_fmt = format_thousands(t.rows);

    let mut summary_rows_str = String::new();
    for a in ds.areas.iter().filter(|a| a.core) {
        let c = &a.counts;
        let _ = writeln!(
            summary_rows_str,
            "          <tr class=\"summary-click\" tabindex=\"0\" role=\"button\" data-area-row=\"{}\">\n\
            <td class=\"area-name-cell\"><strong>{}</strong><span class=\"area-desc\">{}</span></td>\n\
            <td class=\"num\">{}</td>\n\
            <td class=\"num num-ok\">{}</td>\n\
            <td class=\"num num-gold\">{}</td>\n\
            <td class=\"num\">{}</td>\n\
            <td class=\"num\">{}</td>\n\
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
        let _ = writeln!(
            comp_cards_str,
            "        <button type=\"button\" class=\"surface-card\" data-area-row=\"{}\">\n\
          <div class=\"surface-top\"><span class=\"surface-title\">{}</span><span class=\"badge status-implemented\">0 Open P0</span></div>\n\
          <p class=\"surface-desc\">{}</p>\n\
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
    for (name, score, desc) in OFFICIAL_CLIENTS {
        let _ = writeln!(
            clients_str,
            "        <div class=\"client-card\">\n\
          <div class=\"client-top\"><span class=\"client-name\">{}</span><span class=\"client-score\">{}</span></div>\n\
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
              <option value=\"all\">All 10 Domains (Core + Complementary)</option>\n"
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

    let mut area_tabs_str = format!(
        "          <button type=\"button\" class=\"pill\" data-area=\"all-core\" aria-pressed=\"true\">All Core ({rows_fmt})</button>\n"
    );
    for a in &ds.areas {
        let _ = writeln!(
            area_tabs_str,
            "          <button type=\"button\" class=\"pill\" data-area=\"{}\" aria-pressed=\"false\">{} ({})</button>",
            html_escape(&a.id),
            html_escape(&a.short_name),
            a.counts.rows
        );
    }
    let area_tabs_str = area_tabs_str.trim_end_matches('\n');

    let mut raw_links_str = String::new();
    for a in &ds.areas {
        let _ = writeln!(
            raw_links_str,
            "          <a class=\"raw-link\" href=\"{}\" target=\"_blank\" rel=\"noopener\">{} ↗</a>",
            html_escape(&a.github_url),
            html_escape(&a.file)
        );
    }
    let raw_links_str = raw_links_str.trim_end_matches('\n');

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
<meta property="og:description" content="0 Open P0 across all 10 domains, {rows_fmt} tracked Core features with source references, interactive search, and verified official Keycloak client SDK suites.">
<meta property="og:url" content="https://hekatekey.dev/keycloak-parity.html">
<meta property="og:image" content="https://hekatekey.dev/og-card.png">
<link rel="icon" href="logo-mark.svg" type="image/svg+xml">
<script src="site-state.js"></script>
<style>
html {{ overflow-x: clip; }}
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
  --ty-bg: #f7f4ee; --ty-surface: #ffffff; --ty-surface-2: #f1ece2;
  --ty-ink: #1c1a17; --ty-ink-2: #4b463f; --ty-ink-3: #767067;
  --ty-line: rgba(28, 26, 23, 0.12); --ty-line-strong: rgba(28, 26, 23, 0.24);
  --ty-brand: #1f3f8f; --ty-brand-soft: rgba(31, 63, 143, 0.10); --ty-on-brand: #ffffff;
  --ty-gold: #8c5e08; --ty-gold-soft: rgba(140, 94, 8, 0.12);
  --ty-ok: #155e38; --ty-ok-soft: rgba(21, 94, 56, 0.11);
  --ty-err: #9c2b21; --ty-err-soft: rgba(156, 43, 33, 0.11);
  --ty-font-display: 'Space Grotesk', 'Inter', system-ui, sans-serif;
  --ty-font-sans: 'Inter', system-ui, sans-serif;
  --ty-font-mono: 'JetBrains Mono', ui-monospace, monospace;
}}
html[data-theme='dark'] {{
  --ty-bg: #0d0d0f; --ty-surface: #15161a; --ty-surface-2: #1c1d22;
  --ty-ink: #f7f4ee; --ty-ink-2: #b9b3a8; --ty-ink-3: #8a857c;
  --ty-line: rgba(247, 244, 238, 0.12); --ty-line-strong: rgba(247, 244, 238, 0.24);
  --ty-brand: #9fb6ea; --ty-brand-soft: rgba(159, 182, 234, 0.14); --ty-on-brand: #0d0d0f;
  --ty-gold: #d9a74e; --ty-gold-soft: rgba(217, 167, 78, 0.15);
  --ty-ok: #6dd39b; --ty-ok-soft: rgba(109, 211, 155, 0.14);
  --ty-err: #f08b82; --ty-err-soft: rgba(240, 139, 130, 0.14);
}}

* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--ty-bg); color: var(--ty-ink); font-family: var(--ty-font-sans); line-height: 1.58; overflow-x: clip; -webkit-font-smoothing: antialiased; }}
a {{ color: var(--ty-brand); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
code {{ font-family: var(--ty-font-mono); font-size: 0.88em; background: var(--ty-surface-2); padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }}
button, select, input {{ font-family: inherit; }}

.container {{ width: min(1200px, calc(100% - 32px)); margin: 0 auto; }}
.topbar {{ position: sticky; top: 0; z-index: 30; border-bottom: 1px solid var(--ty-line); background: color-mix(in srgb, var(--ty-bg) 92%, transparent); backdrop-filter: blur(12px); }}
.topbar-inner {{ display: flex; align-items: center; justify-content: space-between; min-height: 64px; gap: 14px; }}
.brand {{ display: inline-flex; align-items: center; gap: 10px; font-family: var(--ty-font-display); font-weight: 700; font-size: 18px; color: var(--ty-ink); text-decoration: none; flex: none; }}
.brand:hover {{ text-decoration: none; }}
.brand img {{ border-radius: 7px; }}
.brand-ver {{ font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; color: var(--ty-gold); border: 1px solid var(--ty-line-strong); background: var(--ty-surface); padding: 2px 7px; border-radius: 999px; }}
.nav {{ display: flex; align-items: center; gap: 16px; font-size: 14px; font-weight: 600; }}
.nav-links {{ display: flex; align-items: center; gap: 16px; }}
.nav-links a {{ color: var(--ty-ink-2); white-space: nowrap; }}
.nav-links a:hover, .nav-links a.active {{ color: var(--ty-ink); text-decoration: none; }}
.btn {{ display: inline-flex; align-items: center; justify-content: center; gap: 6px; height: 36px; padding: 0 13px; border-radius: 7px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); color: var(--ty-ink); font-size: 13px; font-weight: 600; cursor: pointer; text-decoration: none; white-space: nowrap; }}
.btn:hover {{ text-decoration: none; border-color: var(--ty-brand); }}
.btn-primary {{ background: var(--ty-brand); color: var(--ty-on-brand); border-color: var(--ty-brand); }}
.mobile-menu-btn {{ display: none; width: 36px; height: 36px; padding: 0; border-radius: 7px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); color: var(--ty-ink); align-items: center; justify-content: center; cursor: pointer; }}
.mobile-drawer {{ border-top: 1px solid var(--ty-line); background: var(--ty-surface); padding: 12px 16px 16px; }}
.mobile-drawer[hidden] {{ display: none; }}
.mobile-drawer a {{ display: block; padding: 9px 10px; border-radius: 7px; color: var(--ty-ink); font-weight: 600; font-size: 14.5px; }}
.mobile-drawer a:hover {{ background: var(--ty-brand-soft); text-decoration: none; }}

.hero {{ padding: 48px 0 36px; border-bottom: 1px solid var(--ty-line); }}
.eyebrow {{ display: inline-block; font-family: var(--ty-font-mono); font-size: 11.5px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--ty-gold); margin-bottom: 10px; }}
h1 {{ margin: 0 0 12px; font-family: var(--ty-font-display); font-size: clamp(30px, 4vw, 44px); line-height: 1.1; letter-spacing: -0.015em; text-wrap: balance; }}
.lead {{ margin: 0; max-width: 760px; font-size: 16.5px; color: var(--ty-ink-2); }}
.hero-actions {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 20px; }}

.kpi-grid {{ display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin-top: 28px; }}
.kpi {{ border: 1px solid var(--ty-line); border-radius: 10px; background: var(--ty-surface); padding: 16px; display: flex; flex-direction: column; gap: 4px; min-width: 0; }}
.kpi.kpi-ok {{ border-color: color-mix(in srgb, var(--ty-ok) 45%, var(--ty-line)); background: color-mix(in srgb, var(--ty-ok-soft) 50%, var(--ty-surface)); }}
.kpi-val {{ font-family: var(--ty-font-display); font-size: clamp(24px, 2.5vw, 30px); font-weight: 700; line-height: 1.1; }}
.kpi.kpi-ok .kpi-val {{ color: var(--ty-ok); }}
.kpi-gold .kpi-val {{ color: var(--ty-gold); }}
.kpi-lbl {{ font-size: 12.5px; font-weight: 600; color: var(--ty-ink-2); }}
.kpi-sub {{ font-family: var(--ty-font-mono); font-size: 11px; color: var(--ty-ink-3); }}

section {{ padding: 40px 0; border-bottom: 1px solid var(--ty-line); }}
h2 {{ margin: 0 0 8px; font-family: var(--ty-font-display); font-size: clamp(22px, 2.4vw, 28px); line-height: 1.2; letter-spacing: -0.01em; }}
.sub {{ margin: 0 0 22px; color: var(--ty-ink-2); max-width: 740px; font-size: 14.8px; }}

.table-scroll {{ width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--ty-line); border-radius: 10px; background: var(--ty-surface); }}
.summary-table {{ width: 100%; border-collapse: collapse; font-size: 13.8px; min-width: 680px; }}
.summary-table th, .summary-table td {{ padding: 11px 14px; border-bottom: 1px solid var(--ty-line); text-align: left; }}
.summary-table th {{ background: var(--ty-surface-2); font-family: var(--ty-font-mono); font-size: 11.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ty-ink-2); }}
.summary-table th.num, .summary-table td.num {{ text-align: right; font-family: var(--ty-font-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }}
.summary-table tr.summary-click {{ cursor: pointer; transition: background 0.14s ease; }}
.summary-table tr.summary-click:hover, .summary-table tr.summary-click:focus-visible {{ background: var(--ty-brand-soft); outline: none; }}
.summary-table tr.summary-click.is-active {{ background: var(--ty-brand-soft); }}
.summary-table tr.total-row td {{ background: var(--ty-surface-2); font-weight: 700; border-bottom: 0; }}
.area-name-cell {{ display: flex; flex-direction: column; gap: 2px; }}
.area-desc {{ font-size: 12.2px; color: var(--ty-ink-3); }}
.num-ok {{ color: var(--ty-ok); font-weight: 600; }}
.num-gold {{ color: var(--ty-gold); font-weight: 600; }}
.num-p0 {{ color: var(--ty-ok); font-weight: 700; }}

.surface-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-top: 18px; }}
.surface-card {{ text-align: left; border: 1px solid var(--ty-line); border-radius: 10px; background: var(--ty-surface); color: inherit; padding: 16px; display: flex; flex-direction: column; gap: 8px; cursor: pointer; transition: border-color 0.15s ease, transform 0.15s ease; min-width: 0; }}
.surface-card:hover {{ border-color: var(--ty-brand); transform: translateY(-1px); }}
.surface-card.is-active {{ border-color: var(--ty-brand); background: var(--ty-brand-soft); }}
.surface-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
.surface-title {{ font-family: var(--ty-font-display); font-weight: 700; font-size: 15.5px; }}
.surface-desc {{ margin: 0; font-size: 13px; color: var(--ty-ink-2); flex: 1; }}
.surface-meta {{ font-family: var(--ty-font-mono); font-size: 11.5px; color: var(--ty-brand); font-weight: 600; }}

.client-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }}
.client-card {{ border: 1px solid var(--ty-line); border-radius: 10px; background: var(--ty-surface); padding: 15px; display: flex; flex-direction: column; gap: 6px; min-width: 0; }}
.client-top {{ display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }}
.client-name {{ font-weight: 700; font-size: 13.8px; }}
.client-score {{ font-family: var(--ty-font-mono); font-size: 12px; font-weight: 700; color: var(--ty-ok); background: var(--ty-ok-soft); padding: 2px 7px; border-radius: 999px; white-space: nowrap; }}
.client-desc {{ margin: 0; font-size: 12.6px; color: var(--ty-ink-2); }}

.callout-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }}
.callout {{ border: 1px solid var(--ty-line); border-top: 3px solid var(--ty-gold); border-radius: 10px; background: var(--ty-surface); padding: 18px; min-width: 0; }}
.callout h3 {{ margin: 0 0 8px; font-family: var(--ty-font-display); font-size: 17px; }}
.callout p {{ margin: 0; font-size: 13.8px; color: var(--ty-ink-2); }}

.controls-card {{ border: 1px solid var(--ty-line); border-radius: 10px; background: var(--ty-surface); padding: 16px; display: flex; flex-direction: column; gap: 14px; margin-bottom: 16px; }}
.controls-top {{ display: grid; grid-template-columns: minmax(0, 1fr) minmax(200px, 280px) auto; gap: 10px; align-items: center; }}
.search-input, .area-select {{ width: 100%; height: 40px; padding: 0 12px; border-radius: 7px; border: 1px solid var(--ty-line-strong); background: var(--ty-bg); color: var(--ty-ink); font-size: 14px; }}
.search-input:focus, .area-select:focus {{ outline: 2px solid var(--ty-brand); outline-offset: 1px; }}
.filter-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
.filter-label {{ font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ty-ink-3); margin-right: 4px; }}
.pill {{ height: 30px; padding: 0 11px; border-radius: 999px; border: 1px solid var(--ty-line-strong); background: var(--ty-bg); color: var(--ty-ink-2); font-size: 12.5px; font-weight: 600; cursor: pointer; white-space: nowrap; }}
.pill:hover {{ border-color: var(--ty-brand); color: var(--ty-ink); }}
.pill[aria-pressed='true'] {{ background: var(--ty-brand); border-color: var(--ty-brand); color: var(--ty-on-brand); }}

.results-bar {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; font-family: var(--ty-font-mono); font-size: 12.5px; color: var(--ty-ink-2); }}
.area-note {{ margin-bottom: 14px; padding: 13px 16px; border-radius: 9px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); font-size: 13.5px; color: var(--ty-ink-2); }}
.area-note[hidden] {{ display: none; }}
.area-subnote {{ margin: 8px 0 0; font-size: 13px; color: var(--ty-ink-2); }}
.baseline-strip {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
.baseline-chip {{ font-size: 12px; background: var(--ty-surface-2); border: 1px solid var(--ty-line); border-radius: 6px; padding: 4px 8px; }}

.matrix-table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; table-layout: fixed; }}
.matrix-table th, .matrix-table td {{ padding: 12px 14px; border-bottom: 1px solid var(--ty-line); vertical-align: top; text-align: left; overflow-wrap: anywhere; }}
.matrix-table th {{ background: var(--ty-surface-2); font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ty-ink-2); }}
.col-status {{ width: 132px; }}
.col-area {{ width: 170px; }}
.col-feature {{ width: auto; }}
.col-refs {{ width: 270px; }}

.badge {{ display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-family: var(--ty-font-mono); font-size: 11px; font-weight: 600; line-height: 1.4; margin: 0 4px 4px 0; white-space: nowrap; }}
.status-implemented {{ background: var(--ty-ok-soft); color: var(--ty-ok); }}
.status-different {{ background: var(--ty-gold-soft); color: var(--ty-gold); }}
.status-partial {{ background: var(--ty-brand-soft); color: var(--ty-brand); }}
.status-missing {{ background: var(--ty-err-soft); color: var(--ty-err); }}
.pri-p0 {{ background: var(--ty-err-soft); color: var(--ty-err); }}
.pri-p1 {{ background: var(--ty-gold-soft); color: var(--ty-gold); }}
.pri-p2 {{ background: var(--ty-surface-2); color: var(--ty-ink-2); }}
.effort-badge {{ background: var(--ty-surface-2); color: var(--ty-ink-3); border: 1px solid var(--ty-line); }}

.area-tag {{ display: block; font-weight: 600; font-size: 12.8px; color: var(--ty-ink); }}
.section-tag {{ display: block; font-size: 11.8px; color: var(--ty-ink-3); margin-top: 2px; }}
.feature-title {{ font-weight: 600; color: var(--ty-ink); margin-bottom: 4px; }}
.feature-details {{ font-size: 13px; color: var(--ty-ink-2); }}
.feature-scope {{ margin-top: 6px; font-size: 12px; color: var(--ty-ink-3); }}
.ref-line {{ font-size: 11.8px; color: var(--ty-ink-3); margin-bottom: 5px; }}
.ref-line:last-child {{ margin-bottom: 0; }}
.ref-lbl {{ font-weight: 600; color: var(--ty-ink-2); }}

.empty-state {{ padding: 36px 16px; text-align: center; color: var(--ty-ink-2); font-size: 14.5px; }}
.empty-state[hidden] {{ display: none; }}

.raw-links {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }}
.raw-link {{ font-family: var(--ty-font-mono); font-size: 12px; padding: 6px 10px; border-radius: 7px; border: 1px solid var(--ty-line-strong); background: var(--ty-surface); color: var(--ty-ink-2); }}
.raw-link:hover {{ border-color: var(--ty-brand); color: var(--ty-brand); text-decoration: none; }}

footer {{ padding: 32px 0 44px; font-size: 13px; color: var(--ty-ink-3); }}
.ft-row {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 16px; }}
.ft-links {{ display: flex; flex-wrap: wrap; gap: 14px; }}
.trademark-notice {{ margin: 0; padding-top: 16px; border-top: 1px solid var(--ty-line); font-size: 12.2px; line-height: 1.55; color: var(--ty-ink-3); }}

@media (max-width: 1020px) {{
  .kpi-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  .surface-grid, .client-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .callout-grid {{ grid-template-columns: 1fr; }}
  .col-refs {{ width: 220px; }}
}}
@media (max-width: 760px) {{
  .nav-links {{ display: none; }}
  .mobile-menu-btn {{ display: inline-flex; }}
  .controls-top {{ grid-template-columns: 1fr; }}
  .matrix-table, .matrix-table thead, .matrix-table tbody, .matrix-table tr, .matrix-table td {{ display: block; width: 100%; }}
  .matrix-table thead {{ display: none; }}
  .matrix-table tr {{ padding: 14px; border-bottom: 1px solid var(--ty-line-strong); }}
  .matrix-table td {{ padding: 4px 0; border-bottom: 0; width: 100%; }}
  .col-status, .col-area, .col-feature, .col-refs {{ width: 100%; }}
}}
@media (max-width: 520px) {{
  .container {{ width: min(1200px, calc(100% - 24px)); }}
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
      <span class="eyebrow">HekateKey {ver} · Source-Verified Against Keycloak {kc_ver}</span>
      <h1>Keycloak {kc_ver} Parity Matrix</h1>
      <p class="lead">Every REST endpoint, authentication flow, credential type, mapper, representation, and operational surface of <strong>Keycloak {kc_ver}</strong> audited line-by-line against HekateKey’s Rust crates. Generated directly from <code>docs/keycloak-parity.md</code> and all 10 domain files.</p>
      <div class="hero-actions">
        <a class="btn btn-primary" href="#explorer">Explore All {rows_fmt} Rows ↓</a>
        <a class="btn" href="migrating-from-keycloak.md">Migration Guide</a>
        <a class="btn" href="keycloak-parity.md">Raw Markdown</a>
        <a class="btn" href="{gh_base}/keycloak-parity.md" target="_blank" rel="noopener">View on GitHub ↗</a>
      </div>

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
          <span class="kpi-sub">verified in crates &amp; tests</span>
        </div>
        <div class="kpi kpi-gold">
          <span class="kpi-val">{diff_cnt}</span>
          <span class="kpi-lbl">Different by Design</span>
          <span class="kpi-sub">PQC, OAuth 2.1, Rust</span>
        </div>
        <div class="kpi">
          <span class="kpi-val">{part_cnt}</span>
          <span class="kpi-lbl">Partial</span>
          <span class="kpi-sub">P1 &amp; P2 remaining</span>
        </div>
        <div class="kpi">
          <span class="kpi-val">{miss_cnt}</span>
          <span class="kpi-lbl">Missing</span>
          <span class="kpi-sub">{p1_cnt} P1 · {p2_cnt} P2</span>
        </div>
      </div>
    </div>
  </section>

  <section id="summary">
    <div class="container">
      <h2>Area Summary</h2>
      <p class="sub">Click any Core area row or complementary surface card below to filter the interactive feature matrix immediately.</p>

      <div class="table-scroll">
        <table class="summary-table">
          <thead>
            <tr>
              <th>Core Area</th>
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
              <td class="num">{part_cnt}</td>
              <td class="num">{miss_cnt}</td>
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
      <p class="sub">Rows marked <code>different</code> reflect deliberate security, post-quantum, or architectural choices rather than missing work.</p>
      <div class="callout-grid">
        <div class="callout">
          <h3>Post-Quantum Default (ML-DSA-65)</h3>
          <p>HekateKey signs tokens with NIST FIPS 204 <code>ML-DSA-65</code> (<code>kty: AKP</code>) and supports Strict PQC-Only mode (<code>tokens.pqcOnly</code>, <code>--tls-pqc-only</code>). Realms or deployments running classical Keycloak libraries can switch per-realm or globally to <code>RS256</code>, <code>ES256</code>, or <code>PS256</code>.</p>
        </div>
        <div class="callout">
          <h3>Strict OAuth 2.1 Security Baseline</h3>
          <p>No implicit grant, no <code>plain</code> PKCE, and no wildcard redirect URIs. Legacy password grants are off by default and must be explicitly enabled per realm client when migrating existing workloads.</p>
        </div>
        <div class="callout">
          <h3>Pure-Rust Single Binary Architecture</h3>
          <p>No JVM, Java SPIs, Quarkus extensions, Freemarker templates, or legacy Kerberos dependencies. Storage adapters share a single Rust trait contract across PostgreSQL, MongoDB, Amazon DynamoDB, and Google Cloud Firestore Native.</p>
        </div>
      </div>
    </div>
  </section>

  <section id="explorer">
    <div class="container">
      <h2>Interactive Parity Explorer</h2>
      <p class="sub">Search across features, missing details, Keycloak Java paths, and HekateKey Rust modules. Filters update the URL so you can share exact deep links.</p>

      <div class="controls-card">
        <div class="controls-top">
          <input type="search" id="paritySearch" class="search-input" placeholder="Search features, endpoints, RFCs, Java/Rust files…" aria-label="Search parity matrix">
          <select id="areaSelect" class="area-select" aria-label="Filter by area">
{area_options_str}
          </select>
          <button type="button" class="btn" id="clearFiltersBtn">Reset Filters</button>
        </div>

        <div class="filter-row" id="areaTabs" role="group" aria-label="Area quick filters">
          <span class="filter-label">Area</span>
{area_tabs_str}
        </div>

        <div class="filter-row" id="statusPills" role="group" aria-label="Status filters">
          <span class="filter-label">Status</span>
          <button type="button" class="pill" data-status="all" aria-pressed="true">All</button>
          <button type="button" class="pill" data-status="implemented" aria-pressed="false">Implemented</button>
          <button type="button" class="pill" data-status="different" aria-pressed="false">Different</button>
          <button type="button" class="pill" data-status="partial" aria-pressed="false">Partial</button>
          <button type="button" class="pill" data-status="missing" aria-pressed="false">Missing</button>
          <button type="button" class="pill" data-status="open" aria-pressed="false">Open Only</button>
        </div>

        <div class="filter-row" id="priPills" role="group" aria-label="Priority filters">
          <span class="filter-label">Priority</span>
          <button type="button" class="pill" data-pri="all" aria-pressed="true">All</button>
          <button type="button" class="pill" data-pri="P0" aria-pressed="false">P0</button>
          <button type="button" class="pill" data-pri="P1" aria-pressed="false">P1</button>
          <button type="button" class="pill" data-pri="P2" aria-pressed="false">P2</button>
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
              <th class="col-status">Status / Pri</th>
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
      <p class="sub">Every row on this page is generated deterministically from the version-controlled Markdown files in <code>docs/keycloak-parity/</code> and verified in CI.</p>
      <div class="raw-links">
        <a class="raw-link" href="keycloak-parity.md">keycloak-parity.md</a>
        <a class="raw-link" href="{gh_base}/keycloak-parity.md" target="_blank" rel="noopener">keycloak-parity.md (GitHub) ↗</a>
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
        p0_cnt = t.p0,
        p1_cnt = t.p1,
        p2_cnt = t.p2,
        domain_cnt = ds.domain_count,
        summary_rows_str = summary_rows_str,
        comp_cards_str = comp_cards_str,
        clients_str = clients_str,
        area_options_str = area_options_str,
        area_tabs_str = area_tabs_str,
        raw_links_str = raw_links_str,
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
    fn dataset_matches_all_ten_parity_markdown_files() {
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
        for surface in ["console-web", "desktop", "mobile", "storage-backends"] {
            assert!(
                by_id[surface].counts.rows > 0,
                "surface {surface} must contain rows"
            );
        }
        let sum_all_areas: usize = ds.areas.iter().map(|a| a.counts.rows).sum();
        assert_eq!(ds.rows.len(), sum_all_areas);

        let js = render_js(&ds);
        assert!(js.contains("var AREA_BY_ID = Object.create(null);"));
        assert!(!js.contains("innerHTML"));
    }
}
