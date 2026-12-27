//! Zero-dependency Gherkin 6 parser for Hekatekey's BDD `.feature` catalog.
//!
//! Parses `Feature`, `Background`, `Rule`, `Scenario`, `Scenario Outline`,
//! `Examples`, `@tags`, and `Given`/`When`/`Then`/`And`/`But` steps directly
//! from `bdd/features/*.feature`, expanding every `Scenario Outline` row into
//! concrete executable scenarios.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKeyword {
    Given,
    When,
    Then,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub keyword: StepKeyword,
    pub raw_keyword: String,
    pub text: String,
    pub line: usize,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct Scenario {
    pub file: PathBuf,
    pub feature: String,
    pub name: String,
    pub line: usize,
    pub tags: Vec<String>,
    pub steps: Vec<Step>,
}

impl Scenario {
    pub fn has_tag(&self, tag: &str) -> bool {
        let needle = tag.trim_start_matches('@');
        self.tags
            .iter()
            .any(|t| t.trim_start_matches('@') == needle)
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct FeatureFile {
    pub path: PathBuf,
    pub name: String,
    pub tags: Vec<String>,
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug)]
pub struct ParseError {
    pub file: PathBuf,
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file.display(), self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Parse all `*.feature` files in `dir` sorted lexicographically.
pub fn parse_directory(dir: &Path) -> Result<Vec<FeatureFile>, ParseError> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| ParseError {
            file: dir.to_path_buf(),
            line: 0,
            message: format!("cannot read feature directory: {e}"),
        })?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("feature"))
        .collect();
    paths.sort();

    let mut features = Vec::with_capacity(paths.len());
    for path in paths {
        features.push(parse_file(&path)?);
    }
    Ok(features)
}

/// Parse a single `.feature` file and expand all `Scenario Outline` tables.
pub fn parse_file(path: &Path) -> Result<FeatureFile, ParseError> {
    let content = std::fs::read_to_string(path).map_err(|e| ParseError {
        file: path.to_path_buf(),
        line: 0,
        message: format!("cannot read file: {e}"),
    })?;
    parse_str(path, &content)
}

enum BlockKind {
    Background,
    Scenario {
        name: String,
        line: usize,
        tags: Vec<String>,
    },
    Outline {
        name: String,
        line: usize,
        tags: Vec<String>,
    },
}

type ExampleRow = (usize, Vec<String>);
type ExampleTable = (usize, Vec<String>, Vec<String>, Vec<ExampleRow>);

struct ActiveBlock {
    kind: BlockKind,
    steps: Vec<Step>,
    examples: Vec<ExampleTable>,
}

fn parse_str(path: &Path, content: &str) -> Result<FeatureFile, ParseError> {
    let err = |line: usize, msg: &str| ParseError {
        file: path.to_path_buf(),
        line,
        message: msg.to_string(),
    };

    let mut feature_name: Option<String> = None;
    let mut feature_tags: Vec<String> = Vec::new();
    let mut rule_tags: Vec<String> = Vec::new();
    let mut pending_tags: Vec<String> = Vec::new();
    let mut feature_background: Vec<Step> = Vec::new();
    let mut rule_background: Vec<Step> = Vec::new();
    let mut in_rule = false;
    let mut scenarios: Vec<Scenario> = Vec::new();
    let mut active: Option<ActiveBlock> = None;
    let mut in_examples = false;
    let mut last_keyword = StepKeyword::Given;

    let flush = |active: &mut Option<ActiveBlock>,
                 feature_name: &Option<String>,
                 feature_tags: &[String],
                 rule_tags: &[String],
                 feature_background: &mut Vec<Step>,
                 rule_background: &mut Vec<Step>,
                 in_rule: bool,
                 scenarios: &mut Vec<Scenario>|
     -> Result<(), ParseError> {
        let Some(block) = active.take() else {
            return Ok(());
        };
        let fname = feature_name.clone().unwrap_or_default();
        match block.kind {
            BlockKind::Background => {
                if in_rule {
                    *rule_background = block.steps;
                } else {
                    *feature_background = block.steps;
                }
            }
            BlockKind::Scenario { name, line, tags } => {
                if block.steps.is_empty() {
                    return Err(err(line, &format!("scenario '{name}' has no steps")));
                }
                let mut all_tags = feature_tags.to_vec();
                all_tags.extend(rule_tags.iter().cloned());
                all_tags.extend(tags);
                let mut steps = feature_background.clone();
                if in_rule {
                    steps.extend(rule_background.iter().cloned());
                }
                steps.extend(block.steps);
                scenarios.push(Scenario {
                    file: path.to_path_buf(),
                    feature: fname,
                    name,
                    line,
                    tags: all_tags,
                    steps,
                });
            }
            BlockKind::Outline { name, line, tags } => {
                if block.steps.is_empty() {
                    return Err(err(
                        line,
                        &format!("scenario outline '{name}' has no steps"),
                    ));
                }
                if block.examples.is_empty() {
                    return Err(err(
                        line,
                        &format!("scenario outline '{name}' has no Examples table"),
                    ));
                }
                let mut all_tags = feature_tags.to_vec();
                all_tags.extend(rule_tags.iter().cloned());
                all_tags.extend(tags);

                let mut example_counter = 0usize;
                for (ex_line, ex_tags, headers, rows) in block.examples {
                    if headers.is_empty() || rows.is_empty() {
                        return Err(err(
                            ex_line,
                            &format!("scenario outline '{name}' Examples table is empty"),
                        ));
                    }
                    let mut row_tags = all_tags.clone();
                    row_tags.extend(ex_tags);
                    for (row_line, values) in rows {
                        example_counter += 1;
                        if values.len() != headers.len() {
                            return Err(err(
                                row_line,
                                &format!(
                                    "Examples row column count {} does not match header count {}",
                                    values.len(),
                                    headers.len()
                                ),
                            ));
                        }
                        let map: HashMap<&str, &str> = headers
                            .iter()
                            .zip(values.iter())
                            .map(|(h, v)| (h.as_str(), v.as_str()))
                            .collect();

                        let mut steps = feature_background.clone();
                        if in_rule {
                            steps.extend(rule_background.iter().cloned());
                        }
                        for step in &block.steps {
                            let expanded = expand_placeholders(&step.text, &map).map_err(|ph| {
                                err(
                                    step.line,
                                    &format!("unresolved placeholder <{ph}> in outline '{name}'"),
                                )
                            })?;
                            steps.push(Step {
                                keyword: step.keyword,
                                raw_keyword: step.raw_keyword.clone(),
                                text: expanded,
                                line: step.line,
                            });
                        }
                        let expanded_name = format!("{name} [example #{example_counter}]");
                        scenarios.push(Scenario {
                            file: path.to_path_buf(),
                            feature: fname.clone(),
                            name: expanded_name,
                            line: row_line,
                            tags: row_tags.clone(),
                            steps,
                        });
                    }
                }
            }
        }
        Ok(())
    };

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('@') {
            for tag in trimmed.split_whitespace() {
                if !tag.starts_with('@') {
                    return Err(err(line_no, &format!("invalid tag token '{tag}'")));
                }
                pending_tags.push(tag.to_string());
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("Feature:") {
            let name = rest.trim();
            if name.is_empty() {
                return Err(err(line_no, "empty Feature name"));
            }
            feature_name = Some(name.to_string());
            feature_tags = std::mem::take(&mut pending_tags);
            continue;
        }

        if trimmed.starts_with("Rule:") {
            flush(
                &mut active,
                &feature_name,
                &feature_tags,
                &rule_tags,
                &mut feature_background,
                &mut rule_background,
                in_rule,
                &mut scenarios,
            )?;
            in_examples = false;
            in_rule = true;
            rule_background.clear();
            rule_tags = std::mem::take(&mut pending_tags);
            continue;
        }

        if trimmed.starts_with("Background:") {
            flush(
                &mut active,
                &feature_name,
                &feature_tags,
                &rule_tags,
                &mut feature_background,
                &mut rule_background,
                in_rule,
                &mut scenarios,
            )?;
            in_examples = false;
            last_keyword = StepKeyword::Given;
            active = Some(ActiveBlock {
                kind: BlockKind::Background,
                steps: Vec::new(),
                examples: Vec::new(),
            });
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("Scenario Outline:") {
            flush(
                &mut active,
                &feature_name,
                &feature_tags,
                &rule_tags,
                &mut feature_background,
                &mut rule_background,
                in_rule,
                &mut scenarios,
            )?;
            in_examples = false;
            let name = rest.trim();
            if name.is_empty() {
                return Err(err(line_no, "empty Scenario Outline name"));
            }
            last_keyword = StepKeyword::Given;
            active = Some(ActiveBlock {
                kind: BlockKind::Outline {
                    name: name.to_string(),
                    line: line_no,
                    tags: std::mem::take(&mut pending_tags),
                },
                steps: Vec::new(),
                examples: Vec::new(),
            });
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("Scenario:") {
            flush(
                &mut active,
                &feature_name,
                &feature_tags,
                &rule_tags,
                &mut feature_background,
                &mut rule_background,
                in_rule,
                &mut scenarios,
            )?;
            in_examples = false;
            let name = rest.trim();
            if name.is_empty() {
                return Err(err(line_no, "empty Scenario name"));
            }
            last_keyword = StepKeyword::Given;
            active = Some(ActiveBlock {
                kind: BlockKind::Scenario {
                    name: name.to_string(),
                    line: line_no,
                    tags: std::mem::take(&mut pending_tags),
                },
                steps: Vec::new(),
                examples: Vec::new(),
            });
            continue;
        }

        if trimmed.starts_with("Examples:") {
            let Some(block) = active.as_mut() else {
                return Err(err(line_no, "Examples outside Scenario Outline"));
            };
            if !matches!(block.kind, BlockKind::Outline { .. }) {
                return Err(err(
                    line_no,
                    "Examples is only valid inside Scenario Outline",
                ));
            }
            in_examples = true;
            block.examples.push((
                line_no,
                std::mem::take(&mut pending_tags),
                Vec::new(),
                Vec::new(),
            ));
            continue;
        }

        if in_examples && trimmed.starts_with('|') {
            let cols = parse_table_row(trimmed);
            let table = active
                .as_mut()
                .and_then(|b| b.examples.last_mut())
                .ok_or_else(|| err(line_no, "table row without Examples header"))?;
            if table.2.is_empty() {
                table.2 = cols;
            } else {
                table.3.push((line_no, cols));
            }
            continue;
        }

        if let Some((kw, raw_kw, text)) = parse_step_line(trimmed, last_keyword) {
            if in_examples {
                return Err(err(line_no, "step cannot appear after Examples"));
            }
            let Some(block) = active.as_mut() else {
                return Err(err(line_no, "step outside Scenario or Background"));
            };
            last_keyword = kw;
            block.steps.push(Step {
                keyword: kw,
                raw_keyword: raw_kw.to_string(),
                text: text.to_string(),
                line: line_no,
            });
            continue;
        }

        // Feature description lines (before the first Background/Scenario/Rule)
        if active.is_none() && feature_name.is_some() {
            continue;
        }

        return Err(err(line_no, &format!("unexpected Gherkin line: {trimmed}")));
    }

    flush(
        &mut active,
        &feature_name,
        &feature_tags,
        &rule_tags,
        &mut feature_background,
        &mut rule_background,
        in_rule,
        &mut scenarios,
    )?;

    let name = feature_name.ok_or_else(|| err(1, "missing Feature header"))?;
    Ok(FeatureFile {
        path: path.to_path_buf(),
        name,
        tags: feature_tags,
        scenarios,
    })
}

fn parse_step_line(line: &str, last: StepKeyword) -> Option<(StepKeyword, &'static str, &str)> {
    if let Some(rest) = line.strip_prefix("Given ") {
        Some((StepKeyword::Given, "Given", rest.trim()))
    } else if let Some(rest) = line.strip_prefix("When ") {
        Some((StepKeyword::When, "When", rest.trim()))
    } else if let Some(rest) = line.strip_prefix("Then ") {
        Some((StepKeyword::Then, "Then", rest.trim()))
    } else if let Some(rest) = line.strip_prefix("And ") {
        Some((last, "And", rest.trim()))
    } else if let Some(rest) = line.strip_prefix("But ") {
        Some((last, "But", rest.trim()))
    } else {
        None
    }
}

fn parse_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let after_prefix = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = after_prefix.strip_suffix('|').unwrap_or(after_prefix);
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&next) = chars.peek() {
                if next == '|' || next == '\\' {
                    current.push(chars.next().unwrap());
                    continue;
                }
            }
        }
        if c == '|' {
            cells.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(c);
        }
    }
    cells.push(current.trim().to_string());
    cells
}

fn expand_placeholders(text: &str, values: &HashMap<&str, &str>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('>') else {
            out.push('<');
            rest = after;
            continue;
        };
        let key = &after[..end];
        if !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            if let Some(val) = values.get(key) {
                out.push_str(val);
            } else {
                return Err(key.to_string());
            }
        } else {
            // Literal angle-bracket token (e.g. XML `<ds:X509Certificate>`), not an Examples placeholder.
            out.push('<');
            out.push_str(key);
            out.push('>');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}
