//! Async Gherkin step registry and executor.
//!
//! Steps match exact strings or regex patterns (via the workspace `regex`
//! crate). Every executed scenario runs in its own fresh `W` world and fails
//! loudly with file/line diagnostics if any step is unbound or returns an
//! error.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use regex::Regex;

use super::gherkin::{Scenario, Step, StepKeyword};

pub type StepFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;
pub type StepHandler<W> =
    Arc<dyn for<'a> Fn(&'a mut W, Vec<String>) -> StepFuture<'a> + Send + Sync>;

struct Binding<W> {
    keyword: Option<StepKeyword>,
    regex: Regex,
    handler: StepHandler<W>,
}

pub struct StepRegistry<W> {
    bindings: Vec<Binding<W>>,
}

impl<W> Default for StepRegistry<W> {
    fn default() -> Self {
        Self {
            bindings: Vec::new(),
        }
    }
}

impl<W> StepRegistry<W> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn given<F>(&mut self, pattern: &str, handler: F)
    where
        F: for<'a> Fn(&'a mut W, Vec<String>) -> StepFuture<'a> + Send + Sync + 'static,
    {
        self.add(Some(StepKeyword::Given), pattern, handler);
    }

    pub fn when<F>(&mut self, pattern: &str, handler: F)
    where
        F: for<'a> Fn(&'a mut W, Vec<String>) -> StepFuture<'a> + Send + Sync + 'static,
    {
        self.add(Some(StepKeyword::When), pattern, handler);
    }

    pub fn then<F>(&mut self, pattern: &str, handler: F)
    where
        F: for<'a> Fn(&'a mut W, Vec<String>) -> StepFuture<'a> + Send + Sync + 'static,
    {
        self.add(Some(StepKeyword::Then), pattern, handler);
    }

    #[allow(dead_code)]
    pub fn step<F>(&mut self, pattern: &str, handler: F)
    where
        F: for<'a> Fn(&'a mut W, Vec<String>) -> StepFuture<'a> + Send + Sync + 'static,
    {
        self.add(None, pattern, handler);
    }

    fn add<F>(&mut self, keyword: Option<StepKeyword>, pattern: &str, handler: F)
    where
        F: for<'a> Fn(&'a mut W, Vec<String>) -> StepFuture<'a> + Send + Sync + 'static,
    {
        let regex = Regex::new(pattern)
            .unwrap_or_else(|e| panic!("invalid BDD step regex '{pattern}': {e}"));
        self.bindings.push(Binding {
            keyword,
            regex,
            handler: Arc::new(handler),
        });
    }

    fn resolve(&self, step: &Step) -> Result<(&StepHandler<W>, Vec<String>), String> {
        let mut matched: Option<(&StepHandler<W>, Vec<String>)> = None;
        for binding in &self.bindings {
            if let Some(kw) = binding.keyword {
                if kw != step.keyword {
                    continue;
                }
            }
            if let Some(caps) = binding.regex.captures(&step.text) {
                let args: Vec<String> = caps
                    .iter()
                    .skip(1)
                    .map(|m| m.map(|v| v.as_str().to_string()).unwrap_or_default())
                    .collect();
                if matched.is_some() {
                    return Err(format!(
                        "ambiguous step binding for {} '{}'",
                        step.raw_keyword, step.text
                    ));
                }
                matched = Some((&binding.handler, args));
            }
        }
        matched.ok_or_else(|| {
            format!(
                "unbound BDD step at line {} -> {} {}",
                step.line, step.raw_keyword, step.text
            )
        })
    }

    pub fn validate_scenario(&self, scenario: &Scenario) -> Result<(), String> {
        for step in &scenario.steps {
            self.resolve(step).map_err(|e| {
                format!(
                    "[{} — {}] {}:{} {}",
                    scenario.file.display(),
                    scenario.name,
                    step.line,
                    step.raw_keyword,
                    e
                )
            })?;
        }
        Ok(())
    }

    pub async fn run_scenario(&self, scenario: &Scenario, world: &mut W) -> Result<(), String> {
        for step in &scenario.steps {
            let (handler, args) = self.resolve(step).map_err(|e| {
                format!(
                    "[{} — {}] {}:{} {}",
                    scenario.file.display(),
                    scenario.name,
                    step.line,
                    step.raw_keyword,
                    e
                )
            })?;
            handler(world, args).await.map_err(|e| {
                format!(
                    "FAILED scenario '{}' ({}:{})\n  step: {} {}\n  error: {}",
                    scenario.name,
                    scenario.file.display(),
                    step.line,
                    step.raw_keyword,
                    step.text,
                    e
                )
            })?;
        }
        Ok(())
    }
}
