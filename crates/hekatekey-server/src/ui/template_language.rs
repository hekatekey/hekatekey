//! The part of Jinja that templates written by administrators may use.
//!
//! minijinja's fuel counts instructions, not what each of them allocates, so
//! the language itself is what bounds a render: nothing here keeps a value
//! made from another one, so no value outgrows the context, the template and
//! a few concatenations. What a template writes goes straight to an output
//! that ends at a given length.

use std::io;

use minijinja::machinery::{ast, parse, tokenize, Token, WhitespaceConfig};
use minijinja::syntax::SyntaxConfig;
use minijinja::{filters, Environment, Template, UndefinedBehavior, Value};

/// Largest template source accepted by [`check`] and [`check_inline`].
const MAX_SOURCE_BYTES: usize = 64 * 1024;
/// Concatenations (`~` and `+`) in one expression.
const MAX_CONCATENATIONS: usize = 8;
/// Tokens inside one `{{ ... }}` or `{% ... %}` tag.
const MAX_TAG_TOKENS: usize = 128;
/// Total `{{ ... }}` and `{% ... %}` tags in one template.
const MAX_TAGS: usize = 512;
/// Maximum `elif` clauses chained onto one `if`.
const MAX_ELIF_CHAIN: usize = 16;
/// Maximum nesting of `if`, `for` and `block` statements.
const MAX_CONTROL_DEPTH: usize = 16;
/// Maximum depth of statements and expressions in the syntax tree.
const MAX_AST_DEPTH: usize = 32;
/// Maximum syntax tree nodes walked in one template.
const MAX_AST_NODES: usize = 2048;
/// Maximum arguments to a filter or test.
const MAX_FILTER_ARGS: usize = 2;

/// The filters and tests of [`environment`].
const FILTERS: [&str; 11] = [
    "capitalize",
    "count",
    "d",
    "default",
    "first",
    "last",
    "length",
    "lower",
    "title",
    "trim",
    "upper",
];
const TESTS: [&str; 9] = [
    "defined",
    "endingwith",
    "even",
    "false",
    "none",
    "odd",
    "startingwith",
    "true",
    "undefined",
];

/// Trim leading and trailing whitespace only, without a custom character list.
fn trim(value: Value) -> String {
    match value.as_str() {
        Some(text) => text.trim().to_string(),
        None => value.to_string().trim().to_string(),
    }
}

/// An environment with the filters and tests templates may use, none of
/// which returns more than it was given, and no functions.
pub(crate) fn environment(fuel: u64) -> Environment<'static> {
    let mut env = Environment::empty();
    env.set_undefined_behavior(UndefinedBehavior::Lenient);
    env.set_fuel(Some(fuel));
    env.add_filter("capitalize", filters::capitalize);
    env.add_filter("count", filters::length);
    env.add_filter("d", filters::default);
    env.add_filter("default", filters::default);
    env.add_filter("first", filters::first);
    env.add_filter("last", filters::last);
    env.add_filter("length", filters::length);
    env.add_filter("lower", filters::lower);
    env.add_filter("title", filters::title);
    env.add_filter("trim", trim);
    env.add_filter("upper", filters::upper);
    env.add_test("defined", minijinja::tests::is_defined);
    env.add_test("endingwith", minijinja::tests::is_endingwith);
    env.add_test("even", minijinja::tests::is_even);
    env.add_test("false", minijinja::tests::is_false);
    env.add_test("none", minijinja::tests::is_none);
    env.add_test("odd", minijinja::tests::is_odd);
    env.add_test("startingwith", minijinja::tests::is_startingwith);
    env.add_test("true", minijinja::tests::is_true);
    env.add_test("undefined", minijinja::tests::is_undefined);
    env
}

/// Whether `source` keeps to the language of [`environment`]. To be asked
/// before the template is added, which already computes its constants.
pub(crate) fn check(source: &str) -> Result<(), String> {
    check_with(source, true)
}

/// Like [`check`], for standalone inline templates (such as RAR titles) that
/// cannot use layout statements (`extends`, `block`).
pub(crate) fn check_inline(source: &str) -> Result<(), String> {
    check_with(source, false)
}

fn check_with(source: &str, allow_layout: bool) -> Result<(), String> {
    scan_tokens(source)?;
    let parsed = parse(
        source,
        "template",
        SyntaxConfig,
        WhitespaceConfig::default(),
    )
    .map_err(|e| e.to_string())?;
    check_statements(&parsed, allow_layout)
}

/// `template` rendered with `context`, unless that takes more than
/// `max_bytes`.
pub(crate) fn render(
    template: &Template<'_, '_>,
    context: &serde_json::Value,
    max_bytes: usize,
) -> Result<String, String> {
    let mut output = Bounded {
        bytes: Vec::new(),
        max_bytes,
    };
    template
        .render_captured_to(Value::from_serialize(context), &mut output)
        .map_err(|e| match std::error::Error::source(&e) {
            Some(cause) => format!("{e}: {cause}"),
            None => e.to_string(),
        })?;
    String::from_utf8(output.bytes).map_err(|e| e.to_string())
}

struct Bounded {
    bytes: Vec<u8>,
    max_bytes: usize,
}

impl io::Write for Bounded {
    fn write(&mut self, more: &[u8]) -> io::Result<usize> {
        if more.len() > self.max_bytes - self.bytes.len() {
            let max = self.max_bytes;
            return Err(io::Error::other(format!(
                "the output is larger than {max} bytes"
            )));
        }
        self.bytes.extend_from_slice(more);
        Ok(more.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum OpenBlock {
    If { elifs: usize },
    Other,
}

/// Linear token scan before [`parse`] so deeply chained operators, `elif`
/// sequences or nested blocks cannot exhaust the call stack inside the parser
/// or while dropping the syntax tree.
fn scan_tokens(source: &str) -> Result<(), String> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(format!("a template is at most {MAX_SOURCE_BYTES} bytes"));
    }
    let mut total_tags: usize = 0;
    let mut in_tag = false;
    let mut tag_tokens: usize = 0;
    let mut expect_block_keyword = false;
    let mut open_blocks: Vec<OpenBlock> = Vec::new();
    let mut loose_elifs: usize = 0;

    for next in tokenize(source, false, SyntaxConfig, WhitespaceConfig::default()) {
        let (token, span) = next.map_err(|e| e.to_string())?;
        let line = span.start_line;
        match token {
            Token::TemplateData(_) => {}
            Token::VariableStart => {
                total_tags += 1;
                if total_tags > MAX_TAGS {
                    return Err(format!(
                        "line {line}: a template has at most {MAX_TAGS} tags"
                    ));
                }
                in_tag = true;
                tag_tokens = 0;
                expect_block_keyword = false;
            }
            Token::BlockStart => {
                total_tags += 1;
                if total_tags > MAX_TAGS {
                    return Err(format!(
                        "line {line}: a template has at most {MAX_TAGS} tags"
                    ));
                }
                in_tag = true;
                tag_tokens = 0;
                expect_block_keyword = true;
            }
            Token::VariableEnd | Token::BlockEnd => {
                in_tag = false;
                tag_tokens = 0;
                expect_block_keyword = false;
            }
            other => {
                if in_tag {
                    tag_tokens += 1;
                    if tag_tokens > MAX_TAG_TOKENS {
                        return Err(format!(
                            "line {line}: a template tag has at most {MAX_TAG_TOKENS} tokens"
                        ));
                    }
                }
                if expect_block_keyword {
                    expect_block_keyword = false;
                    if let Token::Ident(keyword) = other {
                        match keyword {
                            "if" => {
                                if open_blocks.len() >= MAX_CONTROL_DEPTH {
                                    return Err(format!(
                                        "line {line}: template nesting is at most {MAX_CONTROL_DEPTH} levels"
                                    ));
                                }
                                open_blocks.push(OpenBlock::If { elifs: 0 });
                            }
                            "for" | "block" | "with" | "filter" | "autoescape" | "macro"
                            | "call" => {
                                if open_blocks.len() >= MAX_CONTROL_DEPTH {
                                    return Err(format!(
                                        "line {line}: template nesting is at most {MAX_CONTROL_DEPTH} levels"
                                    ));
                                }
                                open_blocks.push(OpenBlock::Other);
                            }
                            "elif" => match open_blocks.last_mut() {
                                Some(OpenBlock::If { elifs }) => {
                                    *elifs += 1;
                                    if *elifs > MAX_ELIF_CHAIN {
                                        return Err(format!(
                                            "line {line}: an `if` has at most {MAX_ELIF_CHAIN} `elif` branches"
                                        ));
                                    }
                                }
                                _ => {
                                    loose_elifs += 1;
                                    if loose_elifs > MAX_ELIF_CHAIN {
                                        return Err(format!(
                                            "line {line}: an `if` has at most {MAX_ELIF_CHAIN} `elif` branches"
                                        ));
                                    }
                                }
                            },
                            "endif" | "endfor" | "endblock" | "endwith" | "endfilter"
                            | "endautoescape" | "endmacro" | "endcall" => {
                                open_blocks.pop();
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn refused(what: &str, span: minijinja::machinery::Span) -> Result<(), String> {
    let line = span.start_line;
    Err(format!("line {line}: {what} cannot be used in a template"))
}

fn check_statements(root: &ast::Stmt<'_>, allow_layout: bool) -> Result<(), String> {
    let mut stack: Vec<(&ast::Stmt<'_>, usize)> = vec![(root, 0)];
    let mut nodes: usize = 0;

    while let Some((node, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_AST_NODES {
            return Err(format!(
                "a template has at most {MAX_AST_NODES} syntax nodes"
            ));
        }
        if depth > MAX_AST_DEPTH {
            return Err(format!(
                "template nesting is at most {MAX_AST_DEPTH} levels"
            ));
        }
        match node {
            ast::Stmt::Template(template) => {
                for child in template.children.iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
            ast::Stmt::EmitRaw(_) => {}
            ast::Stmt::EmitExpr(emit) => check_expr(&emit.expr, depth + 1, &mut nodes)?,
            ast::Stmt::Block(block) => {
                if !allow_layout {
                    return refused("`block`", block.span());
                }
                for child in block.body.iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
            ast::Stmt::Extends(extends) => {
                if !allow_layout {
                    return refused("`extends`", extends.span());
                }
                check_expr(&extends.name, depth + 1, &mut nodes)?;
            }
            ast::Stmt::IfCond(cond) => {
                check_expr(&cond.expr, depth + 1, &mut nodes)?;
                for child in cond.false_body.iter().rev() {
                    stack.push((child, depth + 1));
                }
                for child in cond.true_body.iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
            ast::Stmt::ForLoop(each) => {
                if each.recursive {
                    return refused("a recursive `for`", each.span());
                }
                check_expr(&each.iter, depth + 1, &mut nodes)?;
                if let Some(filter) = &each.filter_expr {
                    check_expr(filter, depth + 1, &mut nodes)?;
                }
                for child in each.else_body.iter().rev() {
                    stack.push((child, depth + 1));
                }
                for child in each.body.iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
            ast::Stmt::WithBlock(s) => return refused("`with`", s.span()),
            ast::Stmt::Set(s) => return refused("`set`", s.span()),
            ast::Stmt::SetBlock(s) => return refused("`set`", s.span()),
            ast::Stmt::AutoEscape(s) => return refused("`autoescape`", s.span()),
            ast::Stmt::FilterBlock(s) => return refused("`filter`", s.span()),
            ast::Stmt::Include(s) => return refused("`include`", s.span()),
            ast::Stmt::Import(s) => return refused("`import`", s.span()),
            ast::Stmt::FromImport(s) => return refused("`import`", s.span()),
            ast::Stmt::Do(s) => return refused("`do`", s.span()),
        }
    }
    Ok(())
}

/// Check an expression and everything inside it iteratively.
fn check_expr(root: &ast::Expr<'_>, base_depth: usize, nodes: &mut usize) -> Result<(), String> {
    let mut concatenations: usize = 0;
    let mut stack: Vec<(&ast::Expr<'_>, usize)> = vec![(root, base_depth)];

    while let Some((expr, depth)) = stack.pop() {
        *nodes += 1;
        if *nodes > MAX_AST_NODES {
            let line = expr.span().start_line;
            return Err(format!(
                "line {line}: a template has at most {MAX_AST_NODES} syntax nodes"
            ));
        }
        if depth > MAX_AST_DEPTH {
            let line = expr.span().start_line;
            return Err(format!(
                "line {line}: expression nesting is at most {MAX_AST_DEPTH} levels"
            ));
        }
        match expr {
            ast::Expr::Var(_) | ast::Expr::Const(_) => {}
            ast::Expr::GetAttr(get) => stack.push((&get.expr, depth + 1)),
            ast::Expr::GetItem(get) => {
                stack.push((&get.subscript_expr, depth + 1));
                stack.push((&get.expr, depth + 1));
            }
            ast::Expr::Slice(slice) => {
                if slice.step.is_some() {
                    return refused("a slice step", slice.span());
                }
                if let Some(stop) = &slice.stop {
                    stack.push((stop, depth + 1));
                }
                if let Some(start) = &slice.start {
                    stack.push((start, depth + 1));
                }
                stack.push((&slice.expr, depth + 1));
            }
            ast::Expr::UnaryOp(unary) => stack.push((&unary.expr, depth + 1)),
            ast::Expr::BinOp(binary) => {
                match binary.op {
                    ast::BinOpKind::Concat | ast::BinOpKind::Add => concatenations += 1,
                    ast::BinOpKind::Mul => return refused("`*`", binary.span()),
                    ast::BinOpKind::Pow => return refused("`**`", binary.span()),
                    _ => {}
                }
                stack.push((&binary.right, depth + 1));
                stack.push((&binary.left, depth + 1));
            }
            ast::Expr::Compare(compare) => {
                for op in compare.ops.iter().rev() {
                    stack.push((&op.expr, depth + 1));
                }
                stack.push((&compare.expr, depth + 1));
            }
            ast::Expr::IfExpr(cond) => {
                if let Some(false_expr) = &cond.false_expr {
                    stack.push((false_expr, depth + 1));
                }
                stack.push((&cond.true_expr, depth + 1));
                stack.push((&cond.test_expr, depth + 1));
            }
            ast::Expr::Filter(filter) => {
                if !FILTERS.contains(&filter.name) {
                    return refused(&format!("the filter `{}`", filter.name), filter.span());
                }
                if filter.name == "trim" && !filter.args.is_empty() {
                    return refused("arguments to `trim`", filter.span());
                }
                push_arguments(&filter.args, filter.span(), depth + 1, &mut stack)?;
                if let Some(expr) = &filter.expr {
                    stack.push((expr, depth + 1));
                }
            }
            ast::Expr::Test(test) => {
                if !TESTS.contains(&test.name) {
                    return refused(&format!("the test `{}`", test.name), test.span());
                }
                push_arguments(&test.args, test.span(), depth + 1, &mut stack)?;
                stack.push((&test.expr, depth + 1));
            }
            ast::Expr::List(list) => {
                // Of values, it would be one that holds them more than once.
                let constant = |item: &ast::Expr<'_>| matches!(item, ast::Expr::Const(_));
                if !list.items.iter().all(constant) {
                    return refused("a list of anything but constants", list.span());
                }
            }
            ast::Expr::Map(map) => return refused("a map", map.span()),
            // Functions, `super()` and `block()`.
            ast::Expr::Call(call) => return refused("a call", call.span()),
        }
    }

    if concatenations > MAX_CONCATENATIONS {
        let line = root.span().start_line;
        return Err(format!(
            "line {line}: an expression has at most {MAX_CONCATENATIONS} `~` and `+`"
        ));
    }
    Ok(())
}

fn push_arguments<'a, 's>(
    args: &'a [ast::CallArg<'s>],
    span: minijinja::machinery::Span,
    depth: usize,
    stack: &mut Vec<(&'a ast::Expr<'s>, usize)>,
) -> Result<(), String> {
    if args.len() > MAX_FILTER_ARGS {
        let line = span.start_line;
        return Err(format!(
            "line {line}: at most {MAX_FILTER_ARGS} arguments may be passed"
        ));
    }
    for arg in args.iter().rev() {
        match arg {
            ast::CallArg::Pos(e) | ast::CallArg::Kwarg(_, e) => stack.push((e, depth)),
            ast::CallArg::PosSplat(_) | ast::CallArg::KwargSplat(_) => {
                return refused("argument unpacking", span);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rendered(source: &str, max_bytes: usize) -> Result<String, String> {
        let env = environment(10_000);
        check(source)?;
        let template = env.template_from_str(source).map_err(|e| e.to_string())?;
        let context = json!({ "name": "Ada", "list": ["a", "b"], "map": { "k.a": "v" } });
        render(&template, &context, max_bytes)
    }

    #[test]
    fn a_template_reads_its_context() {
        for (source, output) in [
            (
                "{{ name|upper }}, {{ missing|default('nobody') }}",
                "ADA, nobody",
            ),
            ("{{ '  Ada  '|trim }}", "Ada"),
            ("{{ map['k.' ~ list[0]] }}{{ list|length }}", "v2"),
            (
                "{% for x in list if x != 'b' %}{{ loop.index }}{{ x }}{% endfor %}",
                "1a",
            ),
            (
                "{% if name in ['Ada', 'Bob'] and x is not defined %}y{% endif %}",
                "y",
            ),
            ("{{ 'a' if name is none else name[:2] }}", "Ad"),
        ] {
            assert_eq!(rendered(source, 100).as_deref(), Ok(output), "{source}");
        }
    }

    #[test]
    fn every_filter_and_test_exists() {
        let env = environment(100);
        for name in FILTERS {
            let source = format!("{{{{ x|{name} }}}}");
            let failed = env.render_str(&source, json!({ "x": "a" })).err();
            assert!(failed.is_none(), "{name}: {failed:?}");
        }
        for name in TESTS {
            let argument = if name.ends_with("with") { "('a')" } else { "" };
            let source = format!("{{{{ x is {name}{argument} }}}}");
            let failed = env.render_str(&source, json!({ "x": 1 })).err();
            assert!(failed.is_none(), "{name}: {failed:?}");
        }
    }

    #[test]
    fn a_template_keeps_and_repeats_nothing() {
        let long = format!("{{{{ {} }}}}", ["name"; 10].join(" ~ "));
        let deep_sub = format!("{{{{ a{} }}}}", "-1".repeat(200));
        let deep_attr = format!("{{{{ a{} }}}}", ".b".repeat(200));
        let deep_filter = format!("{{{{ a{} }}}}", "|d".repeat(200));
        let deep_unary = format!("{{{{ {}1 }}}}", "-".repeat(200));
        let deep_elif = format!("{{% if a %}}x{} {{% endif %}}", "{% elif a %}x".repeat(20));
        let deep_if = format!("{}x{}", "{% if a %}".repeat(20), "{% endif %}".repeat(20));
        let oversized = "a".repeat(MAX_SOURCE_BYTES + 1);
        for source in [
            "{% set x = name %}",
            "{% set x %}a{% endset %}",
            "{% with x = name %}{% endwith %}",
            "{% filter upper %}a{% endfilter %}",
            "{% autoescape false %}{% endautoescape %}",
            "{% include 'login.html' %}",
            "{% import 'login.html' as x %}",
            "{% for x in [name, name] %}{% endfor %}",
            "{% for x in [[1], 2] %}{% endfor %}{{ {'a': name} }}",
            "{% for x in list recursive %}{% endfor %}",
            "{% block a %}{{ super() }}{% endblock %}",
            "{{ self.a() }}",
            "{{ range(9) }}",
            "{{ name * 9 }}",
            "{% if name|replace('a', name) %}{% endif %}",
            "{{ name|indent(9) }}",
            "{{ name|default(name|join(name)) }}",
            "{{ name|safe }}",
            "{{ name|trim('a') }}",
            "{{ name|d(*list) }}",
            "{{ name|d(**map) }}",
            "{{ ''[::-1] }}",
            "{{ name[::2] }}",
            "{{ name is string }}",
            long.as_str(),
            deep_sub.as_str(),
            deep_attr.as_str(),
            deep_filter.as_str(),
            deep_unary.as_str(),
            deep_elif.as_str(),
            deep_if.as_str(),
            oversized.as_str(),
        ] {
            assert!(rendered(source, 1_000).is_err(), "{source}");
        }
        assert!(rendered("{% macro m() %}{% endmacro %}", 100).is_err());
        assert!(check_inline("{% extends 'base.html' %}").is_err());
        assert!(check_inline("{% block a %}x{% endblock %}").is_err());
    }

    #[test]
    fn the_output_has_an_end() {
        assert_eq!(rendered("{{ name }}!", 4).as_deref(), Ok("Ada!"));
        let problem = rendered("{{ name }}!", 3).unwrap_err();
        assert!(problem.contains("larger than 3 bytes"), "{problem}");
    }
}
