//! Validation of an organization's custom stylesheet.
//!
//! Custom CSS is served from this origin (`/ui/custom.css`), so the pages'
//! Content Security Policy can stay `style-src 'self'`; what it may contain
//! is decided here, on the tokens a real CSS tokenizer produces (so escapes
//! like `\75 rl(` cannot sneak a function name past a text search):
//!
//! - at most [`MAX_CSS_BYTES`], nested at most `MAX_DEPTH` deep;
//! - no `@import`, `@charset`, `@namespace` or `@document` rules;
//! - every `url()`, `src()` and `image-set()` reference is a same-origin
//!   asset path, `/ui/assets/<uuid>` or `assets/<uuid>` — never another
//!   host, scheme, or path;
//! - no `expression()`, `behavior` or `-moz-binding` (legacy script hooks);
//! - no attribute selector on `value` (`input[value^="a"]` leaks what a
//!   field contains, one character per request, through a background
//!   image — the classic CSS exfiltration);
//! - no malformed `url(`/string tokens.

use cssparser::{Parser, ParserInput, Token};

/// Largest custom stylesheet accepted.
pub const MAX_CSS_BYTES: usize = 64 * 1024;

/// Why a stylesheet was refused. The message names the offending token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CssRejection(pub String);

/// Whether `reference` is an uploaded asset: `/ui/assets/<uuid>`, or
/// `assets/<uuid>` relative to the stylesheet (which works under an issuer
/// path prefix too).
pub fn is_asset_reference(reference: &str) -> bool {
    reference
        .strip_prefix("/ui/assets/")
        .or_else(|| reference.strip_prefix("assets/"))
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok() && id.len() == 36)
}

/// Check `css` against the rules in the module doc comment.
pub fn validate_custom_css(css: &str) -> Result<(), CssRejection> {
    if css.len() > MAX_CSS_BYTES {
        return Err(CssRejection(format!(
            "the stylesheet is larger than {MAX_CSS_BYTES} bytes"
        )));
    }
    if css.contains('\0') {
        return Err(CssRejection("the stylesheet contains a NUL byte".into()));
    }
    let mut input = ParserInput::new(css);
    let mut parser = Parser::new(&mut input);
    walk(&mut parser, 0)
}

fn reject<T>(message: impl Into<String>) -> Result<T, CssRejection> {
    Err(CssRejection(message.into()))
}

/// How deep blocks and functions may nest; each level is a call.
const MAX_DEPTH: usize = 32;

fn check_depth(depth: usize) -> Result<(), CssRejection> {
    if depth > MAX_DEPTH {
        return reject("the stylesheet nests too deeply");
    }
    Ok(())
}

fn walk(parser: &mut Parser<'_, '_>, depth: usize) -> Result<(), CssRejection> {
    check_depth(depth)?;
    loop {
        let token = match parser.next_including_whitespace_and_comments() {
            Ok(token) => token.clone(),
            Err(_) => return Ok(()),
        };
        match token {
            Token::AtKeyword(name) => {
                let name = name.to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    "import" | "charset" | "namespace" | "document" | "-moz-document"
                ) {
                    return reject(format!("@{name} is not allowed"));
                }
            }
            Token::UnquotedUrl(url) => {
                if !is_asset_reference(&url) {
                    return reject(format!(
                        "url({url}) is not allowed: only /ui/assets/<id> references are"
                    ));
                }
            }
            Token::BadUrl(_) | Token::BadString(_) => {
                return reject("the stylesheet has a malformed url( or string");
            }
            Token::Ident(ident) => {
                let ident = ident.to_ascii_lowercase();
                if ident == "behavior" || ident == "-moz-binding" {
                    return reject(format!("`{ident}` is not allowed"));
                }
            }
            Token::Function(name) => {
                let name = name.to_ascii_lowercase();
                if name == "expression" {
                    return reject("expression() is not allowed");
                }
                let checks_urls = loads(&name);
                parser
                    .parse_nested_block(|inner| {
                        let result = if checks_urls {
                            check_url_arguments(inner, &name, depth + 1)
                        } else {
                            walk(inner, depth + 1)
                        };
                        result.map_err(|rejection| inner.new_custom_error(rejection))
                    })
                    .map_err(unwrap_custom)?;
            }
            Token::SquareBracketBlock => {
                parser
                    .parse_nested_block(|inner| {
                        check_attribute_selector(inner)
                            .map_err(|rejection| inner.new_custom_error(rejection))
                    })
                    .map_err(unwrap_custom)?;
            }
            Token::CurlyBracketBlock | Token::ParenthesisBlock => {
                parser
                    .parse_nested_block(|inner| {
                        walk(inner, depth + 1)
                            .map_err(|rejection| inner.new_custom_error(rejection))
                    })
                    .map_err(unwrap_custom)?;
            }
            _ => {}
        }
    }
}

fn unwrap_custom(error: cssparser::ParseError<'_, CssRejection>) -> CssRejection {
    match error.kind {
        cssparser::ParseErrorKind::Custom(rejection) => rejection,
        cssparser::ParseErrorKind::Basic(basic) => {
            CssRejection(format!("the stylesheet does not parse: {basic:?}"))
        }
    }
}

/// Whether a function names what to load, also by a plain string.
fn loads(function: &str) -> bool {
    matches!(
        function,
        "url" | "src" | "image" | "image-set" | "-webkit-image-set"
    )
}

/// Whether the value of an SVG `fill`, `stroke`, `clip-path` or `mask`
/// attribute is a color, a keyword or something of the page itself.
pub fn is_local_paint(value: &str) -> bool {
    let mut input = ParserInput::new(value);
    let mut parser = Parser::new(&mut input);
    while let Ok(token) = parser.next() {
        let local = match token.clone() {
            Token::Ident(_) | Token::Hash(_) | Token::IDHash(_) => true,
            Token::UnquotedUrl(url) => url.starts_with('#'),
            Token::Function(name) => ["rgb", "rgba", "hsl", "hsla"]
                .iter()
                .any(|color| name.eq_ignore_ascii_case(color)),
            _ => false,
        };
        if !local {
            return false;
        }
    }
    true
}

/// Inside `url(`/`src(`/`image-set(`: every string or nested url must be
/// an asset reference, and nothing else that could name a location is
/// allowed, such as a `var()`, whose value is not known here.
fn check_url_arguments(
    parser: &mut Parser<'_, '_>,
    function: &str,
    depth: usize,
) -> Result<(), CssRejection> {
    check_depth(depth)?;
    loop {
        let token = match parser.next() {
            Ok(token) => token.clone(),
            Err(_) => return Ok(()),
        };
        match token {
            Token::QuotedString(value) | Token::UnquotedUrl(value) => {
                if !is_asset_reference(&value) {
                    return reject(format!(
                        "{function}(\"{value}\") is not allowed: only /ui/assets/<id> references are"
                    ));
                }
            }
            Token::Function(name) => {
                let name = name.to_ascii_lowercase();
                if !loads(&name) {
                    return reject(format!("{function}() may not contain {name}()"));
                }
                parser
                    .parse_nested_block(|inner| {
                        check_url_arguments(inner, &name, depth + 1)
                            .map_err(|rejection| inner.new_custom_error(rejection))
                    })
                    .map_err(unwrap_custom)?;
            }
            Token::Comma | Token::Dimension { .. } | Token::Ident(_) | Token::Number { .. } => {}
            Token::BadUrl(_) | Token::BadString(_) => {
                return reject("the stylesheet has a malformed url( or string");
            }
            other => {
                return reject(format!("{function}() may not contain {other:?}"));
            }
        }
    }
}

/// An attribute selector naming `value` is refused.
fn check_attribute_selector(parser: &mut Parser<'_, '_>) -> Result<(), CssRejection> {
    loop {
        let token = match parser.next() {
            Ok(token) => token.clone(),
            Err(_) => return Ok(()),
        };
        if let Token::Ident(name) = &token {
            if name.eq_ignore_ascii_case("value") {
                return reject("attribute selectors on `value` are not allowed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str = "/ui/assets/0190f1e2-7a2b-7c3d-8e4f-5a6b7c8d9e0f";

    #[test]
    fn ordinary_styling_is_accepted() {
        let css = format!(
            r#"
            /* brand */
            :root {{ --ws-primary: #0f766e; }}
            .ws-card {{ box-shadow: 0 10px 30px rgba(0,0,0,.2); border-radius: 18px; }}
            .ws-hero {{ background-image: url({ASSET}); background: url("{ASSET}") center/cover; }}
            @font-face {{ font-family: Brand; src: url('{ASSET}') format('woff2'); }}
            @media (max-width: 600px) {{ .ws-card {{ padding: 1rem }} }}
            input[type="email"], a[href^="https"] {{ outline: 2px solid var(--ws-primary); }}
            .x {{ background-image: image-set("{ASSET}" 1x, url({ASSET}) 2x); }}
            "#
        );
        validate_custom_css(&css).unwrap();
    }

    #[test]
    fn remote_and_relative_urls_are_refused_in_every_spelling() {
        for css in [
            "a { background: url(https://evil.example/x.png) }",
            "a { background: url('//evil.example/x.png') }",
            "a { background: url(\"data:image/png;base64,AAAA\") }",
            "a { background: url(/ui/assets/../../admin) }",
            "a { background: \\75 rl(https://evil.example/) }",
            "a { background: URL(https://evil.example/) }",
            "@font-face { src: url(https://fonts.example/f.woff2) }",
            "a { background: image-set('https://evil.example/a.png' 1x) }",
            "a { background: src(https://evil.example/) }",
            "a { background: url(javascript:alert(1)) }",
        ] {
            assert!(validate_custom_css(css).is_err(), "accepted: {css}");
        }
    }

    #[test]
    fn what_is_loaded_is_named_where_it_is_loaded() {
        let named = "a { --x: \"https://other.example/x.png\"; content: var(--x) }";
        validate_custom_css(named).unwrap();
        for load in ["src", "image", "image-set", "-webkit-image-set"] {
            for from in [
                "var(--x)",
                "env(x)",
                "attr(title)",
                "--f()",
                "if(else: \"x\")",
            ] {
                for css in [
                    format!("a {{ background: {load}({from} 1x) }}"),
                    format!("a {{ --y: {load}(src({from}) 1x) }}"),
                ] {
                    assert!(validate_custom_css(&css).is_err(), "accepted: {css}");
                }
            }
        }
    }

    #[test]
    fn a_paint_is_a_color_or_of_the_page() {
        for value in [
            "",
            "none",
            "currentColor",
            "#fff",
            "#123456",
            "rgb(1, 2, 3)",
            "url(#a)",
        ] {
            assert!(is_local_paint(value), "{value}");
        }
        for value in [
            "url(https://other.example/#a)",
            "url('//other.example/#a')",
            "\\75rl(/a)",
            "url(#a) url(/b)",
            "var(--x)",
            "image-set('/a' 1x)",
            "'a'",
            "(url(/a))",
        ] {
            assert!(!is_local_paint(value), "accepted: {value}");
        }
    }

    #[test]
    fn imports_script_hooks_and_value_selectors_are_refused() {
        for css in [
            "@import url(/ui/theme.css);",
            "@IMPORT 'x.css';",
            "@charset 'utf-8';",
            "@namespace svg url(http://www.w3.org/2000/svg);",
            "a { width: expression(alert(1)) }",
            "a { behavior: url(x.htc) }",
            "a { -moz-binding: url(x.xml#x) }",
            "input[name=csrf][value^=a] { color: red }",
            "input[VALUE$='z'] { color: red }",
            "a { background: url(unterminated }",
        ] {
            assert!(validate_custom_css(css).is_err(), "accepted: {css}");
        }
    }

    #[test]
    fn nesting_is_bounded_in_every_kind_of_block() {
        let nested = |open: &str, close: &str, levels: usize| {
            let css = format!(
                "a {{ background: {}{} }}",
                open.repeat(levels),
                close.repeat(levels)
            );
            validate_custom_css(&css)
        };
        for (open, close) in [
            ("image-set(", ")"),
            ("src(", ")"),
            ("calc(", ")"),
            ("(", ")"),
            ("{", "}"),
        ] {
            assert_eq!(nested(open, close, 8), Ok(()), "{open}");
            let refused = nested(open, "", 6_000).unwrap_err();
            assert!(refused.0.contains("nests too deeply"), "{open}: {refused}");
        }
        // What an attribute selector contains is skipped, not walked.
        assert_eq!(nested("[", "]", 6_000), Ok(()));
    }

    #[test]
    fn oversized_stylesheets_are_refused() {
        let css = format!("a{{color:red}}{}", " ".repeat(MAX_CSS_BYTES));
        assert!(validate_custom_css(&css).is_err());
    }

    #[test]
    fn asset_references_are_exactly_a_uuid_path() {
        assert!(is_asset_reference(ASSET));
        assert!(!is_asset_reference("/ui/assets/not-a-uuid"));
        assert!(!is_asset_reference(&format!("{ASSET}?x=1")));
        assert!(!is_asset_reference(&format!("https://host{ASSET}")));
    }
}
