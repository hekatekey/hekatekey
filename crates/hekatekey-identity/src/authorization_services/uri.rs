//! The URI patterns of resources (Keycloak's `PathMatcher.java`): exact
//! paths, `/path/*`, `/path/*.ext` and `/path/{name}`, the most specific one
//! winning.

use std::cmp::Ordering;

/// Why `uri` cannot be a resource's URI.
pub fn invalid_template(uri: &str) -> Option<&'static str> {
    let mut in_name = false;
    let mut empty = true;
    for c in uri.chars() {
        match c {
            '{' if in_name => return Some("nested '{'"),
            '{' => (in_name, empty) = (true, true),
            '}' if !in_name || empty => return Some("unexpected '}' or empty parameter name"),
            '}' => in_name = false,
            '/' if in_name => return Some("parameter name contains '/'"),
            _ if in_name => empty = false,
            _ => {}
        }
    }
    if in_name {
        return Some("missing closing '}'");
    }
    let valid = match uri.split_once('*') {
        None => true,
        Some((before, after)) => {
            before.ends_with('/')
                && (after.is_empty()
                    || (after.len() > 1 && after.starts_with('.') && !after.contains(['*', '/'])))
        }
    };
    (!valid).then_some(
        "wildcard '*' is only supported as trailing '/*' or as a suffix pattern '/*.ext'",
    )
}

/// Split `scheme://authority` (lowercased, default port stripped) from the
/// path portion of a URI or URI pattern.
fn split_normalized_origin(uri: &str) -> Option<(String, &str)> {
    match (uri.find(':'), uri.find('/')) {
        (Some(colon), slash) if colon > 0 && slash.is_none_or(|slash| colon < slash) => {
            let rest = uri[colon + 1..].strip_prefix("//")?;
            let end = rest.find('/').unwrap_or(rest.len());
            if end == 0 {
                return None;
            }
            let scheme = uri[..colon].to_ascii_lowercase();
            let authority = &rest[..end];
            let normalized_auth = normalize_authority(&scheme, authority);
            Some((format!("{scheme}://{normalized_auth}"), &rest[end..]))
        }
        _ => Some((String::new(), uri)),
    }
}

fn normalize_authority(scheme: &str, authority: &str) -> String {
    let lower = authority.to_ascii_lowercase();
    let default_port = match scheme {
        "http" => Some(":80"),
        "https" => Some(":443"),
        _ => None,
    };
    match default_port {
        Some(port) => lower.strip_suffix(port).unwrap_or(&lower).to_string(),
        None => lower,
    }
}

/// The path a request is really about: no query, matrix parameters, empty
/// or dot segments, percent-decoded once, no trailing slash. `None` when it
/// cannot be told; such a path belongs to no resource.
pub fn normalize(uri: &str) -> Option<String> {
    let uri = &uri[..uri.find(['?', '#']).unwrap_or(uri.len())];
    let (origin, path) = split_normalized_origin(uri)?;
    let decoded = percent_decode(&without_matrix(path))?;
    // Decoding can reveal separators, so what they mean is applied after it.
    if decoded.contains(['?', '#', '\0', '\\']) {
        return None;
    }
    let decoded = without_matrix(&decoded);
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let path = segments.join("/");
    let path = if !origin.is_empty() && path.is_empty() {
        String::new()
    } else if decoded.starts_with('/') {
        format!("/{path}")
    } else {
        path
    };
    Some(format!("{origin}{path}"))
}

fn without_matrix(path: &str) -> String {
    path.split('/')
        .map(|segment| segment.split(';').next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_decode(path: &str) -> Option<String> {
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digits = [bytes.next()?, bytes.next()?];
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(&digits).ok()?, 16).ok()?);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}

/// Of `patterns`, the most specific one that `target` matches.
pub fn best_match<'a>(
    patterns: impl IntoIterator<Item = &'a str>,
    target: &str,
) -> Option<&'a str> {
    let target = normalize(target)?;
    patterns
        .into_iter()
        .filter(|pattern| matches(pattern, &target))
        .min_by(|a, b| specificity(a, b))
}

fn matches(pattern: &str, target: &str) -> bool {
    let normalized_pattern = match split_normalized_origin(pattern) {
        Some((origin, rest)) if !origin.is_empty() => format!("{origin}{rest}"),
        _ => pattern.to_string(),
    };
    let pattern = normalized_pattern.as_str();
    if pattern == target {
        return true;
    }
    let segments: Vec<&str> = target.split('/').collect();
    let same = |pattern: &str, segments: &[&str]| {
        let pattern: Vec<&str> = pattern.split('/').collect();
        pattern.len() == segments.len()
            && pattern
                .iter()
                .zip(segments)
                .all(|(pattern, segment)| segment_matches(pattern, segment))
    };
    let Some((before, extension)) = pattern.split_once('*') else {
        return same(pattern.trim_end_matches('/'), &segments);
    };
    let before = before.trim_end_matches('/');
    let depth = before.split('/').count();
    if extension.is_empty() {
        // `/path/*` is about `/path` too.
        return segments.len() >= depth && same(before, &segments[..depth]);
    }
    let last = segments[segments.len() - 1];
    segments.len() > depth
        && same(before, &segments[..depth])
        && last.len() > extension.len()
        && last.ends_with(extension)
}

/// Whether a segment is the pattern's, in which `{name}` stands for one
/// character or more. Each literal is taken where it first fits, so the work
/// is linear in the number of parameters.
fn segment_matches(pattern: &str, segment: &str) -> bool {
    let mut literals = pattern.split('{').enumerate().map(|(at, part)| match at {
        0 => part,
        _ => part.split_once('}').map_or("", |(_, literal)| literal),
    });
    let Some(mut rest) = segment.strip_prefix(literals.next().unwrap_or_default()) else {
        return false;
    };
    let mut literals = literals.peekable();
    if literals.peek().is_none() {
        return rest.is_empty();
    }
    while let Some(literal) = literals.next() {
        let Some(first) = rest.chars().next() else {
            return false;
        };
        rest = &rest[first.len_utf8()..];
        if literals.peek().is_none() {
            return rest.ends_with(literal);
        }
        let Some(at) = rest.find(literal) else {
            return false;
        };
        rest = &rest[at + literal.len()..];
    }
    true
}

/// `Less`: `a` is the more specific pattern. Segment by segment a literal
/// beats a parameter and a parameter a wildcard.
fn specificity(a: &str, b: &str) -> Ordering {
    let strength = |segment: &str| match segment {
        _ if segment.starts_with('*') => 0,
        _ if segment.contains('{') => 1,
        _ => 2,
    };
    let (left, right): (Vec<&str>, Vec<&str>) = (a.split('/').collect(), b.split('/').collect());
    for (x, y) in left.iter().zip(&right) {
        let by_strength = strength(y).cmp(&strength(x));
        if by_strength != Ordering::Equal {
            return by_strength;
        }
        // `*.json` over `*`.
        if strength(x) == 0 && x.len() != y.len() {
            return y.len().cmp(&x.len());
        }
    }
    // `/path` over `/path/*`.
    left.len().cmp(&right.len()).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_exact_a_prefix_a_suffix_or_has_parameters() {
        for (pattern, target, expected) in [
            ("/a", "/a", true),
            ("/a", "/a/", true),
            ("/a", "/ab", false),
            ("/a/*", "/a", true),
            ("/a/*", "/a/b/c", true),
            ("/a/*", "/ab", false),
            ("/*", "/", true),
            ("/*", "/x", true),
            ("/a/*.json", "/a/b/c.json", true),
            ("/a/*.json", "/a/.json", false),
            ("/a/*.json", "/a/b.xml", false),
            ("/a/{id}", "/a/7", true),
            ("/a/{id}", "/a", false),
            ("/a/{id}", "/a/7/b", false),
            ("/a/{id}/b", "/a/7/b", true),
            ("/a/v{major}.{minor}", "/a/v1.2", true),
            ("/a/v{major}.{minor}", "/a/v1.", false),
            ("/a/{id}/*", "/a/7/b/c", true),
            ("https://api.example/a/*", "https://api.example/a/b", true),
            (
                "https://API.Example:443/a/*",
                "https://api.example/a/b",
                true,
            ),
            ("https://api.example", "https://api.example/", true),
            ("https://api.example/", "https://api.example", true),
            (
                "https://other.example/a/b",
                "https://other.example/a/b",
                true,
            ),
            (
                "https://api.example/a/*",
                "https://other.example/a/b",
                false,
            ),
        ] {
            assert_eq!(
                best_match([pattern], target).is_some(),
                expected,
                "{pattern} {target}"
            );
        }
    }

    #[test]
    fn the_most_specific_pattern_wins_whatever_the_order() {
        let patterns = [
            "/*",
            "/a/*",
            "/a/{id}",
            "/a/b",
            "/a/*.json",
            "/{x}/b/c",
            "/a/{id}/c",
        ];
        for (target, expected) in [
            ("/z", "/*"),
            ("/a/b", "/a/b"),
            ("/a/c", "/a/{id}"),
            ("/a/b/x.json", "/a/*.json"),
            ("/a/b/x", "/a/*"),
            ("/a/b/c", "/a/{id}/c"),
        ] {
            assert_eq!(best_match(patterns, target), Some(expected), "{target}");
            assert_eq!(
                best_match(patterns.into_iter().rev(), target),
                Some(expected),
                "{target}"
            );
        }
    }

    #[test]
    fn a_path_is_what_a_server_would_serve() {
        for (uri, expected) in [
            ("/a//b/./c/../d/", Some("/a/b/d")),
            ("/a;v=1/b;x?q=1#f", Some("/a/b")),
            ("/a/%2e%2e/admin", Some("/admin")),
            ("/a%3Bv=1/b", Some("/a/b")),
            ("/../..", Some("/")),
            ("https://h/a/../b", Some("https://h/b")),
            ("mailto:x", None),
            ("/a/%zz", None),
            ("/a/%", None),
            ("/a/%ff", None),
            ("/a%3Fb", None),
        ] {
            assert_eq!(normalize(uri).as_deref(), expected, "{uri}");
        }
    }

    #[test]
    fn a_malformed_template_is_refused() {
        for bad in [
            "/{a{b}}", "/a}", "/{}", "/{a/b}", "/{a", "/a*", "/*/b", "/*.", "/*.a/b",
        ] {
            assert!(invalid_template(bad).is_some(), "{bad}");
        }
        for good in ["/a", "/*", "/a/*", "/a/*.json", "/{a}/b", "urn:x:y", ""] {
            assert_eq!(invalid_template(good), None, "{good}");
        }
    }
}
