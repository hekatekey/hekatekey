//! Uploaded images and fonts for the hosted pages, stored in the database and
//! served from this origin (`/ui/assets/<id>`), so the pages' Content
//! Security Policy never has to allow another host.
//!
//! An upload's type is decided from its bytes, not from what the uploader
//! claims ([`sniff`]): PNG, JPEG, GIF, WebP, ICO, SVG, WOFF and WOFF2 only.
//! SVG is text that could carry script, so it is refused if it contains
//! `<script`, an event-handler attribute, `javascript:`, `<foreignObject>` or
//! an external reference, and is served with its own `sandbox` policy on top
//! — the pages embed it only through `<img>`, where script never runs
//! anyway. Every asset is served with `X-Content-Type-Options: nosniff`
//! and, since its id changes with its content, as immutable.

use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};

/// Largest image accepted.
pub const MAX_IMAGE_BYTES: usize = 1024 * 1024;
/// Largest font accepted.
pub const MAX_FONT_BYTES: usize = 2 * 1024 * 1024;

/// What an asset is for.
pub const KINDS: [&str; 6] = [
    "logo",
    "logo_dark",
    "favicon",
    "background",
    "font",
    "image",
];

/// The content type `bytes` really are, or `None` for anything not
/// accepted.
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        Some("image/x-icon")
    } else if bytes.starts_with(b"wOF2") {
        Some("font/woff2")
    } else if bytes.starts_with(b"wOFF") {
        Some("font/woff")
    } else if looks_like_svg(bytes) {
        Some("image/svg+xml")
    } else {
        None
    }
}

fn looks_like_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let head = text.trim_start_matches('\u{feff}').trim_start();
    (head.starts_with("<svg") || head.starts_with("<?xml")) && text.contains("<svg")
}

/// Why an upload was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct AssetRejection(pub String);

/// Validate an upload of `kind`: returns its real content type.
pub fn validate(kind: &str, bytes: &[u8]) -> Result<&'static str, AssetRejection> {
    if !KINDS.contains(&kind) {
        return Err(AssetRejection(format!(
            "kind must be one of {}",
            KINDS.join(", ")
        )));
    }
    let content_type = sniff(bytes).ok_or_else(|| {
        AssetRejection(
            "only PNG, JPEG, GIF, WebP, ICO, SVG, WOFF and WOFF2 files are accepted".into(),
        )
    })?;
    let is_font = content_type.starts_with("font/");
    if (kind == "font") != is_font {
        return Err(AssetRejection(if kind == "font" {
            "a font must be WOFF or WOFF2".into()
        } else {
            "an image asset must be an image".into()
        }));
    }
    let limit = if is_font {
        MAX_FONT_BYTES
    } else {
        MAX_IMAGE_BYTES
    };
    if bytes.len() > limit {
        return Err(AssetRejection(format!(
            "the file is larger than {limit} bytes"
        )));
    }
    if content_type == "image/svg+xml" {
        let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let forbidden = [
            "<script",
            "javascript:",
            "vbscript:",
            "data:",
            "<foreignobject",
            "<iframe",
            "<embed",
            "<object",
            "<animate",
            "<set",
            "<!entity",
            "<!doctype",
        ];
        if forbidden.iter().any(|needle| compact.contains(needle))
            || has_event_handler(&text)
            || has_external_reference(&compact)
        {
            return Err(AssetRejection(
                "the SVG contains script, an event handler or an external reference".into(),
            ));
        }
    }
    Ok(content_type)
}

fn has_event_handler(text: &str) -> bool {
    text.match_indices("on").any(|(at, _)| {
        let preceded_by_separator = at > 0
            && text[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace() || c == '/');
        if !preceded_by_separator {
            return false;
        }
        let rest = &text[at + 2..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        !name.is_empty() && rest[name.len()..].trim_start().starts_with('=')
    })
}

fn has_external_reference(compact: &str) -> bool {
    [
        "href=\"http",
        "href='http",
        "href=http",
        "href=\"//",
        "href='//",
        "href=//",
        "url(http",
        "url(//",
        "url('http",
        "url(\"http",
        "url('//",
        "url(\"//",
        "@import",
    ]
    .iter()
    .any(|needle| compact.contains(needle))
}

/// Serve an asset's bytes.
pub fn serve(content_type: &str, bytes: Vec<u8>) -> Response {
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    #[test]
    fn content_types_come_from_the_bytes() {
        assert_eq!(sniff(PNG), Some("image/png"));
        assert_eq!(sniff(b"\xFF\xD8\xFF\xE0rest"), Some("image/jpeg"));
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(sniff(b"wOF2\0\x01"), Some("font/woff2"));
        assert_eq!(
            sniff(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
            Some("image/svg+xml")
        );
        assert_eq!(sniff(b"<html><script>x</script></html>"), None);
        assert_eq!(sniff(b"MZ\x90\0"), None);
    }

    #[test]
    fn uploads_are_checked_against_their_kind_size_and_svg_rules() {
        assert_eq!(validate("logo", PNG), Ok("image/png"));
        assert!(validate("font", PNG).is_err());
        assert!(validate("logo", b"wOF2....").is_err());
        assert!(validate("banner", PNG).is_err());
        let mut big = PNG.to_vec();
        big.resize(MAX_IMAGE_BYTES + 1, 0);
        assert!(validate("logo", &big).is_err());
        assert!(validate("logo", b"<svg><circle r='4'/></svg>").is_ok());
        for bad in [
            &b"<svg><script>alert(1)</script></svg>"[..],
            b"<svg onload='alert(1)'></svg>",
            b"<svg/onload='alert(1)'></svg>",
            b"<svg\ronload='alert(1)'></svg>",
            b"<svg><a href=\"javascript:alert(1)\">x</a></svg>",
            b"<svg><image href=\"https://evil.example/x.png\"/></svg>",
            b"<svg><image href = \"https://evil.example/x.png\"/></svg>",
            b"<svg><rect style=\"fill:url ( https://evil.example/a.svg#g )\"/></svg>",
            b"<svg><foreignObject><p>x</p></foreignObject></svg>",
            b"<svg><animate attributeName=\"href\" to=\"https://evil.example\"/></svg>",
            b"<svg><set attributeName=\"onmouseover\" to=\"alert(1)\"/></svg>",
            b"<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><svg>&x;</svg>",
            b"<svg><image href=\"data:image/svg+xml,<svg/>\"/></svg>",
            b"<svg><style>@import url(//evil.example/x.css)</style></svg>",
        ] {
            assert!(
                validate("logo", bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn assets_are_served_immutable_nosniff_and_sandboxed() {
        let response = serve("image/svg+xml", b"<svg/>".to_vec());
        let headers = response.headers();
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("immutable"));
        assert!(headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("sandbox"));
    }
}
