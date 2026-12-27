//! W3C Exclusive XML Canonicalization 1.0 (`http://www.w3.org/2001/10/xml-exc-c14n#`)
//! and strict XXE-proof XML parsing utilities.
//!
//! Zero `unsafe` code. Every document is pre-screened to reject `<!DOCTYPE` and
//! `<!ENTITY` declarations before being parsed with `roxmltree` (`allow_dtd: false`),
//! and every `ID` attribute is verified unique across the entire document to defeat
//! XML Signature Wrapping (XSW) attacks.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use roxmltree::{Document, Node, NodeId, ParsingOptions};

use super::SamlError;

/// Maximum raw XML document size accepted (512 KiB).
pub const MAX_XML_BYTES: usize = 512 * 1024;

/// Maximum XML nodes permitted in a single parsed SAML document.
pub const MAX_XML_NODES: u32 = 10_000;

/// Maximum nesting of elements. Canonicalization recurses into children, and
/// real SAML documents stay well under twenty levels.
pub const MAX_XML_DEPTH: usize = 64;

/// Reject any XML containing `<!DOCTYPE` or `<!ENTITY` declarations (case-insensitive)
/// or exceeding [`MAX_XML_BYTES`].
///
/// Even though `roxmltree` already disables DTD parsing by default, we reject DTDs
/// and entity declarations explicitly up front as defense-in-depth against XXE and
/// Billion Laughs attacks.
pub fn reject_dtd_and_entities(xml: &str) -> Result<(), SamlError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(SamlError::XmlTooLarge);
    }
    let bytes = xml.as_bytes();
    if contains_ascii_case_insensitive(bytes, b"<!doctype")
        || contains_ascii_case_insensitive(bytes, b"<!entity")
    {
        return Err(SamlError::XxeRejected);
    }
    Ok(())
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|window| {
        window
            .iter()
            .zip(needle_lower.iter())
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
    })
}

/// Parse XML strictly with DTD/XXE rejection and bounded node count.
pub fn parse_xml_strict(xml: &str) -> Result<Document<'_>, SamlError> {
    reject_dtd_and_entities(xml)?;
    let opts = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
    };
    let doc = Document::parse_with_options(xml, opts)
        .map_err(|e| SamlError::InvalidXml(e.to_string()))?;
    refuse_deep_nesting(&doc)?;
    Ok(doc)
}

fn refuse_deep_nesting(doc: &Document<'_>) -> Result<(), SamlError> {
    // Document order: a node's parent always comes before it.
    let mut depths: Vec<usize> = Vec::new();
    for node in doc.descendants() {
        let depth = node
            .parent()
            .and_then(|parent| depths.get(parent.id().get_usize()))
            .map_or(0, |depth| depth + 1);
        if depth > MAX_XML_DEPTH {
            return Err(SamlError::InvalidXml(format!(
                "elements are nested more than {MAX_XML_DEPTH} levels deep"
            )));
        }
        depths.push(depth);
    }
    Ok(())
}

/// Parse a SAML protocol message (a request, response or logout message).
///
/// On top of [`parse_xml_strict`], comments and processing instructions are
/// refused. Canonicalization leaves comments out, so a signature does not
/// cover them, while they still split the text around them: what was signed
/// and what is read would differ. No SAML implementation needs to send them.
pub fn parse_protocol_message(xml: &str) -> Result<Document<'_>, SamlError> {
    let doc = parse_xml_strict(xml)?;
    if doc.descendants().any(|n| n.is_comment() || n.is_pi()) {
        return Err(SamlError::InvalidXml(
            "comments and processing instructions are not allowed in SAML messages".into(),
        ));
    }
    Ok(doc)
}

/// The whole text of `node`, or `None` when it is empty or holds anything
/// but text. `roxmltree`'s own `text()` returns only the first piece.
pub fn element_text(node: Node<'_, '_>) -> Option<String> {
    let mut text = String::new();
    for child in node.children() {
        if !child.is_text() {
            return None;
        }
        text.push_str(child.text()?);
    }
    (!text.is_empty()).then_some(text)
}

/// Validate that no two elements in `doc` share the same `ID` (or `Id`/`id`/`xml:id`)
/// attribute value. Duplicate IDs are a primary vector for XML Signature Wrapping (XSW).
pub fn validate_unique_ids(doc: &Document<'_>) -> Result<(), SamlError> {
    let mut seen: HashSet<&str> = HashSet::new();
    for node in doc.descendants().filter(|n| n.is_element()) {
        for attr in node.attributes() {
            let name = attr.name();
            if name == "ID" || name == "Id" || name == "id" {
                let val = attr.value();
                if !val.is_empty() && !seen.insert(val) {
                    return Err(SamlError::DuplicateId(val.to_string()));
                }
            }
        }
    }
    Ok(())
}

/// Canonicalize `root` using W3C Exclusive XML Canonicalization 1.0 without comments
/// (`http://www.w3.org/2001/10/xml-exc-c14n#`).
///
/// - `exclude`: optional node subtree to omit (used by the enveloped-signature transform
///   to exclude the `<ds:Signature>` element itself).
/// - `inclusive_prefixes`: prefixes from `ec:InclusiveNamespaces/@PrefixList` that must
///   be rendered if in scope (`"#default"` maps to the default namespace `""`).
pub fn canonicalize_exclusive(
    root: Node<'_, '_>,
    exclude: Option<NodeId>,
    inclusive_prefixes: &[&str],
) -> String {
    let mut out = String::new();
    let mut rendered_ns: Vec<BTreeMap<String, String>> = Vec::new();
    render_node(
        root,
        exclude,
        inclusive_prefixes,
        &mut rendered_ns,
        &mut out,
    );
    out
}

fn current_rendered_uri<'a>(rendered: &'a [BTreeMap<String, String>], prefix: &str) -> &'a str {
    for scope in rendered.iter().rev() {
        if let Some(uri) = scope.get(prefix) {
            return uri.as_str();
        }
    }
    ""
}

fn render_node(
    node: Node<'_, '_>,
    exclude: Option<NodeId>,
    inclusive_prefixes: &[&str],
    rendered_ns: &mut Vec<BTreeMap<String, String>>,
    out: &mut String,
) {
    if Some(node.id()) == exclude {
        return;
    }

    match node.node_type() {
        roxmltree::NodeType::Element => {
            render_element(node, exclude, inclusive_prefixes, rendered_ns, out);
        }
        roxmltree::NodeType::Text => {
            if let Some(text) = node.text() {
                escape_text_c14n(text, out);
            }
        }
        roxmltree::NodeType::PI => {
            if let Some(pi) = node.pi() {
                out.push_str("<?");
                out.push_str(pi.target);
                if let Some(val) = pi.value {
                    if !val.is_empty() {
                        out.push(' ');
                        out.push_str(val);
                    }
                }
                out.push_str("?>");
            }
        }
        // Comments are omitted in exclusive C14N without comments.
        roxmltree::NodeType::Comment | roxmltree::NodeType::Root => {}
    }
}

fn render_element(
    node: Node<'_, '_>,
    exclude: Option<NodeId>,
    inclusive_prefixes: &[&str],
    rendered_ns: &mut Vec<BTreeMap<String, String>>,
    out: &mut String,
) {
    let elem_prefix = element_prefix(node);
    let qname = format_qname(elem_prefix, node.tag_name().name());

    // 1. Collect visibly utilized prefixes + inclusive prefixes in scope.
    let mut utilized: BTreeSet<&str> = BTreeSet::new();
    utilized.insert(elem_prefix);

    for attr in node.attributes() {
        if let Some(attr_prefix) = attribute_prefix(node, attr) {
            if !attr_prefix.is_empty() && attr_prefix != "xml" {
                utilized.insert(attr_prefix);
            }
        }
    }

    for &inc in inclusive_prefixes {
        let p = if inc == "#default" { "" } else { inc };
        if p == "xml" {
            continue;
        }
        let in_scope = if p.is_empty() {
            node.lookup_namespace_uri(None).is_some()
                || !current_rendered_uri(rendered_ns, "").is_empty()
        } else {
            node.lookup_namespace_uri(Some(p)).is_some()
        };
        if in_scope {
            utilized.insert(p);
        }
    }

    // 2. Determine which namespace declarations must be rendered on this element.
    // BTreeSet yields "" (default namespace) first, then prefixes lexicographically.
    let mut new_scope: BTreeMap<String, String> = BTreeMap::new();
    let mut ns_to_emit: Vec<(&str, &str)> = Vec::new();

    for prefix in utilized {
        if prefix == "xml" {
            continue;
        }
        let in_scope_uri = if prefix.is_empty() {
            node.lookup_namespace_uri(None).unwrap_or("")
        } else {
            node.lookup_namespace_uri(Some(prefix)).unwrap_or("")
        };
        let already_rendered = current_rendered_uri(rendered_ns, prefix);
        if in_scope_uri != already_rendered {
            // For non-default prefixes, only render if bound to a non-empty URI.
            if prefix.is_empty() || !in_scope_uri.is_empty() {
                ns_to_emit.push((prefix, in_scope_uri));
                new_scope.insert(prefix.to_string(), in_scope_uri.to_string());
            }
        }
    }

    // 3. Collect and sort attributes by (namespace_uri, local_name) per W3C C14N §2.2.
    let mut attrs: Vec<(Option<&str>, &str, String, &str)> = node
        .attributes()
        .map(|attr| {
            let prefix = attribute_prefix(node, attr).unwrap_or("");
            let attr_qname = format_qname(prefix, attr.name());
            (attr.namespace(), attr.name(), attr_qname, attr.value())
        })
        .collect();
    attrs.sort_by(|a, b| {
        let a_ns = a.0.unwrap_or("");
        let b_ns = b.0.unwrap_or("");
        a_ns.cmp(b_ns).then_with(|| a.1.cmp(b.1))
    });

    // 4. Emit start tag.
    out.push('<');
    out.push_str(&qname);
    for (prefix, uri) in &ns_to_emit {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(prefix);
            out.push_str("=\"");
        }
        escape_attr_c14n(uri, out);
        out.push('"');
    }
    for (_, _, attr_qname, value) in &attrs {
        out.push(' ');
        out.push_str(attr_qname);
        out.push_str("=\"");
        escape_attr_c14n(value, out);
        out.push('"');
    }
    out.push('>');

    // 5. Recurse into children with updated namespace scope.
    rendered_ns.push(new_scope);
    for child in node.children() {
        render_node(child, exclude, inclusive_prefixes, rendered_ns, out);
    }
    rendered_ns.pop();

    // 6. Emit explicit end tag (C14N forbids self-closing tags).
    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
}

/// Resolve the lexical prefix of an element node (`""` if unprefixed).
fn element_prefix<'a>(node: Node<'a, '_>) -> &'a str {
    let Some(ns_uri) = node.tag_name().namespace() else {
        return "";
    };
    // Inspect the raw start tag in source text to preserve the exact lexical prefix
    // (important when multiple prefixes bind to the same namespace URI).
    let range = node.range();
    let src = &node.document().input_text()[range];
    if let Some(after_lt) = src.strip_prefix('<') {
        let name_end = after_lt
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(after_lt.len());
        let raw_name = &after_lt[..name_end];
        if let Some((prefix, _)) = raw_name.split_once(':') {
            return prefix;
        }
        return "";
    }
    node.lookup_prefix(ns_uri).unwrap_or("")
}

/// Resolve the lexical prefix of an attribute (`None` if unprefixed).
fn attribute_prefix<'a>(node: Node<'a, '_>, attr: roxmltree::Attribute<'a, '_>) -> Option<&'a str> {
    let ns_uri = attr.namespace()?;
    if ns_uri == "http://www.w3.org/XML/1998/namespace" {
        return Some("xml");
    }
    // Extract exact lexical prefix from attribute range in source text.
    let attr_src = &node.document().input_text()[attr.range()];
    let eq = attr_src.find('=').unwrap_or(attr_src.len());
    let raw_name = attr_src[..eq].trim();
    if let Some((prefix, _)) = raw_name.split_once(':') {
        return Some(prefix);
    }
    node.lookup_prefix(ns_uri)
}

fn format_qname(prefix: &str, local: &str) -> String {
    if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    }
}

/// Escape text node content per W3C C14N §2.3.
fn escape_text_c14n(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

/// Escape attribute value per W3C C14N §2.3.
fn escape_attr_c14n(val: &str, out: &mut String) {
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

/// Escape text for XML generation (elements and attributes).
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape text for HTML generation (strictly escapes `<`, `>`, `&`, `"`, `'`).
pub fn html_escape(input: &str) -> String {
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
