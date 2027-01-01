//! The no-code theme of the hosted pages: the `theme` object of the global
//! settings document and of an organization's overrides.
//!
//! Every field is optional. An organization's theme is laid over the global
//! one field by field ([`ThemeSettings::over`]), and the built-in design
//! fills whatever is still unset. Colors, radius, font and layout become CSS
//! custom properties in a stylesheet served from this origin
//! ([`theme_css`]), so no page ever needs an inline style and the Content
//! Security Policy stays `style-src 'self'`. Images and fonts are assets
//! uploaded to Hekatekey and referenced by id (see `ui::assets`) — never
//! external URLs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::i18n::{is_known_key, Locale};

/// Page layouts the built-in templates implement.
pub const LAYOUTS: [&str; 3] = ["centered", "split", "full-bleed"];

/// Font stacks a theme may pick by name (system fonts only: nothing is
/// fetched from a third party).
pub const FONT_STACKS: [(&str, &str); 6] = [
    (
        "system",
        "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', 'Noto Sans', Arial, sans-serif",
    ),
    (
        "humanist",
        "Seravek, 'Gill Sans Nova', Ubuntu, Calibri, 'DejaVu Sans', source-sans-pro, sans-serif",
    ),
    (
        "geometric",
        "Avenir, Montserrat, Corbel, 'URW Gothic', source-sans-pro, sans-serif",
    ),
    (
        "rounded",
        "ui-rounded, 'Hiragino Maru Gothic ProN', Quicksand, Comfortaa, Manjari, 'Arial Rounded MT', Calibri, source-sans-pro, sans-serif",
    ),
    (
        "serif",
        "Charter, 'Bitstream Charter', 'Sitka Text', Cambria, Georgia, serif",
    ),
    (
        "mono",
        "ui-monospace, 'Cascadia Code', 'Source Code Pro', Menlo, Consolas, 'DejaVu Sans Mono', monospace",
    ),
];

/// A color palette. Each value is `#rgb` or `#rrggbb`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ThemeColors {
    /// Buttons, links, focus rings.
    pub primary: Option<String>,
    /// Text on primary-colored surfaces.
    pub on_primary: Option<String>,
    /// Secondary highlights.
    pub accent: Option<String>,
    /// The page behind the card.
    pub background: Option<String>,
    /// The card.
    pub surface: Option<String>,
    /// Body text.
    pub text: Option<String>,
    /// Secondary text.
    pub muted: Option<String>,
    /// Field and card borders.
    pub border: Option<String>,
    /// Error messages.
    pub danger: Option<String>,
}

impl ThemeColors {
    fn fields(&self) -> [(&'static str, &Option<String>); 9] {
        [
            ("primary", &self.primary),
            ("on-primary", &self.on_primary),
            ("accent", &self.accent),
            ("background", &self.background),
            ("surface", &self.surface),
            ("text", &self.text),
            ("muted", &self.muted),
            ("border", &self.border),
            ("danger", &self.danger),
        ]
    }

    fn over(&self, base: &ThemeColors) -> ThemeColors {
        let pick = |mine: &Option<String>, theirs: &Option<String>| mine.clone().or(theirs.clone());
        ThemeColors {
            primary: pick(&self.primary, &base.primary),
            on_primary: pick(&self.on_primary, &base.on_primary),
            accent: pick(&self.accent, &base.accent),
            background: pick(&self.background, &base.background),
            surface: pick(&self.surface, &base.surface),
            text: pick(&self.text, &base.text),
            muted: pick(&self.muted, &base.muted),
            border: pick(&self.border, &base.border),
            danger: pick(&self.danger, &base.danger),
        }
    }
}

/// A footer link (terms, privacy, status page…).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FooterLink {
    pub label: String,
    /// An absolute `https` URL.
    pub url: String,
}

/// The theme object. See `docs/ui-customization.md`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ThemeSettings {
    /// The product name shown in titles and headers.
    pub display_name: Option<String>,
    /// Uploaded asset ids (see `POST /admin/ui/{scope}/assets`).
    pub logo_asset_id: Option<Uuid>,
    /// Shown when the visitor prefers a dark color scheme.
    pub logo_dark_asset_id: Option<Uuid>,
    pub favicon_asset_id: Option<Uuid>,
    /// Shown by the `split` and `full-bleed` layouts.
    pub background_asset_id: Option<Uuid>,
    /// Light-scheme palette.
    pub colors: ThemeColors,
    /// Dark-scheme palette (`prefers-color-scheme: dark`).
    pub dark_colors: ThemeColors,
    /// Corner radius of cards, fields and buttons, 0 to 32 pixels.
    pub border_radius: Option<u8>,
    /// One of `system`, `humanist`, `geometric`, `rounded`, `serif`, `mono`.
    pub font: Option<String>,
    /// A self-hosted font (uploaded `font/woff2` or `font/woff` asset),
    /// used before the `font` stack.
    pub font_asset_id: Option<Uuid>,
    /// `centered` (default), `split` (form beside the background image) or
    /// `full-bleed` (form over the background image).
    pub layout: Option<String>,
    /// At most 6 links under the form.
    pub footer_links: Option<Vec<FooterLink>>,
    /// A short line under the form (a customer quote, a tagline), at most
    /// 280 characters.
    pub social_proof: Option<String>,
    /// Text overrides: locale (`en`, `pt-BR`) → string key → text.
    pub text: BTreeMap<String, BTreeMap<String, String>>,
}

/// Whether `raw` is `#rgb` or `#rrggbb`.
pub fn is_hex_color(raw: &str) -> bool {
    raw.strip_prefix('#').is_some_and(|hex| {
        (hex.len() == 3 || hex.len() == 6) && hex.chars().all(|c| c.is_ascii_hexdigit())
    })
}

impl ThemeSettings {
    /// Every problem, as `(field, message)` pairs relative to the theme.
    pub fn violations(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut push = |field: String, message: &str| out.push((field, message.to_string()));
        if let Some(name) = &self.display_name {
            if name.trim().is_empty() || name.chars().count() > 80 {
                push("displayName".into(), "must be 1 to 80 characters");
            }
        }
        for (palette, colors) in [("colors", &self.colors), ("darkColors", &self.dark_colors)] {
            for (name, value) in colors.fields() {
                if let Some(value) = value {
                    if !is_hex_color(value) {
                        push(format!("{palette}.{name}"), "must be #rgb or #rrggbb");
                    }
                }
            }
        }
        if self.border_radius.is_some_and(|radius| radius > 32) {
            push("borderRadius".into(), "must be between 0 and 32");
        }
        if let Some(font) = &self.font {
            if !FONT_STACKS.iter().any(|(name, _)| name == font) {
                push(
                    "font".into(),
                    "must be one of system, humanist, geometric, rounded, serif, mono",
                );
            }
        }
        if let Some(layout) = &self.layout {
            if !LAYOUTS.contains(&layout.as_str()) {
                push("layout".into(), "must be centered, split or full-bleed");
            }
        }
        if let Some(links) = &self.footer_links {
            if links.len() > 6 {
                push("footerLinks".into(), "at most 6 links");
            }
            for (index, link) in links.iter().enumerate() {
                if link.label.trim().is_empty() || link.label.chars().count() > 60 {
                    push(
                        format!("footerLinks[{index}].label"),
                        "must be 1 to 60 characters",
                    );
                }
                let ok = url::Url::parse(&link.url)
                    .is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some());
                if !ok {
                    push(
                        format!("footerLinks[{index}].url"),
                        "must be an absolute https URL",
                    );
                }
            }
        }
        if let Some(line) = &self.social_proof {
            if line.chars().count() > 280 {
                push("socialProof".into(), "at most 280 characters");
            }
        }
        for (locale, texts) in &self.text {
            if Locale::parse_exact(locale).is_none() {
                push(
                    format!("text.{locale}"),
                    "must be one of the supported locale tags",
                );
                continue;
            }
            for (key, value) in texts {
                if !is_known_key(key) {
                    push(format!("text.{locale}.{key}"), "is not a string key");
                } else if value.chars().count() > 500 {
                    push(format!("text.{locale}.{key}"), "at most 500 characters");
                }
            }
        }
        out
    }

    /// This theme laid over `base`: every field set here wins, the rest
    /// comes from `base`; text overrides merge per key.
    pub fn over(&self, base: &ThemeSettings) -> ThemeSettings {
        let mut text = base.text.clone();
        for (locale, texts) in &self.text {
            text.entry(locale.clone())
                .or_default()
                .extend(texts.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        ThemeSettings {
            display_name: self.display_name.clone().or(base.display_name.clone()),
            logo_asset_id: self.logo_asset_id.or(base.logo_asset_id),
            logo_dark_asset_id: self.logo_dark_asset_id.or(base.logo_dark_asset_id),
            favicon_asset_id: self.favicon_asset_id.or(base.favicon_asset_id),
            background_asset_id: self.background_asset_id.or(base.background_asset_id),
            colors: self.colors.over(&base.colors),
            dark_colors: self.dark_colors.over(&base.dark_colors),
            border_radius: self.border_radius.or(base.border_radius),
            font: self.font.clone().or(base.font.clone()),
            font_asset_id: self.font_asset_id.or(base.font_asset_id),
            layout: self.layout.clone().or(base.layout.clone()),
            footer_links: self.footer_links.clone().or(base.footer_links.clone()),
            social_proof: self.social_proof.clone().or(base.social_proof.clone()),
            text,
        }
    }

    /// The layout in force.
    pub fn layout(&self) -> &str {
        self.layout.as_deref().unwrap_or("centered")
    }
}

/// The stylesheet a theme becomes: custom properties for both color
/// schemes, radius and font, plus the self-hosted font face. Every value
/// was validated (hex colors, a number, an allowlisted stack, a UUID), so
/// nothing here can break out of its declaration.
pub fn theme_css(theme: &ThemeSettings) -> String {
    let mut css = String::new();
    if let Some(font) = theme.font_asset_id {
        css.push_str(&format!(
            "@font-face{{font-family:'ws-brand';src:url('assets/{font}');font-display:swap}}\n"
        ));
    }
    let declarations = |colors: &ThemeColors| -> String {
        colors
            .fields()
            .into_iter()
            .filter_map(|(name, value)| {
                value
                    .as_deref()
                    .filter(|value| is_hex_color(value))
                    .map(|value| format!("--ws-{name}:{value};"))
            })
            .collect()
    };
    let mut root = String::new();
    if let Some(radius) = theme.border_radius.filter(|radius| *radius <= 32) {
        root.push_str(&format!("--ws-radius:{radius}px;"));
    }
    let stack = theme
        .font
        .as_deref()
        .and_then(|font| FONT_STACKS.iter().find(|(name, _)| *name == font))
        .map(|(_, stack)| *stack);
    match (theme.font_asset_id, stack) {
        (Some(_), Some(stack)) => root.push_str(&format!("--ws-font:'ws-brand',{stack};")),
        (Some(_), None) => root.push_str(&format!("--ws-font:'ws-brand',{};", FONT_STACKS[0].1)),
        (None, Some(stack)) => root.push_str(&format!("--ws-font:{stack};")),
        (None, None) => {}
    }
    if let Some(background) = theme.background_asset_id {
        root.push_str(&format!(
            "--ws-background-image:url('assets/{background}');"
        ));
    }
    if !root.is_empty() {
        css.push_str(&format!(":root{{{root}}}\n"));
    }
    let light = declarations(&theme.colors);
    if !light.is_empty() {
        css.push_str(&format!(
            "@media (prefers-color-scheme: light){{:root{{{light}}}}}\n"
        ));
    }
    let dark = declarations(&theme.dark_colors);
    if !dark.is_empty() {
        css.push_str(&format!(
            "@media (prefers-color-scheme: dark){{:root{{{dark}}}}}\n"
        ));
    }
    css
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme() -> ThemeSettings {
        ThemeSettings {
            display_name: Some("Acme".into()),
            colors: ThemeColors {
                primary: Some("#e11d48".into()),
                ..ThemeColors::default()
            },
            border_radius: Some(12),
            font: Some("geometric".into()),
            layout: Some("split".into()),
            text: BTreeMap::from([(
                "en".into(),
                BTreeMap::from([("login.submit".into(), "Continue to Acme".into())]),
            )]),
            ..ThemeSettings::default()
        }
    }

    #[test]
    fn a_valid_theme_has_no_violations() {
        assert!(acme().violations().is_empty());
        assert!(ThemeSettings::default().violations().is_empty());
    }

    #[test]
    fn every_bad_field_is_reported() {
        let bad = ThemeSettings {
            display_name: Some(" ".into()),
            colors: ThemeColors {
                primary: Some("red".into()),
                text: Some("#12345".into()),
                ..ThemeColors::default()
            },
            border_radius: Some(40),
            font: Some("comic".into()),
            layout: Some("sideways".into()),
            footer_links: Some(vec![FooterLink {
                label: "Terms".into(),
                url: "http://acme.example/terms".into(),
            }]),
            text: BTreeMap::from([
                ("eo".into(), BTreeMap::new()),
                ("en".into(), BTreeMap::from([("nope".into(), "x".into())])),
            ]),
            ..ThemeSettings::default()
        };
        let fields: Vec<String> = bad.violations().into_iter().map(|(f, _)| f).collect();
        for expected in [
            "displayName",
            "colors.primary",
            "colors.text",
            "borderRadius",
            "font",
            "layout",
            "footerLinks[0].url",
            "text.eo",
            "text.en.nope",
        ] {
            assert!(
                fields.contains(&expected.to_string()),
                "{expected}: {fields:?}"
            );
        }
    }

    #[test]
    fn an_organization_theme_overrides_the_global_one_field_by_field() {
        let global = ThemeSettings {
            display_name: Some("Platform".into()),
            colors: ThemeColors {
                primary: Some("#000000".into()),
                background: Some("#fafafa".into()),
                ..ThemeColors::default()
            },
            text: BTreeMap::from([(
                "en".into(),
                BTreeMap::from([
                    ("login.submit".into(), "Go".into()),
                    ("login.heading".into(), "Welcome".into()),
                ]),
            )]),
            ..ThemeSettings::default()
        };
        let merged = acme().over(&global);
        assert_eq!(merged.display_name.as_deref(), Some("Acme"));
        assert_eq!(merged.colors.primary.as_deref(), Some("#e11d48"));
        assert_eq!(merged.colors.background.as_deref(), Some("#fafafa"));
        assert_eq!(merged.text["en"]["login.submit"], "Continue to Acme");
        assert_eq!(merged.text["en"]["login.heading"], "Welcome");
        assert_eq!(merged.layout(), "split");
        assert_eq!(ThemeSettings::default().layout(), "centered");
    }

    #[test]
    fn the_theme_stylesheet_carries_only_validated_values() {
        let mut theme = acme();
        theme.dark_colors.primary = Some("#fb7185".into());
        theme.colors.accent = Some("url(x)".into());
        let css = theme_css(&theme);
        assert!(css.contains(":root{--ws-radius:12px;--ws-font:Avenir"));
        assert!(css.contains("@media (prefers-color-scheme: light){:root{--ws-primary:#e11d48;}}"));
        assert!(css.contains("@media (prefers-color-scheme: dark){:root{--ws-primary:#fb7185;}}"));
        assert!(
            !css.contains("url(x)"),
            "an invalid value never reaches CSS"
        );
        // Light-only colors must only appear inside `@media (prefers-color-scheme: light)`
        // and never inside the unscoped `:root` block so dark mode stays intact.
        let light_only = acme();
        let light_only_css = theme_css(&light_only);
        assert!(light_only_css
            .contains("@media (prefers-color-scheme: light){:root{--ws-primary:#e11d48;}}"));
        let unscoped_root = light_only_css
            .lines()
            .find(|l| l.starts_with(":root{"))
            .unwrap();
        assert!(!unscoped_root.contains("--ws-primary"));
        assert!(!light_only_css.contains("prefers-color-scheme: dark"));
        assert_eq!(theme_css(&ThemeSettings::default()), "");
    }
}
