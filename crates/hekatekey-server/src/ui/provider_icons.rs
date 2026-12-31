//! Inline SVG icon paths for social and enterprise identity providers.
//!
//! All paths are static, self-contained vector geometry with local paint values
//! (`#RRGGBB` or `currentColor`), so they satisfy strict `script-src 'none'`
//! CSP and template safety checks without external image loads.

use serde::Serialize;
use serde_json::{json, Value};

/// One `<path>` inside a `24x24` inline SVG provider icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct IconPath {
    pub d: &'static str,
    pub fill: &'static str,
}

/// Resolved inline SVG icon for an identity provider button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderIcon {
    pub key: &'static str,
    pub view_box: &'static str,
    pub paths: &'static [IconPath],
}

const GOOGLE_PATHS: &[IconPath] = &[
    IconPath {
        d: "M21.35 11.1h-9.18v2.92h5.27c-.23 1.24-.93 2.29-1.98 2.99v2.48h3.2c1.87-1.72 2.95-4.26 2.95-7.28 0-.38-.03-.75-.1-1.11z",
        fill: "#4285F4",
    },
    IconPath {
        d: "M12.17 21.5c2.67 0 4.91-.88 6.55-2.39l-3.2-2.48c-.89.6-2.02.95-3.35.95-2.58 0-4.77-1.74-5.55-4.08H3.31v2.56A9.83 9.83 0 0 0 12.17 21.5z",
        fill: "#34A853",
    },
    IconPath {
        d: "M6.62 13.5a5.9 5.9 0 0 1 0-3.78V7.16H3.31a9.83 9.83 0 0 0 0 8.9l3.31-2.56z",
        fill: "#FBBC05",
    },
    IconPath {
        d: "M12.17 5.64c1.45 0 2.75.5 3.78 1.48l2.83-2.83C17.07 2.7 14.84 1.72 12.17 1.72A9.83 9.83 0 0 0 3.31 7.16l3.31 2.56c.78-2.34 2.97-4.08 5.55-4.08z",
        fill: "#EA4335",
    },
];

const GITHUB_PATHS: &[IconPath] = &[IconPath {
    d: "M12 2a10 10 0 0 0-3.16 19.49c.5.09.68-.22.68-.48v-1.7c-2.78.6-3.37-1.34-3.37-1.34-.45-1.15-1.11-1.46-1.11-1.46-.91-.62.07-.61.07-.61 1 .07 1.53 1.03 1.53 1.03.89 1.53 2.34 1.09 2.91.83.09-.65.35-1.09.63-1.34-2.22-.25-4.56-1.11-4.56-4.95 0-1.09.39-1.98 1.03-2.68-.1-.25-.45-1.27.1-2.65 0 0 .84-.27 2.75 1.02a9.56 9.56 0 0 1 5 0c1.91-1.29 2.75-1.02 2.75-1.02.55 1.38.2 2.4.1 2.65.64.7 1.03 1.59 1.03 2.68 0 3.85-2.34 4.7-4.57 4.95.36.31.68.92.68 1.85v2.74c0 .27.18.58.69.48A10 10 0 0 0 12 2z",
    fill: "currentColor",
}];

const MICROSOFT_PATHS: &[IconPath] = &[
    IconPath {
        d: "M2 2h9.5v9.5H2z",
        fill: "#F25022",
    },
    IconPath {
        d: "M12.5 2H22v9.5h-9.5z",
        fill: "#7FBA00",
    },
    IconPath {
        d: "M2 12.5h9.5V22H2z",
        fill: "#00A4EF",
    },
    IconPath {
        d: "M12.5 12.5H22V22h-9.5z",
        fill: "#FFB900",
    },
];

const APPLE_PATHS: &[IconPath] = &[IconPath {
    d: "M16.37 12.69c-.03-2.33 1.9-3.45 1.99-3.51-1.09-1.59-2.78-1.8-3.38-1.83-1.43-.15-2.81.85-3.54.85-.74 0-1.87-.83-3.08-.81-1.58.02-3.04.92-3.85 2.34-1.65 2.86-.42 7.09 1.18 9.41.78 1.13 1.72 2.4 2.95 2.35 1.18-.05 1.63-.76 3.06-.76 1.43 0 1.83.76 3.08.74 1.27-.02 2.08-1.15 2.86-2.29.9-1.31 1.27-2.59 1.29-2.66-.03-.01-2.53-.97-2.56-3.83zM14.04 5.83c.65-.79 1.09-1.88.97-2.98-.94.04-2.08.63-2.75 1.41-.6.7-1.13 1.81-.99 2.88 1.05.08 2.12-.53 2.77-1.31z",
    fill: "currentColor",
}];

const FACEBOOK_PATHS: &[IconPath] = &[IconPath {
    d: "M22 12a10 10 0 1 0-11.56 9.88v-6.99H7.9V12h2.54V9.8c0-2.51 1.49-3.89 3.78-3.89 1.09 0 2.24.2 2.24.2v2.46h-1.26c-1.24 0-1.63.77-1.63 1.56V12h2.78l-.44 2.89h-2.34v6.99A10 10 0 0 0 22 12z",
    fill: "#1877F2",
}];

const AMAZON_PATHS: &[IconPath] = &[
    IconPath {
        d: "M15.6 15.1c-1.1.8-2.6 1.2-4.1 1.2-2.2 0-4.3-.8-5.9-2.1-.1-.1 0-.3.1-.2 1.7 1 3.8 1.6 6 1.6 1.5 0 3.1-.3 4.6-.9.2-.1.4.2.2.4h-.9z",
        fill: "#FF9900",
    },
    IconPath {
        d: "M16.2 14.3c-.1-.2-.9-.1-1.3 0-.1 0-.1-.1 0-.2.6-.4 1.7-.3 1.8-.2.1.2 0 1.2-.6 1.7-.1.1-.2 0-.1-.1.2-.4.4-1 .2-1.2z",
        fill: "#FF9900",
    },
    IconPath {
        d: "M13.5 11.4c0 .8 0 1.4-.4 2-.3.5-.8.9-1.4.9-.8 0-1.2-.6-1.2-1.5 0-1.7 1.5-2 3-2v.6zm2 4.8c-.1.1-.3.1-.5 0-.7-.6-.8-.9-1.2-1.4-1.2 1.2-2 1.5-3.5 1.5-1.8 0-3.2-1.1-3.2-3.3 0-1.7.9-2.9 2.2-3.5 1.1-.5 2.7-.6 3.9-.7v-.3c0-.5 0-1.1-.3-1.5-.3-.4-.8-.5-1.3-.5-.9 0-1.7.5-1.9 1.4 0 .2-.2.4-.4.4l-2.1-.2c-.2 0-.4-.2-.3-.5.5-2.5 2.7-3.3 4.7-3.3 1 0 2.4.3 3.2 1.1 1 .9.9 2.2.9 3.6v3.2c0 1 .4 1.4.8 1.9.1.2.2.4 0 .6-.4.3-1.1.9-1.5 1.3l.5.2z",
        fill: "currentColor",
    },
];

const TIKTOK_PATHS: &[IconPath] = &[IconPath {
    d: "M16.6 5.82A4.28 4.28 0 0 1 15.54 3h-3.09v12.4a2.59 2.59 0 0 1-2.59 2.5 2.59 2.59 0 0 1-2.59-2.59 2.59 2.59 0 0 1 2.59-2.59c.27 0 .52.04.76.11V9.67a5.7 5.7 0 0 0-.76-.05 5.68 5.68 0 0 0-5.68 5.68A5.68 5.68 0 0 0 9.86 21a5.68 5.68 0 0 0 5.68-5.68V9.01a7.35 7.35 0 0 0 4.3 1.38V7.3a4.3 4.3 0 0 1-3.24-1.48z",
    fill: "currentColor",
}];

const DISCORD_PATHS: &[IconPath] = &[IconPath {
    d: "M19.27 5.33A16.9 16.9 0 0 0 15.1 4c-.18.32-.39.75-.53 1.09a15.7 15.7 0 0 0-5.14 0C9.29 4.75 9.08 4.32 8.9 4a16.8 16.8 0 0 0-4.17 1.33C2.1 9.25 1.38 13.07 1.74 16.83a17 17 0 0 0 5.11 2.58c.41-.56.78-1.15 1.1-1.78a11 11 0 0 1-1.73-.83c.15-.11.29-.22.43-.33a12 12 0 0 0 10.7 0c.14.11.28.22.43.33-.55.33-1.13.61-1.73.83.32.63.69 1.22 1.1 1.78a17 17 0 0 0 5.11-2.58c.42-4.37-.71-8.16-3-11.5zM8.68 14.52c-1 0-1.82-.92-1.82-2.05s.8-2.05 1.82-2.05c1.02 0 1.83.92 1.82 2.05 0 1.13-.8 2.05-1.82 2.05zm6.64 0c-1 0-1.82-.92-1.82-2.05s.8-2.05 1.82-2.05c1.02 0 1.83.92 1.82 2.05 0 1.13-.8 2.05-1.82 2.05z",
    fill: "#5865F2",
}];

const GOVBR_PATHS: &[IconPath] = &[
    IconPath {
        d: "M12 2L3 7v10l9 5 9-5V7l-9-5z",
        fill: "#1351B4",
    },
    IconPath {
        d: "M12 5.5L6 12l6 6.5 6-6.5-6-6.5z",
        fill: "#FFCD07",
    },
    IconPath {
        d: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
        fill: "#168821",
    },
];

const SLACK_PATHS: &[IconPath] = &[
    IconPath {
        d: "M6 15a2 2 0 1 1-2-2h2v2zm1 0a2 2 0 0 1 4 0v5a2 2 0 0 1-4 0v-5z",
        fill: "#E01E5A",
    },
    IconPath {
        d: "M9 6a2 2 0 1 1 2-2v2H9zm0 1a2 2 0 0 1 0 4H4a2 2 0 0 1 0-4h5z",
        fill: "#36C5F0",
    },
    IconPath {
        d: "M18 9a2 2 0 1 1 2 2h-2V9zm-1 0a2 2 0 0 1-4 0V4a2 2 0 0 1 4 0v5z",
        fill: "#2EB67D",
    },
    IconPath {
        d: "M15 18a2 2 0 1 1-2 2v-2h2zm0-1a2 2 0 0 1 0-4h5a2 2 0 0 1 0 4h-5z",
        fill: "#ECB22E",
    },
];

const MERCADOLIVRE_PATHS: &[IconPath] = &[
    IconPath {
        d: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z",
        fill: "#FFE600",
    },
    IconPath {
        d: "M6.5 11.5c1.5-1.5 3.6-1.5 5.5 0 1.9-1.5 4-1.5 5.5 0l-1.5 1.8c-1.1-.8-2.3-.7-4 .7-1.7-1.4-2.9-1.5-4-.7l-1.5-1.8z",
        fill: "#2D3277",
    },
];

const LINKEDIN_PATHS: &[IconPath] = &[IconPath {
    d: "M19 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zM8.34 18.34H5.67V10h2.67v8.34zM7 8.85a1.55 1.55 0 1 1 0-3.1 1.55 1.55 0 0 1 0 3.1zM18.34 18.34h-2.67v-4.05c0-.97-.02-2.21-1.35-2.21-1.35 0-1.55 1.05-1.55 2.14v4.12h-2.67V10h2.56v1.14h.04c.36-.68 1.23-1.39 2.53-1.39 2.71 0 3.21 1.78 3.21 4.1v4.49z",
    fill: "#0A66C2",
}];

const GITLAB_PATHS: &[IconPath] = &[IconPath {
    d: "M22.65 14.39L12 22.13 1.35 14.39a.84.84 0 0 1-.3-.94l1.22-3.78 2.44-7.51A.42.42 0 0 1 4.82 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.49h8.1l2.44-7.51A.42.42 0 0 1 18.6 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.51 1.22 3.78a.84.84 0 0 1-.3.92z",
    fill: "#FC6D26",
}];

const X_PATHS: &[IconPath] = &[IconPath {
    d: "M18.24 2.25h3.31l-7.23 8.26 8.5 11.24h-6.66l-5.21-6.82-5.97 6.82H1.67l7.73-8.84L1.25 2.25h6.83l4.71 6.23 5.45-6.23zm-1.16 17.52h1.83L7.08 4.13H5.12l11.96 15.64z",
    fill: "currentColor",
}];

const SAML_PATHS: &[IconPath] = &[IconPath {
    d: "M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm-1 14l-3.5-3.5 1.41-1.41L11 13.17l4.59-4.59L17 10l-6 6z",
    fill: "currentColor",
}];

const OIDC_PATHS: &[IconPath] = &[IconPath {
    d: "M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 3a3 3 0 1 1-3 3 3 3 0 0 1 3-3zm0 14.2a7.2 7.2 0 0 1-6-3.22c.03-1.99 4-3.08 6-3.08s5.97 1.09 6 3.08a7.2 7.2 0 0 1-6 3.22z",
    fill: "currentColor",
}];

/// Resolve the inline SVG icon for an identity provider from its `preset` and
/// `alias`.
pub fn icon_for(preset: &str, alias: &str) -> ProviderIcon {
    let key = match preset.trim().to_ascii_lowercase().as_str() {
        "google" => "google",
        "github" => "github",
        "microsoft" | "entra" | "azure" => "microsoft",
        "apple" => "apple",
        "facebook" => "facebook",
        "amazon" => "amazon",
        "tiktok" => "tiktok",
        "discord" => "discord",
        "govbr" | "gov.br" | "gov_br" => "govbr",
        "slack" => "slack",
        "mercadolivre" | "mercado_livre" => "mercadolivre",
        "linkedin" | "linkedin-openid-connect" => "linkedin",
        "gitlab" => "gitlab",
        "x" | "twitter" => "x",
        "saml" => "saml",
        _ => match alias.trim().to_ascii_lowercase().as_str() {
            "google" => "google",
            "github" => "github",
            "microsoft" | "entra" | "azure" => "microsoft",
            "apple" => "apple",
            "facebook" => "facebook",
            "amazon" => "amazon",
            "tiktok" => "tiktok",
            "discord" => "discord",
            "govbr" | "gov.br" | "gov_br" => "govbr",
            "slack" => "slack",
            "mercadolivre" | "mercado_livre" => "mercadolivre",
            "linkedin" => "linkedin",
            "gitlab" => "gitlab",
            "x" | "twitter" => "x",
            _ => "oidc",
        },
    };
    let paths = match key {
        "google" => GOOGLE_PATHS,
        "github" => GITHUB_PATHS,
        "microsoft" => MICROSOFT_PATHS,
        "apple" => APPLE_PATHS,
        "facebook" => FACEBOOK_PATHS,
        "amazon" => AMAZON_PATHS,
        "tiktok" => TIKTOK_PATHS,
        "discord" => DISCORD_PATHS,
        "govbr" => GOVBR_PATHS,
        "slack" => SLACK_PATHS,
        "mercadolivre" => MERCADOLIVRE_PATHS,
        "linkedin" => LINKEDIN_PATHS,
        "gitlab" => GITLAB_PATHS,
        "x" => X_PATHS,
        "saml" => SAML_PATHS,
        _ => OIDC_PATHS,
    };
    ProviderIcon {
        key,
        view_box: "0 0 24 24",
        paths,
    }
}

/// Serialize the icon metadata for template contexts.
pub fn icon_json(preset: &str, alias: &str) -> Value {
    let icon = icon_for(preset, alias);
    json!({
        "key": icon.key,
        "view_box": icon.view_box,
        "paths": icon.paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_supported_social_and_enterprise_presets_resolve_valid_svg_icons() {
        for preset in [
            "google",
            "github",
            "microsoft",
            "apple",
            "facebook",
            "amazon",
            "tiktok",
            "discord",
            "govbr",
            "slack",
            "mercadolivre",
            "linkedin",
            "gitlab",
            "x",
            "saml",
        ] {
            let icon = icon_for(preset, "custom-alias");
            assert_eq!(icon.key, preset);
            assert!(!icon.paths.is_empty(), "{preset} has no paths");
            for path in icon.paths {
                assert!(!path.d.is_empty());
                assert!(
                    path.fill == "currentColor" || path.fill.starts_with('#'),
                    "{preset} fill must be local paint: {}",
                    path.fill
                );
            }
        }
        assert_eq!(icon_for("generic_oidc", "corp-idp").key, "oidc");
        assert_eq!(icon_for("generic_oidc", "github").key, "github");
    }
}
