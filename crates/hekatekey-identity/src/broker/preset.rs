//! The upstream providers known by name: their endpoints, scopes and what
//! sets each apart.

use serde::{Deserialize, Serialize};

use super::client_auth::ClientAuthMethod;
use super::settings::ProviderSettings;

/// Built-in upstream provider preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPreset {
    Google,
    Github,
    Microsoft,
    Apple,
    Facebook,
    Instagram,
    Linkedin,
    Gitlab,
    X,
    Bitbucket,
    Paypal,
    Openshift,
    StackOverflow,
    Amazon,
    Tiktok,
    Discord,
    Govbr,
    Slack,
    #[serde(rename = "mercadolivre")]
    MercadoLivre,
    /// Any OpenID Provider.
    GenericOidc,
    /// Any OAuth 2.0 server with an endpoint that describes the user.
    GenericOauth2,
}

/// How a provider is asked for a new or recent sign-in, and says when the user
/// signed in there (`auth_time`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInAge {
    /// By `prompt` and `max_age` (OpenID Connect Core §3.1.2.1).
    PromptAndMaxAge,
    /// Google: only the claim can be asked for, and not a new sign-in
    /// (<https://developers.google.com/identity/siwg/security-bundle>).
    EssentialClaim,
    /// Apple: its ID tokens have the claim, but nothing asks for a sign-in.
    Unasked,
    /// It does not say.
    Unknown,
}

/// Where a provider is, as far as its preset and settings tell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoints {
    pub issuer: Option<String>,
    pub authorization: Option<String>,
    pub token: Option<String>,
    pub jwks: Option<String>,
    pub userinfo: Option<String>,
}

fn endpoints(issuer: &str, authorization: &str, token: &str) -> Endpoints {
    Endpoints {
        issuer: Some(issuer.into()),
        authorization: Some(authorization.into()),
        token: Some(token.into()),
        ..Endpoints::default()
    }
}

impl Endpoints {
    fn jwks(mut self, url: &str) -> Self {
        self.jwks = Some(url.into());
        self
    }

    fn userinfo(mut self, url: &str) -> Self {
        self.userinfo = Some(url.into());
        self
    }
}

/// The tenant part of Microsoft's URLs when none is configured: personal,
/// work and school accounts.
const MICROSOFT_ANY_TENANT: &str = "common";

/// Gov.br production OIDC issuer.
pub const GOVBR_ISSUER: &str = "https://sso.acesso.gov.br/";

/// Gov.br staging OIDC issuer.
pub const GOVBR_STAGING_ISSUER: &str = "https://sso.staging.acesso.gov.br/";

fn govbr_endpoints(issuer: &str) -> Endpoints {
    let base = issuer.trim_end_matches('/');
    endpoints(
        issuer,
        &format!("{base}/authorize"),
        &format!("{base}/token"),
    )
    .jwks(&format!("{base}/jwk"))
    .userinfo(&format!("{base}/userinfo"))
}

impl ProviderPreset {
    pub const ALL: [ProviderPreset; 21] = [
        ProviderPreset::Google,
        ProviderPreset::Github,
        ProviderPreset::Microsoft,
        ProviderPreset::Apple,
        ProviderPreset::Facebook,
        ProviderPreset::Instagram,
        ProviderPreset::Linkedin,
        ProviderPreset::Gitlab,
        ProviderPreset::X,
        ProviderPreset::Bitbucket,
        ProviderPreset::Paypal,
        ProviderPreset::Openshift,
        ProviderPreset::StackOverflow,
        ProviderPreset::Amazon,
        ProviderPreset::Tiktok,
        ProviderPreset::Discord,
        ProviderPreset::Govbr,
        ProviderPreset::Slack,
        ProviderPreset::MercadoLivre,
        ProviderPreset::GenericOidc,
        ProviderPreset::GenericOauth2,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ProviderPreset::Google => "google",
            ProviderPreset::Github => "github",
            ProviderPreset::Microsoft => "microsoft",
            ProviderPreset::Apple => "apple",
            ProviderPreset::Facebook => "facebook",
            ProviderPreset::Instagram => "instagram",
            ProviderPreset::Linkedin => "linkedin",
            ProviderPreset::Gitlab => "gitlab",
            ProviderPreset::X => "x",
            ProviderPreset::Bitbucket => "bitbucket",
            ProviderPreset::Paypal => "paypal",
            ProviderPreset::Openshift => "openshift",
            ProviderPreset::StackOverflow => "stack_overflow",
            ProviderPreset::Amazon => "amazon",
            ProviderPreset::Tiktok => "tiktok",
            ProviderPreset::Discord => "discord",
            ProviderPreset::Govbr => "govbr",
            ProviderPreset::Slack => "slack",
            ProviderPreset::MercadoLivre => "mercadolivre",
            ProviderPreset::GenericOidc => "generic_oidc",
            ProviderPreset::GenericOauth2 => "generic_oauth2",
        }
    }

    /// The preset `raw` names, by this server's name or Keycloak's.
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim().to_ascii_lowercase();
        match raw.as_str() {
            "entra" | "azure" => Some(ProviderPreset::Microsoft),
            "oidc" | "keycloak-oidc" => Some(ProviderPreset::GenericOidc),
            "gov.br" | "gov_br" => Some(ProviderPreset::Govbr),
            "mercado_livre" => Some(ProviderPreset::MercadoLivre),
            _ => Self::ALL
                .into_iter()
                .find(|p| p.as_str() == raw || p.keycloak_id() == raw),
        }
    }

    /// Keycloak's `providerId`.
    pub fn keycloak_id(self) -> &'static str {
        match self {
            ProviderPreset::Linkedin => "linkedin-openid-connect",
            ProviderPreset::X => "twitter",
            ProviderPreset::Openshift => "openshift-v4",
            ProviderPreset::StackOverflow => "stackoverflow",
            ProviderPreset::GenericOidc => "oidc",
            ProviderPreset::GenericOauth2 => "oauth2",
            other => other.as_str(),
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            ProviderPreset::Google => "Google",
            ProviderPreset::Github => "GitHub",
            ProviderPreset::Microsoft => "Microsoft",
            ProviderPreset::Apple => "Apple",
            ProviderPreset::Facebook => "Facebook",
            ProviderPreset::Instagram => "Instagram",
            ProviderPreset::Linkedin => "LinkedIn",
            ProviderPreset::Gitlab => "GitLab",
            ProviderPreset::X => "X",
            ProviderPreset::Bitbucket => "Bitbucket",
            ProviderPreset::Paypal => "PayPal",
            ProviderPreset::Openshift => "OpenShift",
            ProviderPreset::StackOverflow => "Stack Overflow",
            ProviderPreset::Amazon => "Amazon",
            ProviderPreset::Tiktok => "TikTok",
            ProviderPreset::Discord => "Discord",
            ProviderPreset::Govbr => "Gov.br",
            ProviderPreset::Slack => "Slack",
            ProviderPreset::MercadoLivre => "Mercado Livre",
            ProviderPreset::GenericOidc => "OpenID Connect",
            ProviderPreset::GenericOauth2 => "OAuth 2.0",
        }
    }

    pub fn default_scopes(self) -> &'static [&'static str] {
        match self {
            ProviderPreset::Google
            | ProviderPreset::Microsoft
            | ProviderPreset::Linkedin
            | ProviderPreset::Paypal
            | ProviderPreset::Slack
            | ProviderPreset::GenericOidc => &["openid", "email", "profile"],
            ProviderPreset::Github => &["user:email"],
            ProviderPreset::Apple => &["openid", "email", "name"],
            ProviderPreset::Facebook => &["email"],
            ProviderPreset::Instagram => &["user_profile"],
            ProviderPreset::Gitlab => &["read_user"],
            ProviderPreset::X => &["users.read", "tweet.read", "users.email"],
            ProviderPreset::Bitbucket => &["account", "email"],
            ProviderPreset::Openshift => &["user:info"],
            ProviderPreset::Amazon => &["profile"],
            ProviderPreset::Tiktok => &["user.info.basic"],
            ProviderPreset::Discord => &["identify", "email"],
            ProviderPreset::Govbr => &["openid", "email", "profile", "govbr_confiabilidades"],
            ProviderPreset::StackOverflow
            | ProviderPreset::MercadoLivre
            | ProviderPreset::GenericOauth2 => &[],
        }
    }

    /// Whether the user is known by a signed ID token (`true`), or by asking
    /// the provider with the access token.
    pub fn signs_id_tokens(self) -> bool {
        matches!(
            self,
            ProviderPreset::Google
                | ProviderPreset::Microsoft
                | ProviderPreset::Apple
                | ProviderPreset::Linkedin
                | ProviderPreset::Govbr
                | ProviderPreset::Slack
                | ProviderPreset::GenericOidc
        )
    }

    /// How this provider dates a sign-in. LinkedIn's ID token has no such
    /// claim, and OAuth 2.0 alone has no word for it.
    pub fn sign_in_age(self) -> SignInAge {
        match self {
            ProviderPreset::GenericOidc | ProviderPreset::Microsoft | ProviderPreset::Govbr => {
                SignInAge::PromptAndMaxAge
            }
            ProviderPreset::Google => SignInAge::EssentialClaim,
            ProviderPreset::Apple | ProviderPreset::Slack => SignInAge::Unasked,
            ProviderPreset::Linkedin
            | ProviderPreset::Github
            | ProviderPreset::Facebook
            | ProviderPreset::Instagram
            | ProviderPreset::Gitlab
            | ProviderPreset::X
            | ProviderPreset::Bitbucket
            | ProviderPreset::Paypal
            | ProviderPreset::Openshift
            | ProviderPreset::StackOverflow
            | ProviderPreset::Amazon
            | ProviderPreset::Tiktok
            | ProviderPreset::Discord
            | ProviderPreset::MercadoLivre
            | ProviderPreset::GenericOauth2 => SignInAge::Unknown,
        }
    }

    /// Whether the ID token must repeat the `nonce`. LinkedIn's does not
    /// carry one; another that comes with it is still refused.
    pub fn requires_nonce(self) -> bool {
        self != ProviderPreset::Linkedin
    }

    /// Whether the provider documents PKCE. The others are not sent what they
    /// do not know: some refuse the request.
    pub fn uses_pkce(self) -> bool {
        !matches!(
            self,
            ProviderPreset::Apple
                | ProviderPreset::Facebook
                | ProviderPreset::Instagram
                | ProviderPreset::Linkedin
                | ProviderPreset::Bitbucket
                | ProviderPreset::Paypal
                | ProviderPreset::StackOverflow
        )
    }

    /// Whether a user may have no email there that this server is told of.
    pub fn may_lack_email(self) -> bool {
        matches!(
            self,
            ProviderPreset::Facebook
                | ProviderPreset::Instagram
                | ProviderPreset::X
                | ProviderPreset::Openshift
                | ProviderPreset::StackOverflow
                | ProviderPreset::Tiktok
        )
    }

    /// The parameter name carrying this client's identifier in authorization
    /// and token requests (`client_key` for TikTok Login Kit v2; `client_id`
    /// for standard OAuth 2.0 / OIDC providers).
    pub fn client_id_param(self) -> &'static str {
        match self {
            ProviderPreset::Tiktok => "client_key",
            _ => "client_id",
        }
    }

    /// The delimiter joining scopes in the authorization URL (`","` for TikTok
    /// Login Kit v2; `" "` for standard OAuth 2.0 / OIDC providers).
    pub fn scope_separator(self) -> &'static str {
        match self {
            ProviderPreset::Tiktok => ",",
            _ => " ",
        }
    }

    /// How this server authenticates there unless its settings say otherwise.
    pub fn default_client_auth(self) -> ClientAuthMethod {
        match self {
            ProviderPreset::X | ProviderPreset::Govbr => ClientAuthMethod::ClientSecretBasic,
            _ => ClientAuthMethod::ClientSecretPost,
        }
    }

    /// The provider's endpoints under `settings`.
    pub fn endpoints(self, settings: &ProviderSettings) -> Endpoints {
        let base = |default: &str| {
            let url = settings.base_url.as_deref().unwrap_or(default);
            url.trim_end_matches('/').to_string()
        };
        match self {
            ProviderPreset::Google => endpoints(
                "https://accounts.google.com",
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
            )
            .jwks("https://www.googleapis.com/oauth2/v3/certs")
            .userinfo("https://openidconnect.googleapis.com/v1/userinfo"),
            ProviderPreset::Github => {
                let base = base("https://github.com");
                // The token goes to the API: one of a server of one's own
                // never to the public one, unless told.
                let api = match settings.api_url.as_deref() {
                    Some(api) => api.trim_end_matches('/').to_string(),
                    None if base.eq_ignore_ascii_case("https://github.com") => {
                        "https://api.github.com".to_string()
                    }
                    None => format!("{base}/api/v3"),
                };
                endpoints(
                    &base,
                    &format!("{base}/login/oauth/authorize"),
                    &format!("{base}/login/oauth/access_token"),
                )
                .userinfo(&format!("{api}/user"))
            }
            ProviderPreset::Microsoft => {
                let tenant = settings.tenant_id.as_deref();
                let tenant = tenant.unwrap_or(MICROSOFT_ANY_TENANT);
                let base = format!("https://login.microsoftonline.com/{tenant}");
                endpoints(
                    &format!("{base}/v2.0"),
                    &format!("{base}/oauth2/v2.0/authorize"),
                    &format!("{base}/oauth2/v2.0/token"),
                )
                .jwks(&format!("{base}/discovery/v2.0/keys"))
                .userinfo("https://graph.microsoft.com/oidc/userinfo")
            }
            ProviderPreset::Apple => endpoints(
                "https://appleid.apple.com",
                "https://appleid.apple.com/auth/authorize",
                "https://appleid.apple.com/auth/token",
            )
            .jwks("https://appleid.apple.com/auth/keys"),
            ProviderPreset::Facebook => endpoints(
                "https://www.facebook.com",
                "https://graph.facebook.com/oauth/authorize",
                "https://graph.facebook.com/oauth/access_token",
            )
            .userinfo("https://graph.facebook.com/me"),
            ProviderPreset::Instagram => endpoints(
                "https://api.instagram.com",
                "https://api.instagram.com/oauth/authorize",
                "https://api.instagram.com/oauth/access_token",
            )
            .userinfo("https://graph.instagram.com/me?fields=id,username,account_type"),
            ProviderPreset::Linkedin => endpoints(
                "https://www.linkedin.com/oauth",
                "https://www.linkedin.com/oauth/v2/authorization",
                "https://www.linkedin.com/oauth/v2/accessToken",
            )
            .jwks("https://www.linkedin.com/oauth/openid/jwks")
            .userinfo("https://api.linkedin.com/v2/userinfo"),
            ProviderPreset::Gitlab => {
                let base = base("https://gitlab.com");
                endpoints(
                    &base,
                    &format!("{base}/oauth/authorize"),
                    &format!("{base}/oauth/token"),
                )
                .userinfo(&format!("{base}/api/v4/user"))
            }
            ProviderPreset::X => endpoints(
                "https://x.com",
                "https://x.com/i/oauth2/authorize",
                "https://api.x.com/2/oauth2/token",
            )
            .userinfo("https://api.x.com/2/users/me"),
            ProviderPreset::Bitbucket => endpoints(
                "https://bitbucket.org",
                "https://bitbucket.org/site/oauth2/authorize",
                "https://bitbucket.org/site/oauth2/access_token",
            )
            .userinfo("https://api.bitbucket.org/2.0/user"),
            ProviderPreset::Paypal => {
                let sandbox = if settings.sandbox { ".sandbox" } else { "" };
                let site = format!("https://www{sandbox}.paypal.com");
                let api = format!("https://api{sandbox}.paypal.com/v1");
                endpoints(
                    &site,
                    &format!("{site}/signin/authorize"),
                    &format!("{api}/identity/openidconnect/tokenservice"),
                )
                .userinfo(&format!("{api}/oauth2/token/userinfo?schema=openid"))
            }
            // Its sign-in server has a host of its own, which it tells
            // (`authorization_server_metadata_url`).
            ProviderPreset::Openshift => match &settings.base_url {
                Some(_) => {
                    let base = base("");
                    Endpoints {
                        issuer: Some(base.clone()),
                        ..Endpoints::default()
                    }
                    .userinfo(&format!("{base}/apis/user.openshift.io/v1/users/~"))
                }
                None => Endpoints::default(),
            },
            ProviderPreset::StackOverflow => endpoints(
                "https://stackoverflow.com",
                "https://stackoverflow.com/oauth",
                "https://stackoverflow.com/oauth/access_token/json",
            )
            .userinfo(
                "https://api.stackexchange.com/2.3/me?order=desc&sort=name&site=stackoverflow",
            ),
            ProviderPreset::Amazon => endpoints(
                "https://www.amazon.com",
                "https://www.amazon.com/ap/oa",
                "https://api.amazon.com/auth/o2/token",
            )
            .userinfo("https://api.amazon.com/user/profile"),
            ProviderPreset::Tiktok => endpoints(
                "https://www.tiktok.com",
                "https://www.tiktok.com/v2/auth/authorize/",
                "https://open.tiktokapis.com/v2/oauth/token/",
            )
            .userinfo(
                "https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,display_name,avatar_url",
            ),
            ProviderPreset::Discord => endpoints(
                "https://discord.com",
                "https://discord.com/oauth2/authorize",
                "https://discord.com/api/oauth2/token",
            )
            .userinfo("https://discord.com/api/users/@me"),
            ProviderPreset::Govbr => {
                let base = if settings.sandbox {
                    GOVBR_STAGING_ISSUER
                } else {
                    GOVBR_ISSUER
                };
                govbr_endpoints(base)
            }
            ProviderPreset::Slack => endpoints(
                "https://slack.com",
                "https://slack.com/openid/connect/authorize",
                "https://slack.com/api/openid.connect.token",
            )
            .jwks("https://slack.com/openid/connect/keys")
            .userinfo("https://slack.com/api/openid.connect.userInfo"),
            ProviderPreset::MercadoLivre => endpoints(
                "https://auth.mercadolivre.com.br",
                "https://auth.mercadolivre.com.br/authorization",
                "https://api.mercadolibre.com/oauth/token",
            )
            .userinfo("https://api.mercadolibre.com/users/me"),
            ProviderPreset::GenericOidc | ProviderPreset::GenericOauth2 => Endpoints::default(),
        }
    }

    /// The provider's endpoints under `settings`, also honoring Gov.br's
    /// staging environment when `issuer` names [`GOVBR_STAGING_ISSUER`].
    pub fn endpoints_for_issuer(
        self,
        settings: &ProviderSettings,
        issuer: Option<&str>,
    ) -> Endpoints {
        if self == ProviderPreset::Govbr {
            if let Some(iss) = issuer.map(str::trim) {
                if super::same_issuer(iss, GOVBR_STAGING_ISSUER) {
                    return govbr_endpoints(GOVBR_STAGING_ISSUER);
                }
                if super::same_issuer(iss, GOVBR_ISSUER) {
                    return govbr_endpoints(GOVBR_ISSUER);
                }
            }
        }
        self.endpoints(settings)
    }

    /// Where the provider describes its endpoints (RFC 8414) when nothing
    /// else tells them.
    pub fn authorization_server_metadata_url(self, settings: &ProviderSettings) -> Option<String> {
        let base = settings.base_url.as_deref()?.trim_end_matches('/');
        (self == ProviderPreset::Openshift)
            .then(|| format!("{base}/.well-known/oauth-authorization-server"))
    }
}

impl std::fmt::Display for ProviderPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for preset in ProviderPreset::ALL {
            assert_eq!(ProviderPreset::parse(preset.as_str()), Some(preset));
            assert_eq!(ProviderPreset::parse(preset.keycloak_id()), Some(preset));
            assert_eq!(serde_json::json!(preset), preset.as_str());
        }
        assert_eq!(
            ProviderPreset::parse("oidc"),
            Some(ProviderPreset::GenericOidc)
        );
        for unknown in ["unknown", "myspace", ""] {
            assert_eq!(ProviderPreset::parse(unknown), None);
        }
    }

    #[test]
    fn only_an_id_token_dates_a_sign_in() {
        for preset in ProviderPreset::ALL {
            let dated = preset.sign_in_age() != SignInAge::Unknown;
            assert!(preset.signs_id_tokens() || !dated, "{preset}");
        }
    }

    #[test]
    fn endpoints_follow_the_settings() {
        let tenant = ProviderSettings {
            tenant_id: Some("organizations".into()),
            ..ProviderSettings::default()
        };
        let microsoft = ProviderPreset::Microsoft.endpoints(&tenant);
        assert_eq!(
            microsoft.token.as_deref(),
            Some("https://login.microsoftonline.com/organizations/oauth2/v2.0/token")
        );
        let own = ProviderSettings {
            base_url: Some("https://git.example.com/".into()),
            api_url: Some("https://git.example.com/api/v3/".into()),
            ..ProviderSettings::default()
        };
        let github = ProviderPreset::Github.endpoints(&own);
        assert_eq!(
            github.authorization.as_deref(),
            Some("https://git.example.com/login/oauth/authorize")
        );
        assert_eq!(
            github.userinfo.as_deref(),
            Some("https://git.example.com/api/v3/user")
        );
        for (base, user) in [
            (None, "https://api.github.com/user"),
            (Some("https://github.com/"), "https://api.github.com/user"),
            (
                Some("https://git.example.com/"),
                "https://git.example.com/api/v3/user",
            ),
        ] {
            let settings = ProviderSettings {
                base_url: base.map(Into::into),
                ..ProviderSettings::default()
            };
            let github = ProviderPreset::Github.endpoints(&settings);
            assert_eq!(github.userinfo.as_deref(), Some(user), "{base:?}");
        }
        let sandbox = ProviderSettings {
            sandbox: true,
            ..ProviderSettings::default()
        };
        let paypal = ProviderPreset::Paypal.endpoints(&sandbox);
        assert_eq!(
            paypal.token.as_deref(),
            Some("https://api.sandbox.paypal.com/v1/identity/openidconnect/tokenservice")
        );
    }

    #[test]
    fn new_social_presets_have_expected_endpoints_and_capabilities() {
        let none = ProviderSettings::default();

        // Amazon (Login with Amazon)
        let amazon = ProviderPreset::Amazon;
        assert_eq!(ProviderPreset::parse("amazon"), Some(amazon));
        assert_eq!(amazon.default_scopes(), &["profile"]);
        assert!(!amazon.signs_id_tokens());
        assert!(amazon.uses_pkce());
        assert!(!amazon.may_lack_email());
        assert_eq!(amazon.client_id_param(), "client_id");
        assert_eq!(amazon.scope_separator(), " ");
        let ep = amazon.endpoints(&none);
        assert_eq!(
            ep.authorization.as_deref(),
            Some("https://www.amazon.com/ap/oa")
        );
        assert_eq!(
            ep.token.as_deref(),
            Some("https://api.amazon.com/auth/o2/token")
        );
        assert_eq!(
            ep.userinfo.as_deref(),
            Some("https://api.amazon.com/user/profile")
        );

        // TikTok (Login Kit v2)
        let tiktok = ProviderPreset::Tiktok;
        assert_eq!(ProviderPreset::parse("tiktok"), Some(tiktok));
        assert_eq!(tiktok.default_scopes(), &["user.info.basic"]);
        assert!(!tiktok.signs_id_tokens());
        assert!(tiktok.uses_pkce());
        assert!(tiktok.may_lack_email());
        assert_eq!(tiktok.client_id_param(), "client_key");
        assert_eq!(tiktok.scope_separator(), ",");
        let ep = tiktok.endpoints(&none);
        assert_eq!(
            ep.authorization.as_deref(),
            Some("https://www.tiktok.com/v2/auth/authorize/")
        );
        assert_eq!(
            ep.token.as_deref(),
            Some("https://open.tiktokapis.com/v2/oauth/token/")
        );
        assert_eq!(
            ep.userinfo.as_deref(),
            Some("https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,display_name,avatar_url")
        );

        // Discord
        let discord = ProviderPreset::Discord;
        assert_eq!(ProviderPreset::parse("discord"), Some(discord));
        assert_eq!(discord.default_scopes(), &["identify", "email"]);
        assert!(!discord.signs_id_tokens());
        assert!(discord.uses_pkce());
        assert!(!discord.may_lack_email());
        let ep = discord.endpoints(&none);
        assert_eq!(
            ep.authorization.as_deref(),
            Some("https://discord.com/oauth2/authorize")
        );
        assert_eq!(
            ep.token.as_deref(),
            Some("https://discord.com/api/oauth2/token")
        );
        assert_eq!(
            ep.userinfo.as_deref(),
            Some("https://discord.com/api/users/@me")
        );

        // Gov.br (production + staging via issuer or sandbox)
        let govbr = ProviderPreset::Govbr;
        assert_eq!(ProviderPreset::parse("govbr"), Some(govbr));
        assert_eq!(ProviderPreset::parse("gov.br"), Some(govbr));
        assert_eq!(ProviderPreset::parse("gov_br"), Some(govbr));
        assert_eq!(
            govbr.default_scopes(),
            &["openid", "email", "profile", "govbr_confiabilidades"]
        );
        assert!(govbr.signs_id_tokens());
        assert!(govbr.uses_pkce());
        assert!(govbr.requires_nonce());
        assert_eq!(govbr.sign_in_age(), SignInAge::PromptAndMaxAge);
        assert_eq!(
            govbr.default_client_auth(),
            ClientAuthMethod::ClientSecretBasic
        );
        let prod = govbr.endpoints(&none);
        assert_eq!(prod.issuer.as_deref(), Some("https://sso.acesso.gov.br/"));
        assert_eq!(prod.issuer.as_deref(), Some(GOVBR_ISSUER));
        assert_eq!(
            prod.authorization.as_deref(),
            Some("https://sso.acesso.gov.br/authorize")
        );
        assert_eq!(
            prod.token.as_deref(),
            Some("https://sso.acesso.gov.br/token")
        );
        assert_eq!(prod.jwks.as_deref(), Some("https://sso.acesso.gov.br/jwk"));
        assert_eq!(
            prod.userinfo.as_deref(),
            Some("https://sso.acesso.gov.br/userinfo")
        );
        let staging_by_issuer = govbr.endpoints_for_issuer(&none, Some(GOVBR_STAGING_ISSUER));
        assert_eq!(
            staging_by_issuer.issuer.as_deref(),
            Some("https://sso.staging.acesso.gov.br/")
        );
        assert_eq!(
            staging_by_issuer.issuer.as_deref(),
            Some(GOVBR_STAGING_ISSUER)
        );
        assert_eq!(
            govbr.endpoints_for_issuer(&none, Some("https://sso.staging.acesso.gov.br")),
            staging_by_issuer
        );
        assert_eq!(
            staging_by_issuer.authorization.as_deref(),
            Some("https://sso.staging.acesso.gov.br/authorize")
        );
        assert_eq!(
            staging_by_issuer.token.as_deref(),
            Some("https://sso.staging.acesso.gov.br/token")
        );
        assert_eq!(
            staging_by_issuer.jwks.as_deref(),
            Some("https://sso.staging.acesso.gov.br/jwk")
        );
        assert_eq!(
            staging_by_issuer.userinfo.as_deref(),
            Some("https://sso.staging.acesso.gov.br/userinfo")
        );
        let staging_by_sandbox = govbr.endpoints(&ProviderSettings {
            sandbox: true,
            ..ProviderSettings::default()
        });
        assert_eq!(staging_by_sandbox, staging_by_issuer);

        // Slack (Sign in with Slack OIDC)
        let slack = ProviderPreset::Slack;
        assert_eq!(ProviderPreset::parse("slack"), Some(slack));
        assert_eq!(slack.default_scopes(), &["openid", "email", "profile"]);
        assert!(slack.signs_id_tokens());
        assert!(slack.uses_pkce());
        assert!(slack.requires_nonce());
        assert_eq!(slack.sign_in_age(), SignInAge::Unasked);
        let ep = slack.endpoints(&none);
        assert_eq!(ep.issuer.as_deref(), Some("https://slack.com"));
        assert_eq!(
            ep.authorization.as_deref(),
            Some("https://slack.com/openid/connect/authorize")
        );
        assert_eq!(
            ep.token.as_deref(),
            Some("https://slack.com/api/openid.connect.token")
        );
        assert_eq!(
            ep.jwks.as_deref(),
            Some("https://slack.com/openid/connect/keys")
        );
        assert_eq!(
            ep.userinfo.as_deref(),
            Some("https://slack.com/api/openid.connect.userInfo")
        );

        // Mercado Livre / Mercado Pago
        let ml = ProviderPreset::MercadoLivre;
        assert_eq!(ProviderPreset::parse("mercadolivre"), Some(ml));
        assert_eq!(ProviderPreset::parse("mercado_livre"), Some(ml));
        assert_eq!(ml.as_str(), "mercadolivre");
        assert_eq!(serde_json::json!(ml), "mercadolivre");
        assert!(ml.default_scopes().is_empty());
        assert!(!ml.signs_id_tokens());
        assert!(ml.uses_pkce());
        assert!(!ml.may_lack_email());
        let ep = ml.endpoints(&none);
        assert_eq!(
            ep.authorization.as_deref(),
            Some("https://auth.mercadolivre.com.br/authorization")
        );
        assert_eq!(
            ep.token.as_deref(),
            Some("https://api.mercadolibre.com/oauth/token")
        );
        assert_eq!(
            ep.userinfo.as_deref(),
            Some("https://api.mercadolibre.com/users/me")
        );

        // Instagram
        let ig = ProviderPreset::Instagram;
        assert_eq!(ProviderPreset::parse("instagram"), Some(ig));
        assert_eq!(ig.as_str(), "instagram");
        assert_eq!(ig.keycloak_id(), "instagram");
        assert_eq!(ig.display_name(), "Instagram");
        assert_eq!(ig.default_scopes(), &["user_profile"]);
        assert!(!ig.signs_id_tokens());
        assert_eq!(ig.sign_in_age(), SignInAge::Unknown);
        assert!(!ig.uses_pkce());
        assert!(ig.may_lack_email());
        let ep = ig.endpoints(&none);
        assert_eq!(ep.issuer.as_deref(), Some("https://api.instagram.com"));
        assert_eq!(
            ep.authorization.as_deref(),
            Some("https://api.instagram.com/oauth/authorize")
        );
        assert_eq!(
            ep.token.as_deref(),
            Some("https://api.instagram.com/oauth/access_token")
        );
        assert_eq!(
            ep.userinfo.as_deref(),
            Some("https://graph.instagram.com/me?fields=id,username,account_type")
        );
    }
}
