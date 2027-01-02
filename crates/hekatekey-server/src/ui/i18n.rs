//! The hosted pages' languages and every string they show.
//!
//! All 41 Keycloak 26.8.4 login locales are supported, with `dir="rtl"` for
//! Arabic (`ar`) and Persian (`fa`). The locale of a page is an explicit
//! choice, then `ui_locales`, then the `KEYCLOAK_LOCALE` cookie when it is
//! exactly a supported tag and internationalization is on, then the best
//! `Accept-Language` match, else the realm default. [`negotiate`] does the
//! `ui_locales` and `Accept-Language` steps.
//!
//! Every string has a key ([`KEYS`]); a theme may override any of them per
//! locale (`theme.text` in the settings documents, see
//! `docs/ui-customization.md`), and the organization's override wins over
//! the global one, which wins over the built-in text ([`strings`]).

use std::collections::BTreeMap;
use std::sync::LazyLock;

/// A language the hosted pages are written in (matching Keycloak 26.8.4's
/// 41 login theme locales).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Locale {
    #[serde(rename = "en")]
    En,
    #[serde(rename = "ar")]
    Ar,
    #[serde(rename = "az")]
    Az,
    #[serde(rename = "ca")]
    Ca,
    #[serde(rename = "cs")]
    Cs,
    #[serde(rename = "da")]
    Da,
    #[serde(rename = "de")]
    De,
    #[serde(rename = "el")]
    El,
    #[serde(rename = "es")]
    Es,
    #[serde(rename = "eu")]
    Eu,
    #[serde(rename = "fa")]
    Fa,
    #[serde(rename = "fi")]
    Fi,
    #[serde(rename = "fr")]
    Fr,
    #[serde(rename = "hr")]
    Hr,
    #[serde(rename = "hu")]
    Hu,
    #[serde(rename = "hy")]
    Hy,
    #[serde(rename = "id")]
    Id,
    #[serde(rename = "it")]
    It,
    #[serde(rename = "ja")]
    Ja,
    #[serde(rename = "ka")]
    Ka,
    #[serde(rename = "kk")]
    Kk,
    #[serde(rename = "ko")]
    Ko,
    #[serde(rename = "ky")]
    Ky,
    #[serde(rename = "lt")]
    Lt,
    #[serde(rename = "lv")]
    Lv,
    #[serde(rename = "nl")]
    Nl,
    #[serde(rename = "no")]
    No,
    #[serde(rename = "pl")]
    Pl,
    #[serde(rename = "pt")]
    Pt,
    #[serde(rename = "pt-BR")]
    PtBr,
    #[serde(rename = "ro")]
    Ro,
    #[serde(rename = "ru")]
    Ru,
    #[serde(rename = "sk")]
    Sk,
    #[serde(rename = "sl")]
    Sl,
    #[serde(rename = "sv")]
    Sv,
    #[serde(rename = "th")]
    Th,
    #[serde(rename = "tr")]
    Tr,
    #[serde(rename = "uk")]
    Uk,
    #[serde(rename = "vi")]
    Vi,
    #[serde(rename = "zh-Hans")]
    ZhHans,
    #[serde(rename = "zh-Hant")]
    ZhHant,
}

impl Locale {
    pub const ALL: [Locale; 41] = [
        Locale::En,
        Locale::Ar,
        Locale::Az,
        Locale::Ca,
        Locale::Cs,
        Locale::Da,
        Locale::De,
        Locale::El,
        Locale::Es,
        Locale::Eu,
        Locale::Fa,
        Locale::Fi,
        Locale::Fr,
        Locale::Hr,
        Locale::Hu,
        Locale::Hy,
        Locale::Id,
        Locale::It,
        Locale::Ja,
        Locale::Ka,
        Locale::Kk,
        Locale::Ko,
        Locale::Ky,
        Locale::Lt,
        Locale::Lv,
        Locale::Nl,
        Locale::No,
        Locale::Pl,
        Locale::Pt,
        Locale::PtBr,
        Locale::Ro,
        Locale::Ru,
        Locale::Sk,
        Locale::Sl,
        Locale::Sv,
        Locale::Th,
        Locale::Tr,
        Locale::Uk,
        Locale::Vi,
        Locale::ZhHans,
        Locale::ZhHant,
    ];

    /// The canonical BCP-47 tag (`lang` attribute, settings keys).
    pub fn tag(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Ar => "ar",
            Locale::Az => "az",
            Locale::Ca => "ca",
            Locale::Cs => "cs",
            Locale::Da => "da",
            Locale::De => "de",
            Locale::El => "el",
            Locale::Es => "es",
            Locale::Eu => "eu",
            Locale::Fa => "fa",
            Locale::Fi => "fi",
            Locale::Fr => "fr",
            Locale::Hr => "hr",
            Locale::Hu => "hu",
            Locale::Hy => "hy",
            Locale::Id => "id",
            Locale::It => "it",
            Locale::Ja => "ja",
            Locale::Ka => "ka",
            Locale::Kk => "kk",
            Locale::Ko => "ko",
            Locale::Ky => "ky",
            Locale::Lt => "lt",
            Locale::Lv => "lv",
            Locale::Nl => "nl",
            Locale::No => "no",
            Locale::Pl => "pl",
            Locale::Pt => "pt",
            Locale::PtBr => "pt-BR",
            Locale::Ro => "ro",
            Locale::Ru => "ru",
            Locale::Sk => "sk",
            Locale::Sl => "sl",
            Locale::Sv => "sv",
            Locale::Th => "th",
            Locale::Tr => "tr",
            Locale::Uk => "uk",
            Locale::Vi => "vi",
            Locale::ZhHans => "zh-Hans",
            Locale::ZhHant => "zh-Hant",
        }
    }

    /// HTML text direction (`rtl` for Arabic and Persian, `ltr` for all others).
    pub fn dir(self) -> &'static str {
        match self {
            Locale::Ar | Locale::Fa => "rtl",
            _ => "ltr",
        }
    }

    /// Native display name for language switchers.
    pub fn native_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::Ar => "العربية",
            Locale::Az => "Azərbaycan dili",
            Locale::Ca => "Català",
            Locale::Cs => "Čeština",
            Locale::Da => "Dansk",
            Locale::De => "Deutsch",
            Locale::El => "Ελληνικά",
            Locale::Es => "Español",
            Locale::Eu => "Euskara",
            Locale::Fa => "فارسی",
            Locale::Fi => "Suomi",
            Locale::Fr => "Français",
            Locale::Hr => "Hrvatski",
            Locale::Hu => "Magyar",
            Locale::Hy => "Հայերեն",
            Locale::Id => "Bahasa Indonesia",
            Locale::It => "Italiano",
            Locale::Ja => "日本語",
            Locale::Ka => "ქართული",
            Locale::Kk => "Қазақша",
            Locale::Ko => "한국어",
            Locale::Ky => "Кыргызча",
            Locale::Lt => "Lietuvių",
            Locale::Lv => "Latviešu",
            Locale::Nl => "Nederlands",
            Locale::No => "Norsk",
            Locale::Pl => "Polski",
            Locale::Pt => "Português",
            Locale::PtBr => "Português (Brasil)",
            Locale::Ro => "Română",
            Locale::Ru => "Русский",
            Locale::Sk => "Slovenčina",
            Locale::Sl => "Slovenščina",
            Locale::Sv => "Svenska",
            Locale::Th => "ไทย",
            Locale::Tr => "Türkçe",
            Locale::Uk => "Українська",
            Locale::Vi => "Tiếng Việt",
            Locale::ZhHans => "简体中文",
            Locale::ZhHant => "繁體中文",
        }
    }

    /// Sibling fallback within the same macrolanguage when a realm only offers
    /// one regional/script variant (e.g. `pt` <-> `pt-BR`, `zh-Hans` <-> `zh-Hant`).
    pub fn sibling(self) -> Option<Locale> {
        match self {
            Locale::Pt => Some(Locale::PtBr),
            Locale::PtBr => Some(Locale::Pt),
            Locale::ZhHans => Some(Locale::ZhHant),
            Locale::ZhHant => Some(Locale::ZhHans),
            _ => None,
        }
    }

    /// The supported locale a BCP-47 or underscore tag asks for:
    /// - `pt_BR` / `pt-BR` -> `PtBr`, `pt` / `pt-PT` -> `Pt`
    /// - `zh_CN` / `zh-CN` / `zh_Hans` / `zh-Hans` / `zh-SG` / `zh` -> `ZhHans`
    /// - `zh_TW` / `zh-TW` / `zh_Hant` / `zh-Hant` / `zh-HK` / `zh-MO` -> `ZhHant`
    /// - `nb` / `nn` -> `No`, `in` -> `Id`
    pub fn from_tag(tag: &str) -> Option<Locale> {
        let mut subtags = tag
            .trim()
            .split(['-', '_'])
            .filter(|part| !part.is_empty())
            .map(str::to_ascii_lowercase);
        let primary = subtags.next()?;
        let rest: Vec<String> = subtags.collect();
        match primary.as_str() {
            "en" => Some(Locale::En),
            "ar" => Some(Locale::Ar),
            "az" => Some(Locale::Az),
            "ca" => Some(Locale::Ca),
            "cs" => Some(Locale::Cs),
            "da" => Some(Locale::Da),
            "de" => Some(Locale::De),
            "el" => Some(Locale::El),
            "es" => Some(Locale::Es),
            "eu" => Some(Locale::Eu),
            "fa" => Some(Locale::Fa),
            "fi" => Some(Locale::Fi),
            "fr" => Some(Locale::Fr),
            "hr" => Some(Locale::Hr),
            "hu" => Some(Locale::Hu),
            "hy" => Some(Locale::Hy),
            "id" | "in" => Some(Locale::Id),
            "it" => Some(Locale::It),
            "ja" => Some(Locale::Ja),
            "ka" => Some(Locale::Ka),
            "kk" => Some(Locale::Kk),
            "ko" => Some(Locale::Ko),
            "ky" => Some(Locale::Ky),
            "lt" => Some(Locale::Lt),
            "lv" => Some(Locale::Lv),
            "nl" => Some(Locale::Nl),
            "no" | "nb" | "nn" => Some(Locale::No),
            "pl" => Some(Locale::Pl),
            "pt" => {
                if rest.iter().any(|s| s == "br") {
                    Some(Locale::PtBr)
                } else {
                    Some(Locale::Pt)
                }
            }
            "ro" => Some(Locale::Ro),
            "ru" => Some(Locale::Ru),
            "sk" => Some(Locale::Sk),
            "sl" => Some(Locale::Sl),
            "sv" => Some(Locale::Sv),
            "th" => Some(Locale::Th),
            "tr" => Some(Locale::Tr),
            "uk" => Some(Locale::Uk),
            "vi" => Some(Locale::Vi),
            "zh" => {
                if rest
                    .iter()
                    .any(|s| matches!(s.as_str(), "hant" | "tw" | "hk" | "mo"))
                {
                    Some(Locale::ZhHant)
                } else {
                    Some(Locale::ZhHans)
                }
            }
            _ => None,
        }
    }

    /// Exact settings-key spelling (canonical BCP-47 tag such as `en`, `pt-BR`, `zh-Hans`).
    pub fn parse_exact(tag: &str) -> Option<Locale> {
        Locale::ALL.into_iter().find(|locale| locale.tag() == tag)
    }

    /// Match `tag` against `offered`, falling back to a sibling variant when
    /// only one variant of the same macrolanguage is offered (e.g. `pt` -> `pt-BR`).
    pub fn match_offered(offered: &[Locale], tag: &str) -> Option<Locale> {
        let locale = Locale::from_tag(tag)?;
        if offered.contains(&locale) {
            return Some(locale);
        }
        locale.sibling().filter(|sib| offered.contains(sib))
    }
}

/// The page locale, one of `offered`: `ui_locales` first (space-separated, in
/// preference order), then `Accept-Language` by quality.
pub fn negotiate(
    offered: &[Locale],
    ui_locales: &[String],
    accept_language: Option<&str>,
) -> Option<Locale> {
    let one_of = |tag: &str| Locale::match_offered(offered, tag);
    if let Some(locale) = ui_locales.iter().find_map(|tag| one_of(tag)) {
        return Some(locale);
    }
    let mut ranked: Vec<(f32, usize, Locale)> = accept_language
        .unwrap_or_default()
        .split(',')
        .enumerate()
        .filter_map(|(index, entry)| {
            let mut parts = entry.split(';');
            let locale = one_of(parts.next()?)?;
            let quality = parts
                .find_map(|param| param.trim().strip_prefix("q="))
                .and_then(|q| q.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            (quality > 0.0).then_some((quality, index, locale))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    ranked.first().map(|(_, _, locale)| *locale)
}

/// Every string key and its built-in English and Portuguese text.
pub const KEYS: &[(&str, &str, &str)] = &[
    ("login.title", "Sign in", "Entrar"),
    ("login.heading", "Sign in", "Entrar"),
    ("login.continue_to", "to continue to", "para continuar em"),
    ("login.email", "Email", "E-mail"),
    ("login.username", "Username", "Nome de usuário"),
    (
        "login.username_or_email",
        "Username or email",
        "Nome de usuário ou e-mail",
    ),
    ("login.password", "Password", "Senha"),
    ("login.remember_me", "Remember me", "Lembrar de mim"),
    ("login.submit", "Sign in", "Entrar"),
    ("login.continue", "Continue", "Continuar"),
    ("login.change_user", "Change user", "Trocar usuário"),
    (
        "login.passkey",
        "Sign in with a passkey",
        "Entrar com uma chave de acesso",
    ),
    ("login.or", "or", "ou"),
    ("login.continue_with", "Continue with", "Continuar com"),
    ("login.forgot_password", "Forgot password?", "Esqueceu a senha?"),
    ("login.register", "Create an account", "Criar uma conta"),
    ("register.title", "Create an account", "Criar uma conta"),
    ("register.heading", "Create an account", "Criar uma conta"),
    ("register.username", "Username", "Nome de usuário"),
    ("register.email", "Email", "E-mail"),
    ("register.first_name", "First name", "Nome"),
    ("register.last_name", "Last name", "Sobrenome"),
    ("register.password", "Password", "Senha"),
    ("register.password_confirm", "Confirm password", "Confirme a senha"),
    ("register.submit", "Register", "Cadastrar"),
    ("register.sign_in", "Back to sign in", "Voltar ao login"),
    (
        "register.error",
        "Registration could not be completed. Check the fields and password rules, then try again.",
        "Não foi possível concluir o cadastro. Confira os campos e as regras de senha e tente novamente.",
    ),
    (
        "login.notice.reset_sent",
        "If the account exists and has an email, you will soon get a message with what to do next.",
        "Se a conta existir e tiver um e-mail, você receberá em breve uma mensagem com os próximos passos.",
    ),
    (
        "login.notice.password_changed",
        "Your password was changed. Sign in with the new one.",
        "Sua senha foi alterada. Entre com a nova.",
    ),
    (
        "login.error.credentials",
        "Wrong username or password.",
        "Usuário ou senha incorretos.",
    ),
    (
        "login.error.rate_limited",
        "Too many attempts. Wait a few minutes and try again.",
        "Muitas tentativas. Aguarde alguns minutos e tente novamente.",
    ),
    (
        "login.error.unavailable",
        "Sign-in is temporarily unavailable. Try again shortly.",
        "O login está temporariamente indisponível. Tente novamente em instantes.",
    ),
    (
        "login.error.account",
        "This account cannot sign in to this application.",
        "Esta conta não pode entrar neste aplicativo.",
    ),
    (
        "login.error.provider_cancelled",
        "The sign-in was cancelled. Try again or choose another way to sign in.",
        "O login foi cancelado. Tente novamente ou escolha outra forma de entrar.",
    ),
    (
        "login.error.provider",
        "The identity provider could not sign you in. Try again or choose another way to sign in.",
        "O provedor de identidade não conseguiu fazer o login. Tente novamente ou escolha outra forma de entrar.",
    ),
    ("mfa.title", "Two-step verification", "Verificação em duas etapas"),
    ("mfa.heading", "Enter your code", "Digite seu código"),
    (
        "mfa.help",
        "Open your authenticator app and enter the 6-digit code, or use one of your backup codes.",
        "Abra seu aplicativo autenticador e digite o código de 6 dígitos, ou use um dos seus códigos de backup.",
    ),
    ("mfa.code", "Verification code", "Código de verificação"),
    ("mfa.device_unnamed", "Unnamed device", "Dispositivo sem nome"),
    ("mfa.submit", "Verify", "Verificar"),
    ("mfa.webauthn", "Use your security key", "Use sua chave de segurança"),
    ("mfa.error.code", "That code is not valid.", "Esse código não é válido."),
    ("mfa.error.webauthn", "Passkey verification failed.", "A verificação com passkey falhou."),
    (
        "mfa.error.expired",
        "This sign-in has expired. Start again.",
        "Este login expirou. Comece novamente.",
    ),
    ("organization.title", "Choose an organization", "Escolha uma organização"),
    ("organization.heading", "Choose an organization", "Escolha uma organização"),
    (
        "organization.help",
        "Your account belongs to more than one organization. Which one do you want to use?",
        "Sua conta pertence a mais de uma organização. Qual delas você quer usar?",
    ),
    (
        "organization.error.not_member",
        "Your account is not a member of the requested organization. Choose one of yours.",
        "Sua conta não é membro da organização solicitada. Escolha uma das suas.",
    ),
    ("organization.role", "Role", "Papel"),
    ("consent.title", "Authorize access", "Autorizar acesso"),
    ("consent.heading", "wants to access your account", "quer acessar sua conta"),
    ("consent.as", "Signed in as", "Conectado como"),
    ("consent.in_organization", "in", "em"),
    (
        "consent.scopes_heading",
        "This will allow it to:",
        "Isso vai permitir que o aplicativo:",
    ),
    ("consent.approve", "Allow", "Permitir"),
    ("consent.deny", "Deny", "Negar"),
    ("consent.domain", "Domain", "Domínio"),
    ("consent.policy", "Privacy policy", "Política de privacidade"),
    ("consent.tos", "Terms of service", "Termos de uso"),
    (
        "consent.unverified",
        "Make sure you trust this application before allowing access.",
        "Verifique se você confia neste aplicativo antes de permitir o acesso.",
    ),
    ("scope.openid", "Confirm your identity", "Confirmar sua identidade"),
    (
        "scope.profile",
        "See your name and basic profile",
        "Ver seu nome e perfil básico",
    ),
    ("scope.email", "See your email address", "Ver seu endereço de e-mail"),
    ("scope.address", "See your postal address", "Ver seu endereço postal"),
    ("scope.phone", "See your phone number", "Ver seu número de telefone"),
    (
        "scope.offline_access",
        "Keep access while you are not using it",
        "Manter o acesso enquanto você não estiver usando",
    ),
    (
        "scope.organizations",
        "See which of your organizations you can use it in",
        "Ver em quais das suas organizações você pode usá-lo",
    ),
    ("scope.api", "Use the API permission", "Usar a permissão de API"),
    ("error.title", "Something went wrong", "Algo deu errado"),
    ("error.heading", "We could not complete this request", "Não foi possível concluir esta solicitação"),
    (
        "error.help",
        "Go back to the application and try again. If the problem continues, contact its support.",
        "Volte ao aplicativo e tente novamente. Se o problema continuar, entre em contato com o suporte dele.",
    ),
    ("error.code_label", "Error code", "Código do erro"),
    (
        "error.back_to_app",
        "Back to application",
        "Voltar ao aplicativo",
    ),
    (
        "error.invalid_request",
        "The application sent an invalid request.",
        "O aplicativo enviou uma solicitação inválida.",
    ),
    (
        "error.sign_in_not_yet",
        "This organization does not accept sign-ins yet. Contact its administrator.",
        "Esta organização ainda não aceita entradas. Fale com quem a administra.",
    ),
    (
        "error.invalid_client",
        "This application is not registered here.",
        "Este aplicativo não está registrado aqui.",
    ),
    (
        "error.invalid_redirect_uri",
        "The application asked to return to an address that is not registered.",
        "O aplicativo pediu para voltar a um endereço que não está registrado.",
    ),
    (
        "error.update_email_token",
        "This email confirmation link is invalid, expired, or was already used.",
        "Este link de confirmação de e-mail é inválido, expirou ou já foi usado.",
    ),
    (
        "error.registration_not_allowed",
        "Registration is not allowed here: accounts join by invitation.",
        "O cadastro não é permitido aqui: as contas entram por convite.",
    ),
    (
        "error.interaction_expired",
        "This sign-in page has expired. Go back to the application and start again.",
        "Esta página de login expirou. Volte ao aplicativo e comece novamente.",
    ),
    (
        "error.invalid_request_uri",
        "This authorization request has expired, was already used, or belongs to another application. Go back to the application and start again.",
        "Esta solicitação de autorização expirou, já foi usada ou pertence a outro aplicativo. Volte ao aplicativo e comece novamente.",
    ),
    (
        "error.sign_in_elsewhere",
        "Your organization asks you for something first. Sign in from one of its applications.",
        "Sua organização pede algo antes. Entre por um dos aplicativos dela.",
    ),
    ("error.access_denied", "Access was denied.", "O acesso foi negado."),
    ("error.server_error", "An unexpected error occurred.", "Ocorreu um erro inesperado."),
    ("form_post.title", "Continue", "Continuar"),
    ("form_post.continue", "Continue", "Continuar"),
    (
        "form_post.help",
        "If the application does not open by itself, select Continue.",
        "Se o aplicativo não abrir sozinho, selecione Continuar.",
    ),
    ("device.title", "Connect a device", "Conectar um dispositivo"),
    ("device.heading", "Connect a device", "Conectar um dispositivo"),
    (
        "device.help",
        "Enter the code shown on your device.",
        "Digite o código mostrado no seu dispositivo.",
    ),
    (
        "device.confirm_help",
        "Check that this code matches the one on your device, then continue.",
        "Confira se este código é o mesmo do seu dispositivo e continue.",
    ),
    ("device.code", "Code", "Código"),
    ("device.submit", "Continue", "Continuar"),
    ("device.confirm", "Confirm and continue", "Confirmar e continuar"),
    (
        "device.warning",
        "Continue only if you started this on a device that is in front of you. Never enter a code someone sent you.",
        "Continue só se você iniciou isto em um dispositivo que está à sua frente. Nunca digite um código que alguém lhe enviou.",
    ),
    (
        "device.error.code",
        "That code is not valid or has expired. Check the code on your device.",
        "Esse código não é válido ou expirou. Confira o código no seu dispositivo.",
    ),
    (
        "device.error.rate_limited",
        "Too many attempts. Wait a few minutes and try again.",
        "Muitas tentativas. Aguarde alguns minutos e tente novamente.",
    ),
    (
        "device.error.disabled",
        "Connecting devices is not available here.",
        "A conexão de dispositivos não está disponível aqui.",
    ),
    (
        "consent.device_heading",
        "You are signing in a device.",
        "Você está conectando um dispositivo.",
    ),
    (
        "consent.device_warning",
        "Allow only if you started this on a device you own and it shows this code:",
        "Permita só se você iniciou isto em um dispositivo seu e ele mostra este código:",
    ),
    ("details.heading", "What it asks for:", "O que ele pede:"),
    ("approve.title", "Approve a request", "Aprovar uma solicitação"),
    ("approve.heading", "is asking for your approval", "está pedindo sua aprovação"),
    ("approve.agent", "Agent", "Agente"),
    (
        "approve.binding_message",
        "The app or device asking should show this code:",
        "O aplicativo ou dispositivo que pede deve mostrar este código:",
    ),
    ("approve.approve", "Approve", "Aprovar"),
    ("approve.deny", "Decline", "Recusar"),
    ("approve.expires", "This request expires at", "Esta solicitação expira em"),
    (
        "approve.unexpected",
        "If you did not expect this request, decline it.",
        "Se você não esperava esta solicitação, recuse-a.",
    ),
    (
        "approve.error.unknown",
        "This request does not exist or was removed.",
        "Esta solicitação não existe ou foi removida.",
    ),
    (
        "approve.error.signin",
        "The account you signed in with cannot decide this request.",
        "A conta com que você entrou não pode decidir esta solicitação.",
    ),
    ("action.title", "Account", "Conta"),
    ("action.cancel", "Cancel", "Cancelar"),
    ("action.submit", "Submit", "Enviar"),
    ("action.UPDATE_PASSWORD.heading", "Update password", "Atualizar senha"),
    ("action.password_new", "New password", "Nova senha"),
    (
        "action.password_expired",
        "Your password has expired. Choose a new one to continue.",
        "Sua senha expirou. Escolha uma nova para continuar.",
    ),
    (
        "action.password_demanded",
        "Choose a new password to continue.",
        "Escolha uma nova senha para continuar.",
    ),
    ("action.password_confirm", "Confirm password", "Confirmar senha"),
    ("action.logout_sessions", "Sign out from other devices", "Sair dos outros dispositivos"),
    ("action.error.password_mismatch", "Passwords don't match.", "As senhas não coincidem."),
    (
        "action.error.password_weak",
        "Choose a password of at least 8 characters.",
        "Escolha uma senha com pelo menos 8 caracteres.",
    ),
    (
        "action.error.password_refused",
        "Your organization's directory does not accept this password.",
        "O diretório da sua organização não aceita esta senha.",
    ),
    ("action.UPDATE_PROFILE.heading", "Update account information", "Atualizar informações da conta"),
    ("action.username", "Username", "Nome de usuário"),
    ("action.first_name", "First name", "Nome"),
    ("action.last_name", "Last name", "Sobrenome"),
    ("action.email", "Email", "E-mail"),
    ("action.error.email", "Enter a valid email address.", "Digite um e-mail válido."),
    ("action.error.username", "This username cannot be used.", "Este nome de usuário não pode ser usado."),
    ("action.error.username_taken", "This username is already taken.", "Este nome de usuário já está em uso."),
    ("action.error.profile", "These details could not be saved.", "Não foi possível salvar estes dados."),
    ("login.continue_sso", "Continue with organization SSO", "Continuar com SSO da organização"),
    ("broker.review.title", "Review account information", "Revisar informações da conta"),
    ("broker.review.heading", "Review your profile", "Revise seu perfil"),
    ("broker.review.subtitle", "Complete your account details from", "Complete os dados da sua conta de"),
    ("broker.review.username", "Username", "Nome de usuário"),
    ("broker.review.email", "Email", "E-mail"),
    ("broker.review.first_name", "First name", "Nome"),
    ("broker.review.last_name", "Last name", "Sobrenome"),
    ("broker.review.submit", "Continue", "Continuar"),
    ("broker.confirm_link.title", "Confirm account link", "Confirmar vinculação de conta"),
    ("broker.confirm_link.heading", "Confirm account link", "Confirmar vinculação de conta"),
    ("broker.confirm_link.subtitle", "Sign in with your existing password to link", "Entre com sua senha atual para vincular"),
    ("broker.confirm_link.password", "Password", "Senha"),
    ("broker.confirm_link.mfa_code", "Authenticator code", "Código do autenticador"),
    ("broker.confirm_link.submit", "Verify and link account", "Verificar e vincular conta"),
    ("broker.error.invalid_profile", "Please enter a valid email, first name, last name, and username.", "Informe um e-mail, nome, sobrenome e nome de usuário válidos."),
    ("broker.error.email_taken", "An account with this email already exists.", "Já existe uma conta com este e-mail."),
    ("account.title", "Account management", "Gerenciamento de conta"),
    ("account.heading", "Account", "Conta"),
    ("account.signed_in_as", "Signed in as", "Conectado como"),
    ("account.back_to", "Back to", "Voltar para"),
    ("account.nav", "Account sections", "Seções da conta"),
    ("account.tab.personal_info", "Personal info", "Informações pessoais"),
    ("account.tab.signing_in", "Signing in", "Acesso"),
    ("account.tab.device_activity", "Device activity", "Atividade de dispositivos"),
    ("account.tab.linked_accounts", "Linked accounts", "Contas vinculadas"),
    ("account.save", "Save", "Salvar"),
    ("account.remove", "Remove", "Remover"),
    ("account.sign_out", "Sign out", "Sair"),
    ("account.login.heading", "Sign in to your account", "Entrar na sua conta"),
    ("account.login.subtitle", "Sign in to manage your profile, credentials, devices, and linked accounts.", "Entre para gerenciar seu perfil, credenciais, dispositivos e contas vinculadas."),
    ("account.password.heading", "Password", "Senha"),
    ("account.password.set", "A password is set on this account.", "Esta conta possui uma senha configurada."),
    ("account.password.none", "No local password is set on this account.", "Nenhuma senha local está configurada nesta conta."),
    ("account.password.current", "Current password", "Senha atual"),
    ("account.password.submit", "Update password", "Atualizar senha"),
    ("account.totp.heading", "Authenticator app (TOTP)", "Aplicativo autenticador (TOTP)"),
    ("account.totp.enabled", "Two-factor authenticator app is enabled.", "O aplicativo autenticador em duas etapas está ativado."),
    ("account.totp.disabled", "No authenticator app is configured.", "Nenhum aplicativo autenticador está configurado."),
    ("account.totp.setup", "Set up authenticator app", "Configurar aplicativo autenticador"),
    ("account.totp.confirm", "Activate authenticator app", "Ativar aplicativo autenticador"),
    ("account.totp.add", "Add another authenticator app", "Adicionar outro aplicativo autenticador"),
    ("account.totp.rename", "Rename", "Renomear"),
    ("account.totp.disable", "Disable authenticator app", "Desativar aplicativo autenticador"),
    ("account.passkeys.heading", "Passkeys and security keys", "Chaves de acesso e segurança"),
    ("account.passkeys.none", "No passkeys or security keys are registered.", "Nenhuma chave de acesso ou segurança cadastrada."),
    ("account.sessions.current", "Current", "Atual"),
    ("account.sessions.sign_out", "Sign out", "Encerrar"),
    ("account.sessions.sign_out_others", "Sign out all other sessions", "Encerrar todas as outras sessões"),
    ("account.linked.not_connected", "Not linked", "Não vinculada"),
    ("account.linked.unlink", "Unlink", "Desvincular"),
    ("account.linked.none", "No identity providers are configured for this realm.", "Nenhum provedor de identidade está configurado para este realm."),
    ("account.notice.profile_saved", "Your profile has been updated.", "Seu perfil foi atualizado."),
    ("account.notice.password_updated", "Your password has been updated and other sessions were signed out.", "Sua senha foi atualizada e as outras sessões foram encerradas."),
    ("account.notice.totp_renamed", "The device has a new name.", "O dispositivo tem um novo nome."),
    ("account.notice.totp_enabled", "Your authenticator app has been enabled.", "Seu aplicativo autenticador foi ativado."),
    ("account.notice.totp_disabled", "Your authenticator app has been disabled.", "Seu aplicativo autenticador foi desativado."),
    ("account.notice.passkey_removed", "The passkey has been removed.", "A chave de acesso foi removida."),
    ("account.notice.session_revoked", "The session has been signed out.", "A sessão foi encerrada."),
    ("account.notice.sessions_revoked", "All other sessions have been signed out.", "Todas as outras sessões foram encerradas."),
    ("account.notice.unlinked", "The identity provider has been unlinked.", "O provedor de identidade foi desvinculado."),
    ("account.error.csrf", "Your request could not be verified. Reload the page and try again.", "Sua solicitação não pôde ser verificada. Recarregue a página e tente novamente."),
    ("account.error.profile_readonly_username", "Your username cannot be changed in this realm.", "Seu nome de usuário não pode ser alterado neste realm."),
    ("account.error.current_password", "Your current password is incorrect.", "Sua senha atual está incorreta."),
    ("account.error.mfa_required", "Two-factor authentication is required by this realm.", "A autenticação em duas etapas é obrigatória neste realm."),
    ("account.error.sole_credential", "You cannot remove your only remaining sign-in method.", "Você não pode remover seu único método de acesso restante."),
    ("account.error.passkey_not_found", "That passkey was not found.", "Essa chave de acesso não foi encontrada."),
    ("account.error.session_not_found", "That session was not found.", "Essa sessão não foi encontrada."),
    ("account.error.unlink_failed", "That identity provider could not be unlinked.", "Não foi possível desvincular este provedor de identidade."),
    ("account.error.federated", "This action is not available for a federated session.", "Esta ação não está disponível para uma sessão federada."),
    ("broker.error.username_taken", "This username is already taken.", "Este nome de usuário já está em uso."),
    ("broker.error.confirm_link_credentials", "Invalid password. Your account was not linked.", "Senha inválida. Sua conta não foi vinculada."),
    ("action.UPDATE_EMAIL.heading", "Update your email", "Atualizar seu e-mail"),
    (
        "action.update_email_confirm",
        "Confirm the new address to finish updating your account.",
        "Confirme o novo endereço para concluir a atualização da sua conta.",
    ),
    ("action.update_email_submit", "Confirm new email", "Confirmar novo e-mail"),
    (
        "action.update_email_help",
        "Enter the new address. We will send it a single-use confirmation link. Sign in again after confirming it.",
        "Digite o novo endereço. Enviaremos um link de confirmação de uso único. Entre novamente após confirmá-lo.",
    ),
    ("action.VERIFY_EMAIL.heading", "Verify your email", "Verificar seu e-mail"),
    ("action.email_sent", "Enter the code we sent to:", "Digite o código que enviamos para:"),
    ("action.email_code", "Code", "Código"),
    ("action.email_resend", "Send another code", "Enviar outro código"),
    ("action.email_sent_again", "We sent you a new code.", "Enviamos um novo código."),
    (
        "action.error.email_code",
        "Wrong or expired code.",
        "Código errado ou expirado.",
    ),
    (
        "action.error.email_tries",
        "Too many tries. Sign in again later.",
        "Tentativas demais. Entre de novo mais tarde.",
    ),
    (
        "action.error.email_limit",
        "Too many codes were sent. Try again later.",
        "Muitos códigos foram enviados. Tente de novo mais tarde.",
    ),
    (
        "action.error.email_not_sent",
        "The code could not be sent. Try again later.",
        "Não foi possível enviar o código. Tente de novo mais tarde.",
    ),
    ("action.CONFIGURE_TOTP.heading", "Mobile authenticator setup", "Configurar autenticador"),
    (
        "action.totp_help",
        "Scan the QR code or add this key to your authenticator app, then enter the code it shows.",
        "Escaneie o código QR ou adicione esta chave ao seu aplicativo autenticador e digite o código que ele mostrar.",
    ),
    (
        "action.totp_qr_label",
        "QR code for authenticator app setup",
        "Código QR para configuração do aplicativo autenticador",
    ),
    ("action.totp_code", "One-time code", "Código de uso único"),
    ("action.totp_label", "Device name", "Nome do dispositivo"),
    ("action.totp_type", "Type", "Tipo"),
    ("action.totp_algorithm", "Algorithm", "Algoritmo"),
    ("action.totp_digits", "Digits", "Dígitos"),
    ("action.totp_period", "Interval in seconds", "Intervalo em segundos"),
    ("action.totp_counter", "Counter", "Contador"),
    (
        "action.error.totp_label",
        "Give this device a name that none of your other devices has.",
        "Dê a este dispositivo um nome que nenhum outro dispositivo seu tenha.",
    ),
    ("action.error.totp", "Invalid authenticator code.", "Código do autenticador inválido."),
    ("action.webauthn-register.heading", "Register passkey", "Registrar chave de acesso"),
    (
        "action.webauthn_help",
        "Use your security key or device biometric to register a passkey.",
        "Use sua chave de segurança ou biometria do dispositivo para registrar uma chave de acesso.",
    ),
    ("action.webauthn_label", "Passkey name", "Nome da chave de acesso"),
    (
        "action.error.webauthn",
        "Passkey registration failed. Please try again.",
        "Falha ao registrar a chave de acesso. Tente novamente.",
    ),
    ("action.TERMS_AND_CONDITIONS.heading", "Terms and Conditions", "Termos e condições"),
    (
        "action.terms_text",
        "You must accept the terms and conditions to continue.",
        "Você precisa aceitar os termos e condições para continuar.",
    ),
    ("action.error.choose", "Choose an answer to continue.", "Escolha uma resposta para continuar."),
    ("action.accept", "Accept", "Aceitar"),
    ("action.decline", "Decline", "Recusar"),
    ("action.delete_account.heading", "Delete Account", "Excluir conta"),
    (
        "action.delete_warning",
        "Deleting your account removes all your data and signs you out immediately. This cannot be undone.",
        "Excluir sua conta remove todos os seus dados e encerra sua sessão na hora. Isso não pode ser desfeito.",
    ),
    ("action.delete_confirm", "Confirm", "Confirmar"),
    (
        "action.error.delete",
        "Your account could not be deleted.",
        "Não foi possível excluir sua conta.",
    ),
    ("action.deleted.heading", "Account deleted", "Conta excluída"),
    ("action.deleted", "Your account has been deleted.", "Sua conta foi excluída."),
    ("result.title", "Done", "Pronto"),
    ("result.updateEmail.approved.heading", "Email updated", "E-mail atualizado"),
    (
        "result.updateEmail.approved",
        "Your new address is verified. Sign in again.",
        "Seu novo endereço foi verificado. Entre novamente.",
    ),
    ("result.device.title", "Device Login", "Login por dispositivo"),
    (
        "result.device.approved.heading",
        "Device Login Successful",
        "Login por dispositivo bem-sucedido",
    ),
    (
        "result.device.approved",
        "You may close this browser window and go back to your device.",
        "Você pode fechar esta janela do navegador e voltar ao seu dispositivo.",
    ),
    (
        "result.device.denied.heading",
        "Device Login Failed",
        "Falha no login por dispositivo",
    ),
    (
        "result.device.denied",
        "Consent denied for connecting the device.",
        "Consentimento negado para conectar o dispositivo.",
    ),
    (
        "result.device.expired.heading",
        "Device Login Failed",
        "Falha no login por dispositivo",
    ),
    (
        "result.device.expired",
        "The code has expired. Please go back to your device and try connecting again.",
        "O código expirou. Por favor, volte ao seu dispositivo e tente conectar novamente.",
    ),
    (
        "result.device.failed.heading",
        "Device Login Failed",
        "Falha no login por dispositivo",
    ),
    (
        "result.device.failed",
        "You may close this browser window and go back to your device and try connecting again.",
        "Você pode fechar esta janela do navegador, voltar ao seu dispositivo e tentar conectar novamente.",
    ),
    ("result.approval.approved.heading", "Approved", "Aprovado"),
    (
        "result.approval.approved",
        "The application has been told. You can close this page.",
        "O aplicativo foi avisado. Você pode fechar esta página.",
    ),
    ("result.approval.denied.heading", "Declined", "Recusado"),
    (
        "result.approval.denied",
        "The application has been told you declined. You can close this page.",
        "O aplicativo foi avisado da sua recusa. Você pode fechar esta página.",
    ),
    ("result.approval.expired.heading", "This request is closed", "Esta solicitação está encerrada"),
    (
        "result.approval.expired",
        "It was already decided, or it expired.",
        "Ela já foi decidida, ou expirou.",
    ),
    ("reset.title", "Reset password", "Redefinir senha"),
    ("reset.heading", "Forgot your password?", "Esqueceu sua senha?"),
    (
        "reset.help",
        "Enter what you sign in with, and we will send you a link to choose a new password.",
        "Digite o que você usa para entrar e enviaremos um link para escolher uma nova senha.",
    ),
    ("reset.submit", "Send link", "Enviar link"),
    ("reset.back", "Back to sign in", "Voltar para entrar"),
    ("reset.error.name", "Enter your username or email.", "Digite seu nome de usuário ou e-mail."),
    ("reset.new.heading", "Choose a new password", "Escolha uma nova senha"),
    ("reset.new.help", "For the account of", "Para a conta de"),
    (
        "reset.new.signs_out",
        "This signs the account out everywhere.",
        "Isso encerra todas as sessões da conta.",
    ),
    ("reset.new.submit", "Save password", "Salvar senha"),
    (
        "error.reset_not_allowed",
        "A forgotten password cannot be reset here. Ask an administrator.",
        "Aqui não é possível redefinir uma senha esquecida. Fale com um administrador.",
    ),
    (
        "error.reset_link",
        "This link is no longer valid: it was used, it expired, or a newer one was sent. Ask for another one.",
        "Este link não é mais válido: foi usado, expirou ou um mais novo foi enviado. Peça outro.",
    ),
    ("result.password.approved.heading", "Your password was changed", "Sua senha foi alterada"),
    (
        "result.password.approved",
        "You can close this page and sign in with the new password.",
        "Você pode fechar esta página e entrar com a nova senha.",
    ),
    (
        "email.link_once",
        "This link works once and expires in {minutes} minutes.",
        "Este link funciona uma vez e expira em {minutes} minutos.",
    ),
    (
        "email.ignore",
        "If you did not ask for this, ignore this email.",
        "Se você não pediu isto, ignore este e-mail.",
    ),
    ("email.update.subject", "Confirm your new email", "Confirme seu novo e-mail"),
    (
        "email.update.why",
        "Someone asked to use this address for an account. Confirm it with the single-use link below.",
        "Alguém pediu para usar este endereço em uma conta. Confirme com o link de uso único abaixo.",
    ),
    ("email.update.link", "Confirm new email", "Confirmar novo e-mail"),
    (
        "email.update.once",
        "This link works once and expires in {minutes} minutes.",
        "Este link funciona uma vez e expira em {minutes} minutos.",
    ),
    (
        "email.update.ignore",
        "If you did not ask for this, ignore this email. Your address will not be changed.",
        "Se você não pediu isto, ignore este e-mail. Seu endereço não será alterado.",
    ),
    ("email.reset.subject", "Reset your password", "Redefina sua senha"),
    (
        "email.reset.why",
        "Someone asked to reset the password of this account.",
        "Alguém pediu para redefinir a senha desta conta.",
    ),
    ("email.reset.link", "Choose a new password", "Escolher uma nova senha"),
    (
        "email.reset.once",
        "This link works once and expires in {minutes} minutes. Using it signs the account out everywhere.",
        "Este link funciona uma vez e expira em {minutes} minutos. Usá-lo encerra todas as sessões da conta.",
    ),
    (
        "email.reset.ignore",
        "If you did not ask for this, ignore this email: your password stays the same.",
        "Se você não pediu isto, ignore este e-mail: sua senha continua a mesma.",
    ),
    ("email.first.subject", "Choose the password of your account", "Escolha a senha da sua conta"),
    (
        "email.first.why",
        "{organization} has an account for you.",
        "{organization} tem uma conta para você.",
    ),
    ("email.first.link", "Choose its password", "Escolher a senha"),
    ("email.verify.subject", "Verify your email", "Verifique seu e-mail"),
    ("email.verify.why", "Your verification code is", "Seu código de verificação é"),
    (
        "email.verify.how",
        "Type it on the page that asked for it. It expires in {minutes} minutes.",
        "Digite-o na página que o pediu. Ele expira em {minutes} minutos.",
    ),
    (
        "email.actions.subject",
        "Your account needs your attention",
        "Sua conta precisa da sua atenção",
    ),
    (
        "email.actions.why",
        "{organization} asks you to complete the following the next time you sign in to one of its applications:",
        "{organization} pede que você conclua o seguinte na próxima vez que entrar em um de seus aplicativos:",
    ),
    (
        "email.actions.password",
        "It also asks you to choose a new password.",
        "Também pede que você escolha uma nova senha.",
    ),
    (
        "email.invitation.subject",
        "You have been invited to join {organization}",
        "Você recebeu um convite para entrar em {organization}",
    ),
    (
        "email.invitation.why",
        "You have been invited to join {organization}.",
        "Você recebeu um convite para entrar em {organization}.",
    ),
    ("email.invitation.link", "Accept the invitation", "Aceitar o convite"),
    (
        "email.invitation.until",
        "This invitation expires in {days} days.",
        "Este convite expira em {days} dias.",
    ),
    ("logout.title", "Sign out", "Sair"),
    ("logout.heading", "Sign out?", "Sair da conta?"),
    ("logout.question", "Do you want to sign out of", "Você quer sair de"),
    ("logout.requested_by", "as requested by", "como pedido por"),
    ("logout.signed_in_as", "Signed in as", "Conectado como"),
    ("logout.confirm", "Sign out", "Sair"),
    ("logout.cancel", "Stay signed in", "Continuar conectado"),
    (
        "logout.everywhere",
        "Signing out also signs you out of the applications you used with this account here.",
        "Ao sair, você também sai dos aplicativos que usou com esta conta aqui.",
    ),
    ("logout.done_title", "Signed out", "Você saiu"),
    ("logout.done_heading", "You are signed out", "Você saiu da sua conta"),
    ("logout.done_help", "You can close this window.", "Você pode fechar esta janela."),
    (
        "logout.signing_out_apps",
        "Signing you out of the applications you used, then taking you back.",
        "Saindo dos aplicativos que você usou; em seguida você volta ao aplicativo.",
    ),
    ("logout.continue", "Continue", "Continuar"),
    ("logout.cancelled_title", "Still signed in", "Ainda conectado"),
    ("logout.cancelled_heading", "You are still signed in", "Você continua conectado"),
    (
        "logout.cancelled_help",
        "Nothing changed. You can close this window.",
        "Nada mudou. Você pode fechar esta janela.",
    ),
    (
        "logout.expired",
        "This sign-out page has expired. Go back to the application and try again.",
        "Esta página de saída expirou. Volte ao aplicativo e tente novamente.",
    ),
    (
        "logout.problem.invalid_request",
        "The sign-out request was malformed, so you will not be sent back to the application.",
        "A solicitação de saída estava malformada, então você não voltará ao aplicativo.",
    ),
    (
        "logout.problem.invalid_hint",
        "The application's sign-out request could not be verified, so you will not be sent back to it.",
        "A solicitação de saída do aplicativo não pôde ser verificada, então você não voltará a ele.",
    ),
    (
        "logout.problem.client_mismatch",
        "The sign-out request named two different applications, so you will not be sent back to either.",
        "A solicitação de saída citou dois aplicativos diferentes, então você não voltará a nenhum deles.",
    ),
    (
        "logout.problem.unknown_client",
        "The application that asked to sign you out is not registered here.",
        "O aplicativo que pediu sua saída não está registrado aqui.",
    ),
    (
        "logout.problem.unverified_redirect",
        "The application did not identify itself, so you will not be sent back to it.",
        "O aplicativo não se identificou, então você não voltará a ele.",
    ),
    (
        "logout.problem.unregistered_redirect",
        "The application asked to return to an address that is not registered, so you will not be sent there.",
        "O aplicativo pediu para voltar a um endereço que não está registrado, então você não será levado até lá.",
    ),
    (
        "logout.problem.client_disabled",
        "This application is disabled, so you were not signed out.",
        "Este aplicativo está desativado, então você não foi desconectado.",
    ),
    (
        "logout.problem.session_not_active",
        "That sign-in ended before this request, so nothing was signed out.",
        "Esse acesso terminou antes deste pedido, então nada foi desconectado.",
    ),
    ("common.language", "Language", "Idioma"),
    (
        "common.secured_by",
        "Secured by Hekatekey",
        "Protegido por Hekatekey",
    ),
    ("common.other_account", "Use another account", "Usar outra conta"),
    (
        "login.otp",
        "Sign in with a one-time code",
        "Entrar com um código único",
    ),
    ("otp.title", "Sign in with a code", "Entrar com um código"),
    (
        "otp.heading",
        "Sign in with a one-time code",
        "Entrar com um código único",
    ),
    (
        "otp.help",
        "Choose a delivery channel and enter your email or phone number to receive a 6-digit code.",
        "Escolha um canal e informe seu e-mail ou telefone para receber um código de 6 dígitos.",
    ),
    ("otp.channel", "Channel", "Canal"),
    ("otp.channel.email", "Email", "E-mail"),
    ("otp.channel.sms", "SMS", "SMS"),
    ("otp.channel.whatsapp", "WhatsApp", "WhatsApp"),
    ("otp.channel.telegram", "Telegram", "Telegram"),
    (
        "otp.identifier",
        "Email or phone number",
        "E-mail ou telefone",
    ),
    ("otp.send", "Send code", "Enviar código"),
    (
        "otp.verify_help",
        "Enter the 6-digit code we sent to",
        "Digite o código de 6 dígitos que enviamos para",
    ),
    ("otp.code", "One-time code", "Código único"),
    ("otp.verify", "Verify and sign in", "Verificar e entrar"),
    ("otp.back", "Back to sign in", "Voltar ao login"),
    (
        "otp.error.invalid",
        "That code is invalid or has expired.",
        "Esse código é inválido ou expirou.",
    ),
    (
        "otp.error.channel",
        "That delivery channel is not available.",
        "Esse canal de envio não está disponível.",
    ),
    (
        "otp.error.phone",
        "Enter a valid phone number in international format (for example +15551234567).",
        "Informe um telefone válido no formato internacional (por exemplo +5511999991234).",
    ),
    (
        "mfa.otp_send",
        "Send one-time code via",
        "Enviar código único via",
    ),
    (
        "mfa.otp_sent",
        "A verification code was sent to",
        "Um código de verificação foi enviado para",
    ),
];

/// The built-in English text of `key` (for errors answered as JSON).
pub fn english(key: &str) -> Option<&'static str> {
    KEYS.iter()
        .find(|(known, _, _)| *known == key)
        .map(|(_, en, _)| *en)
}

/// Whether `key` is a string key.
pub fn is_known_key(key: &str) -> bool {
    KEYS.iter().any(|(known, _, _)| *known == key)
}

macro_rules! embedded_bundle {
    ($name:ident, $path:literal) => {
        static $name: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
            serde_json::from_str(include_str!($path)).expect("embedded locale JSON is valid")
        });
    };
}

embedded_bundle!(BUNDLE_AR, "../../locales/ar.json");
embedded_bundle!(BUNDLE_AZ, "../../locales/az.json");
embedded_bundle!(BUNDLE_CA, "../../locales/ca.json");
embedded_bundle!(BUNDLE_CS, "../../locales/cs.json");
embedded_bundle!(BUNDLE_DA, "../../locales/da.json");
embedded_bundle!(BUNDLE_DE, "../../locales/de.json");
embedded_bundle!(BUNDLE_EL, "../../locales/el.json");
embedded_bundle!(BUNDLE_ES, "../../locales/es.json");
embedded_bundle!(BUNDLE_EU, "../../locales/eu.json");
embedded_bundle!(BUNDLE_FA, "../../locales/fa.json");
embedded_bundle!(BUNDLE_FI, "../../locales/fi.json");
embedded_bundle!(BUNDLE_FR, "../../locales/fr.json");
embedded_bundle!(BUNDLE_HR, "../../locales/hr.json");
embedded_bundle!(BUNDLE_HU, "../../locales/hu.json");
embedded_bundle!(BUNDLE_HY, "../../locales/hy.json");
embedded_bundle!(BUNDLE_ID, "../../locales/id.json");
embedded_bundle!(BUNDLE_IT, "../../locales/it.json");
embedded_bundle!(BUNDLE_JA, "../../locales/ja.json");
embedded_bundle!(BUNDLE_KA, "../../locales/ka.json");
embedded_bundle!(BUNDLE_KK, "../../locales/kk.json");
embedded_bundle!(BUNDLE_KO, "../../locales/ko.json");
embedded_bundle!(BUNDLE_KY, "../../locales/ky.json");
embedded_bundle!(BUNDLE_LT, "../../locales/lt.json");
embedded_bundle!(BUNDLE_LV, "../../locales/lv.json");
embedded_bundle!(BUNDLE_NL, "../../locales/nl.json");
embedded_bundle!(BUNDLE_NO, "../../locales/no.json");
embedded_bundle!(BUNDLE_PL, "../../locales/pl.json");
embedded_bundle!(BUNDLE_PT, "../../locales/pt.json");
embedded_bundle!(BUNDLE_RO, "../../locales/ro.json");
embedded_bundle!(BUNDLE_RU, "../../locales/ru.json");
embedded_bundle!(BUNDLE_SK, "../../locales/sk.json");
embedded_bundle!(BUNDLE_SL, "../../locales/sl.json");
embedded_bundle!(BUNDLE_SV, "../../locales/sv.json");
embedded_bundle!(BUNDLE_TH, "../../locales/th.json");
embedded_bundle!(BUNDLE_TR, "../../locales/tr.json");
embedded_bundle!(BUNDLE_UK, "../../locales/uk.json");
embedded_bundle!(BUNDLE_VI, "../../locales/vi.json");
embedded_bundle!(BUNDLE_ZH_HANS, "../../locales/zh-Hans.json");
embedded_bundle!(BUNDLE_ZH_HANT, "../../locales/zh-Hant.json");

fn external_bundle(locale: Locale) -> Option<&'static BTreeMap<String, String>> {
    match locale {
        Locale::En | Locale::PtBr => None,
        Locale::Ar => Some(&BUNDLE_AR),
        Locale::Az => Some(&BUNDLE_AZ),
        Locale::Ca => Some(&BUNDLE_CA),
        Locale::Cs => Some(&BUNDLE_CS),
        Locale::Da => Some(&BUNDLE_DA),
        Locale::De => Some(&BUNDLE_DE),
        Locale::El => Some(&BUNDLE_EL),
        Locale::Es => Some(&BUNDLE_ES),
        Locale::Eu => Some(&BUNDLE_EU),
        Locale::Fa => Some(&BUNDLE_FA),
        Locale::Fi => Some(&BUNDLE_FI),
        Locale::Fr => Some(&BUNDLE_FR),
        Locale::Hr => Some(&BUNDLE_HR),
        Locale::Hu => Some(&BUNDLE_HU),
        Locale::Hy => Some(&BUNDLE_HY),
        Locale::Id => Some(&BUNDLE_ID),
        Locale::It => Some(&BUNDLE_IT),
        Locale::Ja => Some(&BUNDLE_JA),
        Locale::Ka => Some(&BUNDLE_KA),
        Locale::Kk => Some(&BUNDLE_KK),
        Locale::Ko => Some(&BUNDLE_KO),
        Locale::Ky => Some(&BUNDLE_KY),
        Locale::Lt => Some(&BUNDLE_LT),
        Locale::Lv => Some(&BUNDLE_LV),
        Locale::Nl => Some(&BUNDLE_NL),
        Locale::No => Some(&BUNDLE_NO),
        Locale::Pl => Some(&BUNDLE_PL),
        Locale::Pt => Some(&BUNDLE_PT),
        Locale::Ro => Some(&BUNDLE_RO),
        Locale::Ru => Some(&BUNDLE_RU),
        Locale::Sk => Some(&BUNDLE_SK),
        Locale::Sl => Some(&BUNDLE_SL),
        Locale::Sv => Some(&BUNDLE_SV),
        Locale::Th => Some(&BUNDLE_TH),
        Locale::Tr => Some(&BUNDLE_TR),
        Locale::Uk => Some(&BUNDLE_UK),
        Locale::Vi => Some(&BUNDLE_VI),
        Locale::ZhHans => Some(&BUNDLE_ZH_HANS),
        Locale::ZhHant => Some(&BUNDLE_ZH_HANT),
    }
}

/// Every string for `locale`: built-in text, then each override layer in
/// order (later wins).
pub fn strings(
    locale: Locale,
    overrides: &[&BTreeMap<String, BTreeMap<String, String>>],
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = match external_bundle(locale) {
        Some(bundle) => KEYS
            .iter()
            .map(|(key, en, _)| {
                let text = bundle
                    .get(*key)
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(*en);
                (key.to_string(), text.to_string())
            })
            .collect(),
        None => KEYS
            .iter()
            .map(|(key, en, pt)| {
                let text = match locale {
                    Locale::PtBr => *pt,
                    _ => *en,
                };
                (key.to_string(), text.to_string())
            })
            .collect(),
    };
    for layer in overrides {
        if let Some(texts) = layer.get(locale.tag()) {
            for (key, value) in texts {
                if out.contains_key(key) {
                    out.insert(key.clone(), value.clone());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Among all, English for none.
    fn negotiate(ui_locales: &[String], accept_language: Option<&str>) -> Locale {
        super::negotiate(&Locale::ALL, ui_locales, accept_language).unwrap_or(Locale::En)
    }

    #[test]
    fn only_an_offered_language_is_negotiated() {
        let offered = |ui_locales: &[String], accept| {
            super::negotiate(&[Locale::PtBr], ui_locales, Some(accept))
        };
        assert_eq!(offered(&["en".into()], "en, pt;q=0.1"), Some(Locale::PtBr));
        assert_eq!(offered(&["en".into()], "en"), None);
        assert_eq!(super::negotiate(&[], &["en".into()], Some("en")), None);
    }

    #[test]
    fn the_pages_are_in_the_languages_said_to_be_written() {
        for tag in [
            "en", "en-GB", "pt", "pt_BR", "de", "es", "ar", "fa", "zh_Hans", "zh-TW", "nb", "nn",
            "eo", "tlh", "",
        ] {
            let written = hekatekey_identity::languages::is_written(tag);
            assert_eq!(Locale::from_tag(tag).is_some(), written, "{tag}");
        }
        let all = hekatekey_identity::languages::Languages::default();
        let all: Vec<_> = all.offered().map(Locale::parse_exact).collect();
        assert_eq!(all, Locale::ALL.map(Some));
    }

    #[test]
    fn all_41_locales_resolve_with_complete_translations_and_rtl_flags() {
        assert_eq!(Locale::ALL.len(), 41);

        // Aliases & underscore normalization
        assert_eq!(Locale::from_tag("pt_BR"), Some(Locale::PtBr));
        assert_eq!(Locale::from_tag("pt-br"), Some(Locale::PtBr));
        assert_eq!(Locale::from_tag("pt"), Some(Locale::Pt));
        assert_eq!(Locale::from_tag("pt-PT"), Some(Locale::Pt));
        assert_eq!(Locale::from_tag("zh_Hans"), Some(Locale::ZhHans));
        assert_eq!(Locale::from_tag("zh-CN"), Some(Locale::ZhHans));
        assert_eq!(Locale::from_tag("zh_CN"), Some(Locale::ZhHans));
        assert_eq!(Locale::from_tag("zh_Hant"), Some(Locale::ZhHant));
        assert_eq!(Locale::from_tag("zh-TW"), Some(Locale::ZhHant));
        assert_eq!(Locale::from_tag("zh_TW"), Some(Locale::ZhHant));
        assert_eq!(Locale::from_tag("nb"), Some(Locale::No));
        assert_eq!(Locale::from_tag("nn-NO"), Some(Locale::No));
        assert_eq!(Locale::from_tag("in"), Some(Locale::Id));

        let en = strings(Locale::En, &[]);
        for locale in Locale::ALL {
            assert_eq!(Locale::parse_exact(locale.tag()), Some(locale));
            assert_eq!(Locale::from_tag(locale.tag()), Some(locale));
            assert!(!locale.native_name().is_empty(), "{}", locale.tag());
            let expected_dir = if matches!(locale, Locale::Ar | Locale::Fa) {
                "rtl"
            } else {
                "ltr"
            };
            assert_eq!(locale.dir(), expected_dir, "{}", locale.tag());

            let bundle = strings(locale, &[]);
            assert_eq!(bundle.len(), KEYS.len(), "{}", locale.tag());
            if let Some(ext) = external_bundle(locale) {
                assert_eq!(
                    ext.len(),
                    KEYS.len(),
                    "locale {} JSON has wrong key count",
                    locale.tag()
                );
                for (key, _, _) in KEYS {
                    let val = ext
                        .get(*key)
                        .unwrap_or_else(|| panic!("missing key {key} in {}", locale.tag()));
                    assert!(
                        !val.trim().is_empty(),
                        "empty key {key} in {}",
                        locale.tag()
                    );
                }
            }
            if locale != Locale::En {
                assert_ne!(
                    bundle["login.submit"],
                    en["login.submit"],
                    "locale {} login.submit fell back to English",
                    locale.tag()
                );
                assert_ne!(
                    bundle["common.language"],
                    en["common.language"],
                    "locale {} common.language fell back to English",
                    locale.tag()
                );
            }
        }
    }

    // req: oidc-core-15.1-e
    #[test]
    fn ui_locales_win_then_accept_language_then_english() {
        assert_eq!(negotiate(&["pt-BR".into()], Some("en")), Locale::PtBr);
        assert_eq!(negotiate(&["eo".into(), "pt".into()], None), Locale::Pt);
        assert_eq!(negotiate(&["fr".into(), "pt".into()], None), Locale::Fr);
        assert_eq!(
            negotiate(&["eo".into()], Some("pt-PT;q=0.8, en;q=0.9")),
            Locale::En
        );
        assert_eq!(negotiate(&[], Some("de;q=0.4, pt-BR;q=0.9")), Locale::PtBr);
        assert_eq!(negotiate(&[], Some("pt;q=0")), Locale::En);
        assert_eq!(negotiate(&[], None), Locale::En);
        assert_eq!(
            negotiate(&["zz-ZZ".into()], Some("garbage;;q=x")),
            Locale::En
        );
        assert_eq!(negotiate(&["ar".into()], Some("en")), Locale::Ar);
        assert_eq!(negotiate(&["zh_TW".into()], None), Locale::ZhHant);
    }

    #[test]
    fn every_key_is_unique_and_translated() {
        let mut seen = std::collections::HashSet::new();
        for (key, en, pt) in KEYS {
            assert!(seen.insert(*key), "duplicate key {key}");
            assert!(!en.is_empty() && !pt.is_empty(), "{key}");
        }
    }

    #[test]
    fn later_override_layers_win_and_unknown_keys_are_ignored() {
        let global = BTreeMap::from([(
            "pt-BR".to_string(),
            BTreeMap::from([
                ("login.submit".to_string(), "Acessar".to_string()),
                ("not.a.key".to_string(), "x".to_string()),
            ]),
        )]);
        let org = BTreeMap::from([(
            "pt-BR".to_string(),
            BTreeMap::from([("login.submit".to_string(), "Entrar na Acme".to_string())]),
        )]);
        let pt = strings(Locale::PtBr, &[&global, &org]);
        assert_eq!(pt["login.submit"], "Entrar na Acme");
        assert!(!pt.contains_key("not.a.key"));
        assert_eq!(
            strings(Locale::En, &[&global, &org])["login.submit"],
            "Sign in"
        );
        assert_eq!(strings(Locale::PtBr, &[&global])["login.submit"], "Acessar");
    }
}
