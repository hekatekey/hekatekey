//! The hosted pages' languages and every string they show.
//!
//! Two locales, `en` and `pt-BR`. The locale of a page is the first
//! supported entry of the authorization request's `ui_locales`, else the
//! best `Accept-Language` match, else English ([`negotiate`]).
//!
//! Every string has a key ([`KEYS`]); a theme may override any of them per
//! locale (`theme.text` in the settings documents, see
//! `docs/ui-customization.md`), and the organization's override wins over
//! the global one, which wins over the built-in text ([`strings`]).

use std::collections::BTreeMap;

/// A language the hosted pages are written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Locale {
    #[serde(rename = "en")]
    En,
    #[serde(rename = "pt-BR")]
    PtBr,
}

impl Locale {
    pub const ALL: [Locale; 2] = [Locale::En, Locale::PtBr];

    /// The BCP 47 tag (`lang` attribute, settings keys).
    pub fn tag(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::PtBr => "pt-BR",
        }
    }

    /// The supported locale a BCP 47 tag asks for: `pt`, `pt-BR` and any
    /// other `pt-*` → Portuguese; `en`, `en-*` → English.
    pub fn from_tag(tag: &str) -> Option<Locale> {
        let primary = tag
            .trim()
            .split(['-', '_'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Locale::En),
            "pt" => Some(Locale::PtBr),
            _ => None,
        }
    }

    /// Exact settings-key spelling (`en`, `pt-BR`).
    pub fn parse_exact(tag: &str) -> Option<Locale> {
        Locale::ALL.into_iter().find(|locale| locale.tag() == tag)
    }
}

/// The page locale, one of `offered`: `ui_locales` first (space-separated, in
/// preference order), then `Accept-Language` by quality.
pub fn negotiate(
    offered: &[Locale],
    ui_locales: &[String],
    accept_language: Option<&str>,
) -> Option<Locale> {
    let one_of = |tag: &str| Locale::from_tag(tag).filter(|locale| offered.contains(locale));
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
    ("result.device.approved.heading", "Device connected", "Dispositivo conectado"),
    (
        "result.device.approved",
        "You can go back to your device: it continues on its own.",
        "Você pode voltar ao seu dispositivo: ele continua sozinho.",
    ),
    ("result.device.denied.heading", "Access declined", "Acesso recusado"),
    (
        "result.device.denied",
        "The device was not given access. You can close this page.",
        "O dispositivo não recebeu acesso. Você pode fechar esta página.",
    ),
    ("result.device.expired.heading", "This code has expired", "Este código expirou"),
    (
        "result.device.expired",
        "Start again on your device to get a new code.",
        "Comece de novo no dispositivo para obter um novo código.",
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
    ("common.language", "Language", "Idioma"),
    (
        "common.secured_by",
        "Secured by Hekatekey",
        "Protegido por Hekatekey",
    ),
    ("common.other_account", "Use another account", "Usar outra conta"),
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

/// Every string for `locale`: built-in text, then each override layer in
/// order (later wins).
pub fn strings(
    locale: Locale,
    overrides: &[&BTreeMap<String, BTreeMap<String, String>>],
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = KEYS
        .iter()
        .map(|(key, en, pt)| {
            let text = match locale {
                Locale::En => en,
                Locale::PtBr => pt,
            };
            (key.to_string(), text.to_string())
        })
        .collect();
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
        for tag in ["en", "en-GB", "pt", "pt_BR", "de", "es", ""] {
            let written = hekatekey_identity::languages::is_written(tag);
            assert_eq!(Locale::from_tag(tag).is_some(), written, "{tag}");
        }
        let all = hekatekey_identity::languages::Languages::default();
        let all: Vec<_> = all.offered().map(Locale::parse_exact).collect();
        assert_eq!(all, Locale::ALL.map(Some));
    }

    // req: oidc-core-15.1-e
    #[test]
    fn ui_locales_win_then_accept_language_then_english() {
        assert_eq!(negotiate(&["pt-BR".into()], Some("en")), Locale::PtBr);
        assert_eq!(negotiate(&["fr".into(), "pt".into()], None), Locale::PtBr);
        assert_eq!(
            negotiate(&["fr".into()], Some("pt-PT;q=0.8, en;q=0.9")),
            Locale::En
        );
        assert_eq!(negotiate(&[], Some("de, pt-BR;q=0.5")), Locale::PtBr);
        assert_eq!(negotiate(&[], Some("pt;q=0")), Locale::En);
        assert_eq!(negotiate(&[], None), Locale::En);
        assert_eq!(
            negotiate(&["zz-ZZ".into()], Some("garbage;;q=x")),
            Locale::En
        );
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
