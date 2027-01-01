// Interactive <hekatekey-architecture> Web Component for hekatekey.dev
// 7-stage AI Agent Authentication, Delegation, Kill Switch & Post-Quantum Lifecycle.
// Full 7-language support (en, pt, es, fr, de, ja, zh) + light/dark sync via HekateKeyState.
(function () {
  'use strict';

  var UI_TEXT = {
    en: { prev: '← Prev', next: 'Next →', play: 'Play', pause: 'Pause', src: 'View source →' },
    pt: { prev: '← Anterior', next: 'Próximo →', play: 'Iniciar', pause: 'Pausar', src: 'Ver código →' },
    es: { prev: '← Anterior', next: 'Siguiente →', play: 'Reproducir', pause: 'Pausar', src: 'Ver código →' },
    fr: { prev: '← Précédent', next: 'Suivant →', play: 'Lire', pause: 'Pause', src: 'Voir le code →' },
    de: { prev: '← Zurück', next: 'Weiter →', play: 'Start', pause: 'Pause', src: 'Quellcode →' },
    ja: { prev: '← 前へ', next: '次へ →', play: '再生', pause: '一時停止', src: 'ソースを見る →' },
    zh: { prev: '← 上一步', next: '下一步 →', play: '播放', pause: '暂停', src: '查看源码 →' }
  };

  var STEPS = [
    {
      id: 'register',
      num: '01',
      label: 'Agent + Sponsor',
      nodes: ['client', 'server', 'postgres'],
      edges: ['e-client-tls', 'e-tls-server', 'e-server-pg'],
      tag: 'No Shared Secret · Human Sponsor',
      title: {
        en: 'Register Agent Bound to a Human Sponsor',
        pt: 'Registro de Agente com Sponsor Humano',
        es: 'Registro de Agente con Sponsor Humano',
        fr: 'Enregistrement d’Agent lié à un Parrain Humain',
        de: 'Agent-Registrierung mit menschlichem Sponsor',
        ja: '人間スポンサー紐付きエージェント登録',
        zh: '绑定人类担保人的智能体注册'
      },
      desc: {
        en: 'POST /organizations/current/agents creates an agent principal with public keys only (private_key_jwt + DPoP), hard allowed_scopes and allowed_resources ceilings, an expiry, and an accountable sponsor_user_id.',
        pt: 'POST /organizations/current/agents cria um principal de agente apenas com chaves públicas (private_key_jwt + DPoP), tetos rígidos de escopos e recursos, expiração e sponsor_user_id responsável.',
        es: 'POST /organizations/current/agents registra un agente solo con claves públicas (private_key_jwt + DPoP), límites estrictos de alcance/recursos, caducidad y sponsor_user_id.',
        fr: 'POST /organizations/current/agents crée un agent avec clés publiques uniquement (private_key_jwt + DPoP), plafonds stricts, expiration et sponsor_user_id.',
        de: 'POST /organizations/current/agents registriert einen Agenten nur mit Public Keys (private_key_jwt + DPoP), harten Grenzen, Ablauf und sponsor_user_id.',
        ja: 'POST /organizations/current/agentsで公開鍵のみ（private_key_jwt + DPoP）、スコープ/リソース上限、期限、人間sponsor_user_id付きで登録します。',
        zh: '通过 POST /organizations/current/agents 仅注册公钥（private_key_jwt + DPoP）、硬性权限与目标上限、有效期及人类担保人 sponsor_user_id。'
      },
      file: 'crates/hekatekey-identity/src/agent.rs',
      code: 'POST /organizations/current/agents\n{\n  "name": "refund-subagent",\n  "sponsorUserId": "0192f000-7000-8000-ada",\n  "scopes": ["invoices:read", "refunds:create"],\n  "resources": ["https://mcp.acme.com/billing"],\n  "mayActFor": "sponsor",\n  "dpopBoundAccessTokens": true,\n  "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }] }\n}'
    },
    {
      id: 'exchange',
      num: '02',
      label: 'RFC 8693 Act Chain',
      nodes: ['client', 'tls', 'server', 'identity'],
      edges: ['e-client-tls', 'e-tls-server', 'e-server-identity'],
      tag: 'RFC 8693 · Monotonic Narrowing',
      title: {
        en: 'Delegated Token Exchange & Blast-Radius Ceilings',
        pt: 'Troca de Token Delegada e Teto de Escopo',
        es: 'Intercambio Delegado y Límites de Alcance',
        fr: 'Échange Délégué & Plafonds de Portée',
        de: 'Delegierter Token-Exchange & Scope-Grenzen',
        ja: 'RFC 8693 委任交換とスコープ上限',
        zh: 'RFC 8693 委派交换与爆炸半径上限'
      },
      desc: {
        en: 'hekatekey-identity checks the sponsor is still active, narrows scopes & RFC 8707 audiences monotonically against the agent ceiling, refuses impersonation, and nests every hop in the JWT act claim.',
        pt: 'hekatekey-identity confirma que o sponsor segue ativo, estreita escopos e audiências RFC 8707 sob o teto do agente, recusa impersonation e aninha cada salto no claim act.',
        es: 'hekatekey-identity valida que el sponsor sigue activo, estrecha alcances y audiencias RFC 8707 bajo el techo del agente, rechaza suplantación y anida el claim act.',
        fr: 'hekatekey-identity vérifie que le parrain est actif, restreint portées et audiences RFC 8707, refuse l’usurpation et imbrique chaque saut dans act.',
        de: 'hekatekey-identity prüft den aktiven Sponsor, verengt Scopes und RFC-8707-Ziele streng monoton, verbietet Impersonation und verschachtelt jeden Hop im act-Claim.',
        ja: 'hekatekey-identityがスポンサー有効性を確認し、スコープとRFC 8707対象を単調縮小、なりすましを拒否してactチェーンをJWTへ記録します。',
        zh: 'hekatekey-identity 校验担保人仍处于活跃状态，按上限单调收窄权限与 RFC 8707 目标，默认拒绝冒充，并将每一跳嵌套写入 act 声明。'
      },
      file: 'crates/hekatekey-identity/src/delegation.rs',
      code: '// crates/hekatekey-identity/src/delegation.rs\nlet scopes = narrow_scopes(requested, &subject_scopes, &[&agent.allowed_scopes])?;\n// -> Err(ScopeOverActorCeiling) if prompt injection requests wider scope!\n// Minted JWT carries nested act:\n// "sub": "usr_ada",\n// "act": { "sub": "agt_refund_sub", "act": { "sub": "agt_triage" } }'
    },
    {
      id: 'rar',
      num: '03',
      label: 'CIBA + RAR Gate',
      nodes: ['client', 'server', 'identity', 'postgres'],
      edges: ['e-client-tls', 'e-tls-server', 'e-server-identity', 'e-identity-pg'],
      tag: 'RFC 9396 RAR · Human-in-the-Loop',
      title: {
        en: 'Out-of-Band Human Approval for High-Risk Actions',
        pt: 'Aprovação Humana para Ações Autônomas Críticas',
        es: 'Aprobación Humana para Acciones de Alto Riesgo',
        fr: 'Approbation Humaine pour Actions Sensibles',
        de: 'Menschliche Freigabe für riskante Aktionen',
        ja: '高リスク自律操作の人間承認ゲート',
        zh: '高危智能体操作的人工审批闸门'
      },
      desc: {
        en: 'When an agent initiates a payment or destructive tool call, CIBA + Rich Authorization Requests (RAR) render the JSON-Schema-validated payload on a Zero-JS /approve/{id} page before minting a one-time token.',
        pt: 'Quando um agente tenta pagar ou alterar dados críticos, CIBA + RAR renderizam a operação validada por JSON Schema em /approve/{id} (Zero-JS) antes de emitir o token.',
        es: 'Cuando un agente intenta un pago o cambio crítico, CIBA + RAR muestran la operación validada en /approve/{id} (Zero-JS) antes de emitir el token.',
        fr: 'Pour un paiement ou une action destructive, CIBA + RAR affichent les détails validés sur /approve/{id} (Zero-JS) avant d’émettre le jeton.',
        de: 'Bei Zahlungen oder kritischen Mutationen zeigen CIBA + RAR die JSON-Schema-geprüften Details auf /approve/{id} (Zero-JS) vor der Token-Ausgabe.',
        ja: '決済や破壊的操作時にCIBA + RARがJSON Schema検証済みの詳細をZero-JS画面/approve/{id}へ表示し、承認後にのみトークンを発行します。',
        zh: '当智能体发起支付或高危操作时，CIBA + RAR 在零 JS 的 /approve/{id} 页面展示经 JSON Schema 校验的操作详情，人工批准后才签发令牌。'
      },
      file: 'crates/hekatekey-identity/src/authorization_details.rs',
      code: 'POST /oauth/bc-authorize (CIBA + RFC 9396 RAR)\nauthorization_details=[{\n  "type": "payment_initiation",\n  "amount": { "currency": "EUR", "value": "250.00" },\n  "creditor_iban": "DE89370400440532013000"\n}]\n// -> Human sponsor approves on Zero-JS /approve/{id} (binding_code: 4829)'
    },
    {
      id: 'verify',
      num: '04',
      label: 'Offline MCP / API',
      nodes: ['client', 'resource', 'server'],
      edges: ['e-client-resource', 'e-resource-server'],
      tag: 'Rust (ML-DSA) + TS WebCrypto · RFC 9728',
      title: {
        en: 'Offline Verification in MCP Servers & APIs',
        pt: 'Verificação Offline em Servidores MCP e APIs',
        es: 'Verificación Offline en Servidores MCP y APIs',
        fr: 'Vérification Hors Ligne dans les Serveurs MCP & APIs',
        de: 'Offline-Prüfung in MCP-Servern & APIs',
        ja: 'MCPサーバー＆APIでのオフライン検証',
        zh: 'MCP 服务器与 API 离线验签'
      },
      desc: {
        en: 'Rust hekatekey-resource verifies ES256 and ML-DSA-65/87, DPoP proofs, act chains, and serves RFC 9728 metadata offline.',
        pt: 'hekatekey-resource (Rust/Axum) valida ES256 e ML-DSA-65/87, provas DPoP, cadeias act e metadados RFC 9728 offline.',
        es: 'hekatekey-resource (Rust/Axum) valida ES256 y ML-DSA-65/87, DPoP, cadenas act y metadatos RFC 9728 offline.',
        fr: 'hekatekey-resource (Rust/Axum) vérifie ES256 et ML-DSA-65/87, DPoP, chaînes act et métadonnées RFC 9728 hors ligne.',
        de: 'hekatekey-resource (Rust/Axum) prüft ES256 und ML-DSA-65/87, DPoP, act-Ketten und RFC-9728-Metadaten offline.',
        ja: 'Rustのhekatekey-resourceはES256・ML-DSA-65/87・DPoP・act・RFC 9728をオフライン検証します。',
        zh: 'Rust hekatekey-resource 离线验证 ES256 与 ML-DSA-65/87、DPoP、act 链并提供 RFC 9728 元数据。'
      },
      file: 'crates/hekatekey-resource/src/axum.rs',
      code: '// crates/hekatekey-resource/src/axum.rs (RFC 9728 + offline ML-DSA-65/87 + DPoP)\nlet mut cfg = ResourceServerConfig::new("https://mcp.acme.com/billing", "https://auth.acme.com");\ncfg.dpop = DpopMode::Required;\nlet rs = Arc::new(ResourceServer::new(cfg)?);\nlet app = Router::new().route("/mcp", post(mcp_handler))\n    .layer(ResourceLayer::new(Arc::clone(&rs)).require_scopes(&["invoices:read"]))\n    .merge(metadata_router(rs));\nasync fn mcp_handler(Token(auth): Token) -> String {\n    format!("sub={} actor={:?}", auth.token.sub, auth.token.current_actor())\n}'
    },
    {
      id: 'killswitch',
      num: '05',
      label: 'Kill Switch + SSF',
      nodes: ['server', 'identity', 'postgres', 'resource'],
      edges: ['e-server-identity', 'e-identity-pg', 'e-resource-server'],
      tag: 'One-Way Cascade · CAEP + RISC',
      title: {
        en: 'Instant Kill Switch & Sponsor Offboarding Cutoff',
        pt: 'Kill Switch Instantâneo e Corte ao Desligar Sponsor',
        es: 'Kill Switch Instantáneo y Corte al Suspender Sponsor',
        fr: 'Kill Switch Instantané & Révocation en Cascade',
        de: 'Sofortiger Kill-Switch & Sponsor-Abschaltung',
        ja: '即時キルスイッチ＆スポンサー退職連動遮断',
        zh: '级联一键熔断与担保人离职自动切断'
      },
      desc: {
        en: 'POST /organizations/current/agents/{id}/disable returns 200 OK (status: "disabled"), blocks issuer & RFC 7662 introspection immediately across all delegated chains, and emits CAEP session-revoked + RISC account-disabled via SSF (offline JWTs bounded by short exp).',
        pt: 'POST /organizations/current/agents/{id}/disable retorna 200 OK (status: "disabled"), bloqueia issuer e introspecção RFC 7662 na hora em todas as cadeias delegadas e emite CAEP session-revoked + RISC account-disabled via SSF (JWTs offline limitados pelo exp curto).',
        es: 'POST /organizations/current/agents/{id}/disable devuelve 200 OK (status: "disabled"), corta emisor e introspección RFC 7662 al instante en todas las cadenas delegadas y emite CAEP session-revoked + RISC account-disabled vía SSF (JWT offline acotado por exp corto).',
        fr: 'POST /organizations/current/agents/{id}/disable renvoie 200 OK (status: "disabled"), coupe immédiatement émetteur et introspection RFC 7662 sur les chaînes déléguées et émet CAEP session-revoked + RISC account-disabled via SSF (JWT hors ligne borné par un exp court).',
        de: 'POST /organizations/current/agents/{id}/disable liefert 200 OK (status: "disabled"), sperrt Issuer & RFC-7662-Introspektion sofort samt delegierten Ketten und sendet CAEP session-revoked + RISC account-disabled per SSF (Offline-JWT durch kurze exp begrenzt).',
        ja: 'POST /organizations/current/agents/{id}/disableは200 OK（status: "disabled"）を返し、発行元とRFC 7662イントロスペクションを全委任チェーン含め即時遮断、SSFでCAEP session-revoked + RISC account-disabledを配信します（オフラインJWTは短いexpで上限）。',
        zh: 'POST /organizations/current/agents/{id}/disable 返回 200 OK（status: "disabled"），在签发端与 RFC 7662 自省端点立即吊销自身及委派链，并通过 SSF 推送 CAEP session-revoked 与 RISC account-disabled（离线 JWT 受短 exp 约束）。'
      },
      file: 'crates/hekatekey-server/src/auth/agent_routes.rs',
      code: 'POST /organizations/current/agents/{agent_id}/disable\nContent-Type: application/json\n{ "reason": "anomalous refund volume" }\n\n-> 200 OK { "status": "disabled", "disabledAt": "...", "disabledReason": "..." }\n// Issuer & RFC 7662 introspection: immediate; SSF emits CAEP session-revoked + RISC account-disabled\n// Offline JWTs bounded by short exp; SCIM sponsor deactivation -> 401 invalid_client'
    },
    {
      id: 'pqc',
      num: '06',
      label: 'Post-Quantum Stack',
      nodes: ['tls', 'identity', 'postgres'],
      edges: ['e-client-tls', 'e-server-identity', 'e-identity-pg'],
      tag: 'FIPS 203 & 204 · aws-lc-rs',
      title: {
        en: 'Post-Quantum TLS, ML-DSA Signing & Sealed Custody',
        pt: 'TLS Pós-Quântico, Assinatura ML-DSA e Custódia Selada',
        es: 'TLS Poscuántico, Firma ML-DSA y Custodia Sellada',
        fr: 'TLS Post-Quantique, Signature ML-DSA & Garde Scellée',
        de: 'Post-Quanten-TLS, ML-DSA & Versiegelte Custody',
        ja: '耐量子TLS・ML-DSA署名・シール鍵保管',
        zh: '后量子 TLS、ML-DSA 签名与封装托管'
      },
      desc: {
        en: 'Every TLS hop runs X25519MLKEM768 on pure rustls + aws-lc-rs (zero OpenSSL, --tls-pqc-only optional), tokens sign with ML-DSA-65/87 (kty: "AKP", tokens.pqcOnly strict mode), and root keys seal with Argon2id + hybrid ML-KEM-768 in CLI and AWS Lambda.',
        pt: 'Todo TLS roda X25519MLKEM768 em rustls + aws-lc-rs puros (zero OpenSSL, --tls-pqc-only opcional), tokens assinam em ML-DSA-65/87 (modo estrito tokens.pqcOnly) e chaves raiz selam com Argon2id + ML-KEM-768 híbrido no CLI e AWS Lambda.',
        es: 'Todo TLS usa X25519MLKEM768 en rustls + aws-lc-rs puros (cero OpenSSL, --tls-pqc-only), tokens firman en ML-DSA-65/87 (modo estricto tokens.pqcOnly) y la clave raíz usa ML-KEM-768 híbrido en CLI y AWS Lambda.',
        fr: 'TLS utilise X25519MLKEM768 sur rustls + aws-lc-rs (zéro OpenSSL, --tls-pqc-only), les jetons signent en ML-DSA-65/87 (mode strict tokens.pqcOnly) et la clé racine utilise ML-KEM-768 hybride (CLI & Lambda).',
        de: 'TLS nutzt X25519MLKEM768 auf purem rustls + aws-lc-rs (null OpenSSL, --tls-pqc-only), Tokens signieren mit ML-DSA-65/87 (tokens.pqcOnly) und Root-Keys nutzen ML-KEM-768 hybrid in CLI & Lambda.',
        ja: '純粋rustls+aws-lc-rs（OpenSSLゼロ）でX25519MLKEM768（--tls-pqc-only対応）、ML-DSA-65/87（tokens.pqcOnly対応）、CLI・Lambda両対応のML-KEM-768ハイブリッドシールを提供。',
        zh: '全链路基于纯 rustls + aws-lc-rs（零 OpenSSL），支持 X25519MLKEM768（--tls-pqc-only）、ML-DSA-65/87（tokens.pqcOnly 严格模式）及 CLI 与 Lambda 混合 ML-KEM-768 根密钥封装。'
      },
      file: 'crates/hekatekey-identity/src/pqc.rs',
      code: '// Unified on pure rustls + aws-lc-rs (zero OpenSSL / ring / rsa 0.9 / p256)\n// Transport:  TLS 1.3 X25519MLKEM768 (FIPS 203, --tls-pqc-only)\n// Tokens:     ML-DSA-65 / ML-DSA-87 (FIPS 204, kty: "AKP", tokens.pqcOnly)\n// Root key:   Hybrid ML-KEM-768 + Argon2id + AES-256-GCM (CLI & Lambda)'
    },
    {
      id: 'console',
      num: '07',
      label: 'Console, OTP & Cloud',
      nodes: ['client', 'tls', 'server', 'postgres'],
      edges: ['e-client-tls', 'e-tls-server', 'e-server-pg'],
      tag: '41 Locales · Account · UMA 2.0 · OTP · Lambda',
      title: {
        en: 'Complete Identity Server: 4 Backends, OTP & AWS Lambda',
        pt: 'Servidor Completo: 4 Backends, OTP Hexagonal e AWS Lambda',
        es: 'Servidor Completo: 4 Backends, OTP Hexagonal y AWS Lambda',
        fr: 'Serveur Complet : 4 Backends, OTP Hexagonal & AWS Lambda',
        de: 'Kompletter Server: 4 Backends, Hexagonal OTP & AWS Lambda',
        ja: '4ストレージ・ヘキサゴナルOTP・AWS Lambda対応の完全基盤',
        zh: '4 大存储后端、六边形 OTP 与原生 AWS Lambda'
      },
      desc: {
        en: 'Runs over PostgreSQL, MongoDB, DynamoDB (native ARM64 AWS Lambda Function URLs), or Firestore Native — with 41-locale Zero-JS auth UI, Account Console, UMA 2.0, Hexagonal OTP (SMTP, Meta WhatsApp Cloud API, Telegram Gateway/Bot API), /console, /metrics, and hekatekey mcp.',
        pt: 'Roda sobre PostgreSQL, MongoDB, DynamoDB (AWS Lambda Function URLs ARM64 nativo) ou Firestore Native — com UI Zero-JS em 41 idiomas, Account Console, UMA 2.0, OTP Hexagonal (SMTP, Meta WhatsApp Cloud API, Telegram Gateway/Bot API), /console, /metrics e hekatekey mcp.',
        es: 'Corre sobre PostgreSQL, MongoDB, DynamoDB (AWS Lambda ARM64) o Firestore Native — con UI Zero-JS en 41 idiomas, Account Console, UMA 2.0, OTP Hexagonal (SMTP, Meta WhatsApp Cloud API, Telegram Gateway/Bot API), /console, /metrics y hekatekey mcp.',
        fr: 'Tourne sur PostgreSQL, MongoDB, DynamoDB (AWS Lambda ARM64) ou Firestore Native — avec UI Zero-JS en 41 langues, Account Console, UMA 2.0, OTP Hexagonal (SMTP, Meta WhatsApp Cloud API, Telegram Gateway/Bot API), /console, /metrics et hekatekey mcp.',
        de: 'Läuft über PostgreSQL, MongoDB, DynamoDB (AWS Lambda ARM64) oder Firestore Native — mit 41-Sprachen-UI, Account Console, UMA 2.0, Hexagonal OTP (SMTP, Meta WhatsApp Cloud API, Telegram Gateway/Bot API), /console, /metrics und hekatekey mcp.',
        ja: 'PostgreSQL・MongoDB・DynamoDB（ARM64 AWS Lambda）・Firestore Native対応。41言語Zero-JS UI、Account Console、UMA 2.0、ヘキサゴナルOTP（SMTP・Meta WhatsApp・Telegram）、/console、/metrics、hekatekey mcpを同梱。',
        zh: '支持 PostgreSQL、MongoDB、DynamoDB（原生 ARM64 AWS Lambda）与 Firestore Native，内置 41 语言零 JS 界面、Account Console、UMA 2.0、六边形 OTP（SMTP、Meta WhatsApp、Telegram）、/console、/metrics 与 hekatekey mcp。'
      },
      file: 'crates/hekatekey-server/src/metrics.rs',
      code: 'GET /console                 -> Agents, Sponsors, Kill Switch, PQC Keys\nGET /realms/{r}/account      -> Zero-JS Account Console + SVG TOTP QR\nPOST /interaction/{id}/otp/* -> Email SMTP · Meta WhatsApp · Telegram\nGET /realms/{r}/.well-known/uma2-configuration -> Full UMA 2.0'
    }
  ];

  var NODES = [
    { id: 'client',   x: 16,  y: 36,  w: 206, h: 76, title: 'AI Agents & Humans', sub: 'MCP · Sub-Agents · Passkeys' },
    { id: 'tls',      x: 300, y: 36,  w: 206, h: 76, title: 'TLS 1.3 PQC Edge',   sub: 'X25519MLKEM768 · PQC-Only' },
    { id: 'server',   x: 300, y: 174, w: 206, h: 82, title: 'hekatekey-server',   sub: 'UMA 2.0 · OTP · /console' },
    { id: 'identity', x: 16,  y: 316, w: 206, h: 82, title: 'hekatekey-identity', sub: 'RFC 8693 · ML-DSA · ML-KEM' },
    { id: 'postgres', x: 300, y: 316, w: 206, h: 82, title: '4 Storage Backends', sub: 'PG · Mongo · Dynamo · Firestore' },
    { id: 'resource', x: 16,  y: 174, w: 206, h: 82, title: 'MCP Servers & APIs', sub: 'Rust SDK · Offline ML-DSA' }
  ];

  var EDGES = [
    { id: 'e-client-tls',      d: 'M 222 74 L 300 74',   label: 'TLS 1.3',     lx: 261, ly: 64 },
    { id: 'e-tls-server',      d: 'M 403 112 L 403 174', label: 'private_key', lx: 438, ly: 146 },
    { id: 'e-server-identity', d: 'M 320 256 L 196 316', label: 'RFC 8693',    lx: 244, ly: 279 },
    { id: 'e-identity-pg',     d: 'M 222 357 L 300 357', label: 'Sponsor',     lx: 261, ly: 347 },
    { id: 'e-server-pg',       d: 'M 403 256 L 403 316', label: '4 Backends',  lx: 440, ly: 290 },
    { id: 'e-client-resource', d: 'M 119 112 L 119 174', label: 'DPoP + act',  lx: 76,  ly: 146 },
    { id: 'e-resource-server', d: 'M 222 215 L 300 215', label: 'JWKS / SSF',  lx: 261, ly: 205 }
  ];

  class HekateKeyArchitecture extends HTMLElement {
    constructor() {
      super();
      this.attachShadow({ mode: 'open' });
      this._step = 0;
      this._timer = null;
      this._onKey = this._onKey.bind(this);
    }

    connectedCallback() {
      this._render();
      if (window.HekateKeyState) {
        window.HekateKeyState.subscribe({
          onTheme: () => this._syncTheme(),
          onLang: () => this._updateStep()
        });
      }
      this._syncTheme();
      this.addEventListener('keydown', this._onKey);
    }

    disconnectedCallback() {
      this._stop();
      this.removeEventListener('keydown', this._onKey);
    }

    _syncTheme() {
      var mode = (window.HekateKeyState && window.HekateKeyState.getTheme()) ||
        document.documentElement.getAttribute('data-ty-mode') || 'light';
      this.setAttribute('data-mode', mode);
    }

    _lang() {
      var l = (window.HekateKeyState && window.HekateKeyState.getLang()) || 'en';
      return UI_TEXT[l] ? l : 'en';
    }

    _onKey(e) {
      if (e.key === 'ArrowRight') { e.preventDefault(); this._go(this._step + 1); }
      else if (e.key === 'ArrowLeft') { e.preventDefault(); this._go(this._step - 1); }
      else if (e.key === ' ') { e.preventDefault(); this._togglePlay(); }
    }

    _go(idx) {
      this._step = (idx + STEPS.length) % STEPS.length;
      this._updateStep();
    }

    _togglePlay() {
      if (this._timer) {
        this._stop();
      } else {
        this._timer = setInterval(() => this._go(this._step + 1), 3600);
        this._updatePlayBtn();
      }
    }

    _stop() {
      if (this._timer) {
        clearInterval(this._timer);
        this._timer = null;
      }
      this._updatePlayBtn();
    }

    _updatePlayBtn() {
      var btn = this.shadowRoot && this.shadowRoot.getElementById('playBtn');
      var t = UI_TEXT[this._lang()];
      if (btn) btn.textContent = this._timer ? t.pause : t.play;
    }

    _render() {
      var sr = this.shadowRoot;
      sr.innerHTML = [
        '<style>',
        ':host { display: block; width: 100%; height: 100%; font-family: "Inter", system-ui, sans-serif; outline: none;',
        '  --bg: #f7f4ee; --surface: #fbfaf6; --raised: #ffffff; --tint: #efebe3; --code: #f1ede4;',
        '  --ink: #1c1a17; --ink2: #3d3933; --ink3: #635c53; --brand: #1f3f8f; --brand-soft: rgba(31,63,143,0.12);',
        '  --ok: #155e38; --gold: #a57722; --line: rgba(28,26,23,0.15); --line2: rgba(28,26,23,0.34); }',
        ':host([data-mode="dark"]) {',
        '  --bg: #111111; --surface: #181818; --raised: #212121; --tint: #151515; --code: #131313;',
        '  --ink: #f7f4ee; --ink2: #d8d3ca; --ink3: #9e988e; --brand: #9fb6ea; --brand-soft: rgba(159,182,234,0.16);',
        '  --ok: #6dd39b; --gold: #d9a74e; --line: rgba(247,244,238,0.13); --line2: rgba(247,244,238,0.34); }',
        '* { box-sizing: border-box; }',
        '.wrap { display: flex; flex-direction: column; height: 100%; background: var(--bg); color: var(--ink); }',
        '.bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--line); background: var(--surface); }',
        '.pills { display: flex; flex-wrap: wrap; gap: 6px; }',
        '.pill { border: 1px solid var(--line); background: transparent; color: var(--ink3); border-radius: 6px; padding: 5px 10px; font-family: "JetBrains Mono", monospace; font-size: 11.5px; font-weight: 600; cursor: pointer; transition: all 0.14s ease; }',
        '.pill:hover { color: var(--ink); border-color: var(--line2); }',
        '.pill.active { background: var(--brand); border-color: var(--brand); color: #ffffff; }',
        ':host([data-mode="dark"]) .pill.active { color: #111111; }',
        '.ctrls { display: flex; gap: 6px; }',
        '.btn { border: 1px solid var(--line2); background: var(--raised); color: var(--ink); border-radius: 6px; padding: 5px 12px; font-size: 12.5px; font-weight: 600; cursor: pointer; }',
        '.btn:hover { border-color: var(--brand); color: var(--brand); }',
        '.grid { flex: 1; display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.95fr); min-height: 0; }',
        '.stage, .inspector { min-width: 0; }',
        '.stage { display: flex; align-items: center; justify-content: center; padding: 18px; border-right: 1px solid var(--line); background: var(--bg); }',
        'svg { width: 100%; max-width: 520px; height: auto; display: block; }',
        '.node { cursor: pointer; transition: opacity 0.2s ease; }',
        '.node rect { fill: var(--raised); stroke: var(--line2); stroke-width: 1.5; rx: 10; transition: all 0.2s ease; }',
        '.node.active rect { stroke: var(--brand); stroke-width: 2.4; fill: var(--surface); }',
        '.node.dim { opacity: 0.42; }',
        '.node-t { fill: var(--ink); font-size: 13px; font-weight: 700; font-family: "Inter", sans-serif; }',
        '.node-s { fill: var(--ink3); font-size: 10.5px; font-family: "JetBrains Mono", monospace; }',
        '.edge { fill: none; stroke: var(--line2); stroke-width: 1.6; stroke-dasharray: 4 4; opacity: 0.45; transition: all 0.22s ease; }',
        '.edge.active { stroke: var(--brand); stroke-width: 2.6; stroke-dasharray: none; opacity: 1; }',
        '.elbl { fill: var(--ink3); font-size: 9.8px; font-family: "JetBrains Mono", monospace; text-anchor: middle; opacity: 0.65; }',
        '.elbl.active { fill: var(--brand); font-weight: 700; opacity: 1; }',
        '.inspector { padding: 22px 24px; display: flex; flex-direction: column; gap: 14px; background: var(--surface); overflow: auto; }',
        '.tag { display: inline-block; align-self: flex-start; font-family: "JetBrains Mono", monospace; font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; background: var(--brand-soft); color: var(--brand); }',
        '.title { margin: 0; font-size: 21px; font-weight: 700; letter-spacing: -0.02em; color: var(--ink); line-height: 1.2; }',
        '.desc { margin: 0; font-size: 14.5px; line-height: 1.6; color: var(--ink2); }',
        '.code { margin: 0; padding: 14px 16px; border-radius: 8px; border: 1px solid var(--line); background: var(--code); font-family: "JetBrains Mono", monospace; font-size: 12px; line-height: 1.62; color: var(--ink); overflow-x: auto; white-space: pre; max-width: 100%; }',
        '.src { margin-top: auto; padding-top: 10px; border-top: 1px solid var(--line); display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; font-family: "JetBrains Mono", monospace; font-size: 11.5px; color: var(--ink3); word-break: break-word; }',
        '.src a { color: var(--brand); text-decoration: none; font-weight: 600; }',
        '.src a:hover { text-decoration: underline; }',
        '@media (max-width: 860px) { .grid { grid-template-columns: 1fr; } .stage { border-right: 0; border-bottom: 1px solid var(--line); padding: 12px; } .inspector { padding: 16px; } .bar { padding: 10px 12px; } }',
        '</style>',
        '<div class="wrap" tabindex="0">',
        '  <div class="bar">',
        '    <div class="pills" id="pills"></div>',
        '    <div class="ctrls">',
        '      <button type="button" class="btn" id="prevBtn">← Prev</button>',
        '      <button type="button" class="btn" id="playBtn">Play</button>',
        '      <button type="button" class="btn" id="nextBtn">Next →</button>',
        '    </div>',
        '  </div>',
        '  <div class="grid">',
        '    <div class="stage">',
        '      <svg viewBox="0 0 522 424" role="img" aria-label="HekateKey AI agent authentication architecture diagram">',
        '        <g id="edges"></g>',
        '        <g id="nodes"></g>',
        '      </svg>',
        '    </div>',
        '    <div class="inspector">',
        '      <span class="tag" id="stepTag"></span>',
        '      <h3 class="title" id="stepTitle"></h3>',
        '      <p class="desc" id="stepDesc"></p>',
        '      <pre class="code" id="stepCode"></pre>',
        '      <div class="src"><span id="stepFile"></span><a id="stepLink" target="_blank" rel="noopener">View source →</a></div>',
        '    </div>',
        '  </div>',
        '</div>'
      ].join('\n');

      var pills = sr.getElementById('pills');
      STEPS.forEach((s, i) => {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'pill';
        b.textContent = s.num + ' ' + s.label;
        b.addEventListener('click', () => { this._stop(); this._go(i); });
        pills.appendChild(b);
      });

      var ns = 'http://www.w3.org/2000/svg';
      var edgesG = sr.getElementById('edges');
      EDGES.forEach((e) => {
        var p = document.createElementNS(ns, 'path');
        p.setAttribute('d', e.d);
        p.setAttribute('id', e.id);
        p.setAttribute('class', 'edge');
        edgesG.appendChild(p);
        var t = document.createElementNS(ns, 'text');
        t.setAttribute('x', e.lx);
        t.setAttribute('y', e.ly);
        t.setAttribute('data-edge-lbl', e.id);
        t.setAttribute('class', 'elbl');
        t.textContent = e.label;
        edgesG.appendChild(t);
      });

      var nodesG = sr.getElementById('nodes');
      NODES.forEach((n) => {
        var g = document.createElementNS(ns, 'g');
        g.setAttribute('id', 'node-' + n.id);
        g.setAttribute('class', 'node');
        var r = document.createElementNS(ns, 'rect');
        r.setAttribute('x', n.x);
        r.setAttribute('y', n.y);
        r.setAttribute('width', n.w);
        r.setAttribute('height', n.h);
        g.appendChild(r);
        var t1 = document.createElementNS(ns, 'text');
        t1.setAttribute('x', n.x + 14);
        t1.setAttribute('y', n.y + 32);
        t1.setAttribute('class', 'node-t');
        t1.textContent = n.title;
        g.appendChild(t1);
        var t2 = document.createElementNS(ns, 'text');
        t2.setAttribute('x', n.x + 14);
        t2.setAttribute('y', n.y + 54);
        t2.setAttribute('class', 'node-s');
        t2.textContent = n.sub;
        g.appendChild(t2);
        g.addEventListener('click', () => {
          var idx = STEPS.findIndex(s => s.nodes.indexOf(n.id) !== -1);
          if (idx >= 0) { this._stop(); this._go(idx); }
        });
        nodesG.appendChild(g);
      });

      sr.getElementById('prevBtn').addEventListener('click', () => { this._stop(); this._go(this._step - 1); });
      sr.getElementById('nextBtn').addEventListener('click', () => { this._stop(); this._go(this._step + 1); });
      sr.getElementById('playBtn').addEventListener('click', () => this._togglePlay());

      this._updateStep();
    }

    _updateStep() {
      var sr = this.shadowRoot;
      if (!sr) return;
      var step = STEPS[this._step];
      var lang = this._lang();
      var ui = UI_TEXT[lang];

      sr.querySelectorAll('.pill').forEach((p, i) => p.classList.toggle('active', i === this._step));
      NODES.forEach((n) => {
        var el = sr.getElementById('node-' + n.id);
        var on = step.nodes.indexOf(n.id) !== -1;
        el.classList.toggle('active', on);
        el.classList.toggle('dim', !on);
      });
      EDGES.forEach((e) => {
        var on = step.edges.indexOf(e.id) !== -1;
        sr.getElementById(e.id).classList.toggle('active', on);
        sr.querySelector('[data-edge-lbl="' + e.id + '"]').classList.toggle('active', on);
      });

      sr.getElementById('prevBtn').textContent = ui.prev;
      sr.getElementById('nextBtn').textContent = ui.next;
      this._updatePlayBtn();
      sr.getElementById('stepTag').textContent = step.num + ' · ' + step.tag;
      sr.getElementById('stepTitle').textContent = step.title[lang] || step.title.en;
      sr.getElementById('stepDesc').textContent = step.desc[lang] || step.desc.en;
      sr.getElementById('stepCode').textContent = step.code;
      sr.getElementById('stepFile').textContent = step.file;
      var link = sr.getElementById('stepLink');
      link.textContent = ui.src;
      link.href = 'https://github.com/hekatekey/hekatekey/blob/main/' + step.file;
    }
  }

  if (!customElements.get('hekatekey-architecture')) {
    customElements.define('hekatekey-architecture', HekateKeyArchitecture);
  }
})();
