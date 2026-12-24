// Interactive <hekatekey-architecture> Web Component for hekatekey.dev
// Full 7-language support (en, pt, es, fr, de, ja, zh) + light/dark sync via HekatekeyState.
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
      id: 'tls',
      num: '01',
      label: 'TLS 1.3 PQC',
      nodes: ['client', 'tls'],
      edges: ['e-client-tls'],
      tag: 'FIPS 203 · X25519MLKEM768',
      title: {
        en: 'Hybrid Post-Quantum Transport',
        pt: 'Transporte Híbrido Pós-Quântico',
        es: 'Transporte Híbrido Poscuántico',
        fr: 'Transport Hybride Post-Quantique',
        de: 'Hybrider Post-Quanten-Transport',
        ja: 'ハイブリッド耐量子トランスポート',
        zh: '混合后量子传输层'
      },
      desc: {
        en: 'Every connection terminates on rustls 0.23.49 + aws-lc-rs with X25519MLKEM768 hybrid key exchange. Mutual TLS optionally requests client certificates without blocking browser sign-ins.',
        pt: 'Cada conexão termina em rustls 0.23.49 + aws-lc-rs com troca híbrida X25519MLKEM768. mTLS solicita certificados de cliente sem bloquear logins de navegador.',
        es: 'Cada conexión termina en rustls 0.23.49 + aws-lc-rs con intercambio híbrido X25519MLKEM768. mTLS solicita certificados de cliente sin bloquear accesos de navegador.',
        fr: 'Chaque connexion se termine sur rustls 0.23.49 + aws-lc-rs avec échange hybride X25519MLKEM768. mTLS demande des certificats client sans bloquer la connexion navigateur.',
        de: 'Jede Verbindung endet auf rustls 0.23.49 + aws-lc-rs mit hybridem X25519MLKEM768-Schlüsselaustausch. Optionales mTLS fordert Client-Zertifikate an, ohne Browser-Logins zu blockieren.',
        ja: 'すべての接続はX25519MLKEM768対応のrustls 0.23.49 + aws-lc-rsで終端されます。mTLSはブラウザログインを妨げずにクライアント証明書を要求できます。',
        zh: '所有连接均在支持 X25519MLKEM768 的 rustls 0.23.49 + aws-lc-rs 上终止。双向 TLS 可按需请求客户端证书而不阻断浏览器登录。'
      },
      file: 'crates/hekatekey-server/src/mtls/tls.rs',
      code: '// hekatekey serve --tls-cert cert.pem --tls-key key.pem\nrustls::crypto::aws_lc_rs::default_provider()\n    .install_default();\n// Negotiated KEX: X25519MLKEM768 (FIPS 203)\n// Optional client cert -> RFC 8705 cnf.x5t#S256'
    },
    {
      id: 'par',
      num: '02',
      label: 'OAuth 2.1 / PAR',
      nodes: ['client', 'tls', 'server'],
      edges: ['e-client-tls', 'e-tls-server'],
      tag: 'RFC 9126 · FAPI 2.0',
      title: {
        en: 'Pushed Authorization & Strict Validation',
        pt: 'PAR e Validação Estrita FAPI 2.0',
        es: 'PAR y Validación Estricta FAPI 2.0',
        fr: 'PAR & Validation Stricte FAPI 2.0',
        de: 'Pushed Authorization & FAPI 2.0 Prüfung',
        ja: 'PARと厳格なFAPI 2.0検証',
        zh: '推送授权请求与 FAPI 2.0 严格校验'
      },
      desc: {
        en: 'Clients push signed request objects to POST /oauth/par with PKCE S256 and private_key_jwt or mTLS. Browser flows run on zero-JS, strict-CSP Hekatekey pages bound to the initiating browser.',
        pt: 'Clientes enviam request objects assinados para POST /oauth/par com PKCE S256 e private_key_jwt ou mTLS. Fluxos de navegador rodam em páginas Hekatekey zero-JS com CSP estrito.',
        es: 'Los clientes envían request objects firmados a POST /oauth/par con PKCE S256 y private_key_jwt o mTLS. El navegador usa páginas Hekatekey sin JS y CSP estricto.',
        fr: 'Les clients poussent des request objects signés vers POST /oauth/par avec PKCE S256 et private_key_jwt ou mTLS. Les pages Hekatekey sont sans JS avec CSP strict.',
        de: 'Clients senden signierte Request-Objekte an POST /oauth/par mit PKCE S256 und private_key_jwt oder mTLS. Browser-Flows nutzen Zero-JS-Hekatekey-Seiten mit strikter CSP.',
        ja: 'クライアントは署名済みRequest ObjectをPKCE S256およびprivate_key_jwt/mTLSでPOST /oauth/parへ送信します。ブラウザ画面はZero-JSかつ厳格なCSPで動作します。',
        zh: '客户端通过 PKCE S256 与 private_key_jwt 或 mTLS 向 POST /oauth/par 推送签名请求对象；浏览器流程运行在零 JS、严格 CSP 的 Hekatekey 页面上。'
      },
      file: 'crates/hekatekey-server/src/oauth/authorize/parse.rs',
      code: 'POST /oauth/par HTTP/2\nclient_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer\ncode_challenge_method=S256\nresource=https://api.example.com\n\n-> 201 { "request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": 60 }'
    },
    {
      id: 'seal',
      num: '03',
      label: 'ML-KEM-768 Seal',
      nodes: ['server', 'identity', 'postgres'],
      edges: ['e-server-identity', 'e-identity-pg'],
      tag: 'FIPS 203 · AES-256-GCM',
      title: {
        en: 'Sealed Root Key & Envelope Encryption',
        pt: 'Chave Raiz Selada e Envelopamento',
        es: 'Clave Raíz Sellada y Cifrado por Sobre',
        fr: 'Clé Racine Scellée & Chiffrement Enveloppe',
        de: 'Versiegelter Root-Key & Envelope-Verschlüsselung',
        ja: 'ルート鍵シールとエンベロープ暗号化',
        zh: '封装根密钥与信封加密'
      },
      desc: {
        en: 'Hekatekey boots sealed with zero environment variables. Signing keys stay encrypted in PostgreSQL under a DEK wrapped by a 256-bit root key protected via Argon2id or Hybrid ML-KEM-768 + Argon2id.',
        pt: 'Hekatekey inicia selado sem variáveis de ambiente. Chaves de assinatura ficam cifradas no PostgreSQL sob uma chave raiz protegida por Argon2id ou híbrido ML-KEM-768 + Argon2id.',
        es: 'Hekatekey arranca sellado sin variables de entorno. Las claves permanecen cifradas en PostgreSQL bajo una clave raíz protegida por Argon2id o ML-KEM-768 + Argon2id.',
        fr: 'Hekatekey démarre scellé sans variables d’environnement. Les clés de signature restent chiffrées dans PostgreSQL sous une clé racine Argon2id ou ML-KEM-768 + Argon2id.',
        de: 'Hekatekey startet versiegelt ohne Env-Vars. Signaturschlüssel liegen in PostgreSQL unter einer DEK, geschützt durch Argon2id oder hybrides ML-KEM-768 + Argon2id.',
        ja: '環境変数ゼロでシール状態のまま起動します。署名鍵はArgon2idまたはML-KEM-768+Argon2idで保護されたルート鍵下のDEKでPostgreSQL内に暗号化保存されます。',
        zh: 'Hekatekey 以零环境变量封装启动。签名密钥通过受 Argon2id 或混合 ML-KEM-768 + Argon2id 保护的 256 位根密钥在 PostgreSQL 中加密存储。'
      },
      file: 'crates/hekatekey-identity/src/pqc.rs',
      code: '// HybridMlKem768KeyProvider (FIPS 203 + Argon2id)\nlet (ct, shared) = ek.encapsulate_with_rng(&mut rng);\nlet kek = sha256("hekatekey-hybrid-mlkem768:v1:"\n    || argon2id(passphrase, salt)\n    || shared_secret);\nlet wrapped = aes_256_gcm_seal(kek, root_key, aad);'
    },
    {
      id: 'sign',
      num: '04',
      label: 'ML-DSA-65 Sign',
      nodes: ['server', 'identity', 'postgres'],
      edges: ['e-server-identity', 'e-identity-pg'],
      tag: 'FIPS 204 · kty: "AKP"',
      title: {
        en: 'Post-Quantum & Classical Token Minting',
        pt: 'Emissão de Tokens Pós-Quânticos e Clássicos',
        es: 'Emisión de Tokens Poscuánticos y Clásicos',
        fr: 'Émission de Jetons Post-Quantiques & Classiques',
        de: 'Post-Quanten- & klassische Token-Signierung',
        ja: '耐量子＆従来トークン発行',
        zh: '后量子与经典令牌签发'
      },
      desc: {
        en: 'hekatekey-identity mints RFC 9068 access tokens and OIDC ID tokens with ES256, RS256, PS256, ML-DSA-65, or ML-DSA-87. All 5 algorithms rotate cleanly and publish together in /.well-known/jwks.json.',
        pt: 'hekatekey-identity emite access tokens RFC 9068 e ID tokens OIDC em ES256, RS256, PS256, ML-DSA-65 ou ML-DSA-87. Todos os 5 algoritmos rotacionam e são publicados juntos no JWKS.',
        es: 'hekatekey-identity emite access tokens RFC 9068 e ID tokens OIDC en ES256, RS256, PS256, ML-DSA-65 o ML-DSA-87. Los 5 algoritmos rotan y se publican juntos en el JWKS.',
        fr: 'hekatekey-identity émet les jetons RFC 9068 et ID tokens OIDC en ES256, RS256, PS256, ML-DSA-65 ou ML-DSA-87. Les 5 algorithmes tournent et sont publiés ensemble dans JWKS.',
        de: 'hekatekey-identity signiert RFC-9068-Access-Tokens und OIDC-ID-Tokens mit ES256, RS256, PS256, ML-DSA-65 oder ML-DSA-87. Alle 5 Algorithmen rotieren gemeinsam im JWKS.',
        ja: 'hekatekey-identityはES256、RS256、PS256、ML-DSA-65、ML-DSA-87でRFC 9068/OIDCトークンを発行し、5種すべてを/.well-known/jwks.jsonへ同時公開・ローテーションします。',
        zh: 'hekatekey-identity 使用 ES256、RS256、PS256、ML-DSA-65 或 ML-DSA-87 签发 RFC 9068 与 OIDC 令牌，5 种算法同步轮换并发布到 /.well-known/jwks.json。'
      },
      file: 'crates/hekatekey-identity/src/signing_key.rs',
      code: '{\n  "kty": "AKP",\n  "alg": "ML-DSA-65",\n  "use": "sig",\n  "kid": "rfc7638-sha256-thumbprint",\n  "pub": "<base64url FIPS-204 verifying key>"\n}'
    },
    {
      id: 'dpop',
      num: '05',
      label: 'DPoP & mTLS',
      nodes: ['client', 'resource', 'server'],
      edges: ['e-client-resource', 'e-resource-server'],
      tag: 'RFC 9449 · RFC 8705',
      title: {
        en: 'Offline Sender-Constrained Verification',
        pt: 'Verificação Offline Vinculada ao Emissor',
        es: 'Verificación Offline Vinculada al Remitente',
        fr: 'Vérification Hors Ligne Liée à l’Émetteur',
        de: 'Offline Sender-Constrained Verifikation',
        ja: '送信者制約トークンのオフライン検証',
        zh: '发送方受限令牌离线验证'
      },
      desc: {
        en: 'Protected APIs embed hekatekey-resource (Axum layer) to verify JWT signatures against cached JWKS, enforce DPoP proof jkt + htm/htu/ath claims, check cnf.x5t#S256 certs, and serve RFC 9728 metadata.',
        pt: 'APIs incorporam hekatekey-resource (camada Axum) para validar assinaturas JWT via JWKS em cache, provas DPoP (jkt, htm, htu, ath), certificados cnf.x5t#S256 e metadados RFC 9728.',
        es: 'Las APIs integran hekatekey-resource (capa Axum) para validar firmas JWT con JWKS en caché, pruebas DPoP, certificados cnf.x5t#S256 y metadatos RFC 9728.',
        fr: 'Les APIs embarquent hekatekey-resource (couche Axum) pour vérifier les signatures JWT via JWKS en cache, les preuves DPoP, cnf.x5t#S256 et les métadonnées RFC 9728.',
        de: 'APIs nutzen hekatekey-resource (Axum-Layer) zur lokalen Prüfung von JWT-Signaturen via JWKS, DPoP-Proofs, cnf.x5t#S256-Zertifikaten und RFC-9728-Metadaten.',
        ja: 'APIはhekatekey-resource（Axumレイヤー）を組み込み、キャッシュ済みJWKSでJWT署名、DPoP証明、cnf.x5t#S256証明書、RFC 9728メタデータをローカル検証します。',
        zh: '受保护 API 嵌入 hekatekey-resource（Axum 中间件），基于缓存 JWKS 离线验证 JWT 签名、DPoP 证明、cnf.x5t#S256 证书绑定并提供 RFC 9728 元数据。'
      },
      file: 'crates/hekatekey-resource/src/server.rs',
      code: 'let rs = ResourceServer::new(\n    ResourceServerConfig::new("https://api.example.com", issuer)\n        .require_dpop(true)\n)?;\n// Verifies ML-DSA-65 / ES256 / RS256 + DPoP jkt offline'
    },
    {
      id: 'lifecycle',
      num: '06',
      label: 'SCIM & SSF',
      nodes: ['server', 'identity', 'postgres'],
      edges: ['e-server-identity', 'e-identity-pg'],
      tag: 'RFC 7644 · SSF 1.0 / CAEP',
      title: {
        en: 'Enterprise Provisioning & Shared Signals',
        pt: 'Provisionamento SCIM 2.0 e Shared Signals',
        es: 'Aprovisionamiento SCIM 2.0 y Shared Signals',
        fr: 'Provisioning SCIM 2.0 & Shared Signals',
        de: 'SCIM 2.0 Provisioning & Shared Signals',
        ja: 'SCIM 2.0プロビジョニングとShared Signals',
        zh: 'SCIM 2.0 同步与 Shared Signals 信号'
      },
      desc: {
        en: 'SCIM 2.0 endpoints (/scim/v2/{org_id}) sync Users and Groups; deactivating a member immediately ends sessions, revokes refresh families, and emits signed CAEP Security Event Tokens via push or poll.',
        pt: 'Endpoints SCIM 2.0 sincronizam Users e Groups; desativar um membro encerra sessões, revoga famílias de refresh tokens e dispara Security Event Tokens (CAEP) assinados por push ou poll.',
        es: 'SCIM 2.0 sincroniza usuarios y grupos; desactivar un miembro cierra sesiones, revoca familias de refresh tokens y emite Security Event Tokens (CAEP) firmados por push o poll.',
        fr: 'SCIM 2.0 synchronise utilisateurs et groupes ; désactiver un membre coupe les sessions, révoque les refresh tokens et émet des Security Event Tokens (CAEP) en push ou poll.',
        de: 'SCIM 2.0 synchronisiert Benutzer und Gruppen; Deaktivierung beendet Sitzungen sofort, widerruft Refresh-Familien und sendet signierte CAEP-Events per Push oder Poll.',
        ja: 'SCIM 2.0でユーザーとグループを同期。メンバー無効化と同時にセッション終了・リフレッシュトークン失効を行い、署名済みCAEPイベントをPush/Poll配信します。',
        zh: 'SCIM 2.0 同步用户与群组；停用成员后立即终止会话、吊销刷新令牌家族，并通过 Push 或 Poll 发送签名 CAEP 安全事件令牌。'
      },
      file: 'crates/hekatekey-server/src/ssf/mod.rs',
      code: 'PATCH /scim/v2/{org_id}/Users/{id} { "active": false }\n  -> Revokes sessions & refresh token families\n  -> Enqueues signed CAEP session-revoked SET\n  -> Delivered via RFC 8935 Push or RFC 8936 Poll'
    },
    {
      id: 'console',
      num: '07',
      label: 'Console & UI',
      nodes: ['client', 'tls', 'server', 'postgres'],
      edges: ['e-client-tls', 'e-tls-server', 'e-server-pg'],
      tag: 'Zero-JS Auth · /console',
      title: {
        en: 'Embedded Hekatekey UI & Admin Console',
        pt: 'UI Hospedada Hekatekey e Console Admin',
        es: 'UI Alojada Hekatekey y Consola Admin',
        fr: 'UI Hébergée Hekatekey & Console Admin',
        de: 'Integrierte Hekatekey UI & Admin-Konsole',
        ja: '内蔵Hekatekey UIと管理コンソール',
        zh: '内置 Hekatekey 登录页与管理控制台'
      },
      desc: {
        en: 'Hosted login, MFA, consent, device, and CIBA approval pages render server-side with zero JS. Operators manage orgs, clients, agents, PQC keys, themes, and audit logs from /console.',
        pt: 'Páginas de login, MFA, consentimento, device e aprovação CIBA são renderizadas no servidor sem JS. Operadores gerenciam orgs, clientes, agentes, chaves PQC e auditoria em /console.',
        es: 'Las páginas de login, MFA, consentimiento, dispositivos y CIBA se renderizan en servidor sin JS. Los operadores gestionan orgs, clientes, agentes, claves PQC y auditoría en /console.',
        fr: 'Les pages login, MFA, consentement, device et CIBA sont rendues côté serveur sans JS. Les opérateurs gèrent orgs, clients, agents, clés PQC et journaux d’audit depuis /console.',
        de: 'Login-, MFA-, Consent-, Device- und CIBA-Seiten rendern serverseitig ohne JS. Betreiber verwalten Orgs, Clients, Agenten, PQC-Schlüssel und Audit-Logs in /console.',
        ja: 'ログイン・MFA・同意・デバイス・CIBA承認ページをZero-JSでサーバー描画。運用者は/consoleから組織・クライアント・エージェント・PQC鍵・監査ログを管理できます。',
        zh: '登录、MFA、授权同意、设备与 CIBA 审批页均在服务端零 JS 渲染；运维人员可在 /console 管理组织、客户端、智能体、PQC 密钥与审计日志。'
      },
      file: 'crates/hekatekey-server/src/console.rs',
      code: 'GET /console           -> Strict-CSP Admin Console (EN / PT-BR)\nGET /oauth/authorize   -> Zero-JS Hosted Auth (frame-ancestors none)\nPOST /admin/unseal     -> Unseals root key in process memory\nPOST /auth/signing-keys/rotate -> Rotates all 5 algorithms'
    }
  ];

  var NODES = [
    { id: 'client',   x: 16,  y: 36,  w: 206, h: 76, title: 'Clients & Agents',  sub: 'Browser · Native · AI' },
    { id: 'tls',      x: 300, y: 36,  w: 206, h: 76, title: 'TLS 1.3 PQC Edge',  sub: 'X25519MLKEM768 · mTLS' },
    { id: 'server',   x: 300, y: 174, w: 206, h: 82, title: 'hekatekey-server',   sub: 'OAuth 2.1 · OIDC · /console' },
    { id: 'identity', x: 16,  y: 316, w: 206, h: 82, title: 'hekatekey-identity', sub: 'Pure Domain · ML-DSA · KEM' },
    { id: 'postgres', x: 300, y: 316, w: 206, h: 82, title: 'hekatekey-postgres', sub: 'Settings · Sealed Keys' },
    { id: 'resource', x: 16,  y: 174, w: 206, h: 82, title: 'hekatekey-resource', sub: 'Axum SDK · Offline JWKS' }
  ];

  var EDGES = [
    { id: 'e-client-tls',      d: 'M 222 74 L 300 74',   label: 'TLS 1.3',    lx: 261, ly: 64 },
    { id: 'e-tls-server',      d: 'M 403 112 L 403 174', label: 'Axum',       lx: 428, ly: 146 },
    { id: 'e-server-identity', d: 'M 320 256 L 196 316', label: 'Pure rules', lx: 244, ly: 279 },
    { id: 'e-identity-pg',     d: 'M 222 357 L 300 357', label: 'Traits',     lx: 261, ly: 347 },
    { id: 'e-server-pg',       d: 'M 403 256 L 403 316', label: 'SQLx TLS',   lx: 438, ly: 290 },
    { id: 'e-client-resource', d: 'M 119 112 L 119 174', label: 'DPoP + JWT', lx: 76,  ly: 146 },
    { id: 'e-resource-server', d: 'M 222 215 L 300 215', label: 'JWKS',       lx: 261, ly: 205 }
  ];

  class HekatekeyArchitecture extends HTMLElement {
    constructor() {
      super();
      this.attachShadow({ mode: 'open' });
      this._step = 0;
      this._timer = null;
      this._onKey = this._onKey.bind(this);
    }

    connectedCallback() {
      this._render();
      if (window.HekatekeyState) {
        window.HekatekeyState.subscribe({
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
      var mode = (window.HekatekeyState && window.HekatekeyState.getTheme()) ||
        document.documentElement.getAttribute('data-ty-mode') || 'light';
      this.setAttribute('data-mode', mode);
    }

    _lang() {
      var l = (window.HekatekeyState && window.HekatekeyState.getLang()) || 'en';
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
        ':host { display: block; width: 100%; height: 100%; font-family: system-ui, sans-serif; outline: none;',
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
        '.pill { border: 1px solid var(--line); background: transparent; color: var(--ink3); border-radius: 6px; padding: 5px 10px; font-family: monospace; font-size: 11.5px; font-weight: 600; cursor: pointer; transition: all 0.14s ease; }',
        '.pill:hover { color: var(--ink); border-color: var(--line2); }',
        '.pill.active { background: var(--brand); border-color: var(--brand); color: #ffffff; }',
        ':host([data-mode="dark"]) .pill.active { color: #111111; }',
        '.ctrls { display: flex; gap: 6px; }',
        '.btn { border: 1px solid var(--line2); background: var(--raised); color: var(--ink); border-radius: 6px; padding: 5px 12px; font-size: 12.5px; font-weight: 600; cursor: pointer; }',
        '.btn:hover { border-color: var(--brand); color: var(--brand); }',
        '.grid { flex: 1; display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.95fr); min-height: 0; }',
        '.stage { display: flex; align-items: center; justify-content: center; padding: 18px; border-right: 1px solid var(--line); background: var(--bg); }',
        'svg { width: 100%; max-width: 520px; height: auto; display: block; }',
        '.node { cursor: pointer; transition: opacity 0.2s ease; }',
        '.node rect { fill: var(--raised); stroke: var(--line2); stroke-width: 1.5; rx: 10; transition: all 0.2s ease; }',
        '.node.active rect { stroke: var(--brand); stroke-width: 2.4; fill: var(--surface); }',
        '.node.dim { opacity: 0.42; }',
        '.node-t { fill: var(--ink); font-size: 13px; font-weight: 700; font-family: sans-serif; }',
        '.node-s { fill: var(--ink3); font-size: 10.5px; font-family: monospace; }',
        '.edge { fill: none; stroke: var(--line2); stroke-width: 1.6; stroke-dasharray: 4 4; opacity: 0.45; transition: all 0.22s ease; }',
        '.edge.active { stroke: var(--brand); stroke-width: 2.6; stroke-dasharray: none; opacity: 1; }',
        '.elbl { fill: var(--ink3); font-size: 9.8px; font-family: monospace; text-anchor: middle; opacity: 0.65; }',
        '.elbl.active { fill: var(--brand); font-weight: 700; opacity: 1; }',
        '.inspector { padding: 22px 24px; display: flex; flex-direction: column; gap: 14px; background: var(--surface); overflow: auto; }',
        '.tag { display: inline-block; align-self: flex-start; font-family: monospace; font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; background: var(--brand-soft); color: var(--brand); }',
        '.title { margin: 0; font-size: 21px; font-weight: 700; letter-spacing: -0.02em; color: var(--ink); line-height: 1.2; }',
        '.desc { margin: 0; font-size: 14.5px; line-height: 1.6; color: var(--ink2); }',
        '.code { margin: 0; padding: 14px 16px; border-radius: 8px; border: 1px solid var(--line); background: var(--code); font-family: monospace; font-size: 12px; line-height: 1.62; color: var(--ink); overflow-x: auto; white-space: pre; }',
        '.src { margin-top: auto; padding-top: 10px; border-top: 1px solid var(--line); display: flex; align-items: center; justify-content: space-between; font-family: monospace; font-size: 11.5px; color: var(--ink3); }',
        '.src a { color: var(--brand); text-decoration: none; font-weight: 600; }',
        '.src a:hover { text-decoration: underline; }',
        '@media (max-width: 860px) { .grid { grid-template-columns: 1fr; } .stage { border-right: 0; border-bottom: 1px solid var(--line); } }',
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
        '      <svg viewBox="0 0 522 424" role="img" aria-label="Hekatekey architecture diagram">',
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

      var edgesG = sr.getElementById('edges');
      EDGES.forEach((e) => {
        var p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        p.setAttribute('d', e.d);
        p.setAttribute('class', 'edge');
        p.setAttribute('data-edge', e.id);
        edgesG.appendChild(p);

        var t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        t.setAttribute('x', e.lx);
        t.setAttribute('y', e.ly);
        t.setAttribute('class', 'elbl');
        t.setAttribute('data-elbl', e.id);
        t.textContent = e.label;
        edgesG.appendChild(t);
      });

      var nodesG = sr.getElementById('nodes');
      NODES.forEach((n) => {
        var g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
        g.setAttribute('class', 'node');
        g.setAttribute('data-node', n.id);
        g.innerHTML =
          '<rect x="' + n.x + '" y="' + n.y + '" width="' + n.w + '" height="' + n.h + '" rx="10"/>' +
          '<text class="node-t" x="' + (n.x + 14) + '" y="' + (n.y + 32) + '">' + n.title + '</text>' +
          '<text class="node-s" x="' + (n.x + 14) + '" y="' + (n.y + 54) + '">' + n.sub + '</text>';
        g.addEventListener('click', () => {
          var hit = STEPS.findIndex((st) => st.nodes.indexOf(n.id) !== -1);
          if (hit >= 0) { this._stop(); this._go(hit); }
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
      var s = STEPS[this._step];
      var l = this._lang();
      var t = UI_TEXT[l];
      sr.getElementById('prevBtn').textContent = t.prev;
      sr.getElementById('nextBtn').textContent = t.next;
      sr.getElementById('stepLink').textContent = t.src;
      this._updatePlayBtn();
      sr.querySelectorAll('.pill').forEach((p, i) => p.classList.toggle('active', i === this._step));
      sr.querySelectorAll('.node').forEach((g) => {
        var active = s.nodes.indexOf(g.getAttribute('data-node')) !== -1;
        g.classList.toggle('active', active);
        g.classList.toggle('dim', !active);
      });
      sr.querySelectorAll('.edge').forEach((p) => {
        p.classList.toggle('active', s.edges.indexOf(p.getAttribute('data-edge')) !== -1);
      });
      sr.querySelectorAll('.elbl').forEach((el) => {
        el.classList.toggle('active', s.edges.indexOf(el.getAttribute('data-elbl')) !== -1);
      });
      sr.getElementById('stepTag').textContent = s.num + ' / 07 · ' + s.tag;
      sr.getElementById('stepTitle').textContent = s.title[l] || s.title.en;
      sr.getElementById('stepDesc').textContent = s.desc[l] || s.desc.en;
      sr.getElementById('stepCode').textContent = s.code;
      sr.getElementById('stepFile').textContent = s.file;
      sr.getElementById('stepLink').href = 'https://github.com/hekatekey/hekatekey/blob/main/' + s.file;
    }
  }

  if (!customElements.get('hekatekey-architecture')) {
    customElements.define('hekatekey-architecture', HekatekeyArchitecture);
  }
})();
