@domain-desktop @domain-security
Feature: Electron Hardening, IPC & File-Picker Isolation, Local Daemon Control, and Desktop UI / Accessibility
  As a Hekatekey desktop user and security engineer
  I want a hardened Electron shell, purpose-scoped file pickers, safe local daemon process management, and an accessible full-featured desktop UI
  So that renderer compromises cannot escalate to arbitrary file access, flag injection, or secret leaks

  # ── Electron Process Hardening, IPC & Purpose-Scoped File Picker ────────

  @security @negative
  Scenario: Enforce Electron BrowserWindow sandbox, CSP lockdown, trusted IPC sender checks, purpose-scoped file pickers, and /console deep-link allowlist
    Given the Electron desktop main process and preload bridge
    Then BrowserWindow must enforce contextIsolation=true, nodeIntegration=false, sandbox=true, webSecurity=true, and allowRunningInsecureContent=false
    And "will-navigate", "setWindowOpenHandler", and browser permission requests must all be denied
    And "window.hekatekeyDesktop" must expose zero raw ipcRenderer handles and zero raw token getters
    And renderer CSP must enforce "connect-src 'none'", "object-src 'none'", and "base-uri 'none'"
    When an IPC call arrives from an untrusted senderFrame URL
    Then the IPC handler must reject the invocation
    When the renderer supplies an unpicked file path or reuses a path picked for purpose "caPem" as daemon "binary"
    Then the purpose-scoped file-picker allowlist must reject the path, while keeping an instance's already-saved "customCaPemPath" during edits succeeds
    When building operator "/console" deep-links with valid vs injected section/sub/realm values ("../etc", control chars)
    Then only allowlisted sections/subsections may appear in the fragment and untrusted API fields must never reach shell.openExternal

  # ── Local Daemon Safety, Flag-Injection Guard & Log Redaction ───────────

  @happy-path @negative @security
  Scenario: Enforce loopback-only daemon bind, reject flag injection and bad paths, sanitize environment, redact live PEM/secret logs, and stop cleanly
    Given the desktop local daemon controller
    When configuring bindHost "0.0.0.0", invalid port (0 or 65536), relative binaryPath, leading "-" flag injection in config/TLS paths, control characters, unpaired tlsCertPath/tlsKeyPath, or non-executable binary
    Then daemon argument validation must refuse startup before spawning any process
    When configuring bindHost "::1" on port 8080
    Then daemon args must format "--bind [::1]:8080"
    When starting a valid local daemon on "127.0.0.1" while sensitive parent env vars (DATABASE_URL, AWS_SECRET_ACCESS_KEY) are set
    Then the spawned process must receive only a minimal sanitized environment, calling start() again while running must be idempotent, multi-line PEM private keys and bearer/postgres secrets in stdout/stderr must be redacted within the 500-line ring buffer and 64 KiB line cap, non-zero crash exits must transition to state="failed", and stop() must cleanly transition to state="stopped"

  # ── Electron Bundle, Full-App UI Flows & Accessibility (a11y) ───────────

  @happy-path @edge-case
  Scenario: Verify cross-platform Electron build bundle, full live UI workflows, zero-instance state, inspectors, banners, and WCAG keyboard accessibility
    When verifying the Electron desktop build via strict TypeScript check and bundler
    Then all required main, preload, renderer, and brand SVG/PNG assets must be produced cleanly
    When exercising the live Electron desktop UI via Playwright across all 6 navigation modules, inspectors (User, Group, Role, Client, User Profile JSON, Events Config), theme Auto/Dark/Light toggle, EN/PT-BR i18n, Quick Search Enter jump, SAML cert guard, and RFC 7009 logout/re-login
    Then all interactive flows must succeed without horizontal overflow or console errors
    And deleting the last instance must render the "No Instance Configured" empty state while keeping Add Instance usable
    And switching active instance, realm, or top-level module must clear stale lists, inspectors, error/info/secret/without-effect banners
    And built-in roles ("owner", "admin", "member", "viewer") must never render delete buttons
    And interactive controls must maintain keyboard Tab/Enter focusability, accurate aria-labels (including dynamic "Sign In"/"Sign Out"), and aria-hidden="true" on decorative SVGs
    And server HTTP 501 responses must render an informational banner rather than an error banner while session-expired responses automatically flip UI state to Signed Out
