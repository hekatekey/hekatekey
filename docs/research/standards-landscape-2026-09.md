# Identidade e autorização para agentes de IA e MCP: o que OIDF, IETF e MCP especificam (setembro de 2026)

Pesquisa feita em 26/09/2026. A fonte primária está citada em cada item, e a lista completa fica no fim.

**Convenções**
- **[verificado]**: confirmado na fonte primária durante esta pesquisa (openid.net, datatracker.ietf.org via API, modelcontextprotocol.io, gitlab.com/openid/conformance-suite).
- **[não verificado]**: vem de fonte secundária ou de conhecimento prévio que não consegui confirmar na fonte primária.

---

## 0. Resumo executivo

1. **MCP é o que mais pesa hoje.** A revisão atual da especificação MCP é a **2026-07-28**. Ela exige do authorization server (AS) OAuth 2.1 e descoberta via RFC 8414 **ou** OIDC Discovery. Também recomenda (SHOULD) **Client ID Metadata Documents (CIMD)** e emitir `iss` (RFC 9207). A **DCR (RFC 7591) foi rebaixada para MAY e marcada como *deprecated***, mas continua valendo por compatibilidade. Os clientes MCP sempre enviam `resource` (RFC 8707), e o MCP server só aceita tokens com audience dele. **[verificado]**
2. **Enterprise:** a extensão **Enterprise-Managed Authorization** (`io.modelcontextprotocol/enterprise-managed-authorization`) está **Stable**. É o "Cross App Access" (XAA) da Okta, baseado em **ID-JAG** (`draft-ietf-oauth-identity-assertion-authz-grant-04`). Ela usa RFC 8693 (token exchange) no IdP e RFC 7523 (jwt-bearer) no AS do recurso. **[verificado]**
3. **OIDF não tem uma especificação "de agentes".** O AIIM CG publicou um whitepaper (07/10/2025) e uma resposta ao NIST (11/03/2026). Por regra do charter, o CG não escreve protocolos. O trabalho normativo ligado a agentes acontece hoje em outros grupos da OIDF:
   - **AuthZEN**: Authorization API 1.0 é Final desde 11/01/2026. Os perfis **COAZ/COAZ-MCP** e **AARP** são WG Drafts desde 15/06/2026.
   - **Shared Signals**: SSF, CAEP e RISC 1.0 são Final desde 02/09/2025.
   - **IPSIE**: ainda está em draft.
   - **FAPI 2.0**: é Final.
   **[verificado]**
4. **Programas de certificação que existem hoje:**
   - OpenID Connect OP e RP, incluindo logout.
   - FAPI 2.0 (Security Profile e Message Signing), FAPI 1 Advanced e FAPI-CIBA.
   - OID4VCI/OID4VP/HAIP, com self-certification aberta desde 26/02/2026.
   - SSF: testes em **alpha**.
   - Federation: testes em estágio inicial.
   - AuthZEN: há código de testes na suíte; o lançamento formal da certificação não foi verificado.

   **Não existe certificação OIDF para MCP, CIMD nem ID-JAG.** O que existe é um **interop event** da OIDF para MCP (CIMD + Enterprise-Managed Authorization), com resultados previstos para a Gartner IAM Summit em dezembro de 2026. **[verificado]**
5. **Preço da certificação OIDC:** US$ 700 para membros e US$ 3.500 para não membros, por deployment e por ano-calendário, cobrindo todos os perfis OIDC. **[verificado]** Existe waiver para projeto open source, mas um dos critérios exige que **nenhum mantenedor principal seja pago por empregador** para trabalhar no projeto. **[verificado]** Um produto mantido por equipe paga provavelmente não se qualifica.

---

## 1. OpenID Foundation: AI Identity Management Community Group (AIIM CG)

| Campo | Detalhe |
|---|---|
| O que é | Community Group da OIDF, co-presidido por Atul Tulshibagwale (CrowdStrike) e Jeff Lombardo (AWS). É um espaço para avaliar casos de uso, arquiteturas de agentes, lacunas de padrões e terminologia. O charter declara **fora de escopo** escrever protocolos, que ficam para os Working Groups. Tem subgrupos de Taxonomy, Use-cases e Threat Modelling. |
| Status | Community Group. **Não produz especificações normativas.** |
| Entregáveis | **Whitepaper "Identity Management for Agentic AI: The new frontier of authorization, authentication, and security for an AI agent world"**, publicado em **07/10/2025** (também no arXiv 2510.25819). Em **11/03/2026**, o subgrupo de Threat Modeling enviou uma **resposta ao NIST RFI (NIST-2025-0035)** sobre segurança de agentes. |
| Recomendações | O whitepaper diz que **desenvolvedores** devem usar os padrões existentes (OAuth 2.x/OIDC) como base segura e se preparar para modelos de *delegated authority*. **Standards bodies** devem acelerar protocolos de identidade e delegação de agentes. **Empresas** devem tratar agentes como identidades de primeira classe, com governança. A resposta ao NIST fala de uma "trust fabric" e aponta para **transaction tokens, workload identity federation e extensões de autenticação para protocolos de ferramentas de IA** (MCP). |
| Follow-on | Não achei nenhum WG novo criado a partir do AIIM CG até setembro de 2026. **[não verificado que não exista]** O trabalho normativo relacionado acontece em três frentes: (a) **AuthZEN**, com COAZ-MCP e AARP; (b) **Shared Signals**; (c) o **interop event de MCP**, coordenado por Atul Tulshibagwale (prazos: compromisso até 10/08/2026, testes até 16/10/2026, apresentação em dezembro de 2026 na Gartner IAM Summit). |
| Certificação | Não se aplica. |
| Links | https://openid.net/cg/artificial-intelligence-identity-management-community-group/ · https://openid.net/new-whitepaper-tackles-ai-agent-identity-challenges/ · PDF: https://openid.net/wp-content/uploads/2025/10/Identity-Management-for-Agentic-AI.pdf · https://openid.net/oidf-responds-to-nist-on-ai-agent-security/ · https://github.com/openid/cg-ai-identity-management |

Notas:
- A "OpenID Connect Authority Claims Extension" (eKYC & IDA WG) trata de *on-behalf-of* entre **pessoas e entidades legais** e é citada como aplicável a IA. Não é uma especificação de agentes. **[verificado parcialmente]**
- **"OIDC-A 1.0" (OpenID Connect for Agents) é um paper acadêmico no arXiv, não uma especificação da OIDF.**
- `draft-sharif-openid-agent-identity` é um **individual draft no IETF**, também não é da OIDF.

---

## 2. Especificação de autorização do MCP (revisão 2026-07-28)

**Status:** revisão **2026-07-28** da especificação MCP. A anterior era a 2025-11-25. **[verificado]**
**Link:** https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization (subpáginas `authorization-server-discovery`, `client-registration` e `security-considerations`).

### 2.1 Especificações referenciadas (seção "Standards Compliance")

| Especificação | Versão citada | Versão atual no IETF |
|---|---|---|
| OAuth 2.1 | `draft-ietf-oauth-v2-1-13` | **-16** (03/09/2026, WG Document) |
| RFC 6750 (Bearer) | RFC | RFC |
| RFC 8414 (AS Metadata) | RFC | RFC |
| RFC 7591 (DCR) | RFC | RFC |
| RFC 8707 (Resource Indicators) | RFC | RFC |
| RFC 9728 (Protected Resource Metadata) | RFC | RFC |
| RFC 9207 (AS Issuer Identification) | RFC | RFC |
| OAuth Client ID Metadata Document | `draft-ietf-oauth-client-id-metadata-document-00` | **-02** (06/07/2026, WG Document) |
| OpenID Connect Discovery 1.0 | Final | Final |
| OpenID Connect Dynamic Client Registration 1.0 | Final | Final |

### 2.2 Requisitos do authorization server

- **MUST**: implementar **OAuth 2.1** para clientes confidenciais e públicos. Na prática: authorization code com PKCE (S256), sem implicit nem ROPC, e comparação exata de redirect URI.
- **MUST**: oferecer **pelo menos um** mecanismo de descoberta, RFC 8414 **ou** OIDC Discovery. O cliente é obrigado a tentar os dois, nesta ordem, quando o issuer tem path (caso típico de multi-tenant, `https://auth.example.com/tenant1`):
  1. `/.well-known/oauth-authorization-server/tenant1` (inserção de path, RFC 8414)
  2. `/.well-known/openid-configuration/tenant1` (inserção de path)
  3. `/tenant1/.well-known/openid-configuration` (append de path, estilo OIDC)

  O cliente **MUST** rejeitar o documento se o `issuer` for diferente do issuer usado para montar a URL.
  **Para o seu IdP multi-tenant:** sirva as três formas para cada issuer de organização.
- **SHOULD**: suportar **CIMD**, anunciado com `"client_id_metadata_document_supported": true` nos metadados do AS. Quando suporta CIMD, o AS:
  - SHOULD buscar o documento quando o `client_id` é uma URL HTTPS com path;
  - **MUST** validar que o `client_id` do documento é exatamente igual à URL;
  - **MUST** validar os `redirect_uris` do request contra o documento;
  - **MUST** validar que o JSON é válido e tem os campos obrigatórios (`client_id`, `client_name`, `redirect_uris`);
  - SHOULD respeitar os headers de cache HTTP;
  - SHOULD seguir as considerações de segurança (SSRF, trust policy por domínio). Clientes podem usar `private_key_jwt` com JWKS declarado no documento.
- **MAY (deprecated)**: DCR RFC 7591. Ela continua lá por compatibilidade. Clientes MCP agora **MUST** enviar `application_type` (`native` para loopback/localhost, `web` para os demais). Um AS OIDC pode rejeitar redirect URIs que não combinam com o `application_type`.
- **Ordem que o cliente segue:** pré-registro, depois CIMD (se anunciado), depois DCR (se houver `registration_endpoint`), e por último pedir os dados manualmente ao usuário.
- **SHOULD**: incluir `iss` na resposta de autorização, inclusive em erros (RFC 9207). Quem inclui **MUST** anunciar `authorization_response_iss_parameter_supported: true`. A especificação avisa que isso deve virar MUST em revisão futura.
- **RFC 8707:** o cliente **MUST** enviar `resource` (URI canônica do MCP server) **no authorization request e no token request**, mesmo que o AS não suporte. O MCP server **MUST** validar que o token foi emitido para ele (audience). Na prática, o AS precisa emitir `aud` igual ao `resource`.
- **Refresh tokens:** o cliente pode pedir `offline_access` se ele estiver em `scopes_supported` do AS. O AS decide se emite ou não.
- **PKCE:** revisões anteriores (2025-11-25) exigiam que o cliente recusasse o fluxo se `code_challenge_methods_supported` não estivesse nos metadados. Não achei esse texto nas páginas de 2026-07-28 que li, mas elas remetem a "Security Considerations", que não li na íntegra. **[não verificado]** Recomendação: publique `code_challenge_methods_supported: ["S256"]` de qualquer forma.

### 2.3 Scope challenge e step-up

- 401 com `WWW-Authenticate: Bearer resource_metadata="…", scope="…"`.
- Em tempo de execução, 403 com `error="insufficient_scope"`, `scope` (todos os scopes necessários para a operação, num único challenge) e `resource_metadata`.
- O cliente refaz a autorização pedindo a **união** dos scopes já concedidos com os do challenge.
- **O que isso significa para o AS:** consentimento incremental. Ao reautorizar com um conjunto maior de scopes, o AS não deve perder os grants anteriores. Scope hierárquico também tem que funcionar: o servidor **MUST** considerar hierarquias de scope.
- O MCP não usa o RFC 9470 (OAuth 2.0 Step-up Authentication Challenge, `acr_values`/`max_age`). O step-up do MCP é **de scope**. O RFC 9470 aparece mais adiante como recomendação.

### 2.4 Extensões de autorização (repositório `modelcontextprotocol/ext-auth`)

| Extensão | Status | O que o AS precisa |
|---|---|---|
| **Enterprise-Managed Authorization** (`io.modelcontextprotocol/enterprise-managed-authorization`), originada da SEP-990 | **Stable** | Veja a tabela abaixo. |
| **OAuth Client Credentials** (`specification/draft/oauth-client-credentials.mdx`) | **Draft** | Grant `client_credentials`. Autenticação do cliente por **JWT (RFC 7523 §2.2, `private_key_jwt`), que é a recomendada,** ou client secret. Metadados `token_endpoint_auth_methods_supported` (com `private_key_jwt` ou `client_secret_basic`) e `token_endpoint_auth_signing_alg_values_supported`. |

Papéis na Enterprise-Managed Authorization:

| Papel | Requisitos |
|---|---|
| **IdP corporativo** | Aceita **RFC 8693 Token Exchange** com `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, `audience` igual ao issuer do AS do recurso, `resource` opcional (o MCP server), `scope` e `subject_token_type` (ID Token OIDC ou asserção SAML). Avalia a política da organização e emite o **ID-JAG**: um JWT com header `typ: oauth-id-jag+jwt` e claims `iss`, `sub`, `aud`, `client_id`, `jti`, `exp`, `iat`, `resource`, `scope` (e opcionalmente `email`). |
| **AS do MCP** | Aceita `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523) com o ID-JAG em `assertion`. Valida assinatura (JWKS do IdP), `aud`, `iss` e `exp`. Emite um access token **restrito ao `resource`**. Anuncia `authorization_grant_profiles_supported` contendo `urn:ietf:params:oauth:grant-profile:id-jag`. Faz o vínculo de conta por `sub` e, como fallback, por `email`. |

Base IETF da extensão: `draft-ietf-oauth-identity-assertion-authz-grant-04` (21/05/2026, WG Document).

Um único produto pode ocupar os **dois papéis**: IdP corporativo que emite ID-JAG para os seus tenants, e AS de MCP servers que aceita ID-JAG de IdPs externos.

**Certificação:** não há programa formal para MCP. A OIDF organiza o **interop event** "Demonstrate MCP-based AI agent security with open identity standards", com escopo em OAuth 2.1, CIMD e Enterprise-Managed Authorization. Papéis possíveis: MCP client, OpenID Provider, OAuth AS, MCP gateway e MCP server. **[verificado]**

---

## 3. OpenID AuthZEN (Authorization API)

| Campo | Detalhe |
|---|---|
| O que é | API padrão entre **PEP e PDP**: requests no modelo Subject–Action–Resource–Context, com endpoints de evaluation, evaluations (batch) e search. **Não é uma especificação de OP/AS.** É relevante se o seu produto tiver um PDP (autorização fina de tools MCP). |
| Status | **Authorization API 1.0: OpenID Final Specification, 11/01/2026** (81 votos a favor, 1 contra, 25 abstenções). O Implementer's Draft era de novembro de 2024. **WG Drafts aprovados em 15/06/2026:** **COAZ Framework 1.0**, **COAZ-MCP Binding 1.0** ("AuthZEN Profile for MCP Tool Authorization", autorização por parâmetro de tool), **AuthZEN Access Request and Approval Profile (AARP) 1.0** (pré-requisitos como aprovação, consentimento, delegação ou atestação antes da decisão) e **AuthZEN Profile for Obligations 1.0**. |
| O que um AS/OP precisa | Nada obrigatório. Opcionalmente, o AS pode agir como PEP (consultar um PDP AuthZEN antes de emitir o token) ou expor um PDP. |
| Certificação | O WG está "developing a conformance certification program" para PDPs. A suíte de conformidade já tem o pacote `net/openid/conformance/authzen` (cenários evaluation, evaluations e search). **[verificado no código]** Fonte secundária diz que os testes ficaram prontos em 07/08/2026. **[não verificado]** Não confirmei se a self-certification paga já está aberta. **[não verificado]** Houve eventos de interop desde 2024. |
| Links | https://openid.net/specs/authorization-api-1_0.html · https://openid.net/wg/authzen/specifications/ · https://openid.net/authorization-api-1-0-final-specification-approved/ · https://openid.net/openid-foundation-advances-authorization-for-the-agent-era-with-new-authzen-working-group-drafts/ · https://openid.github.io/authzen/ |

---

## 4. IPSIE WG (Interoperability Profiling for Secure Identity in the Enterprise)

| Campo | Detalhe |
|---|---|
| O que é | WG da OIDF que escreve **perfis** de especificações existentes (OIDC, SAML, SCIM, SSF e OAuth) para SaaS corporativo. As áreas são SSO, lifecycle, entitlements, risk signal sharing, logout e token revocation. |
| Status | A página de especificações lista **nenhum Final e nenhum Implementer's Draft**, só o "IPSIE v1 Draft". **[verificado]** A wiki do WG lista como "Working Group Adopted Drafts": **IPSIE Common Requirements Profile**, **OpenID Connect SL1** e **SCIM AL1**. **[verificado]** O **IPSIE SL1 OpenID Connect Profile 1.0** saiu como Draft 00 em 18/04/2025 em openid.net. O editor's draft mais recente que achei é de 02/09/2025 (autor Aaron Parecki, Okta). |
| Níveis | Os drafts usam os prefixos "SL*" e "IL*" (e o WG cita "SCIM AL1"). Pelo meu conhecimento, SL = *Session Lifecycle* e IL = *Identity Lifecycle*. **[não verificado]**, e a nomenclatura "AL" contradiz parcialmente essa leitura. |
| Requisitos do OP no SL1 (editor's draft de 09/2025) | PKCE **S256** obrigatório. Authorization code com vida máxima de **60 s**, uso único. **Clientes pré-registrados**. **Rejeitar ROPC**. **Proibir redirect `http`**. Retornar `iss` (RFC 9207). ID Token com `acr`, `amr`, `auth_time` e `session_expiry` (o draft 00 usava `session_lifetime`). `aud` como **string única** (o client_id). Access tokens **sender-constrained com DPoP** (SHOULD no editor's draft; o draft 00 dizia "shall"). Redirects com HTTP 303 (SHOULD). |
| Relevância para agentes | Indireta. É o perfil que um IdP enterprise precisa para SSO, lifecycle e revogação, e isso também vale para agentes como identidades. O draft v1 menciona "non-person entity (NPE) authentication". |
| Certificação | **Não existe ainda.** **[verificado: nenhum plano IPSIE na suíte]** |
| Links | https://openid.net/wg/ipsie/ · https://openid.net/wg/ipsie/specifications/ · https://openid.net/specs/ipsie-openid-connect-sl1-profile-1_0.html · https://openid.github.io/ipsie-openid-sl1/draft-openid-ipsie-sl1-profile.html · https://github.com/openid/ipsie/wiki |

---

## 5. Shared Signals Framework / CAEP / RISC

| Campo | Detalhe |
|---|---|
| O que é | **SSF** é o framework de streams de Security Event Tokens (SET, RFC 8417) entre transmitter e receiver, com entrega push (RFC 8935) ou poll (RFC 8936). **CAEP** traz eventos de sessão e credencial (session-revoked, credential-change, token-claims-change etc.). **RISC** traz eventos de conta (account disabled, credential compromise etc.). |
| Status | **Final Specifications: SSF 1.0, CAEP 1.0 e RISC 1.0, todas aprovadas em 02/09/2025.** **[verificado]** |
| O que um OP/AS precisa | Para ser **transmitter**: endpoint de configuração `/.well-known/ssf-configuration`, stream management (create, update, delete, status), verificação de stream e emissão de SETs assinados. Para ser **receiver**: consumir eventos dos IdPs dos clientes para derrubar sessões e tokens. Para agentes: revogar tokens do agente quando o usuário ou o sponsor é desativado. |
| Certificação | Testes de **Transmitter** (push e poll; o transmitter precisa aceitar OAuth Client Credentials) e de **Receiver** na suíte. O perfil usado para certificar é o **CAEP Interoperability Profile 1.0**. A página de testes chama os testes de "**alpha release**". **[verificado]** Planos no código: `OIDSSFTransmitterTestPlan`, `OIDSSFTransmitterTestPlanCaepInterop`, `OIDSSFReceiverTestPlan` e `OIDSSFReceiverTestPlanCaepInterop`. O fee schedule publicado **não tem preço para SSF**. Como perfis em "pilot" são só para membros e sem taxa, é possível que SSF esteja nesse regime. **[não verificado]** |
| Links | https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html · https://openid.net/specs/openid-caep-1_0-final.html · https://openid.net/specs/openid-risc-1_0-final.html · https://openid.net/three-shared-signals-final-specifications-approved/ · https://openid.net/certification/ssf_testing/ |

---

## 6. FAPI 2.0, DPoP, PAR, RAR e CIBA

| Especificação | O que é | Status | Certificação |
|---|---|---|---|
| **FAPI 2.0 Security Profile** | Perfil OAuth de alta segurança: PAR obrigatório, PKCE S256, sender-constrained por DPoP ou mTLS, autenticação do cliente por `private_key_jwt` ou mTLS, `iss` RFC 9207, sem implicit | **Final, fevereiro de 2025** (versão final baseada no draft 04) **[verificado]** | **Sim.** Testes finais para AS e cliente, com variantes DPoP/MTLS, private_key_jwt/MTLS e OpenID Connect. US$ 1.000 (membro) / US$ 5.000 (não membro) por deployment. |
| **FAPI 2.0 Attacker Model** | Modelo de ameaças | Final | Não se aplica |
| **FAPI 2.0 Message Signing** | JAR (request objects assinados), JARM (respostas assinadas), introspection assinada, non-repudiation | **Final. Votação de 10/09 a 24/09/2025, com 87 votos a favor e 0 contra.** **[verificado]** | Sim, na suíte FAPI 2 (pacote `fapi2spfinal`) |
| **FAPI 2.0 HTTP Signatures** | Assinatura HTTP (RFC 9421) | Draft | Não |
| **FAPI 1.0 Part 1/2 + JARM** | Geração anterior | Final | FAPI1-Advanced-Final, US$ 1.000 / US$ 5.000 |
| **CIBA Core 1.0** (OpenID Connect Client-Initiated Backchannel Authentication) | Autenticação desacoplada: o cliente pede e o usuário aprova em outro dispositivo, nos modos poll, ping e push. **Muito relevante para agentes: o agente pede e o humano aprova de forma assíncrona** | **Final** (MODRNA WG). Data exata não confirmada, provavelmente 2021. **[não verificado]** | Só como **FAPI-CIBA** |
| **FAPI-CIBA Profile** | CIBA com requisitos FAPI | **Implementer's Draft** | **Sim.** FAPI-CIBA OP, US$ 1.000 / US$ 5.000 |
| **DPoP (RFC 9449)** | Proof-of-possession na camada de aplicação | RFC (Proposed Standard) | Testado dentro de FAPI 2.0. Não há certificação DPoP isolada. |
| **PAR (RFC 9126)** | Pushed Authorization Requests | RFC | Dentro de FAPI 2.0 |
| **RAR (RFC 9396)** | `authorization_details` | RFC | Não há plano isolado. **[não verificado]** Complemento novo: `draft-ietf-oauth-rar-metadata-remediation-00` (23/08/2026, WG), que define metadados de tipos RAR e erros com remediação, útil para agentes. |
| **Grant Management for OAuth 2.0** | Consultar e revogar grants | Implementer's Draft (FAPI WG) | Não |

Links: https://openid.net/wg/fapi/specifications/ · https://openid.net/specs/fapi-security-profile-2_0-final.html · https://openid.net/specs/fapi-message-signing-2_0-final.html · https://openid.net/fapi-2-message-signing-final-specification-approved/ · https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-final.html · https://openid.net/certification/fapi_op_testing/ · https://openid.net/certification/fapi_ciba_op_testing/

Observação sobre o Brasil: o Open Finance Brasil usa FAPI e tem guias próprios de conformidade na OIDF (FAPI e FAPI-CIBA). Isso importa se o IdP for atender clientes regulados no país.

---

## 7. OpenID Federation e OpenID for Verifiable Credentials

| Especificação | Status | Certificação | Ligação com agentes |
|---|---|---|---|
| **OpenID Federation 1.0** | **Final, votação de 03/02 a 17/02/2026 (85 votos a favor, 0 contra)** **[verificado]** | Testes em "early stage", liberados com a opção "Show early version tests". Planos: *Deployed federation entity*, *OP client registration* e *RP*. No código: `OpenIDFederationDeployedEntityTestPlan` e `OpenIDFederationClientRegistrationOPTestPlan`. Sem preço publicado. | Nenhuma especificação OIDF de agentes usa Federation até 09/2026. **[não verificado que não exista]** Conceitualmente, trust chains e trust marks servem para confiança entre domínios de agentes e para validar CIMD por domínio confiável. |
| **OpenID Federation 1.1** + **OpenID Federation for OpenID Connect 1.1** | **Final, 06/05/2026** (a especificação foi dividida em núcleo e binding OIDC) **[verificado]** | Não verificado | Idem |
| Extensões de Federation (Subordinate Events Endpoint, Extended Subordinate Listing) | Implementer's Drafts, 09/09/2026 | Não | Não |
| **OpenID4VCI 1.0** | **Final, 16/09/2025** | **Sim.** Self-certification desde **26/02/2026**, com HAIP. US$ 700 / US$ 3.500. Programa **independente** (Testing Service Providers credenciados) lançado no 2º trimestre de 2026, só para VCI, VP e HAIP. | Não há uso normativo para agentes. Há propostas de "credenciais de agente" em drafts individuais. **[não verificado]** |
| **OpenID4VP 1.0** | **Final, 10/07/2025** | **Sim** (idem) | Idem |
| **HAIP 1.0** | Final **[não verificado a data]** | Sim | Não |

Relevância para um IdP de agentes: **baixa no curto prazo**. Só priorize se o alvo for governo, educação ou wallets (EUDI).

Links: https://openid.net/specs/openid-federation-1_0-final.html · https://openid.net/specs/openid-federation-1_1.html · https://openid.net/openid-federation-1-1-final-specifications-approved/ · https://openid.net/certification/federation_testing/ · https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html · https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html · https://openid.net/leading-organisations-join-oidf-independent-conformance-test-program/

---

## 8. Drafts do IETF relevantes para agentes

Revisões e estados consultados direto na API do datatracker em 26/09/2026. Nenhum destes drafts tem programa de certificação.

| Draft | Rev / data | Estado | O que é / o que o AS implementa |
|---|---|---|---|
| **The OAuth 2.1 Authorization Framework** (`draft-ietf-oauth-v2-1`) | -16 · 03/09/2026 | WG Document | Base do MCP |
| **OAuth Identity and Authorization Chaining Across Domains** (`draft-ietf-oauth-identity-chaining`) | -17 · 21/08/2026 | **Submitted to IESG, no RFC Editor Queue** (Proposed Standard). Deve virar RFC em breve. | O AS do domínio A faz **RFC 8693 token exchange** e emite um **JWT authorization grant** para o domínio B. O AS do domínio B aceita esse grant via **RFC 7523**. É a base do ID-JAG. |
| **Identity Assertion JWT Authorization Grant** (ID-JAG, "Cross-App Access") (`draft-ietf-oauth-identity-assertion-authz-grant`) | -04 · 21/05/2026 | WG Document | Veja §2.4 |
| **Transaction Tokens** (`draft-ietf-oauth-transaction-tokens`) | -11 · 21/08/2026 | **WG Consensus: Waiting for Write-Up** | Um *Txn-Token Service* (via RFC 8693) emite tokens curtos que carregam identidade do usuário, do workload e contexto de autorização **dentro de um trust domain**. Opcional para o AS, mas pode ser um serviço à parte. Variante individual para agentes: `draft-oauth-transaction-tokens-for-agents-06` e `draft-araut-oauth-transaction-tokens-for-agents-02`. |
| **OAuth 2.0 Extension: On-Behalf-Of User Authorization for AI Agents** (`draft-oauth-ai-agents-on-behalf-of-user`) | -02 · 27/02/2026 | **Individual, Expired** | Parâmetro `requested_actor` no authorization request e `actor_token` no token request. O token resultante registra a cadeia usuário → cliente → agente (estilo claim `act`). **Não adotado pelo WG.** |
| **AI Agent Authentication and Authorization** (`draft-klrc-aiagent-auth`) | -03 · 09/09/2026 | Individual (ativo) | Guia de boas práticas sobre como aplicar WIMSE e a família OAuth a agentes, sem protocolo novo. Um dos autores co-preside o AIIM CG. **[não verificado quanto aos autores]** |
| **OAuth 2.0 AI Agent Instance Profile** (`draft-mcguinness-oauth-ai-agent-instance`) | -00 · 05/07/2026 | Individual | Claims de instância e proveniência do agente (plataforma, modelo, runtime) via Client Instance Assertion ou Attestation, com cadeia de sub-agentes |
| **OAuth 2.0 Attestation-Based Client Authentication** (`draft-ietf-oauth-attestation-based-client-auth`) | -11 · 08/09/2026 | **In WG Last Call** | Autenticação do cliente por atestação (instância e wallet). Útil para agentes. |
| **OAuth SPIFFE Client Authentication** (`draft-ietf-oauth-spiffe-client-auth`) | -02 · 15/06/2026 | WG Document | O cliente autentica no AS com **JWT-SVID, WIT-SVID ou X.509-SVID**, sem client secret. Perfil de RFC 7521/7523 e de attestation. |
| **Updates to JWT Client Auth and Assertion Grants** (`draft-ietf-oauth-rfc7523bis`) | -11 · 22/09/2026 | **RFC Editor Queue** | Endurece a audience de `private_key_jwt` e das asserções. Relevante para ID-JAG e client credentials. |
| **Deferred Token Response** (`draft-ietf-oauth-deferred-token-response`) | -00 · 23/09/2026 | WG Document (recém-adotado) | Token endpoint assíncrono com `deferral_code`, polling ou callback. Útil para aprovação humana de ações de agentes. |
| **OAuth Client ID Metadata Document** (`draft-ietf-oauth-client-id-metadata-document`) | -02 · 06/07/2026 | WG Document | Veja §2.2 |
| **WIMSE Architecture** (`draft-ietf-wimse-arch`) | -08 · 06/07/2026 | WG Document | Arquitetura de identidade de workloads |
| **WIMSE Workload Credentials** (`draft-ietf-wimse-workload-creds`) | -02 · 02/07/2026 | WG Document | Workload Identity Token/Credential |
| **WIMSE Workload Proof Token** (`draft-ietf-wimse-wpt`) | -02 · 27/08/2026 | WG Document | Prova de posse por request |
| **WIMSE W2W Auth with HTTP Signatures** (`draft-ietf-wimse-http-signature`) | -07 · 20/09/2026 | WG Document | Variante com RFC 9421 |
| **WIMSE S2S Protocol** (`draft-ietf-wimse-s2s-protocol`) | -07 · 11/2025 | **Dead WG Document**. Foi dividido nos três drafts acima. | Não se aplica |
| **WIMSE Applicability for AI Agents** (`draft-ni-wimse-ai-agent-identity`) | -02 · 01/09/2026 | Individual | Não se aplica |
| **HTTP Message Signatures for automated traffic** (Web Bot Auth) (`draft-ietf-webbotauth-httpsig-protocol`) | **-00 · 01/09/2026** | **WG Document** (WG `webbotauth`). Substitui `draft-meunier-web-bot-auth-architecture`. | Bots e agentes assinam requests (RFC 9421), com header `Signature-Agent` e diretório de chaves em JWKS num well-known. É do lado do **resource server/CDN**. Um IdP poderia hospedar diretórios de chaves de agentes. Relacionados: `draft-meunier-webbotauth-httpsig-directory-00`, `draft-meunier-webbotauth-registry-03`, `draft-rescorla-anonymous-webbotauth-01`. |
| **Token Status List** (`draft-ietf-oauth-status-list`) | -21 | WG Document | Revogação de tokens e credenciais |
| **OAuth 2.0 for First-Party Applications** (`draft-ietf-oauth-first-party-apps`) | -04 | WG Consensus: Waiting for Write-Up | Não se aplica |

Outros individual drafts sobre agentes com atividade em 2026, **nenhum adotado por WG**:
- `draft-mishra-oauth-agent-grants`
- `draft-niyikiza-oauth-attenuating-agent-tokens`
- `draft-chen-oauth-rar-agent-extensions`
- `draft-chen-oauth-scope-agent-extensions`
- `draft-chen-oauth-agent-authz-use-cases`
- `draft-embesozzi-oauth-agent-native-authorization`
- `draft-sharif-openid-agent-identity`
- `draft-agnihotri-oauth-agent-impl-status` (status de implementação de identity chaining e txn tokens)

A lista é longa e fragmentada. **Não implemente nenhum deles como padrão.**

**SPIFFE** não é IETF. É uma especificação do projeto CNCF SPIFFE (https://github.com/spiffe/spiffe). O que o conecta ao OAuth é o `draft-ietf-oauth-spiffe-client-auth` acima.

RFCs estáveis que entram no pacote: RFC 8693 (Token Exchange, com claims `act`/`may_act`), RFC 7523 (JWT bearer), RFC 9068 (JWT access tokens), RFC 7662 (introspection), RFC 7009 (revocation), RFC 9470 (Step-up Authentication Challenge), RFC 8628 (Device Authorization Grant), RFC 9700 (OAuth Security BCP), RFC 9101 (JAR), RFC 9207, RFC 9728.

---

## 9. Programa OpenID Certification

### 9.1 Processo de self-certification
1. Rodar os testes na suíte hospedada em **https://www.certification.openid.net/**, com login Google ou GitLab. É gratuita para qualquer pessoa. O código-fonte é aberto em **https://gitlab.com/openid/conformance-suite/**, e dá para rodar localmente, por exemplo em CI.
2. Para cada perfil, criar o plano, configurar o alias (redirect `https://www.certification.openid.net/test/a/<ALIAS>/callback`) e registrar os clientes, manualmente ou por DCR no plano Dynamic.
3. Todos os módulos precisam terminar em PASSED, REVIEW, WARNING ou SKIPPED. **FAILED ou INTERRUPTED impedem a certificação.**
4. Preencher e assinar o **"OpenID Certification of Conformance"** (DOCX/PDF), exportar os logs, enviar e pagar.
5. A OIDF publica o resultado na lista de implementações certificadas, e você passa a poder usar a marca "OpenID Certified".

Existe também o **programa independente** (lançado no 2º trimestre de 2026, com Testing Service Providers: BixeLab, FIDO Alliance, Fime, Raidiam e TrustID). Por enquanto ele cobre só OID4VP, OID4VCI e HAIP.

### 9.2 Planos de teste de OP na suíte

Verificado no código (`src/main/java/net/openid/conformance/...`) e nas páginas de instruções.

| Perfil | Test plan (id) | Oferecido para certificação |
|---|---|---|
| Basic OP | `oidcc-basic-certification-test-plan` | Sim |
| Implicit OP | `OIDCCImplicitTestPlan` | Sim |
| Hybrid OP | `OIDCCHybridTestPlan` | Sim |
| Config OP | `oidcc-config-certification-test-plan` | Sim |
| Dynamic OP | `oidcc-dynamic-certification-test-plan` | Sim |
| Form Post OP (Basic, Implicit e Hybrid) | `OIDCCFormPost{Basic,Implicit,Hybrid}TestPlan` | Sim |
| 3rd Party-Initiated Login OP | `OIDCC3rdPartyInitLoginTestPlan` | Sim |
| RP-Initiated Logout OP | `oidcc-rp-initiated-logout-certification-test-plan` | Sim. **Obrigatório** para certificar logout, somado a pelo menos um dos três seguintes. |
| Session Management OP | `OIDCCSessionManagementTestPlan` | Sim |
| Front-Channel Logout OP | `OIDCCFrontchannelRpInitiatedLogoutTestPlan` | Sim |
| Back-Channel Logout OP | `OIDCCBackchannelRpInitiatedLogoutTestPlan` | Sim |
| FAPI 2.0 SP Final + Message Signing (AS e cliente) | pacote `fapi2spfinal` (e `fapi2spid2`, legado) | Sim |
| FAPI 1 Advanced Final | `fapi1advancedfinal` | Sim |
| FAPI-CIBA OP | `fapiciba` | Sim |
| Ecossistemas Open Banking/Open Finance | pacote `openbanking` e guias específicos (por exemplo, Open Finance Brasil) | Sim |
| eKYC & IDA | pacote `ekyc` | Sim **[não verificado quanto a preço]** |
| OpenID Federation | `openid/federation` | Early stage **[não verificado se já certifica]** |
| SSF Transmitter / Receiver | `openid/ssf` (+ CAEP Interop) | Alpha |
| OID4VCI Issuer/Wallet 1.0, OID4VP Verifier/Wallet 1.0, HAIP | `vci10issuer`, `vci10wallet`, `vp1finalverifier`, `vp1finalwallet` | Sim, desde 26/02/2026 |
| AuthZEN PDP | pacote `authzen` | Status do lançamento **[não verificado]** |

Também há planos de **RP**: Basic, Implicit, Hybrid, Config, Dynamic, Form Post, 3rd-party login e Refresh Token.

### 9.3 O que os perfis Basic, Config e Dynamic cobram de um OP

Fonte: "OpenID Connect Conformance Profiles v3.0" (28/06/2018) e a lista de módulos atual do plano Dynamic.

- **Basic:**
  - `response_type=code`, com rejeição de request sem `response_type`.
  - ID Token assinado (com `kid`) contendo `iss`, `sub`, `aud`, `iat` e `exp`. `nonce` obrigatório quando enviado no fluxo code.
  - UserInfo por GET e POST com bearer no header. Via body gera só warning. `sub` presente no UserInfo.
  - Scopes `openid`, `profile`, `email`, `address` e `phone` sem erro.
  - `prompt=login` e `prompt=none` (com `login_required` quando não há sessão).
  - `max_age` com emissão de `auth_time`.
  - `id_token_hint` (SHOULD).
  - Ignorar parâmetros desconhecidos. `login_hint`, `ui_locales`, `claims_locales`, `acr_values`, `display`, `request` e `request_uri` não assinados e `claims` sem erro.
  - `state` devolvido.
  - Reuso de code rejeitado (MUST após 30 s), com revogação dos tokens emitidos (SHOULD).
  - `redirect_uri` exato.
  - `client_secret_basic` e `client_secret_post`.
- **Config:** `/.well-known/openid-configuration` com `issuer` igual ao prefixo da URL e ao `iss` do ID Token. Campos obrigatórios: `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri` (JWKs bem formados), `scopes_supported`, `response_types_supported`, `subject_types_supported`, `id_token_signing_alg_values_supported` e `claims_supported`. Todos os endpoints em HTTPS.
- **Dynamic** (Core §15.2): exige Basic, Implicit e Config.
  - `registration_endpoint` (OIDC Registration 1.0).
  - ID Token **RS256**.
  - UserInfo assinado com RS256 quando o cliente registra `userinfo_signed_response_alg`.
  - `request_uri` assinado e não assinado.
  - Registro de `jwks` e `jwks_uri`, com rotação de chave do RP.
  - Rotação de chave do OP.
  - `sector_identifier_uri` e pairwise, com rejeição de sector inválido.
  - Rejeição de redirect com fragment e tratamento de query em redirect_uri.
  - Exibir `logo_uri`, `policy_uri` e `tos_uri` (SHOULD).
  - Refresh token.
  - Client assertion (`private_key_jwt`) com iss/aud.

  O documento de 2018 exigia WebFinger, mas **o plano Dynamic atual não lista módulos de WebFinger**. **[verificado no código; confirme antes de submeter]**

### 9.4 Taxas

Fonte: https://openid.net/certification/fees/. A página não mostra data de atualização.

| Programa | Membro | Não membro |
|---|---|---|
| OpenID Connect (OP ou RP; **todos os perfis de um deployment num ano-calendário**) | **US$ 700** por deployment | **US$ 3.500** |
| FAPI 1 | US$ 1.000 | US$ 5.000 |
| FAPI 2 | US$ 1.000 | US$ 5.000 |
| FAPI-CIBA | US$ 1.000 | US$ 5.000 |
| OpenID4VCI | US$ 700 | US$ 3.500 |
| OpenID4VP | US$ 700 | US$ 3.500 |
| SSF, Federation, eKYC, AuthZEN | **sem preço publicado** | sem preço publicado |

- OP e RP são pagos separadamente.
- **Perfis em "pilot phase"** são só para membros e **sem taxa**.
- **Waiver para open source** (Open-Source Project Certification Policy, junho de 2021), analisado caso a caso por certification@oidf.org. Critérios:
  - cumprir os requisitos do programa;
  - o solicitante ser afiliado ao projeto;
  - **nenhum mantenedor principal ser remunerado por empregador pelo trabalho no projeto**;
  - projetos com recursos devem pagar.
- **Anuidade de membro:** US$ 50 (pessoa física), US$ 250 (sem fins lucrativos ou governo), escala por número de funcionários (empresas). Não confirmei se ser membro individual dá direito ao preço de membro. **[não verificado]**

Interpretação para multi-tenant: a certificação é **por deployment**. Um produto multi-tenant normalmente certifica uma instância de referência, com um issuer de tenant. **[interpretação, não verificado]**

---

## 10. Referência competitiva (resumida)

| Fornecedor | O que lançou para agentes | Fonte / confiança |
|---|---|---|
| **Okta** | **Agent SSO** GA em **24/08/2026**, incluído no Okta SSO sem custo extra. Implementa Cross App Access e ID-JAG, e registra agentes no Universal Directory. **Okta for AI Agents** GA (descoberta, lifecycle e governança). Parceiros de XAA: Anthropic, Atlassian, Asana, Figma, Notion, Slack, Supabase e outros. | Press release da Okta **[verificado]** |
| **Auth0** | "Auth0 for AI Agents": Auth for MCP, Agent as Principal, On-Behalf-Of Token Exchange, Token Vault (com Organizations), FGA, e CIBA para aprovação assíncrona. | Newsroom da Okta, maio de 2026 **[parcialmente verificado]** |
| **Microsoft Entra Agent ID** | **GA**. Fontes secundárias dizem abril de 2026; o "What's new" da Microsoft tem ms.date de 01/05/2026. Traz agent identity blueprints, agent identities, agent user accounts, sponsors e owners, Conditional Access para agentes (OBO e autônomo), ID Protection, access packages e o Auth SDK sidecar. | Microsoft Learn **[verificado GA; data exata não verificada]** |
| **Keycloak** | **CIMD experimental desde a 26.6.0** (`--features=cimd`), com promoção para preview prevista na 26.8 (fim de setembro de 2026). Tem guia "Integrating with MCP". | keycloak.org **[parcialmente verificado]** |
| **Ory Hydra** | v25.4.0: Device Grant (RFC 8628), revogação de cadeia de tokens e discovery OAuth 2.1. CIMD ainda não suportado (issue #4061). Produto "Ory Agent Security". | Blog e GitHub da Ory **[não verificado em detalhe]** |
| **Zitadel** | DCR para clientes MCP (anunciado em agosto de 2026). Agentes como Service Users com `private_key_jwt`. Token Exchange. | X/Twitter e help center **[não verificado]** |
| **Logto** | Guia de MCP server como resource server, com consentimento de agentes de terceiros e OAuth 2.1. | docs.logto.io **[não verificado em detalhe]** |

Na leitura geral, a **combinação CIMD + ID-JAG + multi-tenant nativo + certificação OIDC** ainda está pouco atendida no open source. O Keycloak está chegando pelo CIMD, e o Ory ainda não tem CIMD.

---

## 11. Checklist priorizado: o que o authorization server precisa implementar

### A. Obrigatório para clientes MCP conectarem (MCP 2026-07-28)

Prioridade P0, nesta ordem:

1. **OAuth 2.1 authorization code + PKCE S256 obrigatório** (rejeitar `plain` e request sem PKCE).
   - Clientes públicos com `token_endpoint_auth_method=none`.
   - Redirect URI com comparação exata, **mas aceitando loopback `http://127.0.0.1`/`localhost` com qualquer porta** (RFC 8252 §7.3 e OAuth 2.1), que é o que clientes de desktop e CLI usam.
   - Sem implicit e sem ROPC.
2. **Metadados RFC 8414 + OIDC Discovery nas três URLs por tenant:** `/.well-known/oauth-authorization-server/{tenant}`, `/.well-known/openid-configuration/{tenant}` e `/{tenant}/.well-known/openid-configuration`.
   - `issuer` idêntico à URL.
   - Publicar `code_challenge_methods_supported: ["S256"]`, `scopes_supported`, `grant_types_supported`, `token_endpoint_auth_methods_supported` e `response_types_supported`.
3. **CIMD** (`client_id_metadata_document_supported: true`):
   - fetch HTTPS com proteção SSRF (bloquear IPs privados, timeout, limite de tamanho, sem redirects);
   - validar que `client_id` é igual à URL e que existem `client_name` e `redirect_uris`;
   - cache respeitando HTTP;
   - tela de consentimento mostrando o **domínio** do client_id;
   - política por tenant (allowlist ou denylist de domínios);
   - suporte a `private_key_jwt` com `jwks_uri` do documento.
4. **DCR RFC 7591 (+ OIDC Registration)**, por compatibilidade. Está deprecated no MCP, mas muitos clientes ainda usam. Tratar `application_type` native ou web. Aplicar rate limit e expiração de clientes órfãos.
5. **RFC 8707 `resource`** no `/authorize` e no `/token`, incluindo o refresh:
   - `aud` do access token igual à URI canônica do MCP server;
   - registro de resources (MCP servers) por tenant;
   - rejeitar `invalid_target`.
6. **RFC 9207:** `iss` na resposta de autorização, inclusive em erros, e `authorization_response_iss_parameter_supported: true`.
7. **Consentimento incremental / step-up de scope:** reautorizar com a união dos scopes sem perder grants anteriores, com suporte a hierarquia de scopes.
8. **Refresh tokens para clientes públicos com rotação** (OAuth 2.1) e `offline_access` em `scopes_supported`.
9. **Tokens validáveis pelos MCP servers:** JWT access token RFC 9068 + JWKS e/ou **introspection RFC 7662**, mais **revocation RFC 7009**.
10. Se o IdP também fronteia MCP servers: servir **RFC 9728 Protected Resource Metadata** e montar os challenges `WWW-Authenticate` (401 com `resource_metadata` e `scope`; 403 com `insufficient_scope`), por exemplo num SDK ou middleware Rust para resource servers.
11. (P1) **Extensão Client Credentials** (draft): `client_credentials` com `private_key_jwt` (RFC 7523) e `token_endpoint_auth_signing_alg_values_supported`.

### B. Obrigatório para certificação OpenID Connect (Basic, Config e Dynamic OP)

P0 para o selo, US$ 700 como membro:

1. **Core:**
   - code flow;
   - ID Token assinado RS256 com `kid` (e ES256 opcional) e claims `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time` (com `max_age`) e `nonce`;
   - UserInfo GET e POST (Bearer no header; aceitar body);
   - scopes `profile`, `email`, `address` e `phone`;
   - `prompt=none` (erro `login_required`) e `prompt=login`;
   - `max_age`, `id_token_hint`;
   - ignorar parâmetros desconhecidos;
   - `state`;
   - code de uso único com revogação em caso de reuso;
   - `client_secret_basic` e `client_secret_post`;
   - aceitar sem erro `claims`, `request` e `request_uri` (não assinados), `display`, `login_hint`, `ui_locales`, `claims_locales` e `acr_values`.
2. **Config:** discovery completo (lista da §9.3), JWKS bem formado, tudo em HTTPS.
3. **Dynamic:**
   - OIDC Registration 1.0;
   - `jwks` e `jwks_uri` do cliente;
   - `private_key_jwt`;
   - request objects assinados (RS256) via `request` e `request_uri`;
   - UserInfo assinado;
   - `subject_type=pairwise` com `sector_identifier_uri` (validar que o documento contém os redirect_uris);
   - **rotação de chaves do OP**;
   - refresh token;
   - exibir `logo_uri`, `policy_uri` e `tos_uri`.
4. **Implicit e Hybrid:** o Dynamic OP formalmente exige conformidade com Implicit. Avalie o custo: são flows legados, fora do OAuth 2.1, mas necessários para o selo Dynamic.
5. P1 no mesmo pagamento anual:
   - **Form Post**;
   - **RP-Initiated Logout** (obrigatório para certificar logout), mais **Back-Channel Logout** (recomendado; útil para derrubar sessões de agentes) e/ou Front-Channel;
   - 3rd-Party-Initiated Login.
6. Rodar a suíte `gitlab.com/openid/conformance-suite` **no CI** (é Docker), para cada release.

### C. Recomendado para delegação de agentes

P1 e P2:

1. **RFC 8693 Token Exchange** com claims **`act`/`may_act`**: on-behalf-of e cadeia de delegação usuário → agente → sub-agente. Downscoping de scope e resource em cada salto.
2. **Aceitar ID-JAG** (RFC 7523 jwt-bearer, `typ oauth-id-jag+jwt`, `authorization_grant_profiles_supported`), com confiança configurável por tenant em IdPs externos (JWKS) e vínculo de conta por `sub`/`email`. **Emitir ID-JAG** (token exchange `requested_token_type=...:id-jag`) quando o seu IdP for o IdP corporativo.
3. **DPoP (RFC 9449)** para tokens de agentes, com nonce do servidor. Também é SHOULD no IPSIE SL1 e requisito de FAPI 2.0.
4. **Agentes como principals de primeira classe** em cada organização:
   - tipo de identidade "agent" separado de user e service;
   - owner ou sponsor humano;
   - lifecycle e expiração;
   - autenticação sem segredo (`private_key_jwt`, **SPIFFE client auth**, attestation-based client auth);
   - claims de instância e proveniência (seguir `draft-mcguinness-oauth-ai-agent-instance` como experimental).
5. **Human-in-the-loop assíncrono:** **CIBA Core** (poll e ping) para o agente pedir aprovação ao usuário. Acompanhar `draft-ietf-oauth-deferred-token-response`.
6. **RAR (RFC 9396)** para autorização por transação ou tool (`authorization_details`). Acompanhar `draft-ietf-oauth-rar-metadata-remediation`.
7. **RFC 9470 Step-up** (`acr_values`/`max_age` em challenge) para ações sensíveis.
8. **Tokens curtos + Grant Management** (listar e revogar grants de agentes por usuário) e **revogação em cascata** da cadeia de tokens.
9. **AuthZEN:** o AS atua como PEP chamando um PDP AuthZEN antes de emitir tokens ou em tool calls (COAZ-MCP), ou você expõe um PDP. A Authorization API 1.0 é Final.
10. Experimental: **Transaction Tokens** (serviço interno via RFC 8693) e **identity chaining** entre domínios (já no RFC Editor Queue).

### D. Enterprise

P1 e P2:

1. **Federação de entrada por organização** (OIDC e SAML do IdP do cliente) e **SCIM 2.0** (RFC 7643/7644) por tenant, que são a base do IPSIE e do ID-JAG.
2. **IPSIE SL1 OIDC profile:**
   - PKCE S256;
   - code de 60 s e uso único;
   - pré-registro;
   - sem ROPC;
   - sem redirect http;
   - `iss`;
   - `acr`, `amr`, `auth_time` e `session_expiry`;
   - `aud` como string única;
   - DPoP.
3. **Shared Signals:** transmitter SSF com CAEP (`session-revoked`, `credential-change`, `token-claims-change`) e RISC (`account-disabled`, `credential-compromise`). Opcionalmente receiver, para revogar sessões e tokens de agentes quando o IdP do cliente sinalizar. Certificação em alpha.
4. **Back-Channel Logout + token revocation + introspection** com trilha de auditoria por agente e por delegação.
5. **FAPI 2.0 Security Profile e Message Signing** (PAR, JAR, JARM, mTLS/DPoP, `private_key_jwt`) e **FAPI-CIBA**, se o público incluir open finance ou mercados regulados (inclusive Open Finance Brasil). US$ 1.000 como membro por programa.
6. Opcional ou nicho: **OpenID Federation 1.1** (governo, educação, EUDI), **OID4VCI/OID4VP** (wallets), **Web Bot Auth** (hospedar diretórios de chaves de agentes) e **WIMSE**. Ainda são drafts.

---

## Fontes

**OpenID Foundation**
- https://openid.net/cg/artificial-intelligence-identity-management-community-group/
- https://openid.net/new-whitepaper-tackles-ai-agent-identity-challenges/
- https://openid.net/wp-content/uploads/2025/10/Identity-Management-for-Agentic-AI.pdf
- https://arxiv.org/abs/2510.25819
- https://github.com/openid/cg-ai-identity-management
- https://openid.net/oidf-responds-to-nist-on-ai-agent-security/
- https://openid.net/papers/
- https://openid.net/news/
- https://openid.net/call-for-participation-demonstrate-mcp-based-ai-agent-security-with-open-identity-standards-2/
- https://openid.net/wg/authzen/
- https://openid.net/wg/authzen/specifications/
- https://openid.net/specs/authorization-api-1_0.html
- https://openid.net/authorization-api-1-0-final-specification-approved/
- https://openid.net/openid-foundation-advances-authorization-for-the-agent-era-with-new-authzen-working-group-drafts/
- https://openid.github.io/authzen/
- https://github.com/openid/authzen/issues/433
- https://openid.net/wg/ipsie/
- https://openid.net/wg/ipsie/specifications/
- https://github.com/openid/ipsie/wiki
- https://github.com/openid/ipsie/blob/main/ipsie-v1-draft.md
- https://openid.net/specs/ipsie-openid-connect-sl1-profile-1_0.html
- https://openid.github.io/ipsie-openid-sl1/draft-openid-ipsie-sl1-profile.html
- https://github.com/openid/ipsie-common-requirements-profile
- https://oauth.net/ipsie/
- https://openid.net/three-shared-signals-final-specifications-approved/
- https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html
- https://openid.net/specs/openid-caep-1_0-final.html
- https://openid.net/specs/openid-risc-1_0-final.html
- https://openid.net/certification/ssf_testing/
- https://openid.net/wg/fapi/specifications/
- https://openid.net/specs/fapi-security-profile-2_0-final.html
- https://openid.net/specs/fapi-message-signing-2_0-final.html
- https://openid.net/fapi-2-message-signing-final-specification-approved/
- https://openid.net/fapi2-0-final-conformance-tests-available/
- https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-final.html
- https://openid.net/openid-connect-client-initiated-backchannel-authentication-ciba-core-is-now-a-final-specification/
- https://openid.net/specs/openid-financial-api-ciba.html
- https://openid.net/certification/fapi_op_testing/
- https://openid.net/certification/fapi_ciba_op_testing/
- https://openid.net/wg/connect/specifications/
- https://openid.net/specs/openid-federation-1_0-final.html
- https://openid.net/openid-federation-1-0-final-specification-approved/
- https://openid.net/specs/openid-federation-1_1.html
- https://openid.net/openid-federation-1-1-final-specifications-approved/
- https://openid.net/certification/federation_testing/
- https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
- https://openid.net/openid-for-verifiable-credential-issuance-1-final-specification-approved/
- https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html
- https://openid.net/openid-for-verifiable-presentations-1-0-final-specification-approved/
- https://openid.net/openid-for-verifiable-credential-self-certification-to-launch-feb-2026/
- https://openid.net/leading-organisations-join-oidf-independent-conformance-test-program/
- https://openid.bitbucket.io/ekyc/openid-authority.html
- https://openid.net/certification/
- https://openid.net/certification/how-to-certify-your-implementation/
- https://openid.net/certification/connect_op_testing/
- https://openid.net/certification/connect_op_logout_testing/
- https://openid.net/certification/fees/
- https://openid.net/certification/open-source-project-certification-policy/
- https://openid.net/certification/about-conformance-suite/
- https://openid.net/foundation/benefits-members/
- https://openid.net/wordpress-content/uploads/2018/06/OpenID-Connect-Conformance-Profiles.pdf
- https://www.certification.openid.net/
- https://gitlab.com/openid/conformance-suite/

**MCP**
- https://modelcontextprotocol.io/specification/latest/basic/authorization
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration
- https://modelcontextprotocol.io/specification/2026-07-28/changelog
- https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization
- https://github.com/modelcontextprotocol/ext-auth
- https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/enterprise-managed-authorization.mdx
- https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/draft/oauth-client-credentials.mdx
- https://blog.modelcontextprotocol.io/posts/enterprise-managed-auth/

**IETF** (datatracker; estado consultado via API `https://datatracker.ietf.org/api/v1/doc/document/<name>/`)
- https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/
- https://datatracker.ietf.org/doc/draft-oauth-ai-agents-on-behalf-of-user/
- https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/
- https://datatracker.ietf.org/doc/draft-mcguinness-oauth-ai-agent-instance/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-spiffe-client-auth/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc7523bis/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-deferred-token-response/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-rar-metadata-remediation/
- https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/
- https://datatracker.ietf.org/doc/draft-ietf-wimse-arch/
- https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/
- https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/
- https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/
- https://datatracker.ietf.org/doc/draft-ietf-wimse-s2s-protocol/
- https://datatracker.ietf.org/doc/draft-ni-wimse-ai-agent-identity/
- https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/
- https://datatracker.ietf.org/doc/draft-meunier-web-bot-auth-architecture/
- https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/
- https://datatracker.ietf.org/doc/draft-oauth-transaction-tokens-for-agents/
- RFCs: https://www.rfc-editor.org/rfc/rfc8707 · https://datatracker.ietf.org/doc/html/rfc9728 · https://datatracker.ietf.org/doc/html/rfc9207 · https://datatracker.ietf.org/doc/html/rfc8414 · https://datatracker.ietf.org/doc/html/rfc7591 · https://datatracker.ietf.org/doc/html/rfc8693 · https://datatracker.ietf.org/doc/html/rfc7523 · https://datatracker.ietf.org/doc/html/rfc9449 · https://datatracker.ietf.org/doc/html/rfc9126 · https://datatracker.ietf.org/doc/html/rfc9396 · https://datatracker.ietf.org/doc/html/rfc9470
- SPIFFE: https://github.com/spiffe/spiffe

**Referência competitiva**
- https://www.okta.com/newsroom/press-releases/okta-brings-first-class-identity-to-ai-agents-with-agent-sso/
- https://www.okta.com/blog/ai/okta-for-ai-agents-general-availability/
- https://www.okta.com/newsroom/articles/auth0-may-2026-product-innovations/
- https://auth0.com/ai/docs/mcp/overview
- https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id
- https://learn.microsoft.com/en-us/entra/agent-id/agent-blueprint
- https://www.keycloak.org/securing-apps/mcp-authz-server
- https://www.keycloak.org/2026/04/keycloak-2660-released
- https://www.ory.com/blog/new-ory-hydra-v-25-4-0-open-source-launch-oauth2-agentic-authentication
- https://github.com/ory/hydra/issues/4061
- https://help.zitadel.com/identity-patterns-for-ai-securing-agents-with-zitadel
- https://x.com/zitadel/status/2090446250726285734
- https://docs.logto.io/use-cases/ai/mcp-server-enable-third-party-ai-agent-access
