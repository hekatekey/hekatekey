# Mutual TLS (RFC 8705)

Hekatekey implements [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705):

- **Client authentication with a TLS client certificate**, two ways:
  - `tls_client_auth` — the certificate is issued by a certificate
    authority the deployment trusts, and has the subject the client
    registered: its distinguished name or one of its subjectAltName
    entries;
  - `self_signed_tls_client_auth` — the certificate is one the client
    registered itself, in the `x5c` of a key of its `jwks` or `jwks_uri`.
- **Certificate-bound access tokens**: a client registered with
  `tls_client_certificate_bound_access_tokens: true` gets access tokens
  carrying `cnf.x5t#S256` (the SHA-256 of its certificate), which this
  server's API and resource servers using `hekatekey-resource` accept only
  from a request presenting that same certificate.
- **Bound refresh tokens** for the public first-party session client
  (§4), when the `mtls.bindSessionTokens` setting is on.
- **Metadata**: the two authentication methods,
  `tls_client_certificate_bound_access_tokens` and, with a separate mTLS
  host, `mtls_endpoint_aliases` (§5).

Everything is off until the `mtls.enabled` setting is on.

## Where the certificate comes from

A TLS client certificate is only worth something because the TLS handshake
proved the client holds its private key (the CertificateVerify message).
Whoever terminates TLS does that check; hekatekey supports both deployments.

### Behind a TLS-terminating proxy (the usual deployment)

The proxy requests client certificates, verifies the handshake, and
forwards the certificate to hekatekey in a request header. Hekatekey believes
that header **only when the request's TCP peer is in `trustedProxies`**;
from anyone else it is ignored, whatever it contains. A request from the
proxy without the header has no certificate — the proxy's own certificate
(if it connects to hekatekey over mTLS) never counts as the client's.

The proxy **must**:

- request client certificates without requiring them (browsers and most
  callers send none), and accept self-signed ones if any client uses
  `self_signed_tls_client_auth` — hekatekey validates chains itself;
- remove the header from every incoming request, and set it only from the
  handshake it terminated;
- be the only way to reach hekatekey (otherwise list nothing in
  `trustedProxies`).

Settings:

```json
{
  "trustedProxies": ["10.0.0.0/8"],
  "mtls": {
    "enabled": true,
    "clientCertificateHeader": "X-Client-Cert",
    "clientCertificateHeaderFormat": "pem",
    "trustedCaCertificates": ["-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"]
  }
}
```

`clientCertificateHeaderFormat` is one of:

| Format | Proxies |
|---|---|
| `pem` | PEM, URL-encoded or not, line breaks as spaces or tabs, or bare base64 DER: nginx `$ssl_client_escaped_cert`, AWS ALB `X-Amzn-Mtls-Clientcert`, HAProxy, Traefik. Several PEM blocks: the first is the client's, the rest its chain. |
| `rfc9440` | RFC 9440 `Client-Cert: :<base64 DER>:`. |
| `xfcc` | Envoy / Istio `x-forwarded-client-cert` with `Cert` (and optionally `Chain`). Exactly one element: configure the edge Envoy with `forward_client_cert_details: SANITIZE_SET`; a header listing several hops is refused. |

nginx:

```nginx
server {
    listen 443 ssl;
    ssl_certificate         /etc/nginx/id.example.com.pem;
    ssl_certificate_key     /etc/nginx/id.example.com.key;
    ssl_verify_client       optional_no_ca;   # hekatekey validates chains
    location / {
        proxy_set_header X-Client-Cert $ssl_client_escaped_cert;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_pass http://hekatekey:8080;
    }
}
```

`proxy_set_header` replaces whatever the client sent; with no certificate
nginx sends an empty value, which hekatekey reads as "none".

Envoy:

```yaml
http_connection_manager:
  forward_client_cert_details: SANITIZE_SET
  set_current_client_cert_details: { cert: true, chain: true }
```

with `"clientCertificateHeader": "x-forwarded-client-cert"` and
`"clientCertificateHeaderFormat": "xfcc"`, and the listener's
`require_client_certificate: false` with a validation context that accepts
untrusted certificates (`trust_chain_verification: ACCEPT_UNTRUSTED`).

### Hekatekey terminating TLS itself

```sh
hekatekey serve --bind 0.0.0.0:443 \
    --tls-cert /etc/hekatekey/server.pem \
    --tls-key /etc/hekatekey/server.key \
    --tls-client-ca /etc/hekatekey/client-cas.pem
```

Every handshake asks for a client certificate, optionally. rustls checks the
CertificateVerify signature; a client that cannot sign with the
certificate's key gets no connection at all. The chain is not judged during
the handshake (self-signed certificates must get through); `tls_client_auth`
validates it afterwards against the `--tls-client-ca` bundle **and** the
`mtls.trustedCaCertificates` setting. The `--tls-client-ca` subjects are
also sent to clients as `certificate_authorities` hints. The files are read
at start; restart to change them. `mtls.enabled` must still be on.

A forwarded header can still be configured for requests from trusted
proxies (a proxy that re-encrypts to hekatekey); from every other peer the
certificate of the connection is used.

## The mTLS host (`mtlsBaseUrl`)

Requesting client certificates on the host browsers use can make browsers
prompt for one. RFC 8705 §5 lets a server publish the endpoints clients use
with mTLS at another address:

```json
{ "issuer": "https://id.example.com", "mtlsBaseUrl": "https://mtls.id.example.com" }
```

The metadata document then carries

```json
"mtls_endpoint_aliases": {
  "token_endpoint": "https://mtls.id.example.com/oauth/token",
  "introspection_endpoint": "https://mtls.id.example.com/oauth/introspect",
  "revocation_endpoint": "https://mtls.id.example.com/oauth/revoke"
}
```

(and `userinfo_endpoint` and `pushed_authorization_request_endpoint`,
which exist now). Point the mTLS host at the same hekatekey instances with the same
paths — the proxy (or a second listener) for that host requests client
certificates, the issuer's host does not. Hekatekey accepts DPoP proofs whose
`htu` names either URL, and client assertions whose `aud` is either token
endpoint or either pushed authorization request endpoint (a client under a
FAPI profile: the issuer only). Tokens are issued with the issuer's `iss`
either way.

## Registering clients

`tls_client_auth` with exactly one subject value:

```json
{
  "client_name": "Billing service",
  "grant_types": ["client_credentials"],
  "token_endpoint_auth_method": "tls_client_auth",
  "tls_client_auth_subject_dn": "CN=billing,OU=Services,O=Example,C=US",
  "tls_client_certificate_bound_access_tokens": true
}
```

- `tls_client_auth_subject_dn` — the RFC 4514 string form, most specific RDN
  first. It is compared as a distinguished name, not as a string: attribute
  types by OID (`CN`, `commonName`, `2.5.4.3` alike), values ignoring case
  and extra spaces, the RDNs in the same order, the attributes of a
  multi-valued RDN (`CN=a+UID=1`) in any order. `#`-hex values are compared
  with the certificate's encoding.
- `tls_client_auth_san_dns`, `_san_uri`, `_san_ip`, `_san_email` — one
  subjectAltName entry of that type must equal it (DNS names ignoring case;
  a wildcard only matches the same wildcard; IP addresses however written;
  the domain of an email ignoring case).

`self_signed_tls_client_auth` with the certificate in `x5c`:

```json
{
  "token_endpoint_auth_method": "self_signed_tls_client_auth",
  "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "x": "...", "y": "...",
                       "x5c": ["MIIB..."] }] }
}
```

or a `jwks_uri` (refetched once when an unknown certificate is presented,
for rotation). The presented certificate must be byte-for-byte one of the
registered `x5c[0]` values; its validity dates are not checked.

Both methods need the `client_id` form parameter on every request — the
certificate never selects a client by itself — and no secret is issued.

Any client (a secret or `private_key_jwt` one too) may register
`tls_client_certificate_bound_access_tokens: true`: its token requests must
then come over mTLS (`400 invalid_request` otherwise), and its tokens are
bound to the certificate. Binding composes with DPoP: a client registered
for both, sending a proof over mTLS, gets a token with both `cnf.jkt` and
`cnf.x5t#S256`, and must present both the proof and the certificate. A
certificate never substitutes for a DPoP proof, nor a proof for a
certificate.

## Resource servers

`hekatekey-resource` verifies the binding with a `CertificateSource`; see
[its README](../crates/hekatekey-resource/README.md#mutual-tls-rfc-8705).
A resource server that reads no certificate refuses certificate-bound
tokens. Introspection returns `cnf` with `x5t#S256` for bound tokens (and
bound refresh tokens).

## What is not supported

- Certificate revocation (CRL/OCSP) for `tls_client_auth`: list only CAs
  whose certificates you can stop trusting by removing the CA, and keep
  client certificates short-lived.
- Per-organization trusted CAs: `mtls.trustedCaCertificates` is global.
- Binding API keys' tokens to certificates.
