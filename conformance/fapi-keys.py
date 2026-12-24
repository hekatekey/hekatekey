#!/usr/bin/env python3
"""Keys and certificates for the FAPI 2.0 conformance clients.

    fapi-keys.py <out-dir> <name> [<name> ...]

For every client name writes <out-dir>/<name>.json:

  - "private_jwk": a PS256 (RSA 2048) key the suite signs client
    assertions and request objects with (kid "<name>-sig", alg PS256 — an
    RSA key also lets the suite try RS256 and see it refused);
  - "public_jwks": what hekatekey registers: that key's public half, plus
    the public key of the client's TLS certificate with the certificate in
    x5c (for self_signed_tls_client_auth);
  - "mtls": {"key", "cert", "ca"} PEM for the suite's mutual TLS (a
    self-signed P-256 certificate, CN=<name>).

Test material for local runs only; nothing here is secret.
"""
import base64
import datetime
import json
import pathlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def b64(n: int, size: int = 32) -> str:
    return base64.urlsafe_b64encode(n.to_bytes(size, "big")).rstrip(b"=").decode()


def b64int(n: int) -> str:
    return b64(n, (n.bit_length() + 7) // 8)


def rsa_jwk(key, kid):
    private = key.private_numbers()
    public = private.public_numbers
    return {
        "kty": "RSA", "kid": kid, "n": b64int(public.n), "e": b64int(public.e),
        "d": b64int(private.d), "p": b64int(private.p), "q": b64int(private.q),
        "dp": b64int(private.dmp1), "dq": b64int(private.dmq1), "qi": b64int(private.iqmp),
    }


def ec_jwk(key, kid, private):
    numbers = key.private_numbers() if private else None
    public = key.public_key().public_numbers() if private else key.public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64(public.x), "y": b64(public.y), "kid": kid}
    if private:
        jwk["d"] = b64(numbers.private_value)
    return jwk


def client(name):
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tls = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(tls.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(tls, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    private = rsa_jwk(signing, f"{name}-sig")
    private.update({"alg": "PS256", "use": "sig"})
    public_sig = {k: v for k, v in private.items() if k not in ("d", "p", "q", "dp", "dq", "qi")}
    public_tls = ec_jwk(tls.public_key(), f"{name}-tls", False)
    public_tls.update({"use": "sig", "x5c": [base64.b64encode(der).decode()]})
    key_pem = tls.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return {
        "private_jwk": private,
        "public_jwks": {"keys": [public_sig, public_tls]},
        "mtls": {"key": key_pem, "cert": pem, "ca": pem},
    }


def main(out, names):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for name in names:
        (out / f"{name}.json").write_text(json.dumps(client(name), indent=2))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
