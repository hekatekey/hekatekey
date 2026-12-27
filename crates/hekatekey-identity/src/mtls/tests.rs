use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SanType,
};
use sha2::{Digest, Sha256};

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

fn ca(name: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let cert = params.self_signed(&key).unwrap();
    Ca { cert, key }
}

/// Parameters without rcgen's default subject.
fn bare_params() -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
}

fn leaf_params(cn: &str) -> CertificateParams {
    let mut params = bare_params();
    params.distinguished_name.push(DnType::CountryName, "US");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Example, Inc.");
    params.distinguished_name.push(DnType::CommonName, cn);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
}

fn issue(params: CertificateParams, issuer: &Ca) -> Vec<u8> {
    let key = KeyPair::generate().unwrap();
    params
        .signed_by(&key, &issuer.cert, &issuer.key)
        .unwrap()
        .der()
        .to_vec()
}

fn parsed(der: &[u8]) -> ClientCertificate {
    ClientCertificate::parse(vec![der.to_vec()]).unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn dn(raw: &str) -> DistinguishedName {
    DistinguishedName::parse(raw).unwrap_or_else(|e| panic!("{raw}: {e}"))
}

// req: rfc8705-3.1-b
#[test]
fn the_thumbprint_is_the_unpadded_base64url_sha256_of_the_der() {
    let der = issue(leaf_params("client"), &ca("CA"));
    let thumbprint = certificate_thumbprint(&der);
    assert_eq!(
        thumbprint,
        URL_SAFE_NO_PAD.encode(Sha256::digest(&der)),
        "SHA-256 of the DER, base64url"
    );
    assert_eq!(thumbprint.len(), 43, "no padding");
    assert!(!thumbprint.contains(['=', '+', '/']));
    assert_eq!(parsed(&der).thumbprint(), thumbprint);
    assert!(thumbprints_match(&thumbprint, &thumbprint.clone()));
    assert!(!thumbprints_match(
        &thumbprint,
        &certificate_thumbprint(b"other")
    ));
}

#[test]
fn a_certificate_is_parsed_with_its_subject_and_alternative_names() {
    let mut params = leaf_params("client-1");
    params.subject_alt_names = vec![
        SanType::DnsName("client.example.com".try_into().unwrap()),
        SanType::URI("https://client.example.com/id".try_into().unwrap()),
        SanType::Rfc822Name("Ops@Example.com".try_into().unwrap()),
        SanType::IpAddress("2001:db8::1".parse().unwrap()),
        SanType::IpAddress("192.0.2.7".parse().unwrap()),
    ];
    let cert = parsed(&issue(params, &ca("CA")));
    assert_eq!(
        cert.subject().to_string(),
        r"CN=client-1,O=Example\, Inc.,C=US"
    );
    assert_eq!(cert.dns_names(), ["client.example.com"]);
    assert_eq!(cert.uris(), ["https://client.example.com/id"]);
    assert_eq!(cert.emails(), ["Ops@Example.com"]);
    assert_eq!(cert.ip_addresses().len(), 2);
    assert!(cert.is_valid_at(now() as i64));
    assert!(format!("{cert:?}").contains("x5t#S256"));
    assert!(matches!(
        ClientCertificate::parse(vec![b"not a certificate".to_vec()]),
        Err(CertificateError::Malformed(_))
    ));
    assert_eq!(
        ClientCertificate::parse(Vec::new()).unwrap_err(),
        CertificateError::Empty
    );
}

// ── distinguished names ──────────────────────────────────────────────────

#[test]
fn dn_strings_list_rdns_last_first_and_compare_by_rdn_sequence() {
    let cert = parsed(&issue(leaf_params("client"), &ca("CA")));
    // RFC 4514 order: the most specific RDN first.
    assert!(dn(r"CN=client,O=Example\, Inc.,C=US").matches(cert.subject()));
    // The same RDNs in the other order are another name.
    assert!(!dn(r"C=US,O=Example\, Inc.,CN=client").matches(cert.subject()));
    // Fewer or more RDNs never match.
    assert!(!dn("CN=client").matches(cert.subject()));
    assert!(!dn(r"CN=client,OU=x,O=Example\, Inc.,C=US").matches(cert.subject()));
}

#[test]
fn dn_attribute_types_are_matched_by_oid_whatever_their_spelling() {
    let cert = parsed(&issue(leaf_params("client"), &ca("CA")));
    for spelling in [
        r"cn=client,o=Example\, Inc.,c=US",
        r"commonName=client,organizationName=Example\, Inc.,countryName=US",
        r"2.5.4.3=client,2.5.4.10=Example\, Inc.,2.5.4.6=US",
        r"OID.2.5.4.3=client,O=Example\, Inc.,C=US",
    ] {
        assert!(dn(spelling).matches(cert.subject()), "{spelling}");
    }
    assert_eq!(
        DistinguishedName::parse("XYZ=client"),
        Err(DnError::UnknownType("XYZ".into()))
    );
}

#[test]
fn dn_values_match_ignoring_case_and_insignificant_spaces() {
    let cert = parsed(&issue(leaf_params("Client  One"), &ca("CA")));
    assert!(dn(r"CN=client one,O=EXAMPLE\, INC.,C=us").matches(cert.subject()));
    assert!(dn(r"CN = Client One , O = Example\, Inc. , C = US").matches(cert.subject()));
    assert!(dn(r"CN=\ Client One\ ,O=Example\, Inc.,C=US").matches(cert.subject()));
    assert!(!dn(r"CN=ClientOne,O=Example\, Inc.,C=US").matches(cert.subject()));
    assert!(!dn(r"CN=Client One.,O=Example\, Inc.,C=US").matches(cert.subject()));
}

#[test]
fn dn_escapes_and_hex_pairs_are_understood() {
    let mut params = bare_params();
    params
        .distinguished_name
        .push(DnType::CommonName, "a+b,c=\"d\";<e>\\f#");
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "Zürich");
    let cert = parsed(&issue(params, &ca("CA")));
    let written = cert.subject().to_string();
    assert!(dn(&written).matches(cert.subject()), "{written}");
    assert!(dn(r#"OU=Z\C3\BCrich,CN=a\+b\,c\=\"d\"\;\<e\>\\f#"#).matches(cert.subject()));
    for bad in [
        r"CN=a\", r"CN=a\zz", "CN=a;b", "CN=a\"b", "CN", "CN=a,", "=a",
    ] {
        assert!(DistinguishedName::parse(bad).is_err(), "{bad}");
    }
    assert!(DistinguishedName::parse("").unwrap().is_empty());
}

#[test]
fn a_hex_value_is_compared_with_the_certificates_encoding() {
    let mut params = bare_params();
    params.distinguished_name.push(
        DnType::CommonName,
        DnValue::PrintableString("Hi".try_into().unwrap()),
    );
    let cert = parsed(&issue(params, &ca("CA")));
    // PrintableString (0x13), length 2, "Hi".
    assert!(dn("CN=#13024869").matches(cert.subject()));
    // The same text as a UTF8String encoding is another value.
    assert!(!dn("CN=#0c024869").matches(cert.subject()));
    assert!(dn("CN=hi").matches(cert.subject()));
    for value in ["1", "+1", "é", "1é1", "0g"] {
        let parsed = DistinguishedName::parse(&format!("CN=#{value}"));
        assert_eq!(parsed, Err(DnError::BadHex(3)), "{value}");
    }
}

#[test]
fn a_multi_valued_rdn_is_a_set() {
    let mut params = bare_params();
    params.distinguished_name.push(DnType::CommonName, "client");
    let cert = parsed(&issue(params, &ca("CA")));
    // rcgen writes one attribute per RDN; build the comparison by strings.
    let a = dn("CN=client+UID=42,O=Example");
    let b = dn("uid=42+cn=CLIENT, o=example");
    assert!(a.matches(&b), "the pairs of an RDN in any order");
    assert!(
        !a.matches(&dn("CN=client,UID=42,O=Example")),
        "one RDN is not two"
    );
    assert!(!a.matches(&dn("CN=client+CN=client,O=Example")));
    assert!(!cert.subject().matches(&a));
}

#[test]
fn string_types_certificates_use_are_decoded() {
    for value in [
        DnValue::Utf8String("Acme".into()),
        DnValue::PrintableString("Acme".try_into().unwrap()),
        DnValue::Ia5String("Acme".try_into().unwrap()),
        DnValue::BmpString("Acme".try_into().unwrap()),
        DnValue::TeletexString("Acme".try_into().unwrap()),
    ] {
        let mut params = bare_params();
        params
            .distinguished_name
            .push(DnType::OrganizationName, value.clone());
        let cert = parsed(&issue(params, &ca("CA")));
        assert!(dn("O=acme").matches(cert.subject()), "{value:?}");
    }
}

// ── subjectAltName ───────────────────────────────────────────────────────

fn with_sans(sans: Vec<SanType>) -> ClientCertificate {
    let mut params = leaf_params("client");
    params.subject_alt_names = sans;
    parsed(&issue(params, &ca("CA")))
}

fn subject(name: &str, value: &str) -> TlsClientAuthSubject {
    TlsClientAuthSubject::parse(name, value).unwrap()
}

#[test]
fn san_dns_matches_ignoring_case_and_a_trailing_dot_but_never_by_wildcard() {
    let cert = with_sans(vec![
        SanType::DnsName("Client.Example.com".try_into().unwrap()),
        SanType::DnsName("*.wild.example.com".try_into().unwrap()),
    ]);
    assert!(subject("tls_client_auth_san_dns", "client.example.COM.").matches(&cert));
    assert!(subject("tls_client_auth_san_dns", "*.wild.example.com").matches(&cert));
    assert!(!subject("tls_client_auth_san_dns", "a.wild.example.com").matches(&cert));
    assert!(!subject("tls_client_auth_san_dns", "example.com").matches(&cert));
    // The CN is not a SAN.
    assert!(!subject("tls_client_auth_san_dns", "client").matches(&cert));
}

#[test]
fn san_uri_matches_after_syntax_normalization_only() {
    let cert = with_sans(vec![SanType::URI(
        "HTTPS://Client.Example.com/id".try_into().unwrap(),
    )]);
    assert!(subject("tls_client_auth_san_uri", "https://client.example.com/id").matches(&cert));
    assert!(!subject("tls_client_auth_san_uri", "https://client.example.com/ID").matches(&cert));
    assert!(!subject("tls_client_auth_san_uri", "https://client.example.com/").matches(&cert));
}

#[test]
fn san_ip_matches_the_address_however_written() {
    let cert = with_sans(vec![
        SanType::IpAddress("2001:db8::1".parse().unwrap()),
        SanType::IpAddress("192.0.2.7".parse().unwrap()),
    ]);
    assert!(subject("tls_client_auth_san_ip", "2001:0db8:0:0:0:0:0:1").matches(&cert));
    assert!(subject("tls_client_auth_san_ip", "192.0.2.7").matches(&cert));
    assert!(subject("tls_client_auth_san_ip", "::ffff:192.0.2.7").matches(&cert));
    assert!(!subject("tls_client_auth_san_ip", "192.0.2.8").matches(&cert));
}

#[test]
fn san_email_ignores_the_case_of_the_domain_only() {
    let cert = with_sans(vec![SanType::Rfc822Name(
        "Ops@Example.com".try_into().unwrap(),
    )]);
    assert!(subject("tls_client_auth_san_email", "Ops@example.COM").matches(&cert));
    assert!(!subject("tls_client_auth_san_email", "ops@example.com").matches(&cert));
}

#[test]
fn registered_subject_values_are_validated() {
    for (name, bad) in [
        ("tls_client_auth_subject_dn", "nonsense"),
        ("tls_client_auth_subject_dn", " "),
        ("tls_client_auth_san_dns", "not a name"),
        ("tls_client_auth_san_dns", "a..b"),
        ("tls_client_auth_san_uri", "relative/path"),
        ("tls_client_auth_san_ip", "999.1.1.1"),
        ("tls_client_auth_san_email", "no-at-sign"),
        ("tls_client_auth_other", "x"),
    ] {
        assert!(
            TlsClientAuthSubject::parse(name, bad).is_err(),
            "{name}={bad}"
        );
    }
    assert_eq!(
        subject("tls_client_auth_san_ip", "10.0.0.1").metadata_name(),
        "tls_client_auth_san_ip"
    );
}

// ── PKI ──────────────────────────────────────────────────────────────────

#[test]
fn a_chain_validates_only_against_its_own_ca() {
    let trusted = ca("Trusted CA");
    let other = ca("Other CA");
    let anchors = TrustAnchors::from_ders(vec![trusted.cert.der().to_vec()]).unwrap();
    let good = parsed(&issue(leaf_params("client"), &trusted));
    verify_client_chain(&good, &anchors, now()).unwrap();
    let foreign = parsed(&issue(leaf_params("client"), &other));
    assert!(matches!(
        verify_client_chain(&foreign, &anchors, now()),
        Err(PkiError::Untrusted(_))
    ));
    assert_eq!(
        verify_client_chain(&good, &TrustAnchors::default(), now()),
        Err(PkiError::NoTrustAnchors)
    );
    // Self-signed: never valid for the PKI method.
    let key = KeyPair::generate().unwrap();
    let self_signed = parsed(leaf_params("client").self_signed(&key).unwrap().der());
    assert!(verify_client_chain(&self_signed, &anchors, now()).is_err());
}

#[test]
fn intermediates_sent_with_the_certificate_complete_the_path() {
    let root = ca("Root");
    let intermediate_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Issuing CA");
    let intermediate = Ca {
        cert: params
            .signed_by(&intermediate_key, &root.cert, &root.key)
            .unwrap(),
        key: intermediate_key,
    };
    let leaf = issue(leaf_params("client"), &intermediate);
    let anchors = TrustAnchors::from_ders(vec![root.cert.der().to_vec()]).unwrap();
    let alone = parsed(&leaf);
    assert!(verify_client_chain(&alone, &anchors, now()).is_err());
    let with_chain =
        ClientCertificate::parse(vec![leaf.clone(), intermediate.cert.der().to_vec()]).unwrap();
    verify_client_chain(&with_chain, &anchors, now()).unwrap();
    // Trusting the intermediate itself validates the bare leaf.
    let issuing = TrustAnchors::from_ders(vec![intermediate.cert.der().to_vec()]).unwrap();
    verify_client_chain(&alone, &issuing, now()).unwrap();
}

#[test]
fn expired_and_server_only_certificates_are_refused() {
    let trusted = ca("Trusted CA");
    let anchors = TrustAnchors::from_ders(vec![trusted.cert.der().to_vec()]).unwrap();
    let mut expired = leaf_params("client");
    expired.not_before = rcgen::date_time_ymd(2000, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let expired = parsed(&issue(expired, &trusted));
    assert!(!expired.is_valid_at(now() as i64));
    assert!(verify_client_chain(&expired, &anchors, now()).is_err());
    let mut server_only = leaf_params("client");
    server_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_only = parsed(&issue(server_only, &trusted));
    assert!(verify_client_chain(&server_only, &anchors, now()).is_err());
}

#[test]
fn trust_anchors_are_read_from_pem_and_checked() {
    let trusted = ca("Trusted CA");
    let pem = trusted.cert.pem();
    let anchors = TrustAnchors::from_pem([pem.as_str()]).unwrap();
    assert_eq!(anchors.len(), 1);
    assert!(TrustAnchors::from_pem(["no certificate here"]).is_err());
    assert!(TrustAnchors::from_pem([
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
    ])
    .is_err());
    let both = anchors.union(&TrustAnchors::from_ders(vec![ca("B").cert.der().to_vec()]).unwrap());
    assert_eq!(both.len(), 2);
    assert_eq!(both.union(&anchors).len(), 2);
}

// ── self-signed ──────────────────────────────────────────────────────────

#[test]
fn a_self_signed_certificate_matches_only_the_x5c_it_was_registered_with() {
    let key = KeyPair::generate().unwrap();
    let cert = leaf_params("client").self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    let jwks = crate::jose::parse_public_jwk_set(&serde_json::json!({"keys": [{
        "kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        "x5c": [STANDARD.encode(&der)]
    }]}))
    .unwrap();
    assert!(registered_certificate_matches(&jwks, &der));
    assert_eq!(registered_certificates(&jwks), vec![der]);
    let other = leaf_params("client")
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap();
    assert!(!registered_certificate_matches(&jwks, other.der()));
    let no_x5c = crate::jose::parse_public_jwk_set(&serde_json::json!({"keys": [{
        "kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    }]}))
    .unwrap();
    assert!(registered_certificates(&no_x5c).is_empty());
}

// ── forwarded headers ────────────────────────────────────────────────────

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[test]
fn pem_headers_are_read_raw_url_encoded_or_flattened() {
    let root = ca("CA");
    let der = issue(leaf_params("client"), &root);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&der)
    );
    let chain_pem = format!("{pem}{}", root.cert.pem());
    let read = |value: &str| {
        parse_forwarded_certificate(&[value], CertificateHeaderFormat::Pem)
            .unwrap()
            .unwrap()
    };
    assert_eq!(read(&percent_encode(&pem)), vec![der.clone()]);
    assert_eq!(read(&pem.replace('\n', " ")), vec![der.clone()]);
    assert_eq!(read(&pem.replace('\n', "\t")), vec![der.clone()]);
    assert_eq!(read(&STANDARD.encode(&der)), vec![der.clone()]);
    assert_eq!(read(&URL_SAFE_NO_PAD.encode(&der)), vec![der.clone()]);
    let chain = read(&percent_encode(&chain_pem));
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0], der);
    for absent in ["", "-", "(null)", "   "] {
        assert_eq!(
            parse_forwarded_certificate(&[absent], CertificateHeaderFormat::Pem),
            Ok(None)
        );
    }
    assert_eq!(
        parse_forwarded_certificate(&[], CertificateHeaderFormat::Pem),
        Ok(None)
    );
    assert_eq!(
        parse_forwarded_certificate(&[&pem, &pem], CertificateHeaderFormat::Pem),
        Err(ForwardedCertificateError::Repeated)
    );
    assert!(parse_forwarded_certificate(&["%zz"], CertificateHeaderFormat::Pem).is_err());
    assert!(parse_forwarded_certificate(
        &["-----BEGIN CERTIFICATE-----AAAA"],
        CertificateHeaderFormat::Pem
    )
    .is_err());
    let long = "A".repeat(MAX_FORWARDED_HEADER_BYTES + 1);
    assert_eq!(
        parse_forwarded_certificate(&[&long], CertificateHeaderFormat::Pem),
        Err(ForwardedCertificateError::TooLong)
    );
}

#[test]
fn rfc9440_client_cert_is_a_byte_sequence() {
    let der = issue(leaf_params("client"), &ca("CA"));
    let value = format!(":{}:", STANDARD.encode(&der));
    assert_eq!(
        parse_forwarded_certificate(&[&value], CertificateHeaderFormat::Rfc9440),
        Ok(Some(vec![der.clone()]))
    );
    assert!(parse_forwarded_certificate(
        &[&STANDARD.encode(&der)],
        CertificateHeaderFormat::Rfc9440
    )
    .is_err());
}

#[test]
fn envoy_xfcc_gives_the_cert_and_chain_of_exactly_one_hop() {
    let root = ca("CA");
    let der = issue(leaf_params("client"), &root);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&der)
    );
    let value = format!(
        "By=spiffe://cluster.local/ns/default/sa/hekatekey;Hash=abc;Cert=\"{}\";Chain=\"{}\";Subject=\"CN=client,O=Example\\, Inc.,C=US\";DNS=client.example.com",
        percent_encode(&pem),
        percent_encode(&format!("{pem}{}", root.cert.pem()))
    );
    let chain = parse_forwarded_certificate(&[&value], CertificateHeaderFormat::Xfcc)
        .unwrap()
        .unwrap();
    assert_eq!(chain, vec![der.clone(), root.cert.der().to_vec()]);
    let only_cert = format!("Hash=abc;Cert={}", percent_encode(&pem));
    assert_eq!(
        parse_forwarded_certificate(&[&only_cert], CertificateHeaderFormat::Xfcc),
        Ok(Some(vec![der]))
    );
    let two_hops = format!(
        "{value},By=spiffe://edge;Hash=def;Cert=\"{}\"",
        percent_encode(&pem)
    );
    assert_eq!(
        parse_forwarded_certificate(&[&two_hops], CertificateHeaderFormat::Xfcc),
        Err(ForwardedCertificateError::SeveralHops)
    );
    assert!(
        parse_forwarded_certificate(&["By=x;Hash=abc"], CertificateHeaderFormat::Xfcc).is_err()
    );
    assert_eq!(
        CertificateHeaderFormat::parse("xfcc"),
        Some(CertificateHeaderFormat::Xfcc)
    );
    assert_eq!(CertificateHeaderFormat::Rfc9440.as_str(), "rfc9440");
    assert_eq!(CertificateHeaderFormat::parse("der"), None);
}
