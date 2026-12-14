//! TLS for the node's connection to its Lightning backend. LND and Core
//! Lightning serve self-signed certificates, so the usual trust model is a
//! pin: the SHA-256 of the exact certificate. A backend reached through a
//! platform's own TLS proxy (StartOS) presents another certificate each
//! time, so there the node checks the chain and the name against the
//! platform's certificate authority instead. Backends with a public
//! certificate (a hosted LNbits) use the web roots.

// The verifier, fingerprints and PEM reading are the shared pinning crate's.
pub use deadhop_tlspin::first_pem_cert;

/// SHA-256 of a DER certificate.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    deadhop_tlspin::parse_fingerprint(&deadhop_tlspin::fingerprint_hex(der)).expect("a SHA-256 is 32 bytes")
}

/// Parse one or more 64-character hex fingerprints, comma-separated (colons
/// allowed, as openssl prints them).
pub fn parse_pins(s: &str) -> Result<Vec<[u8; 32]>, String> {
    s.split(',')
        .map(|p| deadhop_tlspin::parse_fingerprint(p).ok_or(format!("{:?} is not a hex SHA-256 fingerprint", p.trim())))
        .collect()
}

/// Pins as hex, one per pinned certificate.
pub fn pins_hex(pins: &[[u8; 32]]) -> Vec<String> {
    pins.iter().map(hex::encode).collect()
}

/// Pins as hex, comma-separated (the form they are configured in).
pub fn pins_text(pins: &[[u8; 32]]) -> String {
    pins_hex(pins).join(",")
}

/// How the node trusts its backend's certificate; none means the web roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// The SHA-256 of the exact certificate (LND's own tls.cert).
    Pins(Vec<[u8; 32]>),
    /// Certificates (DER) that the backend's chain must lead to, with the
    /// backend's name checked too.
    Roots(Vec<Vec<u8>>),
}

/// Every certificate in a PEM file, in order.
pub fn pem_certs(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(at) = rest.find("-----BEGIN CERTIFICATE-----") {
        out.push(first_pem_cert(&rest[at..])?);
        let end = rest[at..].find(END).expect("first_pem_cert found its end");
        rest = &rest[at + end + END.len()..];
    }
    if out.is_empty() {
        return Err("no certificate in the PEM file".into());
    }
    Ok(out)
}

/// The certificates as trust anchors, refusing a file with none usable.
fn root_store(ders: &[Vec<u8>]) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(ders.iter().map(|d| d.clone().into()));
    if added == 0 {
        return Err("no usable certificate authority in the PEM file".into());
    }
    Ok(roots)
}

/// Check that a CA file's certificates can serve as trust anchors.
pub fn check_roots(ders: &[Vec<u8>]) -> Result<(), String> {
    root_store(ders).map(|_| ())
}

/// A rustls client configuration that trusts only the pinned certificates,
/// only chains to the given roots, or the web roots.
pub fn client_config(trust: Option<Trust>) -> rustls::ClientConfig {
    match trust {
        Some(Trust::Roots(ders)) => {
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("the ring provider supports the default protocol versions")
                .with_root_certificates(root_store(&ders).unwrap_or_else(|_| rustls::RootCertStore::empty()))
                .with_no_client_auth()
        }
        Some(Trust::Pins(p)) => deadhop_tlspin::tls_config(Some(deadhop_tlspin::pinned(Some(p)))),
        None => deadhop_tlspin::tls_config(None),
    }
}

/// An HTTP client trusting the web roots (ring, no system TLS).
pub fn http_client(timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .use_preconfigured_tls(client_config(None))
        .timeout(timeout)
        .build()
        .expect("a client with a rustls configuration always builds")
}

#[cfg(test)]
pub mod testutil {
    //! A self-signed certificate and a TLS acceptor for fake backends.
    use std::sync::Arc;

    pub struct SelfSigned {
        pub der: Vec<u8>,
        pub pem: String,
        pub acceptor: tokio_rustls::TlsAcceptor,
    }

    pub fn self_signed() -> SelfSigned {
        build(false)
    }

    /// The same, speaking TLS 1.2 only.
    pub fn self_signed_tls12() -> SelfSigned {
        build(true)
    }

    fn build(tls12_only: bool) -> SelfSigned {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let der = cert.cert.der().to_vec();
        SelfSigned {
            acceptor: acceptor(vec![der.clone()], &cert.signing_key, tls12_only),
            der,
            pem: cert.cert.pem(),
        }
    }

    fn acceptor(chain: Vec<Vec<u8>>, key: &rcgen::KeyPair, tls12_only: bool) -> tokio_rustls::TlsAcceptor {
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            rustls::DEFAULT_VERSIONS
        };
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.into_iter().map(Into::into).collect(), key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    /// A backend behind a platform's proxy: a certificate for `names`,
    /// signed by an authority whose certificate is `ca_pem`.
    pub struct CaSigned {
        pub ca_pem: String,
        pub acceptor: tokio_rustls::TlsAcceptor,
    }

    pub fn ca_signed(names: &[&str]) -> CaSigned {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap()).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let leaf = rcgen::CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        CaSigned {
            ca_pem: ca.pem(),
            acceptor: acceptor(vec![leaf.der().to_vec()], &key, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_parse_with_or_without_colons() {
        let hex64 = "ab".repeat(32);
        assert_eq!(parse_pins(&hex64).unwrap(), [[0xab; 32]]);
        let colons = vec!["AB"; 32].join(":");
        assert_eq!(parse_pins(&colons).unwrap(), [[0xab; 32]]);
        // Several pins, for a certificate about to be replaced.
        assert_eq!(
            parse_pins(&format!("{hex64}, {}", "cd".repeat(32))).unwrap(),
            [[0xab; 32], [0xcd; 32]]
        );
        assert!(parse_pins("zz").unwrap_err().contains("not a hex"));
        assert!(parse_pins(&format!("{hex64},abcd"))
            .unwrap_err()
            .contains("\"abcd\" is not a hex"));
    }

    #[test]
    fn pem_files_yield_their_first_certificate() {
        let s = testutil::self_signed();
        assert_eq!(first_pem_cert(&s.pem).unwrap(), s.der);
        assert!(first_pem_cert("nothing").unwrap_err().contains("no certificate"));
        assert!(first_pem_cert("-----BEGIN CERTIFICATE-----abc")
            .unwrap_err()
            .contains("unterminated"));
        let bad = "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----";
        assert!(first_pem_cert(bad).unwrap_err().contains("not valid base64"));
    }

    #[test]
    fn pem_files_yield_every_certificate() {
        let a = testutil::self_signed();
        let b = testutil::self_signed();
        let both = format!("{}\n{}", a.pem, b.pem);
        assert_eq!(pem_certs(&both).unwrap(), [a.der.clone(), b.der]);
        assert!(pem_certs("nothing").unwrap_err().contains("no certificate"));
        let bad = format!("{}\n-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----", a.pem);
        assert!(pem_certs(&bad).unwrap_err().contains("not valid base64"));
        assert!(check_roots(&[a.der]).is_ok());
        assert!(check_roots(&[b"not a certificate".to_vec()])
            .unwrap_err()
            .contains("no usable certificate authority"));
    }

    #[test]
    fn every_trust_mode_builds() {
        let _ = client_config(None);
        let _ = client_config(Some(Trust::Pins(vec![[0; 32]])));
        let _ = client_config(Some(Trust::Roots(vec![b"not a certificate".to_vec()])));
        assert_eq!(
            pins_text(&[[0xab; 32], [0xcd; 32]]),
            format!("{},{}", "ab".repeat(32), "cd".repeat(32))
        );
    }
}
