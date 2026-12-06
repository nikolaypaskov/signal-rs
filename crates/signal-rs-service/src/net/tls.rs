//! TLS setup shared by the HTTP and WebSocket clients.
//!
//! Signal's endpoints are checked against Signal's own roots and no others.
//! Every Signal host (chat, storage, CDN 0, 2 and 3, CDSI, SVR2) presents a
//! certificate issued by the Signal Messenger root, which is the only root
//! Signal-Android trusts for any of them; libsignal also trusts Signal's
//! Ed25519 root. System roots are left out on purpose: otherwise any
//! authority the operating system trusts (a corporate proxy's, for example)
//! could vouch for chat.signal.org and read the account password.

use std::sync::{Arc, OnceLock};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::config::ServiceConfig;
use crate::error::{Result, ServiceError};

/// The Signal Messenger root (RSA), valid 2022-01-26 to 2032-01-24.
/// SHA-256 `DD:B0:F9:2B:…:F6:5A`, the certificate in Signal-Android's
/// `whisper.store`; libsignal's `res/signal.cer` holds the same key.
const SIGNAL_RSA_ROOT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIF2zCCA8OgAwIBAgIUAMHz4g60cIDBpPr1gyZ/JDaaPpcwDQYJKoZIhvcNAQEL
BQAwdTELMAkGA1UEBhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNVBAcT
DU1vdW50YWluIFZpZXcxHjAcBgNVBAoTFVNpZ25hbCBNZXNzZW5nZXIsIExMQzEZ
MBcGA1UEAxMQU2lnbmFsIE1lc3NlbmdlcjAeFw0yMjAxMjYwMDQ1NTFaFw0zMjAx
MjQwMDQ1NTBaMHUxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRYw
FAYDVQQHEw1Nb3VudGFpbiBWaWV3MR4wHAYDVQQKExVTaWduYWwgTWVzc2VuZ2Vy
LCBMTEMxGTAXBgNVBAMTEFNpZ25hbCBNZXNzZW5nZXIwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQDEecifxMHHlDhxbERVdErOhGsLO08PUdNkATjZ1kT5
1uPf5JPiRbus9F4J/GgBQ4ANSAjIDZuFY0WOvG/i0qvxthpW70ocp8IjkiWTNiA8
1zQNQdCiWbGDU4B1sLi2o4JgJMweSkQFiyDynqWgHpw+KmvytCzRWnvrrptIfE4G
PxNOsAtXFbVH++8JO42IaKRVlbfpe/lUHbjiYmIpQroZPGPY4Oql8KM3o39ObPnT
o1WoM4moyOOZpU3lV1awftvWBx1sbTBL02sQWfHRxgNVF+Pj0fdDMMFdFJobArrL
VfK2Ua+dYN4pV5XIxzVarSRW73CXqQ+2qloPW/ynpa3gRtYeGWV4jl7eD0PmeHpK
OY78idP4H1jfAv0TAVeKpuB5ZFZ2szcySxrQa8d7FIf0kNJe9gIRjbQ+XrvnN+ZZ
vj6d+8uBJq8LfQaFhlVfI0/aIdggScapR7w8oLpvdflUWqcTLeXVNLVrg15cEDwd
lV8PVscT/KT0bfNzKI80qBq8LyRmauAqP0CDjayYGb2UAabnhefgmRY6aBE5mXxd
byAEzzCS3vDxjeTD8v8nbDq+SD6lJi0i7jgwEfNDhe9XK50baK15Udc8Cr/ZlhGM
jNmWqBd0jIpaZm1rzWA0k4VwXtDwpBXSz8oBFshiXs3FD6jHY2IhOR3ppbyd4qRU
pwIDAQABo2MwYTAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNV
HQ4EFgQUtfNLxuXWS9DlgGuMUMNnW7yx83EwHwYDVR0jBBgwFoAUtfNLxuXWS9Dl
gGuMUMNnW7yx83EwDQYJKoZIhvcNAQELBQADggIBABUeiryS0qjykBN75aoHO9bV
PrrX+DSJIB9V2YzkFVyh/io65QJMG8naWVGOSpVRwUwhZVKh3JVp/miPgzTGAo7z
hrDIoXc+ih7orAMb19qol/2Ha8OZLa75LojJNRbZoCR5C+gM8C+spMLjFf9k3JVx
dajhtRUcR0zYhwsBS7qZ5Me0d6gRXD0ZiSbadMMxSw6KfKk3ePmPb9gX+MRTS63c
8mLzVYB/3fe/bkpq4RUwzUHvoZf+SUD7NzSQRQQMfvAHlxk11TVNxScYPtxXDyiy
3Cssl9gWrrWqQ/omuHipoH62J7h8KAYbr6oEIq+Czuenc3eCIBGBBfvCpuFOgckA
XXE4MlBasEU0MO66GrTCgMt9bAmSw3TrRP12+ZUFxYNtqWluRU8JWQ4FCCPcz9pg
MRBOgn4lTxDZG+I47OKNuSRjFEP94cdgxd3H/5BK7WHUz1tAGQ4BgepSXgmjzifF
T5FVTDTl3ZnWUVBXiHYtbOBgLiSIkbqGMCLtrBtFIeQ7RRTb3L+IE9R0UB0cJB3A
Xbf1lVkOcmrdu2h8A32aCwtr5S1fBF1unlG7imPmqJfpOMWa8yIF/KWVm29JAPq8
Lrsybb0z5gg8w7ZblEuB9zOW9M3l60DXuJO6l7g+deV6P96rv2unHS8UlvWiVWDy
9qfgAJizyy3kqM4lOwBH
-----END CERTIFICATE-----";

/// The Signal Messenger Ed25519 root, valid 2026-06-16 to 2036-06-16.
/// Source: libsignal `rust/net/res/signal-ed25519.cer`.
const SIGNAL_ED25519_ROOT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIB6jCCAZygAwIBAgIQZ63sMAnwkztzx5hbyDXMeTAFBgMrZXAwdTELMAkGA1UE
BhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNVBAcTDU1vdW50YWluIFZp
ZXcxHjAcBgNVBAoTFVNpZ25hbCBNZXNzZW5nZXIsIExMQzEZMBcGA1UEAxMQU2ln
bmFsIE1lc3NlbmdlcjAeFw0yNjA2MTYyMTI5MTRaFw0zNjA2MTYyMTM0MTRaMHUx
CzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRYwFAYDVQQHEw1Nb3Vu
dGFpbiBWaWV3MR4wHAYDVQQKExVTaWduYWwgTWVzc2VuZ2VyLCBMTEMxGTAXBgNV
BAMTEFNpZ25hbCBNZXNzZW5nZXIwKjAFBgMrZXADIQDqbDeiChXLxNhkAWtVJrte
76dVF3CQZ1H63vP730GLyKNCMEAwDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQF
MAMBAf8wHQYDVR0OBBYEFD2GRYOuJn772ETt81dnsGIK3rsrMAUGAytlcANBAFNx
xqNrwodMHn+fKEK7llObEOOiQHuIhb4hNhnQj8bR1nWSR3nDlEKHQGy2/fjCxAZ6
iiAsTqwoGBF9djV4Rw4=
-----END CERTIFICATE-----";

/// Install aws-lc-rs as the process-wide rustls crypto provider.
///
/// rustls cannot choose a provider from its crate features here, because the
/// dependency tree enables both `aws_lc_rs` and `ring` (reqwest enables
/// `ring`). Call this before building a `rustls::ClientConfig`.
///
/// aws-lc-rs is the provider rustls recommends; it supports the post-quantum
/// key exchange that rustls 0.23.48 deprecated `ring` for lacking.
pub(crate) fn install_crypto_provider() {
    // `install_default` fails only if a provider is already installed, by an
    // earlier call or by the application. Either way one is in place.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Signal's roots, and no others.
fn signal_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for pem in [SIGNAL_RSA_ROOT_PEM, SIGNAL_ED25519_ROOT_PEM] {
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(cert.expect("a built-in root parses"))
                .expect("a built-in root is a valid trust anchor");
        }
    }
    roots
}

/// The TLS configuration for `config`'s endpoints: Signal's roots, plus
/// `config.extra_root_certificates` if set. Without extras it is built once
/// and shared by every client.
pub(crate) fn client_config(config: &ServiceConfig) -> Result<Arc<rustls::ClientConfig>> {
    static SIGNAL_ONLY: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let Some(extra) = &config.extra_root_certificates else {
        return Ok(Arc::clone(
            SIGNAL_ONLY.get_or_init(|| build_client_config(signal_roots())),
        ));
    };
    let mut roots = signal_roots();
    let mut added = 0;
    for cert in CertificateDer::pem_slice_iter(extra.as_bytes()) {
        let cert = cert.map_err(|e| ServiceError::Tls(format!("extra root certificate: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| ServiceError::Tls(format!("extra root certificate: {e}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(ServiceError::Tls(
            "extra_root_certificates holds no PEM certificate".into(),
        ));
    }
    Ok(build_client_config(roots))
}

fn build_client_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    install_crypto_provider();
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_signal_roots_are_trusted() {
        // Two anchors, both Signal's: nothing from the operating system.
        let roots = signal_roots();
        assert_eq!(roots.len(), 2);
        for anchor in &roots.roots {
            assert!(
                String::from_utf8_lossy(anchor.subject.as_ref()).contains("Signal Messenger"),
                "{:?}",
                anchor.subject
            );
        }
    }

    #[test]
    fn the_default_configuration_is_shared() {
        let config = ServiceConfig::production();
        let a = client_config(&config).unwrap();
        let b = client_config(&ServiceConfig::staging()).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn extra_roots_must_be_certificates() {
        let config = ServiceConfig {
            extra_root_certificates: Some("not a certificate".into()),
            ..ServiceConfig::production()
        };
        assert!(matches!(client_config(&config), Err(ServiceError::Tls(_))));
    }

    #[test]
    fn client_config_builds_after_install() {
        install_crypto_provider();
        // A second call (or a provider installed elsewhere) must not panic.
        install_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());

        // `ClientConfig::builder` panics when no default provider is installed
        // and the crate features name more than one.
        let _config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    }
}
