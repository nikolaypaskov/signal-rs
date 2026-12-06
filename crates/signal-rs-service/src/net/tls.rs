//! TLS setup shared by the HTTP and WebSocket clients.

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

#[cfg(test)]
mod tests {
    use super::*;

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
