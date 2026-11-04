//! Explicit shipping crypto selection. No global provider installation, system
//! trust discovery, downgrade or fallback to another cryptographic backend.

/// The feature is enabled by the native runtime/release composition. Default
/// implementation checks intentionally omit native crypto until final integration.
#[cfg(feature = "native-crypto")]
pub fn builtin_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(all(test, feature = "native-crypto"))]
mod tests {
    #[test]
    fn the_explicit_provider_is_non_fips_with_tls12_and_tls13_suites() {
        let provider = super::builtin_provider();
        assert!(!provider.fips());
        assert!(
            provider
                .cipher_suites
                .iter()
                .any(|suite| suite.version() == &rustls::version::TLS13)
        );
        assert!(
            provider
                .cipher_suites
                .iter()
                .any(|suite| suite.version() == &rustls::version::TLS12)
        );
        assert!(!provider.kx_groups.is_empty());
    }
}
