use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;

/// The server half stays on `quinn` for the upstream `h3` peer; the client half
/// uses `quic`, the backend `http3-quic` is built on.
pub fn config() -> (
    rcgen::CertifiedKey<rcgen::KeyPair>,
    quinn::ServerConfig,
    quic::ClientConfig,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = interop::server_tls_config(
        cert.cert.der().clone(),
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap()));
    let client = client_crypto(&cert);
    let client = quic::ClientConfig::new(Arc::new(
        quic::crypto::rustls::QuicClientConfig::try_from(client).unwrap(),
    ));
    (cert, server, client)
}

pub fn client_crypto(cert: &rcgen::CertifiedKey<rcgen::KeyPair>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    interop::client_tls_config(roots).unwrap()
}
