//! The identity HTTP client negotiates the hybrid post-quantum group
//! X25519MLKEM768 with an OpenSSL 3.5 server restricted to it, and verifies
//! an ML-DSA-65 chain from `ca_file` (fndn-tls testkit).

use std::time::Duration;

use fndn_tls::testkit::{parse_report, CertKind, Mode, OpensslServer, TestPki};
use idnt_oidc::http_client;

#[tokio::test]
async fn http_client_negotiates_x25519mlkem768() {
    fndn_tls::require_openssl_pqc!();
    for kind in [CertKind::EcdsaP256, CertKind::MlDsa65] {
        let pki = TestPki::new(kind).unwrap();
        let srv = OpensslServer::start(&pki, "X25519MLKEM768", Mode::Www).unwrap();
        let client = http_client(Some(&pki.ca_pem), Duration::from_secs(10)).unwrap();
        let page = client.get(format!("https://localhost:{}/", srv.port())).send().await.unwrap_or_else(|e| panic!("{kind:?}: {e:?}")).text().await.unwrap();
        let h = parse_report(&page).expect("status page");
        assert_eq!(h.shared_groups, vec!["X25519MLKEM768".to_string()], "{kind:?}");
        assert_eq!(h.client_groups.first().map(String::as_str), Some("X25519MLKEM768"));
    }
}
