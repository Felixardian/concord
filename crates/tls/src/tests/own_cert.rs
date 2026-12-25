use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SerialNumber,
};
use rustls::RootCertStore;
use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

use super::ech_server::{INNER_NAME, ServerKind, build_server, roundtrip_pair};
use super::support::{Ca, pem_of};
use crate::policy::provider;
use crate::server::ClientAuth;

/// What `openssl req -x509` makes: signed by its own key and flagged as a CA.
fn self_signed(serial: u64, usages: &[ExtendedKeyUsagePurpose]) -> CertificateParams {
    let mut params = CertificateParams::new(vec!["client.test".to_owned()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "client");
    params.serial_number = Some(SerialNumber::from(serial));
    params.extended_key_usages = usages.to_vec();
    params
}

/// Presents its certificate whether or not the key is the certificate's.
#[derive(Debug)]
struct Present(Arc<CertifiedKey>);

impl ResolvesClientCert for Present {
    fn resolve(&self, _: &[&[u8]], _: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn a_trusted_certificate_flagged_as_a_ca_is_a_clients_own_only_as_itself() {
    use ExtendedKeyUsagePurpose::{Any, ClientAuth as Client, ServerAuth};

    let server_ca = Ca::new();
    let leaf = server_ca.leaf(&[INNER_NAME]);
    let (key, other_key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
    let plain = self_signed(1, &[]);
    let mut expired = plain.clone();
    expired.not_before = OffsetDateTime::now_utc() - Duration::days(30);
    expired.not_after = OffsetDateTime::now_utc() - Duration::days(1);
    let twin = self_signed(2, &[]);
    let for_usage = |usages: &[_]| self_signed(1, usages);

    let cases = [
        ("itself", &plain, None, &key, true),
        (
            "usage client",
            &for_usage(&[ServerAuth, Client]),
            None,
            &key,
            true,
        ),
        ("usage any", &for_usage(&[Any]), None, &key, true),
        (
            "same name and key, another certificate",
            &plain,
            Some(&twin),
            &key,
            false,
        ),
        ("usage server", &for_usage(&[ServerAuth]), None, &key, false),
        ("expired", &expired, None, &key, false),
        ("signed with another key", &plain, None, &other_key, false),
    ];
    for (label, trusted, presented, signs_with, expected) in cases {
        let trusted = trusted.self_signed(&key).unwrap().der().clone();
        let presented = presented.map_or(trusted.clone(), |params| {
            params.self_signed(&key).unwrap().der().clone()
        });
        let signs_with = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signs_with.serialize_der()));
        let signs_with = provider()
            .key_provider
            .load_private_key(signs_with)
            .unwrap();
        let present = Arc::new(Present(Arc::new(CertifiedKey::new(
            vec![presented],
            signs_with,
        ))));
        for kind in [ServerKind::Rustls, ServerKind::BoringEch] {
            for mode in [ClientAuth::VerifyIfGiven, ClientAuth::RequireAndVerify] {
                let ca_pem = pem_of(&trusted);
                let ((server, _), _) =
                    build_server(kind, &leaf, mode, Some(ca_pem.as_bytes()), vec![]).unwrap();
                for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                    let mut roots = RootCertStore::empty();
                    roots.add(server_ca.der.clone()).unwrap();
                    let mut client = rustls::ClientConfig::builder_with_provider(provider())
                        .with_protocol_versions(&[version])
                        .unwrap()
                        .with_root_certificates(roots)
                        .with_client_cert_resolver(present.clone());
                    client.resumption = rustls::client::Resumption::disabled();
                    let client = tokio_rustls::TlsConnector::from(Arc::new(client));
                    let served = roundtrip_pair(&server, &client, INNER_NAME).await;
                    assert_eq!(
                        served.is_ok(),
                        expected,
                        "{label}, {kind:?} {mode:?} {version:?}: {served:?}"
                    );
                }
            }
        }
    }
}
