//! A client whose own certificate is in `client-auth-cert`. Go makes it a chain by itself; webpki
//! refuses it when it is flagged as a CA, as `openssl req -x509` does.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, SignatureScheme,
};
use x509_parser::prelude::parse_x509_certificate;

#[derive(Debug)]
pub(super) struct OrOwnCert {
    verifier: Arc<dyn ClientCertVerifier>,
    own: Vec<CertificateDer<'static>>,
}

impl OrOwnCert {
    pub(super) fn new(
        verifier: Arc<dyn ClientCertVerifier>,
        trusted: &[CertificateDer<'static>],
    ) -> Self {
        let own = trusted.iter().filter(|cert| names_clients(cert)).cloned();
        OrOwnCert {
            verifier,
            own: own.collect(),
        }
    }
}

/// webpki stops at the CA flag, before it reads the extended key usage. The rule is Go's
/// `checkChainForKeyUsage`.
fn names_clients(cert: &CertificateDer<'_>) -> bool {
    parse_x509_certificate(cert).is_ok_and(|(_, cert)| {
        cert.extended_key_usage()
            .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.any || usage.value.client_auth))
    })
}

fn is_ca_flag(error: &rustls::Error) -> bool {
    let rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(error))) = error
    else {
        return false;
    };
    matches!(error.downcast_ref(), Some(webpki::Error::CaUsedAsEndEntity))
}

impl ClientCertVerifier for OrOwnCert {
    fn offer_client_auth(&self) -> bool {
        self.verifier.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.verifier.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.verifier.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verdict = self
            .verifier
            .verify_client_cert(end_entity, intermediates, now);
        match verdict {
            Err(error) if is_ca_flag(&error) && self.own.contains(end_entity) => {
                Ok(ClientCertVerified::assertion())
            }
            verdict => verdict,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}
