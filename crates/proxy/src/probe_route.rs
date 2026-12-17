use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::LazyLock;

use concord_common::ProbeRoute;
use concord_config::proxy::TlsOpts;

use crate::node::Link;

pub(crate) fn digest(input: impl Hash) -> u64 {
    // A stamp must not allow offline guesses of credentials.
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    KEY.hash_one(input)
}

impl Link {
    pub(crate) fn probe_route(&self, config: u64) -> ProbeRoute<'_> {
        ProbeRoute {
            config,
            server: Some(&self.server),
            dialer: self.egress.via(),
        }
    }

    pub(crate) fn probe_key(&self, protocol: impl Hash) -> u64 {
        let local = (!self.egress.is_via()).then(|| self.egress.tcp_options());
        digest((&self.server, local, self.egress.via(), protocol))
    }

    pub(crate) fn simple_probe_key(&self, tls: &TlsOpts, protocol: impl Hash) -> Option<u64> {
        if !self.stack.is_empty() {
            return None;
        }
        let identity = if self.tls.is_some() {
            if !tls.certificate.is_empty() || !tls.private_key.is_empty() {
                return None;
            }
            Some((
                &self.sni_fallback,
                tls.skip_cert_verify,
                &tls.fingerprint,
                &tls.name_cert_verify,
            ))
        } else {
            None
        };
        Some(self.probe_key((identity, protocol)))
    }
}
