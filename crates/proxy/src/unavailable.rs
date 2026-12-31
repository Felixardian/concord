use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
    UdpIp, Unavailable,
};

struct Node {
    info: OutboundInfo,
    why: Unavailable,
}

/// A node that fails whatever it is asked for with the reason it cannot be used. It says it takes
/// UDP, as the tunnel hands what a node does not take to the next rule.
pub(crate) fn unavailable(name: &str, why: Unavailable) -> Arc<dyn Outbound> {
    let info = OutboundInfo {
        udp: true,
        ..crate::direct::info(name, OutboundKind::Unavailable)
    };
    Arc::new(Node { info, why })
}

impl Node {
    fn refuse<T>(&self) -> io::Result<T> {
        let (name, reason) = (self.info.name.clone(), self.why.reason.clone());
        Err(CoreError::UnavailableNode(name, reason).into())
    }
}

#[async_trait]
impl Outbound for Node {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn unavailable(&self) -> Option<&Unavailable> {
        Some(&self.why)
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        self.refuse()
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        self.refuse()
    }

    async fn resolve_udp(&self, _cx: &DialCx<'_>, _host: &str) -> Option<io::Result<UdpIp>> {
        Some(self.refuse())
    }

    async fn exchange_dns(&self, _cx: &DialCx<'_>, _query: &[u8]) -> Option<io::Result<Vec<u8>>> {
        Some(self.refuse())
    }
}

#[cfg(test)]
mod tests {
    use concord_common::Initiator;

    use super::*;
    use crate::testing::test_env;

    #[tokio::test]
    async fn every_use_of_an_unavailable_node_fails_with_its_reason() {
        let node = unavailable(
            "n",
            Unavailable {
                type_name: "ZeroTier".into(),
                reason: "not here".into(),
            },
        );
        assert!(node.info().udp && !node.info().kind.is_direct());
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let dst = Address::new("a.test", 80);
        let failures = [
            node.connect(&cx, &dst).await.err(),
            node.associate(&cx, &dst).await.err(),
            node.resolve_udp(&cx, "a.test").await.unwrap().err(),
            node.exchange_dns(&cx, b"query").await.unwrap().err(),
        ];
        for err in failures {
            let err = err.unwrap();
            assert_eq!(err.to_string(), "proxy n is unavailable: not here");
            assert!(concord_common::no_retry(&err));
        }
    }
}
