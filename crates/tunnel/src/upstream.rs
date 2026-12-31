use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use concord_common::{ConnEnd, ConnRecord, ConnStep, Decryption, EndReason, io_error};
use tokio_util::sync::CancellationToken;

use crate::flow::FlowState;
use crate::intercept::{
    ConnTag, DialFailure, HeldConn, InterceptFlow, Route, RouteDecision, RoutePlan, RuleLabel,
    Upstream, UpstreamDialer, UpstreamRequest,
};
use crate::metered::Metered;
use crate::route::Decision;
use crate::runtime::{Inner, Runtime};
use crate::table::{ConnTable, Tracked, closed_while_dialing};
use crate::tcp::{FailedDial, dial_decided, failed_record, record_of, route_traced};

/// `dialMITM`. It holds the tunnel weakly, because the tunnel's interceptor holds this.
pub(crate) struct TunnelUpstream {
    pub inner: Weak<Inner>,
}

fn label_of(decision: &Decision) -> Option<RuleLabel> {
    decision.rule.as_ref().map(|rule| RuleLabel {
        name: rule.type_name.clone(),
        payload: rule.payload.clone(),
        index: rule.index,
    })
}

impl From<FailedDial> for DialFailure {
    fn from(failed: FailedDial) -> Self {
        let outermost = failed
            .decision
            .as_ref()
            .and_then(|decision| decision.chain.last().cloned());
        DialFailure {
            chain: outermost.into_iter().collect(),
            rule: failed.decision.as_deref().and_then(label_of),
            error: failed.error,
            record: None,
        }
    }
}

struct Held {
    table: Arc<ConnTable>,
    tracked: Arc<Tracked>,
    conn: Arc<ConnTag>,
    released: AtomicBool,
    closing: CancellationToken,
}

impl HeldConn for Held {
    fn conn(&self) -> &Arc<ConnTag> {
        &self.conn
    }

    fn release(&self, decryption: Option<Decryption>) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let record = &self.tracked.record;
        if let Some(decryption) = decryption {
            let _ = record.decryption.set(decryption);
        }
        if record.is_decrypted() {
            record.timing.mark(ConnStep::Decrypted);
        }
        self.table.list_under(&self.tracked, &self.closing);
    }

    fn no_request(&self) {
        let record = &self.tracked.record;
        if !record.is_closed() {
            record.set_end(ConnEnd {
                no_request: true,
                ..ConnEnd::new(EndReason::Finished)
            });
        }
    }

    fn mark(&self, step: ConnStep) {
        self.tracked.record.timing.mark(step);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release(None);
    }
}

/// What [TunnelUpstream::route] decided, kept for the dial.
struct Plan {
    inner: Weak<Inner>,
    flow: FlowState,
    decision: Decision,
    runtime: Arc<Runtime>,
    closing: CancellationToken,
}

#[async_trait]
impl RoutePlan for Plan {
    async fn dial(self: Box<Self>, request: UpstreamRequest) -> Result<Upstream, DialFailure> {
        let Plan {
            inner,
            mut flow,
            decision,
            runtime,
            closing,
        } = *self;
        let inner = inner
            .upgrade()
            .ok_or_else(|| io_error("the tunnel is gone"))?;
        let dialed = dial_decided(&inner, &runtime, &mut flow, decision).await;
        let (remote, decision, _) = match dialed {
            Ok(dialed) => dialed,
            Err(failed) => {
                let decision = failed.decision.as_ref().filter(|_| request.hold);
                let record = decision.map(|decision| failed_record(&flow, decision, &failed.error));
                return Err(DialFailure {
                    record,
                    ..failed.into()
                });
            }
        };
        tracing::info!("{}", decision.match_text(&flow, &runtime.live()));
        let record = record_of(&flow, &decision, &remote);
        let all_closed = || DialFailure {
            chain: decision.chain.to_vec(),
            rule: label_of(&decision),
            error: closed_while_dialing(),
            record: None,
        };
        if request.hold {
            if closing.is_cancelled() {
                return Err(all_closed());
            }
            let conn = ConnTag::of(&record);
            let registration = inner.table.prepare(record, 0);
            let held = Held {
                table: inner.table.clone(),
                tracked: registration.tracked().clone(),
                conn,
                released: AtomicBool::new(false),
                closing,
            };
            return Ok(Upstream {
                stream: Box::new(Metered::new(remote, registration)),
                conn: None,
                held: Some(Arc::new(held)),
            });
        }
        let _ = record.decryption.set(Decryption::Decrypted);
        let conn = ConnTag::of(&record);
        let Some(registration) = inner.table.register_under(record, &closing) else {
            return Err(all_closed());
        };
        Ok(Upstream {
            stream: Box::new(Metered::new(remote, registration)),
            conn: Some(conn),
            held: None,
        })
    }
}

/// Ends as a relay does whose client has spoken: either reject fails the first write to it.
async fn refuse(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    decision: Decision,
    closing: &CancellationToken,
) {
    let Ok((remote, decision, _)) = dial_decided(inner, runtime, flow, decision).await else {
        return;
    };
    tracing::info!("{}", decision.match_text(flow, &runtime.live()));
    let record = record_of(flow, &decision, &remote);
    record.set_end(ConnEnd::of_error(&io::ErrorKind::UnexpectedEof.into()));
    drop(inner.table.register_under(record, closing));
}

#[async_trait]
impl UpstreamDialer for TunnelUpstream {
    async fn route(&self, request: &UpstreamRequest) -> Result<Route, DialFailure> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| io_error("the tunnel is gone"))?;
        let (runtime, closing) = inner
            .enter(request.flow.meta.inbound.kind)
            .ok_or_else(|| io_error("the core is not running"))?;
        let mut flow = FlowState::of_intercept(&request.flow);
        flow.http = request.http.clone();
        flow.retry = request.retry;
        let decision = route_traced(&runtime, &mut flow, &runtime.live()).await?;
        let chain = Arc::from(decision.chain.clone());
        let rule = label_of(&decision);
        let http_pending = decision.http_pending;
        let decision = match decision.reject() {
            Some(reject) => {
                if request.hold && !http_pending {
                    refuse(&inner, &runtime, &mut flow, decision, &closing).await;
                }
                RouteDecision::Reject(reject)
            }
            None => RouteDecision::Dial(Box::new(Plan {
                inner: self.inner.clone(),
                flow,
                decision,
                runtime,
                closing,
            })),
        };
        Ok(Route::new(chain, rule, http_pending, decision))
    }

    fn reads_http(&self, flow: &InterceptFlow) -> bool {
        self.inner
            .upgrade()
            .and_then(|inner| inner.runtime_for(flow.meta.inbound.kind))
            .is_some_and(|runtime| runtime.program.reads_http())
    }

    fn record_closed(
        &self,
        flow: &InterceptFlow,
        chain: &[Arc<str>],
        rule: Option<&RuleLabel>,
    ) -> Option<Arc<ConnTag>> {
        let inner = self.inner.upgrade()?;
        let meta = FlowState::of_intercept(flow).conn_meta(String::new());
        let (name, payload) = match rule {
            Some(rule) => (rule.name.clone(), rule.payload.clone()),
            None => (Arc::from(""), Arc::from("")),
        };
        let mut record = ConnRecord::new(meta, chain.into(), Box::new([]), name, payload, false, 0);
        record.rule_index = rule.and_then(|rule| rule.index);
        record.timing = flow.timing.clone();
        record.dns_queries = flow.dns_queries.clone().into();
        let record = Arc::new(record);
        let _ = record.decryption.set(Decryption::Decrypted);
        let conn = ConnTag::of(&record);
        drop(inner.table.register(record, 0));
        Some(conn)
    }

    fn list_failed(&self, record: Arc<ConnRecord>) {
        if let Some(inner) = self.inner.upgrade() {
            inner.table.failed(|| record);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::sync::lock;
    use concord_common::{
        Address, BoxStream, ConnRecord, ConnTiming, CoreEvent, EventSink, FlowMeta, InboundInfo,
        InboundKind, NullSink,
    };
    use concord_net::LoopbackGuard;
    use tokio::io::AsyncWriteExt as _;

    use crate::intercept::{
        ConnInterceptor, InterceptFlow, Offer, UpstreamDialer, UpstreamRequest,
    };
    use crate::runtime::Tunnel;
    use crate::sniff::testkit::{always, make_client_hello, make_tls_records};
    use crate::sniff::{Dispatcher, DispatcherConfig, SnifferEntry, SnifferKind};
    use crate::table::ConnTable;
    use crate::udp::tests::lifecycle::{GateOutbound, test_runtime_with_profile};

    struct Dials(Arc<dyn UpstreamDialer>);

    #[async_trait::async_trait]
    impl ConnInterceptor for Dials {
        async fn offer(&self, flow: &InterceptFlow, _stream: BoxStream, _head: Vec<u8>) -> Offer {
            let request = UpstreamRequest {
                flow: flow.clone(),
                hold: false,
                retry: false,
                http: None,
            };
            let _ = self.0.dial(request).await;
            Offer::Taken
        }

        fn drop_quic(&self, _flow: &InterceptFlow) -> bool {
            false
        }
    }

    async fn dialed_for(dst: Address, override_dest: bool) -> Vec<Address> {
        let tunnel = Tunnel::with_udp_flows(
            ConnTable::new(Arc::new(NullSink), crate::test_tasks()),
            LoopbackGuard::new(false),
            crate::test_tasks(),
            None,
        );
        let outbound = GateOutbound::arc(false, []);
        let sniffer = Dispatcher::new(DispatcherConfig {
            enable: true,
            sniffers: vec![SnifferEntry {
                kind: SnifferKind::Tls,
                ports: Vec::new(),
                override_dest,
            }],
            force_domain: dst.domain().map(|_| always()).into_iter().collect(),
            parse_pure_ip: true,
            ..Default::default()
        });
        let _runtime = test_runtime_with_profile(
            &tunnel,
            tunnel.inner(),
            outbound.clone(),
            sniffer,
            crate::udp::tests::lifecycle::profile_of("{}"),
        );
        tunnel.set_interceptor(Arc::new(Dials(tunnel.upstream_dialer())));
        let meta = FlowMeta {
            dscp: 0,
            network: concord_common::Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: "10.0.0.1:40000".parse().unwrap(),
            dst,
        };
        let (mut client, far) = tokio::io::duplex(4096);
        let hello = make_tls_records(&make_client_hello("sniffed.example", 0), &[]);
        client.write_all(&hello).await.unwrap();
        crate::tcp::handle(tunnel.inner().clone(), meta, Box::new(far), None, None).await;
        lock(&outbound.targets).clone()
    }

    #[derive(Default)]
    struct Ended(std::sync::Mutex<Vec<Box<[u64]>>>);

    impl EventSink for Ended {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, _event: CoreEvent) {}

        fn closed(&self, record: &ConnRecord) {
            lock(&self.0).push(record.dns_queries.clone());
        }
    }

    #[tokio::test]
    async fn a_connection_answered_without_a_dial_keeps_its_dns_queries() {
        let ended = Arc::new(Ended::default());
        let tunnel = Tunnel::with_udp_flows(
            ConnTable::new(ended.clone(), crate::test_tasks()),
            LoopbackGuard::new(false),
            crate::test_tasks(),
            None,
        );
        let meta = FlowMeta {
            dscp: 0,
            network: concord_common::Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: "10.0.0.1:40000".parse().unwrap(),
            dst: Address::new("named.example", 443),
        };
        let mut flow = InterceptFlow::to_dst(meta, ConnTiming::default());
        flow.dns_queries = vec![7, 9];
        let listed = tunnel.upstream_dialer().record_closed(&flow, &[], None);
        assert!(listed.is_some());
        assert_eq!(*lock(&ended.0), [Box::<[u64]>::from([7, 9])]);
    }

    #[tokio::test]
    async fn an_intercepted_address_is_dialed_by_the_name_that_overrode_it() {
        assert_eq!(
            dialed_for(Address::new("203.0.113.7", 443), true).await,
            [Address::new("sniffed.example", 443)]
        );
    }

    #[tokio::test]
    async fn an_intercepted_name_is_replaced_by_the_name_that_overrode_it() {
        assert_eq!(
            dialed_for(Address::new("named.example", 443), true).await,
            [Address::new("sniffed.example", 443)]
        );
    }

    #[tokio::test]
    async fn an_intercepted_flow_keeps_its_destination_without_an_override() {
        for dst in ["203.0.113.7", "named.example"] {
            let dst = Address::new(dst, 443);
            assert_eq!(dialed_for(dst.clone(), false).await, [dst]);
        }
    }
}
