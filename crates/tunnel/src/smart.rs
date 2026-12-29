//! The tunnel's side of smart groups: dial reports, the flow tap and the redial.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use concord_common::tls_wire::RECORD_TYPE_HANDSHAKE as TLS_RECORD;
use concord_common::{Address, BoxStream, Network, OutboundKind};
use concord_group::{
    Cut, DialFailure, FlowEnd, Outbounds, Redial, Slow, SmartFlow, Traffic, Verdict,
};
use concord_net::{Direction, Meter, RelayEnd, RelayOutcome};
use concord_platform::is_local_exhaustion;
use tokio::time::{Instant, timeout_at};

use crate::dns_upstream::Upstream;
use crate::flow::FlowState;
use crate::route::Decision;
use crate::runtime::{Inner, Runtime};
use crate::table::Tracked;
use crate::tcp::{DIAL_TIMEOUT, Dialed, FailedDial, dial_once};

/// Of different members. Those left early are dialed once more after them.
const MAX_ATTEMPTS: usize = 5;

pub(crate) struct SmartMeter<'a> {
    pub tracked: &'a Arc<Tracked>,
    pub flow: &'a SmartFlow,
}

impl Meter for SmartMeter<'_> {
    fn on_upload(&self, bytes: u64) {
        self.tracked.uploaded(bytes);
        self.flow.on_upload();
    }

    fn on_download(&self, bytes: u64) {
        self.tracked.downloaded(bytes);
        self.flow.on_download();
    }

    fn on_reported_download(&self, bytes: u64) {
        self.tracked.downloaded(bytes);
        self.flow.on_reported_download();
    }
}

pub(crate) fn flow_end(outcome: &RelayOutcome, started: SystemTime) -> FlowEnd {
    let remote_failed = match &outcome.end {
        RelayEnd::SecondFailed(err) => !is_local_exhaustion(err),
        _ => false,
    };
    FlowEnd {
        download: outcome.download,
        remote_first: outcome
            .first_finished
            .map(|direction| direction == Direction::Download),
        cancelled: matches!(outcome.end, RelayEnd::Cancelled),
        remote_failed: remote_failed.then(|| started.elapsed().unwrap_or_default()),
    }
}

pub(crate) fn classify(tap: SmartFlow, head: &[u8]) -> SmartFlow {
    tap.with_handshake(head.first() == Some(&TLS_RECORD))
}

/// What a dial's failure is judged against, read as the dial begins.
#[derive(Clone, Copy)]
pub(crate) struct Before {
    epoch: u64,
    proxied: u64,
}

impl Before {
    pub fn now(inner: &Inner, outbounds: &Outbounds) -> Self {
        #[cfg(test)]
        tests::BEFORE_READS.with(|reads| reads.set(reads.get() + 1));
        Before {
            epoch: outbounds.network_epoch(),
            proxied: inner.table.total(true).1,
        }
    }

    fn corroborated(self, inner: &Inner) -> bool {
        inner.table.total(true).1 > self.proxied
    }
}

/// An attempt to open a datagram session, whose failure the groups its chain went through hear of.
pub(crate) struct Associating {
    started: Instant,
    before: Option<Before>,
}

impl Associating {
    pub fn begin(inner: &Inner, outbounds: &Outbounds, decision: &Decision) -> Self {
        Associating {
            started: Instant::now(),
            before: decision.smart.then(|| Before::now(inner, outbounds)),
        }
    }

    pub fn failed(
        self,
        inner: &Inner,
        outbounds: &Outbounds,
        state: &FlowState,
        decision: &Decision,
        err: &io::Error,
    ) {
        let chain = &decision.chain;
        if let Some(before) = self.before {
            let traffic = outbounds.smart_traffic(&state.meta, state.host.as_deref());
            let failure = DialFailure {
                err,
                elapsed: self.started.elapsed(),
                cut: Cut::No,
                corroborated: before.corroborated(inner),
            };
            outbounds.smart_dial_failed(before.epoch, chain, traffic, &failure);
        }
        let kind = decision.leaf.info().kind;
        outbounds.note_dial_failed(chain, kind, Network::Udp, err);
    }
}

struct Attempt<'a> {
    inner: &'a Inner,
    runtime: &'a Runtime,
    traffic: Traffic,
}

/// The rest of a `DialFailure` report of an attempt that ran out of its time.
struct Held {
    chain: Box<[Arc<str>]>,
    kind: OutboundKind,
    before: Before,
}

impl Attempt<'_> {
    /// `elapsed` is `None` when the time taken says nothing about the member.
    fn connected(
        &self,
        remote: BoxStream,
        decision: Decision,
        tap: Option<SmartFlow>,
        elapsed: Option<Duration>,
    ) -> Dialed {
        let outbounds = &self.runtime.outbounds;
        let tap = tap.filter(|_| decision.smart);
        if let Some(elapsed) = elapsed {
            outbounds.smart_dial_succeeded(&decision.chain, tap.as_ref(), elapsed);
        }
        let kind = decision.leaf.info().kind;
        let remote = outbounds.watch_first_write(&decision.chain, kind, remote);
        (remote, decision, tap)
    }

    fn report(
        &self,
        chain: &[Arc<str>],
        kind: OutboundKind,
        before: Before,
        failure: &DialFailure<'_>,
    ) {
        let outbounds = &self.runtime.outbounds;
        outbounds.smart_dial_failed(before.epoch, chain, self.traffic, failure);
        outbounds.note_dial_failed(chain, kind, Network::Tcp, failure.err);
    }

    /// A node that let its budget run out while another member then connected did not answer a network
    /// that works: a corroborated failure. When nothing connected, each stands on its own evidence. While the
    /// local network was slow none failed, but those left early get longer next time.
    fn settle(&self, verdict: Verdict<Held>, connected: bool) {
        let err = &io::Error::from(io::ErrorKind::TimedOut);
        let Verdict { slow, local } = verdict;
        for Slow {
            elapsed,
            cut,
            shortened,
            held,
            ..
        } in slow
        {
            if local {
                if shortened {
                    let outbounds = &self.runtime.outbounds;
                    outbounds.smart_dial_cut(held.before.epoch, &held.chain);
                }
                continue;
            }
            let failure = DialFailure {
                err,
                elapsed,
                cut,
                corroborated: connected || held.before.corroborated(self.inner),
            };
            self.report(&held.chain, held.kind, held.before, &failure);
        }
    }
}

/// Dials a flow whose chain has a smart group, redialling the group's next member after a
/// node-level failure within the same overall time, and then those it had left early.
pub(crate) async fn dial(
    inner: &Inner,
    runtime: &Runtime,
    flow: &mut FlowState,
    mut decision: Decision,
    mut dst: Address,
    mut upstream: Option<Upstream<'_>>,
) -> Result<Dialed, FailedDial> {
    let outbounds = &runtime.outbounds;
    let attempt = Attempt {
        inner,
        runtime,
        traffic: outbounds.smart_traffic(&flow.meta, flow.host.as_deref()),
    };
    let overall = Instant::now() + DIAL_TIMEOUT;
    let mut member = outbounds.smart_member(&decision.chain).unwrap_or_default();
    let mut tried = vec![member.clone()];
    let mut redial = Redial::default();
    let mut others = true;
    loop {
        let tap = outbounds.smart_flow(&decision.chain, attempt.traffic);
        let started = Instant::now();
        let budget = outbounds.smart_budget(&decision.chain, attempt.traffic);
        let more = tried.len() < MAX_ATTEMPTS
            && outbounds.smart_has_more(&decision.chain, &flow.meta, flow.host.as_deref(), &tried);
        let limit = redial.begin(budget.unwrap_or_default(), more, overall - started);
        let deadline = limit.map_or(overall, |limit| started + limit);
        let mut before = None;
        let outcome = async {
            if tried.len() > 1
                && let Some(dns) = &mut upstream
            {
                dst = match dns.aim(runtime, flow, &decision) {
                    Some(target) => target,
                    None => timeout_at(deadline, dns.lookup.lookup(&flow.meta.dst)).await??,
                };
            }
            before = Some(Before::now(inner, outbounds));
            dial_once(runtime, flow, &mut decision, &dst, deadline).await
        }
        .await;
        let elapsed = started.elapsed();
        let err = match outcome {
            Ok(remote) => {
                let verdict = redial.connected(elapsed);
                let usual = (!verdict.local).then_some(elapsed);
                attempt.settle(verdict, true);
                return Ok(attempt.connected(remote, decision, tap, usual));
            }
            Err(err) => err,
        };

        let now = Instant::now();
        let kind = decision.leaf.info().kind;
        match before {
            Some(before) if err.kind() == io::ErrorKind::TimedOut && now >= deadline => {
                let held = Held {
                    chain: decision.chain.clone(),
                    kind,
                    before,
                };
                redial.ran_out(member, elapsed, held);
            }
            before => {
                redial.failed();
                if let Some(before) = before {
                    let failure = DialFailure {
                        err: &err,
                        elapsed,
                        cut: Cut::No,
                        corroborated: before.corroborated(inner),
                    };
                    attempt.report(&decision.chain, kind, before, &failure);
                }
            }
        }
        others &= Outbounds::smart_retryable(&err);
        let next = (now < overall && Outbounds::smart_returnable(&err))
            .then(|| {
                let (chain, meta, host) = (&decision.chain, &flow.meta, flow.host.as_deref());
                (others && tried.len() < MAX_ATTEMPTS && redial.has_time(overall - now))
                    .then(|| outbounds.smart_retry(chain, meta, host, &tried))
                    .flatten()
                    .or_else(|| {
                        std::iter::from_fn(|| redial.go_back())
                            .find_map(|left| outbounds.smart_return(chain, meta, host, &left))
                    })
            })
            .flatten();
        let Some((route, to)) = next else {
            attempt.settle(redial.gave_up(), false);
            return Err(FailedDial::logged(flow, decision, err));
        };
        tracing::debug!(
            "[{}] dial {} --> {} error: {err}, retry through {to}",
            flow.network_name(),
            decision.chain_text(),
            flow.remote_text(),
        );
        decision.reroute(outbounds, route);
        if !tried.contains(&to) {
            tried.push(to.clone());
        }
        member = to;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    mod attached;
    mod datagram;
    mod refused;

    use super::*;
    use crate::runtime::Tunnel;
    use crate::sniff::{Dispatcher, DispatcherConfig};
    use crate::table::ConnTable;
    use crate::udp::tests::lifecycle::{GateOutbound, test_runtime_with_profile};
    use concord_common::{DialCx, NullSink, Outbound, OutboundInfo, PacketSession};
    use concord_group::{DelayTarget, DelayTest, TestUrl};
    use concord_net::LoopbackGuard;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::{mpsc, oneshot};

    thread_local! {
        pub(crate) static BEFORE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    type PendingDial = oneshot::Sender<io::Result<DuplexStream>>;

    async fn next_dial(pending: &mut mpsc::UnboundedReceiver<PendingDial>) -> PendingDial {
        tokio::time::timeout(DIAL_TIMEOUT, pending.recv())
            .await
            .expect("expected the tunnel to start a dial")
            .unwrap()
    }

    struct SlowConnect {
        direct: Arc<GateOutbound>,
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
    }

    #[async_trait::async_trait]
    impl Outbound for SlowConnect {
        fn info(&self) -> &OutboundInfo {
            self.direct.info()
        }

        async fn connect(&self, _: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
            if dst.port() != 80
                && let Some(pending) = &self.pending
            {
                let (accept, stream) = oneshot::channel();
                pending.send(accept).unwrap();
                return Ok(Box::new(stream.await.unwrap()?));
            }
            let (stream, mut peer) = tokio::io::duplex(1024);
            if dst.port() == 80 {
                tokio::spawn(async move {
                    peer.read_u8().await.unwrap();
                    peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                });
            } else {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            Ok(Box::new(stream))
        }

        async fn associate(
            &self,
            cx: &DialCx<'_>,
            dst: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            self.direct.associate(cx, dst).await
        }
    }

    async fn smart_tunnel(
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
    ) -> (Tunnel, Arc<Runtime>) {
        smart_tunnel_with(pending, "").await
    }

    fn client(tunnel: &Tunnel, host: &str) -> tokio::task::JoinHandle<()> {
        let inner = tunnel.inner().clone();
        let mut meta = crate::inner::inner_flow(&Address::new(host, 443), Network::Tcp, None).meta;
        meta.inbound.kind = concord_common::InboundKind::Socks5;
        tokio::spawn(async move {
            let (mut client, stream) = tokio::io::duplex(64);
            client.write_u8(TLS_RECORD).await.unwrap();
            client.shutdown().await.unwrap();
            crate::tcp::handle(inner, meta, Box::new(stream), None, None).await;
            assert_eq!(client.read_u8().await.unwrap(), 1);
        })
    }

    async fn answer(accept: PendingDial, ms: u64) {
        let (mut peer, stream) = tokio::io::duplex(64);
        accept.send(Ok(stream)).unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), TLS_RECORD);
        tokio::time::advance(Duration::from_millis(ms)).await;
        peer.write_u8(1).await.unwrap();
    }

    /// The names as the members carry them, which is how a dial names them.
    fn chain(runtime: &Runtime, names: &[&str]) -> Vec<Arc<str>> {
        let own = |name: &&str| runtime.outbounds.node(name).unwrap().name().clone();
        names.iter().map(own).collect()
    }

    fn now(runtime: &Runtime, group: &str, host: &str) -> String {
        let flow = crate::inner::inner_flow(&Address::new(host, 443), Network::Tcp, None);
        runtime.outbounds.group(group).unwrap().now(&flow.meta)
    }

    async fn smart_tunnel_with(
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
        options: &str,
    ) -> (Tunnel, Arc<Runtime>) {
        smart_tunnel_over(GateOutbound::direct(false), pending, options).await
    }

    async fn smart_tunnel_over(
        direct: Arc<GateOutbound>,
        pending: Option<mpsc::UnboundedSender<PendingDial>>,
        options: &str,
    ) -> (Tunnel, Arc<Runtime>) {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let profile = concord_config::load_str(
            &format!(
                "proxy-groups:
  - {{name: backup, type: select, proxies: [DIRECT]}}
  - {{name: spare, type: select, proxies: [DIRECT]}}
  - {{name: s, type: smart, proxies: [DIRECT, backup], url: 'http://probe.test/'{options}}}
  - {{name: outer, type: smart, proxies: [s, backup], url: 'http://probe.test/'}}
  - {{name: wide, type: smart, proxies: [spare, s], url: 'http://probe.test/'}}
  - {{name: three, type: smart, proxies: [DIRECT, backup, spare], url: 'http://probe.test/'}}
rules: ['DOMAIN,nested.org,outer', 'DOMAIN,wide.org,wide', 'DOMAIN,three.org,three', 'MATCH,s']"
            ),
            &Default::default(),
        )
        .unwrap();
        let runtime = test_runtime_with_profile(
            &tunnel,
            tunnel.inner(),
            Arc::new(SlowConnect { direct, pending }),
            Dispatcher::new(DispatcherConfig::default()),
            profile,
        );
        let probe = DelayTest::new(
            Some(runtime.outbounds.clone()),
            TestUrl::new("http://probe.test/").unwrap(),
            Default::default(),
            Duration::from_secs(5),
        );
        for name in ["DIRECT", "backup", "spare", "s"] {
            assert_eq!(probe.run(&DelayTarget::Named, name).await.value, 1);
        }
        tunnel.set_live(Default::default());
        (tunnel, runtime)
    }

    #[tokio::test(start_paused = true)]
    async fn slow_replies_on_three_sites_change_the_next_sites_first_choice() {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        for host in ["x.org", "y.org", "z.org"] {
            assert_eq!(now(&runtime, "s", "fresh.org"), "DIRECT");
            let client = client(&tunnel, host);
            answer(next_dial(&mut pending).await, 600).await;
            client.await.unwrap();
        }
        assert_eq!(now(&runtime, "s", "fresh.org"), "backup");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_still_pending_at_network_change_cannot_lend_its_reply_to_the_new_site() {
        const HOST: &str = "nested.org";
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let old = client(&tunnel, HOST);
        let delayed = next_dial(&mut pending).await;
        runtime.outbounds.network_changed(None);
        let fresh = client(&tunnel, HOST);
        answer(next_dial(&mut pending).await, 2).await;
        fresh.await.unwrap();
        answer(delayed, 900).await;
        old.await.unwrap();
        for (expected, enclosing) in [("DIRECT", "s"), ("backup", "backup")] {
            let next = client(&tunnel, HOST);
            answer(next_dial(&mut pending).await, 900).await;
            next.await.unwrap();
            assert_eq!(now(&runtime, "s", HOST), expected);
            assert_eq!(now(&runtime, "outer", HOST), enclosing);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_books_the_connect_time_on_the_winning_chain_in_both_smart_groups() {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let mut flow =
            crate::inner::inner_flow(&Address::new("nested.org", 443), Network::Tcp, None);
        let live = runtime.live();
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let first = next_dial(&mut pending).await;
            first
                .send(Err(io::ErrorKind::ConnectionRefused.into()))
                .unwrap();
            let retry = next_dial(&mut pending).await;
            tokio::time::advance(Duration::from_millis(100)).await;
            retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        let (_, decision, _) = result.map_err(|failed| failed.error).unwrap();
        let chain = &decision.chain;
        assert_eq!(
            chain.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            ["DIRECT", "backup", "s", "outer"]
        );
        let outbounds = &runtime.outbounds;
        let traffic = outbounds.smart_traffic(&flow.meta, None);
        let budget = |chain: &[Arc<str>]| {
            let short = outbounds.smart_budget(chain, traffic)?.short?;
            Some((short.as_secs_f32() * 1000.0).round())
        };
        assert_eq!(budget(chain), Some(300.0));
        assert_eq!(budget(&chain[2..]), Some(300.0));
        assert_eq!(budget(&[chain[0].clone(), chain[2].clone()]), None);
    }

    async fn choice_after_a_refused_dial(network_changes: bool) -> String {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel_with(Some(send), ", max-failed-times: 1").await;
        let mut flow = crate::inner::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
        let live = runtime.live();
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let first = next_dial(&mut pending).await;
            if network_changes {
                runtime.outbounds.network_changed(None);
            }
            first
                .send(Err(io::ErrorKind::ConnectionRefused.into()))
                .unwrap();
            let retry = next_dial(&mut pending).await;
            retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        assert!(result.is_ok());
        let fresh = crate::inner::inner_flow(&Address::new("fresh.org", 443), Network::Tcp, None);
        runtime.outbounds.group("s").unwrap().now(&fresh.meta)
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_dial_ejects_the_member() {
        assert_eq!(choice_after_a_refused_dial(false).await, "backup");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_refused_after_the_network_changed_is_not_booked() {
        assert_eq!(choice_after_a_refused_dial(true).await, "DIRECT");
    }

    async fn choice_after_a_dial_outran_its_budget(network_changes: bool) -> String {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let live = runtime.live();
        let mut flow = crate::inner::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let sample = next_dial(&mut pending).await;
            tokio::time::advance(Duration::from_millis(100)).await;
            sample.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        assert!(result.is_ok());
        let mut flow = crate::inner::inner_flow(&Address::new("y.org", 443), Network::Tcp, None);
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, ()) = tokio::join!(dial, async {
            let _outlasted = next_dial(&mut pending).await;
            let retry = next_dial(&mut pending).await;
            if network_changes {
                runtime.outbounds.network_changed(None);
            }
            retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
        });
        assert!(result.is_ok());
        let fresh = crate::inner::inner_flow(&Address::new("fresh.org", 443), Network::Tcp, None);
        runtime.outbounds.group("s").unwrap().now(&fresh.meta)
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_outran_its_budget_counts_against_the_member_once_another_connects() {
        assert_eq!(choice_after_a_dial_outran_its_budget(false).await, "backup");
    }

    #[tokio::test(start_paused = true)]
    async fn a_budget_timeout_settled_after_the_network_changed_is_not_booked() {
        assert_eq!(choice_after_a_dial_outran_its_budget(true).await, "DIRECT");
    }

    #[tokio::test(start_paused = true)]
    async fn only_an_attempt_that_ran_out_doubles_the_next_ones_budget() {
        for runs_out in [false, true] {
            let (send, mut pending) = mpsc::unbounded_channel();
            let (tunnel, runtime) = smart_tunnel(Some(send)).await;
            let outbounds = &runtime.outbounds;
            let chain = chain(&runtime, &["DIRECT", "s"]);
            outbounds.smart_dial_succeeded(&chain, None, Duration::from_millis(100));
            let mut flow =
                crate::inner::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
            let traffic = outbounds.smart_traffic(&flow.meta, None);
            let short = || {
                outbounds
                    .smart_budget(&chain, traffic)
                    .unwrap()
                    .short
                    .unwrap()
            };
            let before = short();
            let live = runtime.live();
            let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
            let (result, ()) = tokio::join!(dial, async {
                let mut first = Some(next_dial(&mut pending).await);
                if !runs_out {
                    let own = Err(io::ErrorKind::TimedOut.into());
                    first.take().unwrap().send(own).unwrap();
                }
                let retry = next_dial(&mut pending).await;
                retry.send(Ok(tokio::io::duplex(64).0)).unwrap();
            });
            assert!(result.is_ok());
            assert_eq!(short(), if runs_out { before * 2 } else { before });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_left_early_is_dialed_again_when_every_other_one_refuses() {
        for wakes in [1200, 1700, 6000] {
            let (send, mut pending) = mpsc::unbounded_channel();
            let (tunnel, runtime) = smart_tunnel(Some(send)).await;
            let usual = Duration::from_millis(100);
            let chain = chain(&runtime, &["DIRECT", "s"]);
            runtime.outbounds.smart_dial_succeeded(&chain, None, usual);
            let live = runtime.live();
            let mut flow =
                crate::inner::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
            let began = Instant::now();
            let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
            let (result, ()) = tokio::join!(dial, async {
                let _left_early = next_dial(&mut pending).await;
                let refused = next_dial(&mut pending).await;
                refused
                    .send(Err(io::ErrorKind::ConnectionRefused.into()))
                    .unwrap();
                let again = next_dial(&mut pending).await;
                tokio::time::sleep_until(began + Duration::from_millis(wakes)).await;
                let _ = again.send(Ok(tokio::io::duplex(64).0));
            });
            let connects = wakes < 2000;
            assert_eq!(result.is_ok(), connects, "{wakes} ms");
            if let Ok((_, decision, _)) = result {
                assert_eq!(&*decision.chain[0], "DIRECT");
                assert_eq!(decision.chain.len(), 2);
                assert_eq!(now(&runtime, "s", "fresh.org"), "DIRECT");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_choice_that_slowed_is_reached_though_the_other_member_never_answers() {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let on = chain(&runtime, &["DIRECT", "s"]);
        let usual = Duration::from_millis(100);
        runtime.outbounds.smart_dial_succeeded(&on, None, usual);
        let live = runtime.live();
        for unanswered in [2, 0] {
            let mut flow =
                crate::inner::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
            let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
            let (result, _held) = tokio::join!(dial, async {
                let mut held = Vec::new();
                for _ in 0..unanswered {
                    held.push(next_dial(&mut pending).await);
                }
                let slower = next_dial(&mut pending).await;
                tokio::time::sleep(Duration::from_millis(400)).await;
                slower.send(Ok(tokio::io::duplex(64).0)).unwrap();
                held
            });
            let (_, decision, _) = result.map_err(|failed| failed.error).unwrap();
            assert_eq!(decision.chain[..], on[..]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_cannot_go_back_to_one_member_goes_back_to_the_next() {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel(Some(send)).await;
        let outer = chain(&runtime, &["DIRECT", "spare", "wide"]);
        let usual = Duration::from_millis(100);
        runtime.outbounds.smart_dial_succeeded(&outer, None, usual);
        let live = runtime.live();
        let mut flow = crate::inner::inner_flow(&Address::new("wide.org", 443), Network::Tcp, None);
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let (result, _held) = tokio::join!(dial, async {
            let mut held = Vec::new();
            for _left_early in ["spare", "s", "DIRECT"] {
                held.push(next_dial(&mut pending).await);
            }
            let refused = io::ErrorKind::ConnectionRefused.into();
            next_dial(&mut pending).await.send(Err(refused)).unwrap();
            let stream = tokio::io::duplex(64).0;
            next_dial(&mut pending).await.send(Ok(stream)).unwrap();
            held
        });
        let inner = chain(&runtime, &["DIRECT", "s", "wide"]);
        assert!(result.is_ok_and(|(_, decision, _)| decision.chain[..] == inner[..]));
    }

    async fn dial_while_all_are_slow(ms: u64) -> (bool, String) {
        let (send, mut pending) = mpsc::unbounded_channel();
        let (tunnel, runtime) = smart_tunnel_with(Some(send), ", max-failed-times: 1").await;
        for names in [&["DIRECT", "s"][..], &["DIRECT", "backup", "s"]] {
            let chain = chain(&runtime, names);
            let usual = Duration::from_millis(100);
            runtime.outbounds.smart_dial_succeeded(&chain, None, usual);
        }
        let live = runtime.live();
        let mut flow = crate::inner::inner_flow(&Address::new("x.org", 443), Network::Tcp, None);
        let began = Instant::now();
        let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
        let accepting = async {
            let mut dials = Vec::new();
            while let Some(accept) = pending.recv().await {
                dials.push(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    let _ = accept.send(Ok(tokio::io::duplex(64).0));
                }));
            }
        };
        let connected = tokio::select! {
            result = dial => result.is_ok(),
            () = accepting => unreachable!(),
        };
        assert!(began.elapsed() <= DIAL_TIMEOUT);
        (connected, now(&runtime, "s", "fresh.org"))
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_local_network_gets_the_time_it_had_and_blames_no_member() {
        for ms in [900, 3000, 3900] {
            let expected = (true, "DIRECT".to_string());
            assert_eq!(dial_while_all_are_slow(ms).await, expected, "{ms} ms");
        }
    }

    fn outcome(end: RelayEnd, first_finished: Option<Direction>) -> RelayOutcome {
        RelayOutcome {
            upload: 10,
            download: 20,
            end,
            first_finished,
        }
    }

    #[test]
    fn remote_finishing_first_is_reported() {
        let end = flow_end(
            &outcome(RelayEnd::Eof, Some(Direction::Download)),
            SystemTime::now(),
        );
        assert_eq!(end.download, 20);
        assert_eq!(end.remote_first, Some(true));
        assert!(!end.cancelled);
    }

    #[test]
    fn local_finishing_first_is_reported() {
        let end = flow_end(
            &outcome(RelayEnd::Eof, Some(Direction::Upload)),
            SystemTime::now(),
        );
        assert_eq!(end.remote_first, Some(false));
    }

    #[test]
    fn a_cancelled_relay_has_no_direction() {
        let end = flow_end(&outcome(RelayEnd::Cancelled, None), SystemTime::now());
        assert_eq!(end.remote_first, None);
        assert!(end.cancelled);
    }

    #[test]
    fn an_attached_relay_reports_no_direction() {
        let end = flow_end(
            &outcome(RelayEnd::Error(io::Error::other("reset")), None),
            SystemTime::now(),
        );
        assert_eq!(end.remote_first, None);
        assert!(!end.cancelled);
    }
}
