use std::io;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use concord_common::query_trail::traced;
use concord_common::stream::PeekedStream;
use concord_common::task::until_cancelled;
use concord_common::{
    Address, Answer, BoxStream, ConnEnd, ConnStep, Decryption, EndReason, FlowMeta, Network,
    Stream, Undecrypted,
};
use concord_group::{SmartFlow, Touch};
use concord_net::{Direction, Meter, RelayEnd, RelayOutcome, relay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::dns_upstream::Upstream;
use crate::flow::{FlowState, pre_handle};
use crate::intercept::{InterceptFlow, Offer};
use crate::route::{Decision, route};
use crate::runtime::{Inner, LiveOptions, Runtime};
use crate::smart::{self, SmartMeter, flow_end};
use crate::table::Tracked;
use crate::target::{prepare, stream_target};
use silent::{dial_ahead, first_bytes};

#[cfg(test)]
mod answering_tests;
#[cfg(test)]
mod first_bytes_tests;
mod record;
mod silent;
#[cfg(test)]
mod silent_tests;
pub(crate) use record::{failed_record, new_record, record_of, server_host};

pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// mihomo peeks the client this long after accepting, while it routes and dials.
const FIRST_BYTES_WINDOW: Duration = Duration::from_millis(200);
const FIRST_BYTES_MAX: usize = 4 * 1024;

/// The ports sing-box takes for server-first, whose flows do not wait for the client either.
fn is_mail_port(port: u16) -> bool {
    matches!(port, 25 | 110 | 143 | 465 | 587 | 993 | 995)
}

pub(crate) struct TrackedMeter<'a>(pub(crate) &'a Arc<Tracked>);

impl Meter for TrackedMeter<'_> {
    fn on_upload(&self, bytes: u64) {
        self.0.uploaded(bytes);
    }

    fn on_download(&self, bytes: u64) {
        self.0.downloaded(bytes);
    }
}

pub(crate) async fn handle(
    inner: Arc<Inner>,
    meta: FlowMeta,
    stream: BoxStream,
    scope: Option<CancellationToken>,
    answer: Option<Box<dyn Answer>>,
) {
    let accepted = Instant::now();
    let Some((runtime, closing)) = inner.enter(meta.inbound.kind) else {
        return;
    };
    if let Some(answer) = &answer {
        let (table, closing, scope) = (inner.table.clone(), closing.clone(), scope.clone());
        answer.answer_through(Box::new(move |write| {
            if !scope.as_ref().is_some_and(CancellationToken::is_cancelled) {
                table.unless_closed(&closing, write);
            }
        }));
    }
    let setting_up = until_cancelled(
        &closing,
        set_up(&inner, runtime, meta, stream, accepted, answer),
    );
    let Some(Some(Some(SetUp {
        live,
        flow,
        stream,
        head,
        dialed: (remote, decision, tap),
        greeting,
        ended,
        undecrypted,
    }))) = until_cancelled(scope.as_ref().unwrap_or(&closing), setting_up).await
    else {
        return;
    };
    tracing::info!("{}", decision.match_text(&flow, &live));

    let mut record = record_of(&flow, &decision, &remote);
    if let (Some(scope), Some(record)) = (&scope, Arc::get_mut(&mut record)) {
        record.cancel = scope.child_token();
    }
    if let Some(why) = undecrypted
        && decision.reject().is_none()
    {
        let _ = record.decryption.set(Decryption::Relayed(why));
    }
    let Some(registration) = inner.table.register_under(record, &closing) else {
        return;
    };
    let tracked = registration.tracked();
    let tap = tap.map(|tap| smart::classify(tap, &head));
    let (local, remote) = (replaying(head, stream), replaying(greeting, remote));
    let cancel = tracked.record.cancel.clone();
    let outcome = match (ended, &tap) {
        (Some(end), _) => RelayOutcome {
            upload: 0,
            download: 0,
            end,
            first_finished: None,
        },
        (None, Some(flow)) => relay(local, remote, &SmartMeter { tracked, flow }, &cancel).await,
        (None, None) => relay(local, remote, &TrackedMeter(tracked), &cancel).await,
    };
    if let Some(tap) = tap {
        tap.finish(flow_end(&outcome, tracked.record.start));
    }
    tracked.record.set_end(end_of(&outcome));
}

pub(crate) fn end_of(outcome: &RelayOutcome) -> ConnEnd {
    match &outcome.end {
        RelayEnd::Eof => ConnEnd::new(match outcome.first_finished {
            Some(Direction::Upload) => EndReason::Local,
            Some(Direction::Download) => EndReason::Remote,
            None => EndReason::Finished,
        }),
        RelayEnd::Cancelled => ConnEnd::new(EndReason::Core),
        RelayEnd::Error(err) | RelayEnd::SecondFailed(err) => ConnEnd::of_error(err),
    }
}

/// Empty, `head` can still own the room reserved for the first bytes, for as long as the relay.
fn replaying(head: Bytes, stream: BoxStream) -> BoxStream {
    if head.is_empty() {
        stream
    } else {
        Box::new(PeekedStream::new(head, stream))
    }
}

struct SetUp {
    live: LiveOptions,
    flow: FlowState,
    stream: BoxStream,
    head: Bytes,
    dialed: Dialed,
    /// What the server said while the client was silent.
    greeting: Bytes,
    /// How the connection failed before either side spoke.
    ended: Option<RelayEnd>,
    undecrypted: Option<Undecrypted>,
}

pub(crate) type Dialed = (BoxStream, Decision, Option<SmartFlow>);

async fn set_up(
    inner: &Arc<Inner>,
    runtime: Arc<Runtime>,
    meta: FlowMeta,
    mut stream: BoxStream,
    accepted: Instant,
    answer: Option<Box<dyn Answer>>,
) -> Option<SetUp> {
    let mut flow = FlowState::new(meta);
    if !flow.valid() {
        tracing::warn!(
            "[Metadata] not valid: {} --> {}",
            flow.meta.src,
            flow.meta.dst
        );
        return None;
    }

    let mut pre_handle_failed = false;
    if let Err(err) = pre_handle(&mut flow, &runtime.dns) {
        tracing::debug!("[Metadata PreHandle] error: {err}");
        pre_handle_failed = true;
    }

    let mut head = Vec::new();
    if runtime.sniffer.enabled() {
        let mut target = flow.sniff_target();
        if runtime
            .sniffer
            .sniff_tcp(&mut stream, &mut head, &mut target)
            .await
        {
            pre_handle_failed = false;
        }
    }
    if pre_handle_failed {
        tracing::debug!(
            "[Metadata PreHandle] failed to sniff a domain for connection {} --> {}, give up",
            flow.source_detail(),
            flow.remote_text()
        );
        return None;
    }

    let until = accepted + FIRST_BYTES_WINDOW;
    reach(inner, runtime, flow, stream, head, until, answer).await
}

async fn ask_interceptor(
    inner: &Inner,
    flow: impl FnOnce() -> InterceptFlow,
    stream: BoxStream,
    head: Vec<u8>,
) -> Offer {
    match inner.interceptor.load_full() {
        Some(slot) => slot.0.offer(&flow(), stream, head).await,
        None => Offer::Declined {
            stream,
            head: head.into(),
            why: None,
        },
    }
}

/// `None` once the interceptor has taken the client, or its server could not be reached.
async fn reach(
    inner: &Arc<Inner>,
    mut runtime: Arc<Runtime>,
    mut flow: FlowState,
    stream: BoxStream,
    head: Vec<u8>,
    until: Instant,
    answer: Option<Box<dyn Answer>>,
) -> Option<SetUp> {
    let mut live = runtime.live();
    let mut offer = ask_interceptor(inner, || flow.intercept(), stream, head).await;
    let (mut stream, head, dialed, silent, undecrypted) = loop {
        match offer {
            Offer::Taken => return None,
            Offer::Serve(session) => {
                drop(runtime);
                drop(flow);
                session.await;
                return None;
            }
            Offer::Declined {
                mut stream,
                mut head,
                why,
            } => {
                let dialed = dial_reading_first_bytes(
                    inner,
                    &runtime,
                    &mut flow,
                    &mut stream,
                    &mut head,
                    until,
                    answer.is_some(),
                )
                .await;
                break (stream, head, dialed, None, why);
            }
            Offer::Silent { mut stream } => {
                let asked = flow.intercept();
                let mut dialing = flow.clone();
                let dialed = tokio::select! {
                    biased;
                    dialed = dial_ahead(inner, &runtime, &mut dialing, &live) => Ok(dialed),
                    first = first_bytes(&mut stream) => Err(first),
                };
                let first = match dialed {
                    Ok(Some(dialed)) => {
                        flow = dialing;
                        break (stream, Bytes::new(), dialed, Some(asked), None);
                    }
                    Ok(None) => {
                        // Held for as long as the client is silent, it would outlive its config.
                        drop(runtime);
                        let first = first_bytes(&mut stream).await;
                        runtime = inner.runtime_for(flow.meta.inbound.kind)?;
                        live = runtime.live();
                        first
                    }
                    Err(first) => first,
                };
                let first = first.unwrap_or_default();
                offer = ask_interceptor(inner, || asked, stream, first).await;
            }
        }
    };
    let dialed = match dialed {
        Ok(dialed) => dialed,
        Err(FailedDial { error, decision }) => {
            if let Some(decision) = decision {
                inner
                    .table
                    .failed(|| failed_record(&flow, &decision, &error));
            }
            if let Some(answer) = answer {
                answer.refuse(&error);
                if let Err(err) = stream.shutdown().await {
                    tracing::debug!("[TCP] refusing {}: {err}", flow.source_detail());
                }
            }
            return None;
        }
    };
    drop(runtime);
    let set_up = SetUp {
        live,
        flow,
        stream,
        head,
        dialed,
        greeting: Bytes::new(),
        ended: None,
        undecrypted,
    };
    match silent {
        Some(asked) => set_up.hear_out(inner, asked).await,
        None => Some(set_up),
    }
}

/// A read the remote has no header to pair with is dropped unfinished, which loses nothing.
async fn dial_reading_first_bytes(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    stream: &mut BoxStream,
    head: &mut Bytes,
    until: Instant,
    answering: bool,
) -> Result<Dialed, FailedDial> {
    let live = runtime.live();
    let waits = !is_mail_port(flow.port);
    // Pinned before the branch: moved into one arm or the other, it would be held twice.
    let mut dialing = pin!(dial_traced(inner, runtime, flow, &live));
    if answering {
        let dialed = dialing.await?;
        stream.flush().await?;
        if waits && head.is_empty() && dialed.0.needs_handshake() {
            let mut first = Vec::new();
            read_first_bytes(stream, &mut first, until).await;
            *head = first.into();
        }
        return Ok(dialed);
    }
    if !head.is_empty() {
        return dialing.await;
    }
    let mut first = Vec::new();
    let dialed = {
        let mut reading = pin!(read_first_bytes(stream, &mut first, until));
        let mut read = false;
        let dialed = loop {
            tokio::select! {
                biased;
                dialed = &mut dialing => break dialed?,
                () = &mut reading, if !read => read = true,
            }
        };
        if waits && !read && dialed.0.needs_handshake() {
            reading.await;
        }
        dialed
    };
    *head = first.into();
    Ok(dialed)
}

async fn read_first_bytes(stream: &mut BoxStream, head: &mut Vec<u8>, until: Instant) {
    head.reserve_exact(FIRST_BYTES_MAX);
    if timeout_at(until, stream.read_buf(head)).await.is_err() {
        head.shrink_to_fit();
    }
}

pub(crate) struct FailedDial {
    pub error: io::Error,
    /// Absent when no route was found.
    pub decision: Option<Box<Decision>>,
}

impl FailedDial {
    pub(crate) fn logged(flow: &FlowState, decision: Decision, error: io::Error) -> Self {
        let line = || {
            let (network, label) = (flow.network_name(), decision.dial_label());
            let (from, to) = (flow.source_detail(), flow.remote_text());
            format!("[{network}] dial {label} {from} --> {to} error: {error}")
        };
        if flow.retry {
            tracing::debug!("{}", line());
        } else {
            tracing::warn!("{}", line());
        }
        FailedDial {
            error,
            decision: Some(Box::new(decision)),
        }
    }
}

impl From<io::Error> for FailedDial {
    fn from(error: io::Error) -> Self {
        FailedDial {
            error,
            decision: None,
        }
    }
}

pub(crate) async fn dial_traced(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    live: &LiveOptions,
) -> Result<Dialed, FailedDial> {
    let decision = route_traced(runtime, flow, live).await?;
    dial_decided(inner, runtime, flow, decision).await
}

pub(crate) async fn route_traced(
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    live: &LiveOptions,
) -> io::Result<Decision> {
    route(flow, runtime, live, Touch::Yes)
        .await
        .inspect_err(|err| {
            if flow.retry {
                tracing::debug!("[Metadata] parse failed: {err}");
            } else {
                tracing::warn!("[Metadata] parse failed: {err}");
            }
        })
}

/// Dials what [route_traced] decided for `flow`.
pub(crate) async fn dial_decided(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    decision: Decision,
) -> Result<Dialed, FailedDial> {
    let dst = stream_target(runtime, flow, &decision);
    dial_to(inner, runtime, flow, decision, dst, None).await
}

pub(crate) async fn dial_to(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    decision: Decision,
    dst: Address,
    upstream: Option<Upstream<'_>>,
) -> Result<Dialed, FailedDial> {
    flow.timing.mark(ConnStep::DialStart);
    let (dialed, queries) = traced(async {
        if decision.smart {
            smart::dial(inner, runtime, flow, decision, dst, upstream).await
        } else {
            dial_plain(runtime, flow, decision, &dst).await
        }
    })
    .await;
    flow.note_queries(queries);
    if dialed.is_ok() {
        flow.timing.mark(ConnStep::DialEnd);
    }
    dialed
}

async fn dial_plain(
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    mut decision: Decision,
    dst: &Address,
) -> Result<Dialed, FailedDial> {
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let outcome = dial_once(runtime, flow, &mut decision, dst, deadline).await;
    let kind = decision.leaf.info().kind;
    match outcome {
        Ok(remote) => {
            let remote = runtime
                .outbounds
                .watch_first_write(&decision.chain, kind, remote);
            Ok((remote, decision, None))
        }
        Err(err) => {
            if !flow.retry {
                runtime
                    .outbounds
                    .note_dial_failed(&decision.chain, kind, Network::Tcp, &err);
            }
            Err(FailedDial::logged(flow, decision, err))
        }
    }
}

/// The joined network replaces the chosen leaf if it claims this attempt's target.
pub(crate) async fn dial_once(
    runtime: &Runtime,
    flow: &mut FlowState,
    decision: &mut Decision,
    dst: &Address,
    deadline: Instant,
) -> io::Result<BoxStream> {
    let attempt = async {
        let prepared = prepare(runtime, flow, decision, dst.clone()).await?;
        let reached = OnceLock::new();
        let mut cx = prepared.dial_cx(flow, decision, deadline)?;
        cx.reached = Some(&reached);
        let stream = decision.leaf.connect(&cx, prepared.dst()).await?;
        if decision.leaf.info().kind.is_direct() {
            flow.dst_ip = reached.get().copied().or(prepared.dst().ip());
        }
        Ok(stream)
    };
    match timeout_at(deadline, attempt).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

#[cfg(test)]
mod tests {
    use concord_common::NullSink;
    use concord_net::LoopbackGuard;

    use concord_common::{InboundInfo, InboundKind};

    use super::*;
    use crate::inner::inner_flow;
    use crate::runtime::Tunnel;
    use crate::table::ConnTable;
    use crate::udp::tests::lifecycle::{GateOutbound, test_runtime};

    /// A DIRECT node on a plain socket.
    struct Plain(concord_common::OutboundInfo);

    #[async_trait::async_trait]
    impl concord_common::Outbound for Plain {
        fn info(&self) -> &concord_common::OutboundInfo {
            &self.0
        }

        #[allow(
            clippy::disallowed_methods,
            reason = "the upstream is a loopback test server"
        )]
        async fn connect(
            &self,
            _cx: &concord_common::DialCx<'_>,
            dst: &Address,
        ) -> io::Result<BoxStream> {
            let Address::Socket(to) = dst else {
                return Err(io::ErrorKind::Unsupported.into());
            };
            Ok(Box::new(tokio::net::TcpStream::connect(to).await?))
        }

        async fn associate(
            &self,
            _cx: &concord_common::DialCx<'_>,
            _hint: &Address,
        ) -> io::Result<Arc<dyn concord_common::PacketSession>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[tokio::test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the upstream is a loopback test server"
    )]
    async fn a_scoped_flow_half_closes_until_its_scope_ends_it() {
        use concord_common::{FlowHandler as _, Special};
        use tokio::io::AsyncWriteExt as _;

        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let direct = Arc::new(Plain(concord_common::OutboundInfo {
            name: Arc::from("DIRECT"),
            kind: concord_common::OutboundKind::Direct,
            addr: Arc::from(""),
            udp: false,
            provider: None,
            ip_version: concord_common::IpVersion::Dual,
        }));
        let _runtime = test_runtime(&tunnel, tunnel.inner(), direct);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut inbound = InboundInfo::new(InboundKind::Inner);
        inbound.special = Some(Arc::new(Special {
            proxy: Some(Arc::from("DIRECT")),
            rules: None,
        }));
        let meta = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound,
            src: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            dst: Address::Socket(listener.local_addr().unwrap()),
        };
        let (mut client, far) = tokio::io::duplex(4096);
        let scope = CancellationToken::new();
        tunnel.handle_tcp_scoped(meta, Box::new(far), scope.clone());

        let within = Duration::from_secs(5);
        client.write_all(b"hello").await.unwrap();
        let (mut upstream, _) = tokio::time::timeout(within, listener.accept())
            .await
            .expect("the upstream was not dialed")
            .unwrap();
        client.shutdown().await.unwrap();
        let mut sent = Vec::new();
        tokio::time::timeout(within, upstream.read_to_end(&mut sent))
            .await
            .expect("the half-close did not reach the upstream")
            .unwrap();
        assert_eq!(sent, b"hello");
        upstream.write_all(b"late").await.unwrap();
        let mut late = [0; 4];
        tokio::time::timeout(within, client.read_exact(&mut late))
            .await
            .expect("the half-closed flow stopped downloading")
            .unwrap();
        assert_eq!(&late, b"late");

        scope.cancel();
        let end = tokio::time::timeout(within, client.read(&mut [0; 1]))
            .await
            .expect("the relay outlived its scope");
        assert!(matches!(end, Ok(0) | Err(_)));
        drop(upstream);
    }

    /// A flow's task is as large as the largest future it holds, for as long as it relays.
    #[tokio::test]
    async fn a_flow_holds_its_setup_and_its_dial_once() {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let inner = tunnel.inner().clone();
        let runtime = test_runtime(&tunnel, &inner, GateOutbound::arc(false, []));
        let live = runtime.live();
        let stream = || -> BoxStream { Box::new(tokio::io::duplex(1).0) };
        let target = Address::new("a.example", 443);
        let mut flow = inner_flow(&target, Network::Tcp, None);
        let (for_set_up, for_handle) = (flow.meta.clone(), flow.meta.clone());

        let dial = size_of_val(&dial_traced(&inner, &runtime, &mut flow, &live));
        let (mut client, mut head) = (stream(), Bytes::new());
        let racing = size_of_val(&dial_reading_first_bytes(
            &inner,
            &runtime,
            &mut flow,
            &mut client,
            &mut head,
            Instant::now(),
            false,
        ));
        assert!(racing < dial + 1024, "{racing} bytes for a dial of {dial}");

        let setting_up = size_of_val(&set_up(
            &inner,
            runtime.clone(),
            for_set_up,
            stream(),
            Instant::now(),
            None,
        ));
        let handled = size_of_val(&handle(inner.clone(), for_handle, stream(), None, None));
        assert!(
            handled < setting_up + 2048,
            "{handled} bytes for a setup of {setting_up}"
        );
    }
}
