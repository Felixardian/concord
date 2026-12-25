//! Dials the core makes for itself: provider fetches, delay probes and DNS upstreams.

use std::io;
use std::sync::Arc;

use concord_common::packet::{PacketSession, UdpTarget};
use concord_common::{Address, BoxStream, ConnStep, FlowMeta, InboundInfo, InboundKind, Network};
use concord_dns::UpstreamLookup;
use concord_group::Touch;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::dns_upstream::Upstream;
use crate::flow::{FlowState, MeshUse, pre_handle};
use crate::metered::{Metered, MeteredSession};
use crate::route::{Decision, route};
use crate::runtime::{Inner, LiveOptions, Runtime};
use crate::smart::Associating;
use crate::table::closed_while_dialing;
use crate::target::{prepare, stream_target};
use crate::tcp::{
    DIAL_TIMEOUT, FailedDial, dial_to, new_record, record_of, route_traced, server_host,
};

pub(crate) fn inner_flow(dst: &Address, network: Network, proxy: Option<&str>) -> FlowState {
    let meta = FlowMeta {
        dscp: 0,
        network,
        inbound: InboundInfo::new(InboundKind::Inner),
        src: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        dst: dst.clone(),
    };
    let mut flow = FlowState::new(meta);
    flow.special_proxy = proxy.map(Arc::from);
    flow
}

pub(crate) struct Own<'a> {
    pub target: &'a Address,
    pub proxy: Option<&'a str>,
    /// Read before the runtime was, see `Inner::enter`.
    pub closing: &'a CancellationToken,
    pub mesh_use: MeshUse,
    pub live: LiveOptions,
    /// A DNS upstream keeps its bootstrap resolver across Smart retries.
    pub lookup: Option<&'a dyn UpstreamLookup>,
}

impl Own<'_> {
    pub fn flow(&self, network: Network, runtime: &Runtime) -> io::Result<FlowState> {
        let mut flow = inner_flow(self.target, network, self.proxy);
        flow.mesh_use = self.mesh_use;
        pre_handle(&mut flow, &runtime.dns).map_err(concord_common::io_error)?;
        Ok(flow)
    }
}

/// The connection table tracks provider fetches, delay probes and proxy DNS dials until close.
pub(crate) async fn dial_inner(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    own: Own<'_>,
) -> io::Result<(BoxStream, Box<[Arc<str>]>)> {
    let (stream, decision, _) = dial_own(inner, runtime, own).await?;
    Ok((stream, decision.chain))
}

/// As `dial_inner`, with the connection's [Decision::reuse_key].
pub(crate) async fn dial_probe(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    own: Own<'_>,
) -> io::Result<(BoxStream, Box<[Arc<str>]>, Option<String>)> {
    let (stream, decision, flow) = dial_own(inner, runtime, own).await?;
    let key = decision.reuse_key(runtime, &flow);
    Ok((stream, decision.chain, key))
}

async fn dial_own(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    own: Own<'_>,
) -> io::Result<(BoxStream, Decision, FlowState)> {
    let mut flow = own.flow(Network::Tcp, runtime)?;
    let mut decision = route_traced(runtime, &mut flow, &own.live).await?;
    let mut upstream = own.lookup.map(|lookup| Upstream {
        lookup,
        selected: None,
    });
    let dst = if let Some(dns) = &mut upstream {
        if let Some(dst) = dns.aim(runtime, &mut flow, &decision) {
            dst
        } else {
            // Only the initial route picks afresh by address, as in mihomo's DNSDialer.
            let address = dns.lookup.lookup(own.target).await?;
            flow = Own {
                target: &address,
                ..own
            }
            .flow(Network::Tcp, runtime)?;
            decision = route_traced(runtime, &mut flow, &own.live).await?;
            dns.selected = None;
            dns.aim(runtime, &mut flow, &decision).unwrap_or(address)
        }
    } else {
        stream_target(runtime, &mut flow, &decision)
    };
    let (remote, decision, _) = dial_to(inner, runtime, &mut flow, decision, dst, upstream)
        .await
        .map_err(|failed| failed.error)?;
    tracing::info!("{}", decision.match_text(&flow, &own.live));
    let registration = inner
        .table
        .register_under(record_of(&flow, &decision, &remote), own.closing)
        .ok_or_else(closed_while_dialing)?;
    let stream = Box::new(Metered::new(remote, registration));
    Ok((stream, decision, flow))
}

/// A UDP session the core uses itself, with the same bookkeeping as `dial_inner`.
pub(crate) async fn associate_inner(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    own: Own<'_>,
) -> io::Result<Arc<dyn PacketSession>> {
    let mut flow = own.flow(Network::Udp, runtime)?;
    let mut decision = route(&mut flow, runtime, &own.live, Touch::Yes).await?;
    let deadline = Instant::now() + DIAL_TIMEOUT;
    flow.timing.mark(ConnStep::DialStart);
    let routed = decision.aim(&flow);
    let preparing = prepare(runtime, &flow, &mut decision, routed);
    let prepared = timeout_at(deadline, preparing).await??;
    let cx = prepared.dial_cx(&flow, &decision, deadline)?;
    let hint = prepared.udp_target(&decision);
    let attempt = Associating::begin(inner, &runtime.outbounds, &decision);
    let associating = prepared.via.associate(decision.leaf.as_ref(), &cx, hint);
    let (session, UdpTarget { addr, exit }) = match timeout_at(deadline, associating)
        .await
        .unwrap_or_else(|elapsed| Err(elapsed.into()))
    {
        Ok(associated) => associated,
        Err(err) => {
            attempt.failed(inner, &runtime.outbounds, &decision, &err);
            return Err(FailedDial::logged(&flow, decision, err).error);
        }
    };
    let addr = addr.clone();
    let sent = UdpTarget { addr, exit };
    flow.timing.mark(ConnStep::DialEnd);
    let destination = server_host(&decision.leaf.info().addr);
    let record = new_record(&flow, &decision, destination, sent.addr.ip());
    let registration = inner
        .table
        .register_under(record, own.closing)
        .ok_or_else(closed_while_dialing)?;
    Ok(Arc::new(MeteredSession {
        inner: session,
        registration,
        aimed: (own.target.clone(), sent),
    }))
}
