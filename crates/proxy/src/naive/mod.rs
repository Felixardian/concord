mod conn;
mod h2;
mod h3;
mod padding;
mod request;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use concord_common::idle::Slots;
use concord_common::session_slot::SessionSlot;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, IdleConnections, Outbound, OutboundInfo, PacketSession,
};
use concord_config::proxy::{NaiveOpts, ProxyDef};

use self::conn::{Conn, Dialer, is_unprocessed};
use self::h2::Windows;
use self::padding::PaddingType;
#[cfg(feature = "server")]
pub(crate) use self::request::server::{Agreed, negotiate};
use self::request::{Negotiated, Template, reply};
use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::Egress;
use crate::uot;
use crate::util::{bounded, lock};

/// Chrome's ALPN list; the server must pick h2, there is no HTTP/1.1 fallback.
const ALPN: [&str; 2] = ["h2", "http/1.1"];

struct Naive {
    info: OutboundInfo,
    dialer: Dialer,
    template: Template,
    negotiated: Arc<Negotiated>,
    /// Made as the turns reach them, up to `concurrency`.
    slots: Mutex<Slots<SessionSlot<Conn>>>,
    concurrency: usize,
    retired: Mutex<Vec<Weak<Conn>>>,
    next: AtomicUsize,
    uot: Option<u8>,
}

impl Naive {
    /// One of `insecure-concurrency` connections, taken in turn as cronet-go does.
    async fn session(&self, cx: &DialCx<'_>) -> io::Result<Arc<Conn>> {
        if cx.barred().is_some() {
            return bounded(cx.remaining(), self.dialer.connect(cx, None)).await;
        }
        let turn = self.next.fetch_add(1, Ordering::Relaxed) % self.concurrency;
        let slot = {
            let mut slots = lock(&self.slots);
            loop {
                match slots.made.get(turn) {
                    Some(slot) => break slot.clone(),
                    None => drop(slots.add()),
                }
            }
        };
        self.retire_unusable(&slot);
        let limit = cx.remaining();
        slot.offer(
            cx,
            Conn::usable,
            async |cx| bounded(limit, self.dialer.connect(cx, Some(slot.ticket()))).await,
            |conn| conn.close(),
        )
        .await
    }

    /// Holds the lock a reset empties the slots under, so a reset finds the connection in one place.
    fn retire_unusable(&self, slot: &SessionSlot<Conn>) {
        let mut retired = lock(&self.retired);
        let Some(held) = slot.get(|conn| !conn.usable()) else {
            return;
        };
        let held = Arc::downgrade(&held);
        retired.retain(|old| old.strong_count() > 0);
        if !retired.iter().any(|old| old.ptr_eq(&held)) {
            retired.push(held);
        }
    }

    /// A tunnel to `dst`, sent once more when the server turned it away unprocessed, as Chromium's
    /// `HttpNetworkTransaction::HandleIOError` (http_network_transaction.cc) retries on
    /// ERR_HTTP2_SERVER_REFUSED_STREAM, which a REFUSED_STREAM and a GOAWAY both end a stream with
    /// (`spdy_session.cc:2937-2938`, `:2977-2988`).
    async fn tunnel(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        match self.try_tunnel(cx, dst).await {
            Err(err) if is_unprocessed(&err) => self.try_tunnel(cx, dst).await,
            done => done,
        }
    }

    /// Once the node's padding is known the tunnel is handed over before the server answers, as
    /// naiveproxy's fast open.
    async fn try_tunnel(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let session = self.session(cx).await?;
        let request = self.template.request(dst)?;
        let opened = bounded(cx.remaining(), session.open(request)).await?;
        let negotiated = self.negotiated.clone();
        match negotiated.get() {
            Some(expected) => {
                let check = Box::new(move |head: &http::response::Parts| {
                    let padding = reply(head.status, &head.headers)?;
                    negotiated.set(padding);
                    if padding == expected {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "naive server changed its padding type",
                        ))
                    }
                });
                Ok(expected.wrap(opened.early(check)))
            }
            None => {
                let mut agreed = PaddingType::None;
                let stream = bounded(
                    cx.remaining(),
                    opened.answered(|head| {
                        agreed = reply(head.status, &head.headers)?;
                        Ok(())
                    }),
                )
                .await?;
                negotiated.set(agreed);
                Ok(agreed.wrap(stream))
            }
        }
    }
}

#[async_trait]
impl Outbound for Naive {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        match &self.dialer {
            Dialer::H2 { link, .. } => link.egress.underlay(),
            Dialer::H3(link) => link.egress.underlay(),
        }
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.tunnel(cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let Some(version) = self.uot.filter(|_| self.info.udp) else {
            return Err(CoreError::UdpUnsupported(self.info.name.to_string()).into());
        };
        let stream = self.tunnel(cx, &uot::destination(version)).await?;
        uot::session(stream, version, hint, self.dialer.tasks())
    }

    fn reset_sessions(&self) {
        let mut retired = lock(&self.retired);
        for slot in lock(&self.slots).made.iter() {
            if let Some(session) = slot.reset() {
                session.close();
            }
        }
        for conn in retired.drain(..).filter_map(|conn| conn.upgrade()) {
            conn.close();
        }
        drop(retired);
        self.negotiated.forget();
    }

    fn idle(&self) -> Option<&dyn IdleConnections> {
        Some(&self.slots)
    }
}

fn uot_version(opts: &NaiveOpts) -> Result<Option<u8>, BuildError> {
    if !opts.udp_over_tcp {
        return Ok(None);
    }
    match opts.udp_over_tcp_version {
        0 | 2 => Ok(Some(2)),
        uot::LEGACY_VERSION => Ok(Some(uot::LEGACY_VERSION)),
        other => Err(BuildError::invalid(format!(
            "naive {} unknown udp over tcp protocol version: {other}",
            opts.server
        ))),
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &NaiveOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(Arc::new(naive(def, opts, ctx)?))
}

fn naive(def: &ProxyDef, opts: &NaiveOpts, ctx: &BuildCtx) -> Result<Naive, BuildError> {
    let uot = uot_version(opts)?;
    let udp = def.common.udp && uot.is_some();
    let dialer = if opts.quic {
        Dialer::H3(Box::new(h3::link(
            opts,
            Egress::new(&def.name, &def.common),
            ctx,
        )?))
    } else {
        let mut tls = opts.tls.clone();
        tls.client_fingerprint = "chrome".into();
        tls.alpn = ALPN.iter().map(|p| (*p).to_string()).collect();
        Dialer::H2 {
            link: Box::new(simple_link(def, &opts.server, opts.port, &tls, ctx)?),
            windows: Windows::new(opts.stream_receive_window).within(ctx.h2_windows),
            tasks: ctx.tasks.clone(),
        }
    };
    let template = Template::new(&opts.username, &opts.password, &opts.headers)?;
    let concurrency = usize::try_from(opts.insecure_concurrency.max(1)).unwrap_or(usize::MAX);
    let egress = match &dialer {
        Dialer::H2 { link, .. } => &link.egress,
        Dialer::H3(link) => &link.egress,
    };
    Ok(Naive {
        info: egress.info(def.kind.outbound_kind(), &opts.server, opts.port, udp),
        dialer,
        template,
        negotiated: Arc::new(Negotiated::default()),
        slots: Mutex::default(),
        concurrency,
        retired: Mutex::default(),
        next: AtomicUsize::new(0),
        uot,
    })
}

#[cfg(test)]
mod h3_tests;
#[cfg(test)]
mod tests;
