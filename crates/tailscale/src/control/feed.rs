//! Keeps the long poll for network maps open, and tells the server of this node meanwhile.

use std::convert::Infallible;
use std::io;
use std::pin::pin;
use std::time::Duration;

use concord_common::mesh::PEERAPI_PORT;
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, sleep_until};
use ts_keys::NodeKeyPair;

use super::Reach;
use super::connect::{self, Session};
use super::map::{Updates, send_report, sleep_for};
use super::pings::{self, Pings};
use crate::types::{LocalReport, NodeError};
use crate::wire::hostinfo::{Hostinfo, NetInfo, PEERAPI_DNS_PROXY, PEERAPI4, PEERAPI6, Service};
use crate::wire::map::MapResponse;

/// Go's cap between two tries at the control server.
const BACKOFF_CAP: Duration = Duration::from_secs(30);
const BACKOFF_STEP: Duration = Duration::from_millis(10);
/// The version of the service, which Go sends as its port.
const DNS_PROXY: u16 = 1;

/// Go's `util/backoff`: 10 ms times the square of the failures so far, and up to half of it more
/// or less.
#[derive(Default)]
pub(super) struct Backoff {
    failures: u32,
}

impl Backoff {
    pub(super) fn next(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let wait = BACKOFF_STEP
            .saturating_mul(self.failures.saturating_mul(self.failures))
            .min(BACKOFF_CAP);
        wait.mul_f64(rand::random_range(0.5..1.5))
    }

    pub(super) fn reset(&mut self) {
        self.failures = 0;
    }
}

pub(super) enum Fed {
    Reconnected,
    Map(Box<MapResponse>),
    Removed,
}

/// Says that the poll is over, however it ends.
struct Polling<'a>(&'a watch::Sender<bool>);

impl Drop for Polling<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

pub(super) struct Feed {
    pub(super) reach: Reach,
    pub(super) key: NodeKeyPair,
    pub(super) session: Option<Session>,
    pub(super) wait: Duration,
    pub(super) pings: Pings,
    pub(super) out: mpsc::Sender<Fed>,
}

impl Feed {
    /// Returns only what no other try can mend.
    pub(super) async fn run(mut self) -> NodeError {
        let mut backoff = Backoff::default();
        let mut wait = self.wait;
        loop {
            pause(&mut self.reach, wait).await;
            let err = match self.poll(&mut backoff).await {
                Err(err) => err,
                Ok(never) => match never {},
            };
            match &err {
                NodeError::Fatal(_) => return err,
                _ if connect::is_removed(&err) => {
                    let _ = self.out.send(Fed::Removed).await;
                    wait = BACKOFF_CAP;
                    continue;
                }
                NodeError::Retry(_) | NodeError::NeedsLogin(_) => {
                    tracing::debug!("[Tailscale] network map poll: {err}");
                }
            }
            wait = connect::retry_after(&err).unwrap_or_else(|| backoff.next());
        }
    }

    async fn poll(&mut self, backoff: &mut Backoff) -> Result<Infallible, NodeError> {
        let _polling = Polling(&self.reach.polling);
        let session = match self.session.take().filter(|session| !session.is_closed()) {
            Some(session) => session,
            None => self.reach.open().await?,
        };
        let report = self.reach.report.borrow_and_update().clone();
        let host = hostinfo(&self.reach);
        let lock_head = self.reach.lock_head.borrow_and_update().clone();
        let mut updates = Updates::open(&session, &self.key, &report, &host, &lock_head).await?;
        self.reach.polling.send_replace(true);
        if self.out.send(Fed::Reconnected).await.is_err() {
            std::future::pending::<()>().await;
        }
        let mut link = self.reach.link.clone();
        let mut reporting = pin!(report_changes(
            &session,
            &self.key,
            &self.reach,
            (report, lock_head)
        ));
        let mut answers = FuturesUnordered::new();
        let mut resume = Instant::now();
        let mut started = false;
        loop {
            let next = async {
                sleep_until(resume).await;
                updates.next().await
            };
            tokio::select! {
                response = next => {
                    let mut response = response?;
                    if let Some(ping) = response.ping_request.take()
                        && self.pings.is_new(&ping)
                    {
                        answers.push(pings::answer(&session, ping));
                    }
                    started |= !response.keep_alive;
                    if !started {
                        continue;
                    }
                    backoff.reset();
                    if let Some(debug) = &response.debug {
                        resume = Instant::now() + sleep_for(debug.sleep_seconds);
                    }
                    if self.out.send(Fed::Map(Box::new(response))).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                Some(()) = answers.next() => {}
                err = &mut reporting => return Err(err),
                Ok(()) = link.changed() => {
                    return Err(io::Error::other("the network changed").into());
                }
            }
        }
    }
}

/// Runs beside the poll, on the same connection; returns when a report could not be sent.
async fn report_changes(
    session: &Session,
    key: &NodeKeyPair,
    reach: &Reach,
    mut sent: (LocalReport, String),
) -> NodeError {
    let mut reports = reach.report.clone();
    let mut heads = reach.lock_head.clone();
    loop {
        let now = (
            reports.borrow_and_update().clone(),
            heads.borrow_and_update().clone(),
        );
        if now != sent {
            let host = hostinfo(reach);
            match send_report(session, key, &now.0, &host, &now.1).await {
                Ok(()) => sent = now,
                Err(err) => return err,
            }
        }
        let changed = tokio::select! {
            changed = reports.changed() => changed,
            changed = heads.changed() => changed,
        };
        if changed.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Cut short by a change of network, which may be what was missing.
pub(super) async fn pause(reach: &mut Reach, wait: Duration) {
    tokio::select! {
        () = sleep(wait) => {}
        Ok(()) = reach.link.changed() => {}
    }
}

/// `runtime.GOOS` as `tailcfg.Hostinfo.OS` carries it.
const fn os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "ios") {
        "iOS"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "linux"
    }
}

pub(super) fn hostinfo(reach: &Reach) -> Hostinfo {
    let report = reach.report.borrow();
    let mappers = report.is_measured().then_some(report.mappers);
    Hostinfo {
        ipn_version: env!("CARGO_PKG_VERSION").into(),
        // Go's text of the ID a build without `logtail` has.
        backend_log_id: "0".repeat(64),
        os: os().into(),
        hostname: reach.config.hostname.clone(),
        userspace: Some(true),
        net_info: Some(NetInfo {
            mapping_varies_by_dest_ip: report.mapping_varies,
            working_udp: report.udp,
            have_port_map: report.has_port_map(),
            upnp: mappers.map(|mappers| mappers.upnp),
            pmp: mappers.map(|mappers| mappers.pmp),
            pcp: mappers.map(|mappers| mappers.pcp),
            preferred_derp: report.home_relay.map_or(0, i64::from),
            derp_latency: report
                .relay_latency
                .iter()
                .map(|((region, v6), latency)| {
                    let family = if *v6 { 6 } else { 4 };
                    (format!("{region}-v{family}"), latency.as_secs_f64())
                })
                .collect(),
        }),
        services: [
            (PEERAPI4, PEERAPI_PORT),
            (PEERAPI6, PEERAPI_PORT),
            (PEERAPI_DNS_PROXY, DNS_PROXY),
        ]
        .map(|(proto, port)| Service {
            proto: proto.to_owned(),
            port,
        })
        .into(),
        ..Hostinfo::default()
    }
}
