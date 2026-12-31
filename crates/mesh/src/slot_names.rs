//! The slot as the network's claims, and the one wait a DNS query and a dial share.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::LookupIps;
use concord_common::mesh::{MeshClaims, MeshState, NameClaim, Placed};

use super::{HeldName, PublishedView, TailnetSlot};
use crate::probe::Point;
use crate::slot_view::Authority;
use crate::tunnel::{DNS_TIMEOUT, ExchangeErr, Tunnel};

/// Why a name the network held got no answer from it.
pub(crate) enum NameErr {
    Refused,
    Withdrawn,
    /// The network was asked and gave no address.
    Unanswered(io::Error),
    /// The network could not be asked.
    Io(io::Error),
}

impl From<io::Error> for NameErr {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl PublishedView {
    /// Never while an earlier network's claims are guarded or frozen, or an exit node is asked for.
    fn outside(&self, ip: IpAddr) -> bool {
        matches!(self.authority, Authority::Own)
            && self.ready_stack_id.is_some()
            && self.snapshot.state() == MeshState::Running
            && !self.uses_exit()
            && self.snapshot.claims.outside(ip)
    }

    fn uses_exit(&self) -> bool {
        let digest = &self.snapshot.digest;
        digest.exit_wanted || !digest.exit_node.is_empty()
    }
}

impl TailnetSlot {
    pub(crate) async fn lookup_name(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
        held: HeldName,
        on_wait: impl FnMut(),
    ) -> Result<LookupIps, NameErr> {
        let ask = |tunnel: Arc<Tunnel>, view: Arc<PublishedView>| async move {
            let completions = view.snapshot.claims.completions(host);
            tunnel.lookup_admitted(view.rev, host, &completions).await
        };
        self.ask_name(host, deadline, held, on_wait, ask).await
    }

    /// Consume the first verdict even if its successor has already been published.
    pub(crate) async fn ask_name<T, F>(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
        mut held: HeldName,
        mut on_wait: impl FnMut(),
        ask: impl Fn(Arc<Tunnel>, Arc<PublishedView>) -> F,
    ) -> Result<T, NameErr>
    where
        F: Future<Output = Result<T, ExchangeErr>>,
    {
        loop {
            match held {
                HeldName::Refuse => return Err(NameErr::Refused),
                HeldName::Wait(rev) => {
                    on_wait();
                    self.wait_view_after(rev, deadline).await?;
                }
                HeldName::Answer(view) => {
                    let permit = view.permit();
                    match self.ready_tunnel(permit)? {
                        Some(tunnel) => {
                            if tokio::time::Instant::now() >= deadline {
                                return Err(io::Error::from(io::ErrorKind::TimedOut).into());
                            }
                            match ask(tunnel, view).await {
                                Ok(answer) => return Ok(answer),
                                Err(ExchangeErr::StaleRev) => {
                                    self.wait_view_after(permit.rev, deadline).await?;
                                }
                                Err(ExchangeErr::Io(err)) => return Err(NameErr::Unanswered(err)),
                            }
                        }
                        None => {
                            self.wait_view_after(permit.rev, deadline)
                                .await
                                .map_err(|err| match err.kind() {
                                    io::ErrorKind::TimedOut => self.not_running(),
                                    _ => err,
                                })?
                        }
                    }
                }
            }
            held = self
                .view()
                .held_name(host)
                .map_err(|_| NameErr::Withdrawn)?;
        }
    }
}

#[async_trait]
impl MeshClaims for TailnetSlot {
    fn name(&self, host: &str) -> NameClaim {
        self.0.view.load().name(host)
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.judged(
            |view| view.addr(ip),
            |claims, held| claims.hangs_on_links(ip, held.is_some()),
        )
    }

    fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.judged(
            |view| view.subnet(ip),
            |claims, held| claims.hangs_on_links(ip, held.is_some()),
        )
    }

    fn has_subnets(&self) -> bool {
        self.judged(
            |view| view.has_subnets(),
            |claims, has| !has && !claims.left_out().is_empty(),
        )
    }

    fn outside(&self, ip: IpAddr) -> bool {
        self.view_for([ip]).outside(ip)
    }

    async fn place(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
    ) -> Option<io::Result<Placed>> {
        let view = self.view();
        if view.uses_exit() {
            return None;
        }
        let first = view.held_name(host).ok()?;
        let ips = match self.lookup_name(host, deadline, first, || {}).await {
            Ok(ips) => ips,
            Err(NameErr::Unanswered(err)) => return Some(Err(err)),
            Err(_) => return None,
        };
        let view = self.view_for(ips.v4.iter().chain(&ips.v6).copied());
        let outside = ips.v4.iter().chain(&ips.v6).all(|ip| view.outside(*ip));
        Some(Ok(Placed { ips, outside }))
    }

    fn completions(&self, host: &str) -> Vec<String> {
        self.0.view.load().snapshot.claims.completions(host)
    }

    async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
        let ask = |tunnel: Arc<Tunnel>, view: Arc<PublishedView>| async move {
            tunnel.exchange_admitted(view.rev, query).await
        };
        let result = match self.view().held_name(host) {
            Ok(first) => self.ask_name(host, deadline, first, || {}, ask).await,
            Err(_) => Err(NameErr::Withdrawn),
        };
        result.map_err(|err| match err {
            NameErr::Refused => self.refuse_error("tailnet name is currently unavailable"),
            NameErr::Withdrawn => io::Error::new(
                io::ErrorKind::NotConnected,
                "tailnet no longer claims this name",
            ),
            NameErr::Unanswered(err) | NameErr::Io(err) => err,
        })
    }

    async fn settled(&self) {
        let mut rx = self.0.events.subscribe();
        if !self.0.view.load().is_waiting() {
            return;
        }
        self.probes().hit(Point::NameWaits);
        while rx.changed().await.is_ok() && self.0.view.load().is_waiting() {}
    }
}
