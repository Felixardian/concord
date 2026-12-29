use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use concord_common::Network;

use super::{Actions, SiteKey, SmartState, Stamp};

#[derive(Clone, Copy, Debug)]
pub struct FlowEnd {
    pub download: u64,
    /// The remote side reached EOF or an error first; `None` when unknown.
    pub remote_first: Option<bool>,
    pub cancelled: bool,
    /// The flow ended on an error from the outbound's stream while the client's side was open, after being
    /// relayed this long.
    pub remote_failed: Option<Duration>,
}

const UNTIMED: u32 = u32::MAX;

pub struct FlowTap {
    state: Arc<SmartState>,
    id: u64,
    node: Arc<str>,
    site: SiteKey,
    network: Network,
    /// The flow opens with a TLS or QUIC handshake, which the other side answers at once.
    pub(super) handshake: bool,
    dial: AtomicU32,
    uploaded: AtomicBool,
    answered: AtomicBool,
    upload_at: OnceLock<Stamp>,
    done: bool,
}

pub(crate) struct FlowRef<'a> {
    pub id: u64,
    pub node: &'a Arc<str>,
    pub site: SiteKey,
    pub network: Network,
    pub handshake: bool,
    pub dial: Option<Duration>,
    pub upload_at: Option<Stamp>,
}

impl FlowTap {
    pub(super) fn new(
        state: Arc<SmartState>,
        id: u64,
        node: Arc<str>,
        site: SiteKey,
        network: Network,
        handshake: bool,
    ) -> FlowTap {
        FlowTap {
            state,
            id,
            node,
            site,
            network,
            handshake,
            dial: AtomicU32::new(UNTIMED),
            uploaded: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            upload_at: OnceLock::new(),
            done: false,
        }
    }

    pub(super) fn dial_succeeded(&self, now: Stamp, elapsed: Duration) {
        self.dial_took(elapsed);
        self.state
            .dial_succeeded(now, &self.node, Some((self.site, self.id)), elapsed);
    }

    pub(super) fn dial_took(&self, elapsed: Duration) {
        let micros = u32::try_from(elapsed.as_micros()).unwrap_or(UNTIMED);
        self.dial.store(micros, Ordering::Relaxed);
    }

    pub fn on_upload(&self) {
        if self.uploaded.load(Ordering::Relaxed) {
            return;
        }
        self.first_upload();
    }

    /// What the first call of a flow asks the group to do; `None` after it.
    pub fn on_download(&self) -> Option<Actions> {
        if self.answered.load(Ordering::Relaxed) {
            return None;
        }
        self.first_download(self.upload_at.get())
    }

    pub(super) fn on_reported_download(&self) -> Option<Actions> {
        if self.answered.load(Ordering::Relaxed) {
            return None;
        }
        self.first_download(None)
    }

    #[cold]
    fn first_upload(&self) {
        if self.uploaded.swap(true, Ordering::Relaxed) {
            return;
        }
        let now = Stamp::now();
        let _ = self.upload_at.set(now);
        if self.handshake {
            self.state.flow_uploaded(&self.flow(), now);
        }
    }

    #[cold]
    fn first_download(&self, uploaded: Option<&Stamp>) -> Option<Actions> {
        if self.answered.swap(true, Ordering::Relaxed) {
            return None;
        }
        let now = Stamp::now();
        let elapsed = uploaded.map(|at| now.since(at));
        Some(self.state.flow_answered(&self.flow(), now, elapsed))
    }

    pub fn finish(mut self, end: FlowEnd) -> Actions {
        self.done = true;
        self.end(&end)
    }

    fn end(&self, end: &FlowEnd) -> Actions {
        let answered = self.answered.load(Ordering::Relaxed);
        self.state
            .flow_ended(&self.flow(), Stamp::now(), answered, end)
    }

    fn flow(&self) -> FlowRef<'_> {
        FlowRef {
            id: self.id,
            node: &self.node,
            site: self.site,
            network: self.network,
            handshake: self.handshake,
            dial: Some(self.dial.load(Ordering::Relaxed))
                .filter(|&micros| micros != UNTIMED)
                .map(|micros| Duration::from_micros(micros.into())),
            upload_at: self.upload_at.get().copied(),
        }
    }
}

impl Drop for FlowTap {
    fn drop(&mut self) {
        if self.done || !*self.uploaded.get_mut() {
            return;
        }
        let actions = self.end(&FlowEnd {
            download: 0,
            remote_first: None,
            cancelled: true,
            remote_failed: None,
        });
        self.state.stash(actions);
    }
}
