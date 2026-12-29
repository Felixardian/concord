//! The stream of network maps: its frames, and the deltas folded into the map in force.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use concord_common::budget::{DEFAULT_RESOURCE_LIMIT, read_to_vec_bounded};
use concord_common::zstd::FrameReader;
use http_body_util::BodyExt as _;
use hyper::body::{Body, Incoming};
use time::OffsetDateTime;
use tokio::time::{Instant, timeout_at};
use ts_keys::{NodeKeyPair, NodePublicKey};

use super::connect::{MAP_PATH, Session};
use crate::types::{CAPABILITY_VERSION, LocalReport, NodeError};
use crate::wire::derp::DerpMap;
use crate::wire::dns::DnsConfig;
use crate::wire::filter::FilterRule;
use crate::wire::hostinfo::Hostinfo;
use crate::wire::map::{DisplayMessage, MapRequest, MapResponse, TkaInfo};
use crate::wire::node::{Node, PeerChange};
use crate::wire::register::UserProfile;

const SILENCE_LIMIT: Duration = Duration::from_secs(120);
/// One decompressed message; an iOS extension is killed at 50 MiB.
const DECODED_LIMIT: u64 = if cfg!(target_os = "ios") {
    16 << 20
} else {
    DEFAULT_RESOURCE_LIMIT
};
/// A larger frame could not decode within the limit above.
const FRAME_LIMIT: usize = DECODED_LIMIT as usize;
const MAX_SLEEP: Duration = Duration::from_secs(5 * 60);
/// A smaller difference to the server's clock is taken for none.
const MIN_CLOCK_SKEW: time::Duration = time::Duration::minutes(1);

/// The network as the control server describes it, before any of the node's own rules.
#[derive(Clone, Default)]
pub(crate) struct Tailnet {
    pub(crate) own: Node,
    pub(crate) peers: BTreeMap<i64, Node>,
    pub(crate) users: BTreeMap<i64, UserProfile>,
    pub(crate) relays: DerpMap,
    pub(crate) dns: DnsConfig,
    pub(crate) domain: String,
    /// By name; the rules of all of them count. A name without rules allows nothing.
    pub(crate) filters: BTreeMap<String, Vec<FilterRule>>,
    pub(crate) lock: Option<TkaInfo>,
    pub(crate) health: Vec<String>,
    pub(crate) messages: BTreeMap<String, DisplayMessage>,
    /// How far the server's clock is ahead of this one's.
    pub(crate) clock_ahead: time::Duration,
}

impl Tailnet {
    /// Whether anything the network depends on is different. On `Err` the map is as it was. The first response of a poll goes into a default
    /// `Tailnet`, which replaces the one in force once applied.
    pub(crate) fn apply(
        &mut self,
        mut response: MapResponse,
        now: OffsetDateTime,
    ) -> Result<bool, NodeError> {
        if response.keep_alive {
            return Ok(self.set_clock(response.control_time, now));
        }
        // Everything that can fail comes before the first change.
        if self.own.id == 0 && response.node.is_none() {
            return Err(invalid("the first map response lacks this node"));
        }
        let received = response.peers.iter_mut();
        received
            .chain(&mut response.peers_changed)
            .for_each(Node::upgrade);
        self.check_keys(&response)?;

        let mut changed = self.set_clock(response.control_time, now);
        changed |= self.apply_peers(&mut response, now);
        changed |= self.apply_rest(response);
        Ok(changed)
    }

    /// Two peers under one key make the whole response unusable.
    fn check_keys(&self, response: &MapResponse) -> Result<(), NodeError> {
        if !response.peers.is_empty() {
            let keys: BTreeMap<i64, _> = response
                .peers
                .iter()
                .map(|n| (n.id, n.key.as_ref()))
                .collect();
            return distinct(keys.into_values().flatten());
        }
        // The peers the delta touches, as they will be; `None` for a removed one.
        let mut after: BTreeMap<i64, Option<Option<&NodePublicKey>>> = BTreeMap::new();
        after.extend(response.peers_removed.iter().map(|&id| (id, None)));
        after.extend(
            response
                .peers_changed
                .iter()
                .map(|n| (n.id, Some(n.key.as_ref()))),
        );
        for patch in &response.peers_changed_patch {
            let present = after
                .get(&patch.node_id)
                .map_or_else(|| self.peers.contains_key(&patch.node_id), Option::is_some);
            if present && patch.key.is_some() {
                after.insert(patch.node_id, Some(patch.key.as_ref()));
            }
        }
        let same = after.iter().all(|(id, key)| {
            key.is_none_or(|key| self.peers.get(id).is_some_and(|n| n.key.as_ref() == key))
        });
        if same {
            return Ok(());
        }
        let untouched = self.peers.iter().filter(|&(id, _)| !after.contains_key(id));
        let untouched = untouched.filter_map(|(_, node)| node.key.as_ref());
        distinct(untouched.chain(after.values().copied().flatten().flatten()))
    }

    fn set_clock(&mut self, control: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
        let Some(control) = control else {
            return false;
        };
        let mut ahead = control - now;
        if ahead.abs() <= MIN_CLOCK_SKEW {
            ahead = time::Duration::ZERO;
        }
        let moved = (ahead - self.clock_ahead).abs() > MIN_CLOCK_SKEW;
        self.clock_ahead = ahead;
        moved
    }

    fn apply_peers(&mut self, response: &mut MapResponse, now: OffsetDateTime) -> bool {
        if !response.peers.is_empty() {
            let peers = std::mem::take(&mut response.peers);
            let peers = peers.into_iter().map(|node| (node.id, node)).collect();
            return replace(&mut self.peers, peers);
        }
        let mut changed = false;
        for id in &response.peers_removed {
            changed |= self.peers.remove(id).is_some();
        }
        for node in std::mem::take(&mut response.peers_changed) {
            changed |= self.peers.get(&node.id) != Some(&node);
            self.peers.insert(node.id, node);
        }
        for (id, &seen) in &response.peer_seen_change {
            if let Some(node) = self.peers.get_mut(id) {
                changed |= replace(&mut node.last_seen, seen.then_some(now));
            }
        }
        for (id, &online) in &response.online_change {
            if let Some(node) = self.peers.get_mut(id) {
                changed |= replace(&mut node.online, Some(online));
            }
        }
        for patch in std::mem::take(&mut response.peers_changed_patch) {
            if let Some(node) = self.peers.get_mut(&patch.node_id) {
                let before = node.clone();
                patch_node(node, patch);
                changed |= *node != before;
            }
        }
        changed
    }

    fn apply_rest(&mut self, response: MapResponse) -> bool {
        let mut changed = false;
        if let Some(mut node) = response.node {
            node.upgrade();
            for capability in &node.capabilities {
                node.cap_map.entry(capability.clone()).or_default();
            }
            changed |= replace(&mut self.own, node);
        }
        if let Some(delta) = response.derp_map {
            let mut merged = self.relays.clone();
            merge_relays(&mut merged, delta);
            changed |= replace(&mut self.relays, merged);
        }
        if let Some(dns) = response.dns_config {
            changed |= replace(&mut self.dns, dns);
        }
        if !response.domain.is_empty() {
            changed |= replace(&mut self.domain, response.domain);
        }
        for user in response.user_profiles {
            changed |= self.users.get(&user.id) != Some(&user);
            self.users.insert(user.id, user);
        }
        if let Some(rules) = response.packet_filter {
            let base = [("base".to_owned(), Some(rules))].into();
            changed |= patch_named(&mut self.filters, base);
        }
        changed |= patch_named(&mut self.filters, response.packet_filters);
        if let Some(info) = response.tka_info {
            changed |= replace(&mut self.lock, Some(info));
        }
        if let Some(health) = response.health {
            changed |= replace(&mut self.health, health);
        }
        changed |= patch_named(&mut self.messages, response.display_messages);
        changed
    }
}

fn replace<T: PartialEq>(slot: &mut T, value: T) -> bool {
    let changed = *slot != value;
    *slot = value;
    changed
}

fn distinct<'a>(mut keys: impl Iterator<Item = &'a NodePublicKey>) -> Result<(), NodeError> {
    let mut seen = BTreeSet::new();
    if keys.all(|key| seen.insert(key)) {
        Ok(())
    } else {
        Err(invalid("two peers have the same node key"))
    }
}

fn patch_node(node: &mut Node, patch: PeerChange) {
    if patch.derp_region != 0 {
        node.home_derp = patch.derp_region;
    }
    if patch.cap != 0 {
        node.cap = patch.cap;
    }
    if let Some(endpoints) = patch.endpoints {
        node.endpoints = endpoints;
    }
    if patch.key.is_some() {
        node.key = patch.key;
    }
    if let Some(disco) = patch.disco_key {
        node.disco_key = disco;
    }
    if patch.online.is_some() {
        node.online = patch.online;
    }
    if let Some(seen) = patch.last_seen {
        node.last_seen = seen;
    }
    if let Some(expiry) = patch.key_expiry {
        node.key_expiry = expiry;
    }
    if let Some(signature) = patch.key_signature {
        node.key_signature = signature;
    }
    if let Some(capabilities) = patch.cap_map {
        node.cap_map = capabilities;
    }
}

/// A `null` under `*` first drops everything, under another name that entry.
fn patch_named<T: PartialEq>(
    current: &mut BTreeMap<String, T>,
    patch: BTreeMap<String, Option<T>>,
) -> bool {
    let mut changed = false;
    if matches!(patch.get("*"), Some(None)) {
        changed = !current.is_empty();
        current.clear();
    }
    for (name, value) in patch {
        if name == "*" {
            continue;
        }
        if let Some(value) = value {
            changed |= current.get(&name) != Some(&value);
            current.insert(name, value);
        } else {
            changed |= current.remove(&name).is_some();
        }
    }
    changed
}

fn merge_relays(current: &mut DerpMap, delta: DerpMap) {
    if let Some(mut regions) = delta.regions {
        regions.retain(|_, region| region.is_some());
        current.regions = Some(regions);
        current.omit_default_regions = delta.omit_default_regions;
    }
    if let Some(mut params) = delta.home_params {
        if params.region_score.is_none() {
            params.region_score = current.home_params.take().and_then(|old| old.region_score);
        }
        current.home_params = Some(params);
    }
}

/// How long the server asked not to be listened to.
pub(super) fn sleep_for(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds.max(0.0).min(MAX_SLEEP.as_secs_f64()))
}

/// One long poll. The first response of each describes the whole network.
pub(crate) struct Updates<B = Incoming> {
    body: B,
    received: BytesMut,
    /// When the wait for the next message ends, kept across a cancelled [`Updates::next`].
    deadline: Option<Instant>,
}

impl Updates {
    pub(crate) async fn open(
        session: &Session,
        key: &NodeKeyPair,
        report: &LocalReport,
        hostinfo: &Hostinfo,
        lock_head: &str,
    ) -> Result<Self, NodeError> {
        let request = request(key, report, hostinfo, lock_head, true);
        let response = session.post(MAP_PATH, &request).await?;
        Ok(Self::new(response.into_body()))
    }
}

impl<B> Updates<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    fn new(body: B) -> Self {
        Self {
            body,
            received: BytesMut::new(),
            deadline: None,
        }
    }

    /// Cancel safe. An error ends the poll, silence from the server included. Keep-alives are
    /// returned, as they may carry a ping request.
    pub(crate) async fn next(&mut self) -> Result<MapResponse, NodeError> {
        loop {
            let deadline = *self
                .deadline
                .get_or_insert_with(|| Instant::now() + SILENCE_LIMIT);
            if let Some(frame) = take_frame(&mut self.received)? {
                self.deadline = None;
                return decode(&frame);
            }
            let Ok(next) = timeout_at(deadline, self.body.frame()).await else {
                return Err(silent());
            };
            let Some(frame) = next else {
                let closed = io::Error::new(io::ErrorKind::UnexpectedEof, "map stream ended");
                return Err(closed.into());
            };
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                self.received.extend_from_slice(&data);
            }
        }
    }
}

/// Tells the server the node's addresses while a poll runs.
pub(crate) async fn send_report(
    session: &Session,
    key: &NodeKeyPair,
    report: &LocalReport,
    hostinfo: &Hostinfo,
    lock_head: &str,
) -> Result<(), NodeError> {
    let request = request(key, report, hostinfo, lock_head, false);
    session.call(MAP_PATH, &request, FRAME_LIMIT).await?;
    Ok(())
}

fn request(
    key: &NodeKeyPair,
    report: &LocalReport,
    hostinfo: &Hostinfo,
    lock_head: &str,
    stream: bool,
) -> MapRequest {
    MapRequest {
        version: CAPABILITY_VERSION,
        compress: "zstd".to_owned(),
        keep_alive: true,
        node_key: key.public,
        disco_key: report.disco.unwrap_or_default(),
        stream,
        hostinfo: hostinfo.clone(),
        endpoints: report.endpoints.iter().map(|end| end.addr).collect(),
        endpoint_types: report.endpoints.iter().map(|end| end.kind as u8).collect(),
        tka_head: lock_head.to_owned(),
        omit_peers: !stream,
    }
}

/// A message is its length in four little-endian bytes, then that many.
fn take_frame(received: &mut BytesMut) -> Result<Option<Bytes>, NodeError> {
    let Some(&prefix) = received.first_chunk::<4>() else {
        return Ok(None);
    };
    let length = usize::try_from(u32::from_le_bytes(prefix)).unwrap_or(usize::MAX);
    if length > FRAME_LIMIT {
        return Err(invalid("map response is too large"));
    }
    if received.len() - prefix.len() < length {
        return Ok(None);
    }
    received.advance(prefix.len());
    Ok(Some(received.split_to(length).freeze()))
}

fn decode(frame: &[u8]) -> Result<MapResponse, NodeError> {
    let reader = FrameReader::new(frame, DECODED_LIMIT, DECODED_LIMIT);
    let json = read_to_vec_bounded(reader, DECODED_LIMIT)?;
    serde_json::from_slice(&json).map_err(invalid)
}

fn invalid(why: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> NodeError {
    NodeError::Retry(io::Error::new(io::ErrorKind::InvalidData, why))
}

fn silent() -> NodeError {
    let why = "the control server went silent";
    NodeError::Retry(io::Error::new(io::ErrorKind::TimedOut, why))
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use concord_common::budget::BudgetExceeded;
    use hyper::body::Frame;
    use tokio::sync::mpsc;

    use super::*;

    struct Chunks(mpsc::UnboundedReceiver<Bytes>);

    impl Body for Chunks {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            self.0
                .poll_recv(cx)
                .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk))))
        }
    }

    /// One raw block in a single-segment zstd frame, behind its length.
    fn message(content: &str) -> Vec<u8> {
        let length = u8::try_from(content.len()).unwrap();
        let mut zstd = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, length];
        zstd.extend_from_slice(&((u32::from(length) << 3) | 1).to_le_bytes()[..3]);
        zstd.extend_from_slice(content.as_bytes());
        let mut out = u32::try_from(zstd.len()).unwrap().to_le_bytes().to_vec();
        out.extend(zstd);
        out
    }

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + seconds).unwrap()
    }

    fn response(json: &str) -> MapResponse {
        serde_json::from_str(json).unwrap()
    }

    fn peer(id: u8, key: u8) -> String {
        let key = format!("{key:02x}").repeat(32);
        format!(r#"{{"ID":{id},"Key":"nodekey:{key}","Addresses":["100.64.0.{id}/32"]}}"#)
    }

    fn start() -> Tailnet {
        let mut tailnet = Tailnet::default();
        let first = format!(
            r#"{{"Node":{{"ID":9,"Capabilities":["a-cap"]}},"Peers":[{},{}],"Domain":"d",
            "PacketFilter":[{{"SrcIPs":["*"]}}],"Health":["sick"],
            "DERPMap":{{"HomeParams":{{"RegionScore":{{"1":0.5}}}},
            "Regions":{{"1":{{"RegionID":1}},"2":null}}}}}}"#,
            peer(1, 1),
            peer(2, 2),
        );
        assert!(tailnet.apply(response(&first), at(0)).unwrap());
        tailnet
    }

    fn apply(tailnet: &mut Tailnet, json: &str) -> bool {
        tailnet.apply(response(json), at(0)).unwrap()
    }

    #[test]
    fn a_message_split_across_reads_is_taken_whole_and_a_huge_one_refused() {
        let bytes = message(r#"{"KeepAlive":true}"#);
        let mut received = BytesMut::new();
        for &byte in &bytes[..bytes.len() - 1] {
            received.extend_from_slice(&[byte]);
            assert!(take_frame(&mut received).unwrap().is_none());
        }
        received.extend_from_slice(&bytes[bytes.len() - 1..]);
        let frame = take_frame(&mut received).unwrap().unwrap();
        assert!(decode(&frame).unwrap().keep_alive);
        assert!(received.is_empty());

        let over = u32::try_from(FRAME_LIMIT + 1).unwrap();
        received.extend_from_slice(&over.to_le_bytes());
        assert!(take_frame(&mut received).is_err());
    }

    #[test]
    fn a_message_that_inflates_past_the_limit_is_refused() {
        const BLOCK: u32 = 128 << 10;
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38];
        let blocks = DECODED_LIMIT / u64::from(BLOCK) + 1;
        for block in 0..blocks {
            let header = (BLOCK << 3) | 2 | u32::from(block + 1 == blocks);
            frame.extend_from_slice(&header.to_le_bytes()[..3]);
            frame.push(b' ');
        }
        let Err(NodeError::Retry(error)) = decode(&frame) else {
            panic!("accepted");
        };
        assert!(BudgetExceeded::from_io(&error).is_some(), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_wait_keeps_its_bytes_and_silence_ends_the_poll() {
        let (sender, receiver) = mpsc::unbounded_channel();
        let mut updates = Updates::new(Chunks(receiver));
        let early = message(r#"{"KeepAlive":true}"#);
        let bytes = message(r#"{"Domain":"d"}"#);
        sender.send(Bytes::from(early.clone())).unwrap();
        assert!(updates.next().await.unwrap().keep_alive);
        sender.send(Bytes::copy_from_slice(&bytes[..7])).unwrap();
        let wait = Duration::from_secs(100);
        assert!(tokio::time::timeout(wait, updates.next()).await.is_err());
        sender.send(Bytes::copy_from_slice(&bytes[7..])).unwrap();
        assert_eq!(updates.next().await.unwrap().domain, "d");
        sender.send(Bytes::from(early)).unwrap();
        assert!(updates.next().await.unwrap().keep_alive);

        let began = Instant::now();
        let Err(NodeError::Retry(error)) = updates.next().await else {
            panic!("a message out of nothing");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let waited = began.elapsed();
        assert!(waited >= SILENCE_LIMIT && waited < SILENCE_LIMIT + Duration::from_secs(1));
    }

    #[test]
    fn the_first_response_needs_this_node_and_folds_its_old_capabilities() {
        let mut tailnet = Tailnet::default();
        assert!(tailnet.apply(response("{}"), at(0)).is_err());
        assert!(
            tailnet
                .apply(response(r#"{"KeepAlive":true}"#), at(0))
                .is_ok()
        );
        assert!(start().own.cap_map.contains_key("a-cap"));
    }

    #[test]
    fn an_absent_or_null_field_keeps_and_an_empty_one_clears() {
        let mut tailnet = start();
        assert!(!apply(
            &mut tailnet,
            r#"{"PacketFilter":null,"Health":null,"Peers":null,"Domain":""}"#
        ));
        assert_eq!(tailnet.filters["base"].len(), 1);
        assert_eq!((tailnet.health.len(), tailnet.peers.len()), (1, 2));

        assert!(apply(&mut tailnet, r#"{"PacketFilter":[],"Health":[]}"#));
        assert!(tailnet.filters["base"].is_empty());
        assert!(tailnet.health.is_empty());

        apply(&mut tailnet, r#"{"PacketFilters":{"x":[{}],"y":[]}}"#);
        assert_eq!(tailnet.filters.len(), 3);
        apply(&mut tailnet, r#"{"PacketFilters":{"x":null}}"#);
        assert_eq!(tailnet.filters.len(), 2);
        apply(
            &mut tailnet,
            r#"{"PacketFilter":[{}],"PacketFilters":{"*":null,"z":[]}}"#,
        );
        assert_eq!(tailnet.filters.keys().collect::<Vec<_>>(), ["z"]);

        apply(&mut tailnet, r#"{"DisplayMessages":{"a":{},"b":{}}}"#);
        apply(&mut tailnet, r#"{"DisplayMessages":{"*":null,"c":{}}}"#);
        assert_eq!(tailnet.messages.keys().collect::<Vec<_>>(), ["c"]);
    }

    #[test]
    fn a_partial_relay_map_keeps_what_it_leaves_out() {
        let mut tailnet = start();
        let regions =
            |t: &Tailnet| -> Vec<i64> { t.relays.regions.clone().unwrap().into_keys().collect() };
        let score = |t: &Tailnet| {
            let params = t.relays.home_params.clone().unwrap();
            params.region_score.unwrap()[&1]
        };
        assert_eq!(regions(&tailnet), [1]);

        assert!(!apply(&mut tailnet, r#"{"DERPMap":{"HomeParams":{}}}"#));
        assert!((score(&tailnet) - 0.5).abs() < f64::EPSILON);
        apply(&mut tailnet, r#"{"DERPMap":{"Regions":{"3":{},"1":null}}}"#);
        assert_eq!(regions(&tailnet), [3]);
        assert!((score(&tailnet) - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn a_full_peer_list_ignores_the_delta_fields() {
        let mut tailnet = start();
        let full = format!(r#"{{"Peers":[{}],"PeersRemoved":[3]}}"#, peer(3, 3));
        apply(&mut tailnet, &full);
        assert_eq!(tailnet.peers.keys().collect::<Vec<_>>(), [&3]);
    }

    #[test]
    fn deltas_and_patches_change_only_what_they_name() {
        let mut tailnet = start();
        apply(
            &mut tailnet,
            r#"{"PeersChangedPatch":[{"NodeID":1,"DERPRegion":4,"Online":true,
            "KeyExpiry":"2027-01-15T00:00:00Z","Endpoints":["192.0.2.1:1"]},{"NodeID":77}],
            "PeersRemoved":[2],"OnlineChange":{"2":true}}"#,
        );
        let node = &tailnet.peers[&1];
        assert_eq!((node.home_derp, node.online), (4, Some(true)));
        assert!(node.key_expiry.is_some() && node.endpoints.len() == 1);
        assert_eq!(tailnet.peers.len(), 1);

        apply(
            &mut tailnet,
            r#"{"PeersChangedPatch":[{"NodeID":1,"KeyExpiry":"0001-01-01T00:00:00Z"}],
            "PeerSeenChange":{"1":true}}"#,
        );
        let node = &tailnet.peers[&1];
        assert_eq!((node.key_expiry, node.last_seen), (None, Some(at(0))));
        assert_eq!((node.home_derp, node.endpoints.len()), (4, 1));
        apply(&mut tailnet, r#"{"PeerSeenChange":{"1":false}}"#);
        assert_eq!(tailnet.peers[&1].last_seen, None);
    }

    #[test]
    fn a_patch_may_change_a_key_but_not_to_one_in_use() {
        let mut tailnet = start();
        let new = "07".repeat(32);
        let change = format!(r#"{{"PeersChangedPatch":[{{"NodeID":1,"Key":"nodekey:{new}"}}]}}"#);
        assert!(apply(&mut tailnet, &change));
        assert_eq!(
            tailnet.peers[&1].key,
            Some(NodePublicKey::from_bytes([7; 32]))
        );

        let before = tailnet.peers.clone();
        for clash in [
            format!(r#"{{"Domain":"e","PeersChanged":[{}]}}"#, peer(3, 7)),
            format!(
                r#"{{"Domain":"e","Peers":[{},{}]}}"#,
                peer(3, 5),
                peer(4, 5)
            ),
        ] {
            assert!(tailnet.apply(response(&clash), at(0)).is_err());
            assert_eq!((&tailnet.peers, tailnet.domain.as_str()), (&before, "d"));
        }
        let moved = format!(r#"{{"PeersRemoved":[1],"PeersChanged":[{}]}}"#, peer(3, 7));
        assert!(apply(&mut tailnet, &moved));
    }

    #[test]
    fn the_servers_clock_counts_only_when_it_is_far_off() {
        let mut tailnet = start();
        apply(
            &mut tailnet,
            r#"{"KeepAlive":true,"ControlTime":"2027-01-15T08:00:30Z"}"#,
        );
        assert_eq!(tailnet.clock_ahead, time::Duration::ZERO);
        assert!(apply(
            &mut tailnet,
            r#"{"ControlTime":"2027-01-15T09:00:00Z"}"#
        ));
        assert_eq!(tailnet.clock_ahead, time::Duration::hours(1));
    }

    #[test]
    fn a_pause_the_server_asks_for_has_an_end() {
        let paused = [-1.0, f64::NAN, 0.0, 1.5, 1e9].map(sleep_for);
        let half_more = Duration::from_millis(1500);
        assert_eq!(paused[..3], [Duration::ZERO; 3]);
        assert_eq!(paused[3..], [half_more, MAX_SLEEP]);
    }
}
