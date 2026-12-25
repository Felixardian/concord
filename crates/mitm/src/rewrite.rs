use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, TRAILER};
use http::{HeaderMap, HeaderValue};

use crate::body::{BodyState, Coding, Content, ExchangeBody, ResumedBody, WholeBody};
use crate::body_pool::{BodyLease, reserve_charged};
use crate::exchange::set_length;
use crate::limits::{BODY_WAIT, JqGate};
use crate::rules::{BodyRewrite, RuleRewrite};
use crate::shortage::{BODY_COPIES, Room, Shortage, fits};

/// A rewrite's lease as seen by a buffer that is grown while `held` bytes of other
/// buffers stay alive.
pub(crate) struct Charge<'a> {
    pub(crate) held: usize,
    pub(crate) lease: &'a mut BodyLease,
}

impl Charge<'_> {
    pub(crate) fn ensure(&mut self, needed: usize) -> bool {
        self.lease.ensure(self.held.saturating_add(needed))
    }
}

/// Shared capacity-capped string builder used by both regex and jq rewriters so output length
/// and buffer capacity never exceed `max`, and every capacity expansion charges `lease` first.
pub(crate) struct BoundedText<'a> {
    buf: Vec<u8>,
    max: usize,
    lease: Option<Charge<'a>>,
}

impl<'a> BoundedText<'a> {
    pub(crate) fn new(initial: usize, max: usize, mut lease: Charge<'a>) -> Result<Self, Shortage> {
        let initial = initial.min(max);
        if initial > 0 && !lease.ensure(initial) {
            return Err(Shortage::Bodies);
        }
        Ok(Self {
            buf: Vec::with_capacity(initial),
            max,
            lease: Some(lease),
        })
    }

    /// Unbudgeted builder strictly for HTTP header/URL regex replacement (never body text).
    pub(crate) fn for_header(initial: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial),
            max: usize::MAX,
            lease: None,
        }
    }

    pub(crate) fn ensure_extra(&mut self, extra: usize) -> Result<(), Shortage> {
        let next = self.buf.len().checked_add(extra).ok_or(Shortage::Size)?;
        if next > self.max {
            return Err(Shortage::Size);
        }
        if next > self.buf.capacity()
            && !reserve_charged(&mut self.buf, next, self.max, |target| {
                self.lease.as_mut().is_none_or(|lease| lease.ensure(target))
            })
        {
            return Err(Shortage::Bodies);
        }
        Ok(())
    }

    pub(crate) fn push_str(&mut self, text: &str) -> Result<(), Shortage> {
        self.ensure_extra(text.len())?;
        self.buf.extend_from_slice(text.as_bytes());
        Ok(())
    }

    pub(crate) fn push(&mut self, ch: char) -> Result<(), Shortage> {
        let mut encoded = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut encoded))
    }

    pub(crate) fn into_string(self) -> String {
        String::from_utf8(self.buf).unwrap_or_default()
    }
}

pub(crate) enum RewriteOutcome {
    Unchanged(Content),
    Rewritten(Bytes),
}

/// Runs every rule over `content` under `lease`, which comes back with what the run took.
pub(crate) fn apply_rules(
    content: Content,
    rules: &[Arc<BodyRewrite>],
    max_bytes: usize,
    mut lease: BodyLease,
) -> Result<(RewriteOutcome, BodyLease), Shortage> {
    enum Input {
        Original(Content),
        Rewritten(String),
    }
    let wire = content.wire().len();
    let mut input = Input::Original(content);
    for rule in rules {
        // The text, and the capacity of its buffer when that is not the wire's.
        let (text, held) = match &input {
            Input::Original(content) => {
                let Ok(text) = std::str::from_utf8(content.bytes()) else {
                    break;
                };
                let held = match content {
                    Content::Plain(_) => 0,
                    Content::Encoded { decoded, .. } => decoded.len(),
                };
                (text, held)
            }
            Input::Rewritten(text) => (text.as_str(), text.capacity()),
        };
        let charge = Charge {
            held: wire + held,
            lease: &mut lease,
        };
        match rule.apply(text, max_bytes, charge) {
            RuleRewrite::Unchanged => {}
            RuleRewrite::Rewritten(next) => input = Input::Rewritten(next),
            RuleRewrite::Overflow(why) => return Err(why),
        }
    }
    let outcome = match input {
        Input::Rewritten(out) => RewriteOutcome::Rewritten(Bytes::from(out)),
        Input::Original(content) => RewriteOutcome::Unchanged(content),
    };
    Ok((outcome, lease))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rewrite {
    Changed,
    Kept,
    Undone(Shortage),
}

pub(crate) struct RewriteInput {
    pub limit: i64,
    pub rules: Vec<Arc<BodyRewrite>>,
    pub coding: Coding,
}

/// What a rewrite is admitted by and where it runs.
pub(crate) struct RewriteEnv<'a> {
    pub jq: &'a JqGate,
    pub room: &'a Room,
    pub tasks: &'a concord_common::Tasks,
}

/// Makes `headers` say how `body` goes out. A body read to its end declares by name exactly the
/// trailers it brought and, without any, states its length when it has one. One still unread
/// keeps the head it has, less a length beside a declared trailer, and declares none once the
/// wire has ended without them. The send path runs it after `remove_hop_by_hop`, which may take
/// a declaration out, and hands the head to [`ExchangeBody::into_body`].
pub(crate) fn finalize_outbound_headers(headers: &mut HeaderMap, body: &ExchangeBody) {
    let read = body.trailers();
    if read.is_some() || body.is_spent() {
        headers.remove(TRAILER);
        for name in read.flatten().into_iter().flat_map(HeaderMap::keys) {
            headers.append(TRAILER, HeaderValue::from_name(name.clone()));
        }
    }
    if headers.contains_key(TRAILER) {
        set_length(headers, None);
    } else if read.is_some() {
        set_length(headers, body.length());
    }
}

/// Reads `body` whole and runs all rules off-runtime within `budget`; `Changed` when a rule
/// changed it. Any rule overflow, no room for a jq run, or timeout discards all partial
/// rewrites and leaves it [`BodyState::Sealed`]: the original wire bytes, `Content-Encoding`,
/// length or chunked framing, and trailers go on, in DATA frames that may be joined. A `Trailer`
/// declaring fields that never came goes, as do hop-by-hop fields, a `Content-Encoding` that
/// `Connection` names among them.
pub(crate) async fn rewrite_body(
    headers: &mut HeaderMap,
    body: &mut ExchangeBody,
    input: RewriteInput,
    env: RewriteEnv<'_>,
    budget: std::time::Duration,
) -> io::Result<Rewrite> {
    let WholeBody {
        content,
        trailers,
        length,
        lease,
    } = match body.read_whole(input.coding, input.limit).await? {
        Ok(whole) => whole,
        Err(why) => return Ok(Rewrite::Undone(why)),
    };
    let wire = content.wire().clone();
    let trailers = trailers.filter(|t| !t.is_empty());
    let length = trailers.is_none().then_some(length).flatten();
    let was_encoded = matches!(content, Content::Encoded { .. });
    let max_bytes = usize::try_from(input.limit).unwrap_or(0);
    // A run that outlives its budget keeps its share of the quota until it returns; `lease`
    // goes on covering the wire bytes that are sent in its place.
    let done =
        run_work_off_runtime(content, input.rules, max_bytes, lease.clone(), env, budget).await;
    match done {
        Ok((RewriteOutcome::Rewritten(data), grown)) => {
            if was_encoded {
                headers.remove(CONTENT_ENCODING);
            }
            *body.lease_mut() = grown;
            body.replace(data, trailers);
            Ok(Rewrite::Changed)
        }
        Ok((RewriteOutcome::Unchanged(content), grown)) => {
            body.state = BodyState::Whole(WholeBody {
                content,
                trailers,
                length,
                lease: grown,
            });
            Ok(Rewrite::Kept)
        }
        Err(why) => {
            let replay = ResumedBody::from_buffered(wire, lease, trailers, length);
            body.state = BodyState::Sealed(replay);
            Ok(Rewrite::Undone(why))
        }
    }
}

/// Runs [`apply_rules`] off-runtime, where it owns `content` and `lease` until it returns.
/// Any chain containing a `jq` rule is admitted by `jq`, with room for the parse tree of
/// `content`, and runs on a dedicated `"mitm-jq"` thread with an explicit
/// [`crate::jq::JQ_THREAD_STACK_BYTES`] stack. Timing out abandons waiting only; both `BodyLease`
/// permits and the `jq` permit remain held inside the thread until it exits.
pub(crate) async fn run_work_off_runtime(
    content: Content,
    rules: Vec<Arc<BodyRewrite>>,
    max_bytes: usize,
    lease: BodyLease,
    env: RewriteEnv<'_>,
    budget: std::time::Duration,
) -> Result<(RewriteOutcome, BodyLease), Shortage> {
    let jq_tree = if rules.iter().any(|rule| rule.uses_jq()) {
        Some(crate::jq::tree_estimate(content.bytes()).await)
    } else {
        None
    };
    let copies = content.bytes().len().saturating_mul(BODY_COPIES);
    let work = move || apply_rules(content, &rules, max_bytes, lease);
    let result = if let Some(tree) = jq_tree {
        let wait = budget.min(BODY_WAIT);
        let jq_permit = env.jq.enter(tree, wait).await.ok_or(Shortage::Turn)?;
        if !fits(env.room.left(), copies.saturating_add(tree)) {
            return Err(Shortage::Memory);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("mitm-jq".to_string())
            .stack_size(crate::jq::JQ_THREAD_STACK_BYTES)
            .spawn(move || {
                let _jq_permit = jq_permit;
                let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)));
            });
        if let Err(err) = spawned {
            tracing::warn!("[MITM] failed to start jq evaluation thread: {err}");
            return Err(Shortage::Failed);
        }
        tokio::time::timeout(budget, rx).await.map(|r| match r {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(_)) => Err("a jq body rewrite panicked".to_string()),
            Err(_) => Err("a jq body rewrite ended unexpectedly".to_string()),
        })
    } else {
        if !fits(env.room.left(), copies) {
            return Err(Shortage::Memory);
        }
        let task = env.tasks.spawn_blocking(work);
        tokio::time::timeout(budget, task)
            .await
            .map(|r| r.map_err(|err| format!("a body rewrite failed: {err}")))
    };
    match result {
        Ok(Ok(done)) => done,
        Ok(Err(msg)) => {
            tracing::warn!("[MITM] {msg}");
            Err(Shortage::Failed)
        }
        Err(_) => Err(Shortage::Time),
    }
}
