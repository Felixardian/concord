use std::sync::Arc;

use bytes::Bytes;
use concord_config::mitm::ScriptBodyMode;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HOST};
use http::{HeaderMap, HeaderValue, Method, StatusCode};

use crate::body::{BodyState, Coding, Content, ExchangeBody, WholeBody, empty, failing, leased};
use crate::body_pool::BodyLease;
use crate::capture::{AnsweredBy, Cap, PHASE_REQUEST, PHASE_RESPONSE};
use crate::exchange::{
    Answer, OutRequest, RULE_SCRIPT, ReplyError, Sent, Target, Verdict, has_response_body,
    set_length,
};
use crate::headers::{
    from_list, is_grpc, parse_header_list, remove_hop_by_hop, script_header, to_list, with_host,
};
use crate::limits::ScriptPermit;
use crate::rewrite::finalize_outbound_headers;
use crate::script::{Script, ScriptInvocation, ScriptRequest, ScriptResponse, ScriptResult};
use crate::session::{Session, SessionDial};
use crate::shortage::{Shortage, Unrun};
use crate::target::TargetUrl;

/// A body read whole for a script, and the trailers that followed it.
#[derive(Default)]
struct ScriptBody {
    data: Bytes,
    trailers: Option<HeaderMap>,
    /// The body as it came, which is sent unless the script changes the decoded `data`.
    encoded: Option<Encoded>,
}

struct Encoded {
    wire: Bytes,
    coding: HeaderValue,
}

impl ScriptBody {
    fn of(
        whole: &mut WholeBody,
        headers: &mut HeaderMap,
        mode: ScriptBodyMode,
    ) -> Option<ScriptBody> {
        let data = whole.content.decoded();
        if mode == ScriptBodyMode::Text && simdutf8::basic::from_utf8(&data).is_err() {
            return None;
        }
        let mut encoded = None;
        if let Content::Encoded { wire, .. } = &whole.content {
            let mut sent = headers.clone();
            remove_hop_by_hop(&mut sent);
            encoded = sent.remove(CONTENT_ENCODING).map(|coding| Encoded {
                wire: wire.clone(),
                coding,
            });
            // A coding that `Connection` names is never sent, so the body goes on without it.
            if encoded.is_none() {
                headers.remove(CONTENT_ENCODING);
                whole.content = Content::Plain(data.clone());
            }
        }
        let bare = whole.trailers.as_ref().is_none_or(HeaderMap::is_empty);
        whole.length = bare.then_some(whole.content.wire().len() as u64);
        Some(ScriptBody {
            data,
            trailers: whole.trailers.clone(),
            encoded,
        })
    }

    /// The head that goes with `data`, where `headers` go with the body as it came.
    fn head(&self, headers: &HeaderMap) -> HeaderMap {
        let mut head = headers.clone();
        if self.encoded.is_some() {
            head.remove(CONTENT_ENCODING);
            if let Some(length) = head.get_mut(CONTENT_LENGTH) {
                *length = self.data.len().into();
            }
        }
        head
    }

    /// Handing an encoded body back byte for byte does not change it.
    fn changed_by(&self, returned: &[u8]) -> bool {
        self.encoded.is_none() || self.data != returned
    }
}

impl Encoded {
    /// Whether the body goes on as it came under `head`, which the script gave without changing
    /// the body and which then names its coding again. A coding of the script's own is for the
    /// bytes it read.
    fn goes_on_under(&self, head: &mut HeaderMap) -> bool {
        let goes_on = !head.contains_key(CONTENT_ENCODING);
        if goes_on {
            head.insert(CONTENT_ENCODING, self.coding.clone());
        }
        goes_on
    }
}

fn non_empty(data: &Bytes) -> Option<Bytes> {
    (!data.is_empty()).then(|| data.clone())
}

fn script_answer(answer: ScriptResponse) -> Answer {
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    Answer {
        status,
        headers: script_header(from_list(&answer.header)),
        body: answer.body.unwrap_or_default(),
    }
}

impl Session {
    /// Leaves what it was to change as it was when the script fails, runs out
    /// of time, finds no slot within its timeout or is paused for memory.
    async fn run_script(
        &self,
        script: &Script,
        address: &str,
        invocation: ScriptInvocation,
        cap: &Cap,
        phase: &str,
    ) -> Option<(ScriptResult, Arc<ScriptPermit>)> {
        match self.core.invoke(script, invocation).await {
            Ok(ran) => Some(ran),
            Err(Unrun::Short(why)) => {
                self.left_undone(cap, phase, why, &script.label(), address);
                None
            }
            Err(Unrun::Failed(err)) => {
                tracing::warn!("[MITM] {} on {address}: {err}", script.label());
                None
            }
        }
    }

    fn script_ran(
        &self,
        applied: Result<(), Shortage>,
        script: &Script,
        address: &str,
        cap: &Cap,
        phase: &str,
    ) {
        match applied {
            Ok(()) => cap.note("script", phase, &script.name, script.module.as_deref()),
            Err(why) => self.left_undone(cap, phase, why, &script.label(), address),
        }
    }

    fn base_invocation(self: &Arc<Self>, target: &Target) -> ScriptInvocation {
        let mut invocation = ScriptInvocation::base(Arc::new(SessionDial {
            session: self.clone(),
        }));
        invocation.connection = target
            .cap
            .connection()
            .or_else(|| self.opened_for(&target.url.host, target.url.port));
        invocation.exchange = target.cap.exchange();
        invocation
    }

    pub(crate) async fn run_request_script(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        script: &Arc<Script>,
    ) -> Verdict {
        if target.http1 {
            return Verdict::Send;
        }
        let address = out.url.raw.clone();
        if let Err(why) = self.core.check_script_pressure(script.kind) {
            self.left_undone(&target.cap, PHASE_REQUEST, why, &script.label(), &address);
            return Verdict::Send;
        }
        let read = if script.requires_body && !out.streamed {
            let record = (&target.cap, PHASE_REQUEST);
            let (headers, body) = (&mut out.headers, &mut out.body);
            let read = self.buffer_for_script(script, &address, record, headers, body);
            let Some(read) = read.await else {
                return Verdict::Send;
            };
            Some(read)
        } else {
            None
        };
        finalize_outbound_headers(&mut out.headers, &out.body);
        let seen = seen_head(&out.headers, read.as_ref());
        let request = ScriptRequest {
            id: target.request_id(),
            url: out.url.raw.clone(),
            method: out.method.to_string(),
            header: with_host(&seen, &out.host_header()),
            body: read.as_ref().and_then(|read| non_empty(&read.data)),
        };
        let mut invocation = self.base_invocation(target);
        invocation.request = Some(request);
        let Some((mut result, _slot)) = self
            .run_script(script, &address, invocation, &target.cap, PHASE_REQUEST)
            .await
        else {
            return Verdict::Send;
        };
        let ran = |applied, target: &Target| {
            self.script_ran(applied, script, &address, &target.cap, PHASE_REQUEST);
        };
        if result.abort {
            ran(Ok(()), target);
            self.answered(target, AnsweredBy::Script, RULE_SCRIPT, &script.name);
            tracing::info!("[MITM] {} aborted {address}", script.label());
            return Verdict::Abort;
        }
        if let Some(response) = result.response.take() {
            let mut answer = script_answer(response);
            let carries = has_response_body(&target.method, answer.status);
            let mut lease = BodyLease::empty(self.core.shared.bodies.clone());
            let applied = lease.cover(if carries { answer.body.len() } else { 0 });
            ran(applied, target);
            if applied.is_err() {
                return Verdict::Send;
            }
            answer.body = leased(answer.body, lease);
            self.answered(target, AnsweredBy::Script, RULE_SCRIPT, &script.name);
            tracing::info!("[MITM] {} answered {address}", script.label());
            return Verdict::Answer(answer);
        }
        match apply_request_script_result(out, script, &address, read, &seen, result) {
            Ok(verdict) => {
                ran(Ok(()), target);
                verdict
            }
            Err(why) => {
                ran(Err(why), target);
                Verdict::Send
            }
        }
    }

    pub(crate) async fn run_response_script(
        self: &Arc<Self>,
        head: &mut http::response::Parts,
        body: &mut ExchangeBody,
        sent: &Sent,
        target: &mut Target,
        script: &Arc<Script>,
    ) -> Result<(), ReplyError> {
        let address = &sent.url.raw;
        if let Err(why) = self.core.check_script_pressure(script.kind) {
            self.left_undone(&target.cap, PHASE_RESPONSE, why, &script.label(), address);
            return Ok(());
        }
        let read = if script.requires_body {
            let record = (&target.cap, PHASE_RESPONSE);
            let read = self.buffer_for_script(script, address, record, &mut head.headers, body);
            let Some(read) = read.await else {
                return Ok(());
            };
            Some(read)
        } else {
            None
        };
        finalize_outbound_headers(&mut head.headers, body);
        let request = ScriptRequest {
            id: target.request_id(),
            url: sent.url.raw.clone(),
            method: sent.method.to_string(),
            header: with_host(&sent.headers, &sent.host),
            body: None,
        };
        let response = ScriptResponse {
            status: head.status.as_u16(),
            header: to_list(&seen_head(&head.headers, read.as_ref())),
            body: read.as_ref().and_then(|read| non_empty(&read.data)),
            trailers: read
                .as_ref()
                .and_then(|read| read.trailers.as_ref().map(to_list)),
        };
        let mut invocation = self.base_invocation(target);
        invocation.request = Some(request);
        invocation.response = Some(response);
        let Some((result, _slot)) = self
            .run_script(script, address, invocation, &target.cap, PHASE_RESPONSE)
            .await
        else {
            return Ok(());
        };
        let applied =
            apply_response_script_result(head, body, &target.method, address, script, read, result);
        let ran = applied.as_ref().map_or(Ok(()), |applied| *applied);
        self.script_ran(ran, script, address, &target.cap, PHASE_RESPONSE);
        applied.map(drop)
    }

    /// Reads the body for a script that requires it, or leaves it to go on and the script
    /// unrun when the body is too large, cannot be decoded or is not text for a script that
    /// takes text.
    async fn buffer_for_script(
        &self,
        script: &Script,
        address: &str,
        (cap, phase): (&Cap, &str),
        headers: &mut HeaderMap,
        body: &mut ExchangeBody,
    ) -> Option<ScriptBody> {
        let skip = |why| self.left_undone(cap, phase, why, &script.label(), address);
        match body.state {
            // A failed rewrite's replay goes on as it came, however little it holds.
            BodyState::Sealed(_) => {
                skip(Shortage::Rewrite);
                return None;
            }
            _ if body.is_empty() => return Some(ScriptBody::default()),
            _ => {}
        }
        if is_grpc(headers) && script.body_mode == ScriptBodyMode::Text {
            return None;
        }
        let limit = script.body_limit(&self.core.config.limits);
        let most = u64::try_from(limit).unwrap_or(0);
        match &mut body.state {
            BodyState::Open(source) => {
                let length = source.length;
                let Some(coding) = Coding::for_body(headers, length, most) else {
                    skip(Shortage::Size);
                    return None;
                };
                let lease = &mut source.lease;
                if let Err(why) = self.top_up_body_lease(lease, coding, length, limit).await {
                    skip(why);
                    return None;
                }
                match body.read_whole(coding, limit).await {
                    Ok(Ok(whole)) => body.state = BodyState::Whole(whole),
                    Ok(Err(why)) => {
                        skip(why);
                        return None;
                    }
                    Err(err) => body.set_stream(failing(err), None),
                }
            }
            BodyState::Whole(whole) if whole.content.bytes().len() as u64 > most => {
                skip(Shortage::Size);
                return None;
            }
            BodyState::Whole(_) | BodyState::Sealed(_) => {}
        }
        let BodyState::Whole(whole) = &mut body.state else {
            return None;
        };
        ScriptBody::of(whole, headers, script.body_mode)
    }
}

fn seen_head(headers: &HeaderMap, read: Option<&ScriptBody>) -> HeaderMap {
    read.map_or_else(|| headers.clone(), |read| read.head(headers))
}

/// Applies nothing when there is no room for the body it returned; `seen` is what it was given.
fn apply_request_script_result(
    out: &mut OutRequest,
    script: &Script,
    address: &str,
    read: Option<ScriptBody>,
    seen: &HeaderMap,
    result: ScriptResult,
) -> Result<Verdict, Shortage> {
    let unread = read.is_none();
    let (mut needed, mut replacement, mut encoded) = (0, None, None);
    if let Some(read) = read {
        let mut data = result
            .body
            .filter(|body| read.changed_by(body))
            .map(Bytes::from);
        if data.is_none() && result.header.is_some() && read.encoded.is_some() {
            encoded = read.encoded;
            data = Some(read.data);
        }
        if let Some(data) = data {
            needed = data.len();
            let mut body = ExchangeBody::open(empty(), None, out.body.lease_mut().sibling());
            body.replace(data, read.trailers);
            replacement = Some(body);
        }
    }
    let mut head = None;
    if let Some(list) = &result.header {
        let (given, invalid_framing) = parse_header_list(list);
        let mut header = script_head(given.clone(), unread.then_some(&out.headers));
        let script_host = header
            .remove(HOST)
            .and_then(|value| value.to_str().ok().map(str::to_string))
            .filter(|host| !host.is_empty());
        let length = frame_script_head(&mut header, replacement.as_ref().unwrap_or(&out.body));
        if invalid_framing || ambiguous_framing(&given, seen, length) {
            tracing::warn!(
                "[MITM] {} framed {address} ambiguously; the request is rejected",
                script.label()
            );
            return Ok(Verdict::Abort);
        }
        if encoded.is_some_and(|encoded| encoded.goes_on_under(&mut header)) {
            finalize_outbound_headers(&mut header, &out.body);
            replacement = None;
        }
        head = Some((header, script_host));
    }
    out.body.lease_mut().cover(needed)?;
    let mut changed = replacement.is_some() || head.is_some();
    if !result.url.is_empty() {
        match TargetUrl::parse_http(&result.url) {
            Some(rewritten) => {
                out.url = rewritten;
                changed = true;
            }
            None => tracing::warn!(
                "[MITM] {} gave {:?} for {address}, which is not an http or https URL",
                script.label(),
                result.url
            ),
        }
    }
    if let Some(mut body) = replacement {
        out.headers.remove(CONTENT_ENCODING);
        std::mem::swap(body.lease_mut(), out.body.lease_mut());
        out.body = body;
    }
    if let Some((header, script_host)) = head {
        out.host = script_host.or(out.host.take());
        out.headers = header;
    }
    if changed {
        tracing::info!("[MITM] {} rewrote the request of {address}", script.label());
    }
    Ok(Verdict::Send)
}

/// Whether the framing `given` fails to frame a body of `length` in one way. Handed back
/// whole as the script saw it, it is not framing the script gave.
fn ambiguous_framing(given: &HeaderMap, seen: &HeaderMap, length: Option<u64>) -> bool {
    use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
    let mut matches_length = true;
    for value in given.get_all(CONTENT_LENGTH) {
        let Some(stated) = value
            .to_str()
            .ok()
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse().ok())
        else {
            return true;
        };
        matches_length &= Some(stated) == length;
    }
    let mut framing = [CONTENT_LENGTH, TRANSFER_ENCODING].into_iter();
    if framing.all(|name| given.get_all(&name).iter().eq(seen.get_all(&name))) {
        return false;
    }
    let mut codings = given.get_all(TRANSFER_ENCODING).iter();
    match (codings.next(), codings.next()) {
        (None, _) => !matches_length,
        (Some(only), None) => {
            length.is_some()
                || given.contains_key(CONTENT_LENGTH)
                || !only.as_bytes().eq_ignore_ascii_case(b"chunked")
        }
        _ => true,
    }
}

/// The head that takes the place of one with a script's: `unread` is the replaced one over a
/// body the script did not read, which still says how that body is encoded and how long it is,
/// as far as it may be passed on.
fn script_head(mut given: HeaderMap, unread: Option<&HeaderMap>) -> HeaderMap {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, TRAILER};
    let mut kept = unread.cloned().unwrap_or_default();
    remove_hop_by_hop(&mut kept);
    given.remove(CONTENT_LENGTH);
    for name in [CONTENT_ENCODING, CONTENT_LENGTH, TRAILER] {
        if !given.contains_key(&name) {
            for value in kept.get_all(&name) {
                given.append(&name, value.clone());
            }
        }
    }
    remove_hop_by_hop(&mut given);
    given
}

/// Frames a script's head for `body` and returns the length it states, `None` when the body
/// goes out without one.
fn frame_script_head(header: &mut HeaderMap, body: &ExchangeBody) -> Option<u64> {
    set_length(header, body.length());
    finalize_outbound_headers(header, body);
    body.length()
        .filter(|_| header.contains_key(CONTENT_LENGTH))
}

fn apply_response_script_result(
    head: &mut http::response::Parts,
    body: &mut ExchangeBody,
    asked: &Method,
    address: &str,
    script: &Script,
    mut read: Option<ScriptBody>,
    mut result: ScriptResult,
) -> Result<Result<(), Shortage>, ReplyError> {
    if result.abort {
        tracing::info!(
            "[MITM] {} aborted the response of {address}",
            script.label()
        );
        return Err(ReplyError::Abort);
    }
    if result.body.is_some() && !script.requires_body {
        tracing::warn!(
            "[MITM] {} returned a body without requires-body; the response of {address} is aborted",
            script.label()
        );
        return Err(ReplyError::Abort);
    }
    let status = StatusCode::from_u16(result.status).ok();
    if status.is_none() && result.status != 0 {
        tracing::warn!(
            "[MITM] {} gave status {} for {address}",
            script.label(),
            result.status
        );
    }
    let carries = has_response_body(asked, status.unwrap_or(head.status));
    if carries && let Some(read) = &read {
        result.body = result.body.filter(|body| read.changed_by(body));
    }
    let sent = result.body.as_ref().filter(|_| carries);
    if let Err(why) = body.lease_mut().cover(sent.map_or(0, Vec::len)) {
        return Ok(Err(why));
    }
    let mut changed = status.is_some();
    head.status = status.unwrap_or(head.status);
    if carries && result.body.is_some() {
        head.headers.remove(CONTENT_ENCODING);
    }
    let encoded = read.as_mut().and_then(|read| read.encoded.take());
    let mut encoded = encoded.filter(|_| result.body.is_none());
    if let Some(list) = &result.header {
        // A body known to be empty was read without taking anything the head describes.
        let unread = (read.is_none() || body.is_spent()).then_some(&head.headers);
        head.headers = script_head(from_list(list), unread);
        encoded = encoded.filter(|encoded| encoded.goes_on_under(&mut head.headers));
        changed = true;
    }
    if !carries {
        if result.body.is_some() {
            // How long what this answer only stands for would be is not known.
            head.headers.remove(CONTENT_LENGTH);
            body.set_stream(empty(), None);
            changed = true;
        }
    } else if let Some(read) = read {
        changed |= result.body.is_some() || result.trailers.is_some();
        let data = match (result.body, encoded) {
            (Some(data), _) => data.into(),
            (None, Some(encoded)) => encoded.wire,
            (None, None) => read.data,
        };
        let trailers = match &result.trailers {
            Some(list) => Some(from_list(list)).filter(|map| !map.is_empty()),
            None => read.trailers,
        };
        body.replace(data, trailers);
    }
    if changed {
        tracing::info!(
            "[MITM] {} rewrote the response of {address}",
            script.label()
        );
    }
    Ok(Ok(()))
}

#[cfg(test)]
#[path = "session_script_tests.rs"]
mod tests;
