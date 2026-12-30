use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::{Attached, BoxStream, IoSide};
use tokio::time::{Instant, Sleep, sleep};

use super::{ATTACHED_REPORT, Half, Meter, RelayEnd};

pub(super) enum Attach {
    Taken(Box<dyn Attached>, bool),
    NotNow,
    Never,
}

/// Hands the bare socket on one side to the user-space stack on the other; the flag says
/// whether the stack is `a`.
pub(super) fn attach(a: &mut Option<BoxStream>, b: &mut Option<BoxStream>) -> Attach {
    let (stack, original, stack_first) = if bare(b) {
        (a, b, true)
    } else if bare(a) {
        (b, a, false)
    } else {
        return Attach::NotNow;
    };
    let Some(stack) = stack.as_deref_mut() else {
        return Attach::NotNow;
    };
    let Some(direct) = stack.direct() else {
        return Attach::NotNow;
    };
    let Some(stream) = original.take() else {
        return Attach::NotNow;
    };
    let socket = match stream.into_tcp() {
        Ok(socket) => socket,
        Err(stream) => {
            *original = Some(stream);
            return Attach::Never;
        }
    };
    let copy = match duplicate(socket.stream()) {
        Ok(copy) => copy,
        Err(_) => {
            *original = Some(Box::new(socket));
            return Attach::Never;
        }
    };
    let mut copy = Some(socket.share_guard(copy));
    if let Some(handle) = direct.attach_owned(&mut copy) {
        debug_assert!(copy.is_none(), "accepted attachments take the socket");
        return Attach::Taken(handle, stack_first);
    }
    *original = Some(Box::new(socket));
    Attach::Never
}

fn bare(stream: &Option<BoxStream>) -> bool {
    let both = [IoSide::Read, IoSide::Write];
    let stream = stream.as_deref();
    stream.is_some_and(|stream| both.iter().all(|side| stream.tcp(*side).is_some()))
}

pub(super) struct Handover {
    pub handle: Box<dyn Attached>,
    pub stack_first: bool,
    /// Upload and download the copy path moved before the stack took the socket.
    pub base: (u64, u64),
    /// `None` once a whole period moved nothing: the stack then wakes the relay instead.
    pub ticker: Option<Pin<Box<Sleep>>>,
    pub moved: bool,
}

impl Handover {
    /// What the connection moved since the last report, as upload and download.
    pub fn report(&self, up: &mut Half, down: &mut Half, meter: &dyn Meter) -> bool {
        let (to_socket, from_socket) = self.handle.moved();
        let (moved_up, moved_down) = if self.stack_first {
            (to_socket, from_socket)
        } else {
            (from_socket, to_socket)
        };
        let (upload, download) = (self.base.0 + moved_up, self.base.1 + moved_down);
        let (new_up, new_down) = (
            upload.saturating_sub(up.total),
            download.saturating_sub(down.total),
        );
        if new_up > 0 {
            meter.on_upload(new_up);
        }
        if new_down > 0 {
            meter.on_reported_download(new_down);
        }
        up.total = upload;
        down.total = download;
        new_up > 0 || new_down > 0
    }

    pub fn poll_report(
        &mut self,
        cx: &mut Context<'_>,
        up: &mut Half,
        down: &mut Half,
        meter: &dyn Meter,
    ) -> Poll<RelayEnd> {
        loop {
            if let Some(tick) = self.ticker.as_mut() {
                ready!(tick.as_mut().poll(cx));
                if std::mem::take(&mut self.moved) {
                    tick.as_mut().reset(Instant::now() + ATTACHED_REPORT);
                    continue;
                }
                self.ticker = None;
            }
            if !self.moved {
                self.handle.wake_on_move();
                self.moved = self.report(up, down, meter);
            }
            if !std::mem::take(&mut self.moved) {
                return Poll::Pending;
            }
            self.ticker = Some(Box::pin(sleep(ATTACHED_REPORT)));
        }
    }
}

fn duplicate(socket: &tokio::net::TcpStream) -> io::Result<tokio::net::TcpStream> {
    let copy = crate::duplicate_tcp_std(socket)?;
    copy.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(copy)
}
