use std::io;

use concord_common::{Attached, BoxStream, IoSide};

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

fn duplicate(socket: &tokio::net::TcpStream) -> io::Result<tokio::net::TcpStream> {
    let copy = crate::duplicate_tcp_std(socket)?;
    copy.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(copy)
}
