use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

const CHANGED: u32 = libc::IN_MODIFY | libc::IN_MOVED_TO | libc::IN_CREATE;
/// `IN_IGNORED` follows a deletion and an unmount. An overflowed queue may have dropped any of them.
const GONE: u32 = libc::IN_MOVE_SELF | libc::IN_IGNORED | libc::IN_Q_OVERFLOW;

/// Whether an event says which file it is about.
pub(super) const NAMED: bool = true;

pub(super) struct Source(AsyncFd<File>);

impl Source {
    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        let dir = CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: takes no pointers.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let inotify = unsafe { File::from_raw_fd(fd) };
        let mask = CHANGED | libc::IN_MOVE_SELF | libc::IN_ONLYDIR;
        // SAFETY: the descriptor is open and `dir` ends in a NUL.
        if unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), dir.as_ptr(), mask) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a `File` keeps the one descriptor it owns open until it is dropped.
        let inotify = unsafe { AsyncFd::register_with_interest(inotify, Interest::READABLE) };
        Ok(Source(inotify?))
    }

    pub(super) async fn next(&self, changed: impl Fn(Option<&OsStr>)) -> io::Result<()> {
        self.0
            .async_io(Interest::READABLE, |inotify| report(inotify, &changed))
            .await
    }
}

fn report(mut inotify: &File, changed: &impl Fn(Option<&OsStr>)) -> io::Result<()> {
    let mut buf = [0; 4096];
    let len = inotify.read(&mut buf)?;
    let mut rest = &buf[..len];
    while let Some((head, tail)) = rest.split_first_chunk::<{ size_of::<libc::inotify_event>() }>()
    {
        // SAFETY: `head` is as long as the event, whose fields are integers.
        let event = unsafe { head.as_ptr().cast::<libc::inotify_event>().read_unaligned() };
        let Some((name, next)) = tail.split_at_checked(event.len as usize) else {
            break;
        };
        rest = next;
        if event.mask & GONE != 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        let name = name.split(|byte| *byte == 0).next();
        changed(name.map(OsStr::from_bytes));
    }
    Ok(())
}
