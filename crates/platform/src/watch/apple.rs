use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::{null, null_mut};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

const GONE: u32 = libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE;
const CHANGED: u32 = libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_ATTRIB;

pub(super) const NAMED: bool = false;

pub(super) struct Source {
    queue: AsyncFd<OwnedFd>,
    dir: File,
}

fn open(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_EVTONLY).open(path)
}

fn event(ident: usize, fflags: u32) -> libc::kevent {
    libc::kevent {
        ident,
        filter: libc::EVFILT_VNODE,
        flags: libc::EV_ADD | libc::EV_CLEAR,
        fflags,
        data: 0,
        udata: null_mut(),
    }
}

/// Lasts until `file` is closed.
fn watch(queue: &OwnedFd, file: &File) -> io::Result<()> {
    let add = event(file.as_raw_fd() as usize, GONE | CHANGED);
    // SAFETY: both descriptors are open, `add` is one event and none are asked for.
    let added = unsafe { libc::kevent(queue.as_raw_fd(), &add, 1, null_mut(), 0, null()) };
    if added < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Source {
    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        let dir = open(dir)?;
        // SAFETY: takes no arguments.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        watch(&queue, &dir)?;
        // SAFETY: an `OwnedFd` keeps its descriptor open until it is dropped.
        let queue = unsafe { AsyncFd::register_with_interest(queue, Interest::READABLE) };
        Ok(Source { queue: queue?, dir })
    }

    /// Reports writes into the file, given with its inode, for as long as it is held.
    pub(super) fn follow(&self, path: &Path) -> io::Result<(u64, File)> {
        let file = open(path)?;
        watch(self.queue.get_ref(), &file)?;
        Ok((file.metadata()?.ino(), file))
    }

    pub(super) async fn next(&self, changed: impl Fn(Option<&OsStr>)) -> io::Result<()> {
        let report = |queue: &OwnedFd| self.report(queue);
        self.queue.async_io(Interest::READABLE, report).await?;
        changed(None);
        Ok(())
    }

    fn report(&self, queue: &OwnedFd) -> io::Result<()> {
        let mut events = [event(0, 0); 16];
        let now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let (room, len) = (events.as_mut_ptr(), events.len() as libc::c_int);
        // SAFETY: the queue is open, `room` holds `len` events and `now` outlives the call.
        let taken = unsafe { libc::kevent(queue.as_raw_fd(), null(), 0, room, len, &now) };
        let taken = usize::try_from(taken).map_err(|_| io::Error::last_os_error())?;
        if taken == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let dir = self.dir.as_raw_fd() as usize;
        let gone = |event: &libc::kevent| event.ident == dir && event.fflags & GONE != 0;
        if events.iter().take(taken).any(gone) {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(())
    }
}
