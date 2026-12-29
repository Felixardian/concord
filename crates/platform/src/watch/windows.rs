use std::ffi::OsStr;
use std::future::poll_fn;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::BorrowedHandle;
use std::path::Path;

use tokio::net::windows::handle_wait::HandleWait;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
};

const CHANGED: u32 =
    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;

pub(super) const NAMED: bool = false;

struct Changes(HANDLE);

// SAFETY: a kernel handle, which any thread may use.
unsafe impl Send for Changes {}
// SAFETY: as above.
unsafe impl Sync for Changes {}

impl Drop for Changes {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed only here.
        unsafe { FindCloseChangeNotification(self.0) };
    }
}

/// `wait` comes first, so it lets go of the handle before the handle is closed.
pub(super) struct Source {
    wait: HandleWait,
    changes: Changes,
}

impl Source {
    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        let dir: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `dir` ends in a NUL.
        let handle = unsafe { FindFirstChangeNotificationW(dir.as_ptr(), 0, CHANGED) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let changes = Changes(handle);
        let wait = HandleWait::new()?;
        Ok(Source { wait, changes })
    }

    pub(super) async fn next(&self, changed: impl Fn(Option<&OsStr>)) -> io::Result<()> {
        // SAFETY: `changes` keeps the handle open for as long as `self` is borrowed.
        let handle = unsafe { BorrowedHandle::borrow_raw(self.changes.0) };
        if !self.wait.arm(handle)? {
            poll_fn(|cx| self.wait.poll_signaled(cx)).await?;
        }
        // SAFETY: the handle is open. What changed since the signal sets it again.
        if unsafe { FindNextChangeNotification(self.changes.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        changed(None);
        Ok(())
    }
}
