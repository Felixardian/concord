use std::io;
use std::path::PathBuf;

use super::{Backend, HomeDir, win_secure};

impl HomeDir {
    pub fn with_windows_guard(
        root: impl Into<PathBuf>,
        owner_sid: Option<&str>,
    ) -> io::Result<Self> {
        let guard = win_secure::Guard::for_testing(owner_sid)?;
        Ok(Self::from_backend(root, |_| Backend::Windows(guard)))
    }

    pub fn current_windows_sid() -> io::Result<String> {
        win_secure::Guard::current_process_sid()
    }
}
