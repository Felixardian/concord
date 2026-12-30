use std::ffi::c_void;

use crate::hub::Receiver;

pub type Deliver = unsafe extern "C" fn(context: *mut c_void, data: *const u8, len: usize) -> bool;
pub type Release = unsafe extern "C" fn(context: *mut c_void);

/// A host's pointer, used from any thread until `release` hands it back on drop.
pub struct HostContext {
    context: *mut c_void,
    release: Option<Release>,
}

// SAFETY: `new` requires a context that may be used from any thread.
unsafe impl Send for HostContext {}
// SAFETY: as above; the pointer is only passed back.
unsafe impl Sync for HostContext {}

impl HostContext {
    #[expect(
        clippy::missing_safety_doc,
        reason = "the exported functions that take a host's callbacks state the contract"
    )]
    pub unsafe fn new(context: *mut c_void, release: Option<Release>) -> Self {
        HostContext { context, release }
    }

    pub fn get(&self) -> *mut c_void {
        self.context
    }
}

impl Drop for HostContext {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            // SAFETY: the host handed `context` over with the callbacks; this is its last use.
            unsafe { release(self.context) }
        }
    }
}

pub(crate) struct Callback {
    pub deliver: Deliver,
    pub context: HostContext,
}

impl Receiver for Callback {
    fn deliver(&mut self, message: Vec<u8>) -> bool {
        // SAFETY: the bytes stay valid for the call, which is all the contract promises.
        unsafe { (self.deliver)(self.context.get(), message.as_ptr(), message.len()) }
    }
}
