use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

type Changed = Box<dyn Fn() + Send + Sync>;

/// Calls back on every interface and route change until dropped.
pub struct NetworkChanges {
    handles: Vec<isize>,
    changed: Arc<Changed>,
}

impl NetworkChanges {
    pub fn watch(changed: impl Fn() + Send + Sync + 'static) -> io::Result<Self> {
        let mut watch = NetworkChanges {
            handles: Vec::with_capacity(3),
            changed: Arc::new(Box::new(changed)),
        };
        watch.register(|context, handle| {
            // SAFETY: `register` passes a context that outlives the registration, and a
            // writable handle slot.
            unsafe {
                NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), context, false, handle)
            }
        })?;
        watch.register(|context, handle| {
            // SAFETY: as above.
            unsafe { NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, false, handle) }
        })?;
        Ok(watch)
    }

    /// Address changes too.
    pub fn with_addresses(mut self) -> io::Result<Self> {
        self.register(|context, handle| {
            // SAFETY: as in `watch`.
            unsafe {
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address_changed),
                    context,
                    false,
                    handle,
                )
            }
        })?;
        Ok(self)
    }

    fn register(
        &mut self,
        notify: impl FnOnce(*const c_void, *mut HANDLE) -> u32,
    ) -> io::Result<()> {
        let mut handle: HANDLE = null_mut();
        let code = notify(Arc::as_ptr(&self.changed).cast(), &mut handle);
        if code != NO_ERROR {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        self.handles.push(handle as isize);
        Ok(())
    }
}

impl Drop for NetworkChanges {
    /// Cancelling waits for a callback that is running, so none reads `changed` once it drops.
    fn drop(&mut self) {
        for &handle in &self.handles {
            // SAFETY: the handle came from a successful registration and is cancelled once, on a
            // thread that is not running its callback.
            unsafe { CancelMibChangeNotify2(handle as HANDLE) };
        }
    }
}

/// # Safety
/// `context` points to the `Changed` of a [`NetworkChanges`] that is not dropped yet.
unsafe fn call(context: *const c_void) {
    // SAFETY: the caller's contract.
    let changed = unsafe { &*context.cast::<Changed>() };
    changed();
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: registered with the context `call` asks for.
    unsafe { call(context) }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as above.
    unsafe { call(context) }
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as above.
    unsafe { call(context) }
}

#[cfg(test)]
mod tests {
    use std::ptr::null;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn every_callback_reaches_the_watcher() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let changed: Changed = Box::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        let context = (&raw const changed).cast();
        // SAFETY: `changed` outlives the calls, which read nothing else.
        unsafe {
            interface_changed(context, null(), 0);
            route_changed(context, null(), 0);
            address_changed(context, null(), 0);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }
}
