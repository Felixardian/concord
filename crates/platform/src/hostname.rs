#[cfg(unix)]
pub fn hostname() -> Option<String> {
    // Longer than HOST_NAME_MAX everywhere; the last byte stays the terminator.
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is writable for the length given.
    let res = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if res != 0 {
        return None;
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?;
    let name = name.to_str().ok()?;
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(windows)]
pub fn hostname() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };

    let mut buf = [0u16; 256];
    let mut len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `buf` is writable for `len` units, and `len` outlives the call.
    let done =
        unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf.as_mut_ptr(), &mut len) };
    let name = buf.get(..usize::try_from(len).ok()?)?;
    (done != 0 && !name.is_empty()).then(|| String::from_utf16(name).ok())?
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_device_has_a_name() {
        let name = super::hostname().unwrap();
        assert!(!name.contains('\0'));
    }
}
