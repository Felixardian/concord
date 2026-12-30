use super::*;

impl Device for TunDevice {
    queued_device!();

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, buf)
    }

    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_send(cx, packet)
    }

    fn sends_parts(&self, _len: usize) -> bool {
        true
    }

    fn try_send_parts(&self, parts: &[IoSlice<'_>], _segment: u16) -> io::Result<usize> {
        self.inner.try_send_parts(parts)
    }
}
