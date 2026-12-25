//! The frame header of Mux.Cool, V2Ray's stream multiplexer.

pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEP_ALIVE: u8 = 4;
pub const OPTION_DATA: u8 = 1;
/// The metadata of every frame: id (2), status (1) and option (1).
pub const META_MIN_LEN: usize = 4;

/// The header of a frame that names no target, its metadata length first.
#[inline]
pub fn frame_header(id: u16, status: u8, option: u8) -> [u8; 2 + META_MIN_LEN] {
    let [len_hi, len_lo] = (META_MIN_LEN as u16).to_be_bytes();
    let [id_hi, id_lo] = id.to_be_bytes();
    [len_hi, len_lo, id_hi, id_lo, status, option]
}
