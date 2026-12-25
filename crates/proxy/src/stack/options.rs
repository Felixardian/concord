use super::Congestion;
use crate::ctx::BuildError;

const MIN_MTU: usize = 1280;
const MAX_MTU: usize = 65_495;

pub(crate) fn mtu(configured: u32, default: usize) -> usize {
    match configured {
        0 => default,
        value => (value as usize).clamp(MIN_MTU, MAX_MTU),
    }
}

/// `bbr3` runs as CUBIC, which the configuration layer reports.
pub(crate) fn congestion(name: &str) -> Result<Congestion, BuildError> {
    let (congestion, implemented) = Congestion::parse(name);
    if !implemented && !name.eq_ignore_ascii_case("bbr3") {
        return Err(BuildError::invalid(format!(
            "invalid IP stack congestion controller {name:?}; expected cubic, reno, bbr, or bbr3"
        )));
    }
    Ok(congestion)
}
