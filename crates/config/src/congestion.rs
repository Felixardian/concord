use crate::error::Result;
use crate::lenient::Fields;

/// The names mihomo's `common.SetCongestionController` knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Congestion {
    Cubic,
    NewReno,
    Bbr,
}

impl Congestion {
    pub fn parse(name: &str) -> Option<Congestion> {
        match name {
            "cubic" => Some(Congestion::Cubic),
            "new_reno" => Some(Congestion::NewReno),
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => Some(Congestion::Bbr),
            _ => None,
        }
    }
}

/// mihomo's `bbr-profile` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrProfile {
    Standard,
    Conservative,
    Aggressive,
}

impl BbrProfile {
    pub fn parse(name: &str) -> Option<BbrProfile> {
        match name {
            "" | "standard" => Some(BbrProfile::Standard),
            "conservative" => Some(BbrProfile::Conservative),
            "aggressive" => Some(BbrProfile::Aggressive),
            _ => None,
        }
    }
}

pub(crate) fn congestion_controller(f: &mut Fields<'_>) -> Result<String> {
    let key = "congestion-controller";
    let name = f.string(key)?;
    if !name.is_empty() && Congestion::parse(&name).is_none() {
        f.note_skipped(key, "unknown name; Cubic is used");
    }
    Ok(name)
}

pub(crate) fn bbr_profile(f: &mut Fields<'_>) -> Result<String> {
    let key = "bbr-profile";
    let name = f.string(key)?;
    if BbrProfile::parse(&name).is_none() {
        f.note_skipped(key, "unknown name; standard is used");
    }
    Ok(name)
}
