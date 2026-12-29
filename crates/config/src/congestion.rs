use crate::error::Result;
use crate::lenient::Fields;

/// The controllers mihomo's `common.SetCongestionController` knows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Congestion {
    #[default]
    Cubic,
    NewReno,
    Bbr,
    /// BBR; on MASQUE its first window counts packets of quic-go's size, not of the tunnel's.
    BbrMetaV1,
}

/// mihomo's `bbr-profile` names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BbrProfile {
    #[default]
    Standard,
    Conservative,
    Aggressive,
}

pub(crate) fn congestion_controller(f: &mut Fields<'_>) -> Result<Congestion> {
    let key = "congestion-controller";
    Ok(match f.string(key)?.as_str() {
        "" | "cubic" => Congestion::Cubic,
        "new_reno" => Congestion::NewReno,
        "bbr" | "bbr_meta_v2" => Congestion::Bbr,
        "bbr_meta_v1" => Congestion::BbrMetaV1,
        _ => {
            f.note_skipped(key, "unknown name; Cubic is used");
            Congestion::Cubic
        }
    })
}

pub(crate) fn bbr_profile(f: &mut Fields<'_>) -> Result<BbrProfile> {
    let key = "bbr-profile";
    Ok(match f.string(key)?.as_str() {
        "" | "standard" => BbrProfile::Standard,
        "conservative" => BbrProfile::Conservative,
        "aggressive" => BbrProfile::Aggressive,
        _ => {
            f.note_skipped(key, "unknown name; standard is used");
            BbrProfile::Standard
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use serde_json::json;

    use super::*;

    #[test]
    fn a_name_picks_its_controller_and_an_unknown_one_is_noted() {
        for (name, congestion, noted) in [
            ("", Congestion::Cubic, false),
            ("cubic", Congestion::Cubic, false),
            ("new_reno", Congestion::NewReno, false),
            ("bbr", Congestion::Bbr, false),
            ("bbr_meta_v1", Congestion::BbrMetaV1, false),
            ("bbr_meta_v2", Congestion::Bbr, false),
            ("reno", Congestion::Cubic, true),
            ("BBR", Congestion::Cubic, true),
        ] {
            let raw = json!({"congestion-controller": name});
            let mut f = Fields::new(raw.as_object().unwrap(), "", false);
            assert_eq!(congestion_controller(&mut f).unwrap(), congestion, "{name}");
            assert_eq!(!f.take_ignored().is_empty(), noted, "{name}");
        }
        for (name, profile, noted) in [
            ("", BbrProfile::Standard, false),
            ("standard", BbrProfile::Standard, false),
            ("conservative", BbrProfile::Conservative, false),
            ("aggressive", BbrProfile::Aggressive, false),
            ("fast", BbrProfile::Standard, true),
        ] {
            let raw = json!({"bbr-profile": name});
            let mut f = Fields::new(raw.as_object().unwrap(), "", false);
            assert_eq!(bbr_profile(&mut f).unwrap(), profile, "{name}");
            assert_eq!(!f.take_ignored().is_empty(), noted, "{name}");
        }
    }
}
