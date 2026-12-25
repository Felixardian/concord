//! What a subscription has left, as the server that sent its nodes tells it.

use std::path::{Path, PathBuf};

const INFO_SUFFIX: &str = ".subscription-info";
pub const INFO_LIMIT: u64 = 4096;

/// The file that keeps the header beside `path`, a provider's own.
pub fn info_file(path: &Path) -> PathBuf {
    let mut file = path.as_os_str().to_owned();
    file.push(INFO_SUFFIX);
    file.into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

impl SubscriptionInfo {
    /// Of a header as it came or as its file keeps it; `None` for one that is not kept, empty
    /// or over `INFO_LIMIT`.
    pub fn read(userinfo: &[u8]) -> Option<SubscriptionInfo> {
        let is_kept = !userinfo.is_empty() && userinfo.len() as u64 <= INFO_LIMIT;
        is_kept.then(|| SubscriptionInfo::parse(&String::from_utf8_lossy(userinfo)))
    }

    fn parse(userinfo: &str) -> SubscriptionInfo {
        let userinfo = userinfo.to_lowercase().replace(' ', "");
        let mut info = SubscriptionInfo::default();
        for field in userinfo.split(';') {
            let Some((name, value)) = field.split_once('=') else {
                continue;
            };
            let Some(value) = parse_value(value) else {
                tracing::warn!(
                    "[Provider] get subscription-userinfo: failed to parse value '{value}'"
                );
                continue;
            };
            match name {
                "upload" => info.upload = value,
                "download" => info.download = value,
                "total" => info.total = value,
                "expire" => info.expire = value,
                _ => {}
            }
        }
        info
    }
}

fn parse_value(value: &str) -> Option<i64> {
    if let Ok(int) = value.parse::<i64>() {
        return Some(int);
    }
    let float = value.parse::<f64>().ok().filter(|float| float.is_finite());
    float.map(|float| float as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_reads_like_mihomo_does() {
        let info =
            SubscriptionInfo::parse("upload=1; Download=2.9e3 ;total=4294967296;expire=1700000000");
        assert_eq!(
            info,
            SubscriptionInfo {
                upload: 1,
                download: 2900,
                total: 4_294_967_296,
                expire: 1_700_000_000
            }
        );
    }

    #[test]
    fn bad_fields_are_skipped_and_the_rest_kept() {
        let info = SubscriptionInfo::parse("upload=x;junk;download=5;;total=;expire=Infinity");
        assert_eq!(
            (info.upload, info.download, info.total, info.expire),
            (0, 5, 0, 0)
        );
    }
}
