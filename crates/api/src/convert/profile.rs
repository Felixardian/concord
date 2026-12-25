use concord_engine::ops::ProfileBase;
use concord_proto::types::ProfileInspect;

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

pub fn profile_inspect(base: ProfileBase) -> ProfileInspect {
    let ProfileBase {
        config,
        digest,
        match_rules,
        proxies,
        proxy_groups,
        rules,
    } = base;
    ProfileInspect {
        config,
        digest,
        match_rules,
        proxies: count(proxies),
        proxy_groups: count(proxy_groups),
        rules: count(rules),
    }
}
