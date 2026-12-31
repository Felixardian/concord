//! The types of rule: the name a connection record and a rule list show, which is mihomo's
//! `RuleType.String()`, and the one a config spells.

use std::sync::{Arc, OnceLock};

macro_rules! rule_kinds {
    ($($kind:ident $name:literal $config:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum RuleKind {
            $($kind),*
        }

        impl RuleKind {
            pub const ALL: &[RuleKind] = &[$(RuleKind::$kind),*];

            pub const fn name(self) -> &'static str {
                match self {
                    $(RuleKind::$kind => $name),*
                }
            }

            pub const fn config_name(self) -> &'static str {
                match self {
                    $(RuleKind::$kind => $config),*
                }
            }
        }
    };
}

rule_kinds! {
    Domain "Domain" "DOMAIN",
    DomainSuffix "DomainSuffix" "DOMAIN-SUFFIX",
    DomainKeyword "DomainKeyword" "DOMAIN-KEYWORD",
    DomainRegex "DomainRegex" "DOMAIN-REGEX",
    DomainWildcard "DomainWildcard" "DOMAIN-WILDCARD",
    GeoSite "GeoSite" "GEOSITE",
    GeoIp "GeoIP" "GEOIP",
    SrcGeoIp "SrcGeoIP" "SRC-GEOIP",
    IpAsn "IPASN" "IP-ASN",
    SrcIpAsn "SrcIPASN" "SRC-IP-ASN",
    IpCidr "IPCIDR" "IP-CIDR",
    SrcIpCidr "SrcIPCIDR" "SRC-IP-CIDR",
    IpSuffix "IPSuffix" "IP-SUFFIX",
    SrcIpSuffix "SrcIPSuffix" "SRC-IP-SUFFIX",
    SrcPort "SrcPort" "SRC-PORT",
    DstPort "DstPort" "DST-PORT",
    InPort "InPort" "IN-PORT",
    Dscp "DSCP" "DSCP",
    InUser "InUser" "IN-USER",
    InName "InName" "IN-NAME",
    RematchName "RematchName" "REMATCH-NAME",
    InType "InType" "IN-TYPE",
    ProcessName "ProcessName" "PROCESS-NAME",
    ProcessPath "ProcessPath" "PROCESS-PATH",
    ProcessNameRegex "ProcessNameRegex" "PROCESS-NAME-REGEX",
    ProcessPathRegex "ProcessPathRegex" "PROCESS-PATH-REGEX",
    ProcessNameWildcard "ProcessNameWildcard" "PROCESS-NAME-WILDCARD",
    ProcessPathWildcard "ProcessPathWildcard" "PROCESS-PATH-WILDCARD",
    RuleSet "RuleSet" "RULE-SET",
    Network "Network" "NETWORK",
    Uid "Uid" "UID",
    SubRules "SubRules" "SUB-RULE",
    UrlRegex "URLRegex" "URL-REGEX",
    UserAgent "UserAgent" "USER-AGENT",
    Subnet "Subnet" "SUBNET",
    CellularRadio "CellularRadio" "CELLULAR-RADIO",
    Script "Script" "SCRIPT",
    Match "Match" "MATCH",
    And "AND" "AND",
    Or "OR" "OR",
    Not "NOT" "NOT",
}

impl RuleKind {
    /// The kind whose [`name`](Self::name) this is.
    pub fn named(name: &str) -> Option<RuleKind> {
        Self::ALL.iter().copied().find(|kind| kind.name() == name)
    }

    pub fn shared_name(self) -> Arc<str> {
        static NAMES: [OnceLock<Arc<str>>; RuleKind::ALL.len()] =
            [const { OnceLock::new() }; RuleKind::ALL.len()];
        NAMES.get(self as usize).map_or_else(
            || self.name().into(),
            |name| name.get_or_init(|| self.name().into()).clone(),
        )
    }

    /// `payload`, as a rule list or a connection record shows it for this kind, the way a config
    /// writes it. Only a logic rule's differs: it names the kinds of the rules within.
    pub fn config_payload(self, payload: String) -> String {
        if !matches!(self, RuleKind::And | RuleKind::Or | RuleKind::Not) {
            return payload;
        }
        let payload = payload.replace(") && (", "),(").replace(") || (", "),(");
        let payload = payload.replace("(!(", "((");
        let mut parts = payload.split('(');
        let mut written = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            written.push('(');
            let named = part
                .split_once(',')
                .and_then(|(name, rest)| Some((RuleKind::named(name)?, rest)));
            match named {
                Some((kind, rest)) => {
                    written.push_str(kind.config_name());
                    written.push(',');
                    written.push_str(rest);
                }
                None => written.push_str(part),
            }
        }
        written
    }
}
