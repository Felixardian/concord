//! `nameserver-policy` entries and the logic keys among them.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::NetworkIdentity;
use concord_common::domain::lowercase;
use concord_config::filter::compile_pattern;
use concord_config::rule::{Cond, SubnetCond};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::RecordType;

use crate::client::ClientRef;
use crate::dialer::Cx;
use crate::matchers::{CidrSet, DomainCond, GeoIpIs, NoCountry};
use crate::resolver::{Batch, batch_exchange};
use crate::trie::DomainTrie;
use crate::{DnsError, DomainMatch, GeoIpLookup, IpMatch, RuleEnv, msg};

pub(crate) enum PolicyItem {
    Trie(DomainTrie<Vec<ClientRef>>),
    Matcher(Arc<dyn DomainMatch>, Vec<ClientRef>),
    Logic(PolicyCond, Vec<ClientRef>),
}

impl PolicyItem {
    fn clients_for(&self, domain: &str) -> Option<&[ClientRef]> {
        let found = match self {
            PolicyItem::Trie(trie) => trie.search(domain).map(Vec::as_slice),
            PolicyItem::Matcher(matcher, clients) => {
                matcher.matches(domain).then_some(clients.as_slice())
            }
            PolicyItem::Logic(_, _) => None,
        };
        found.filter(|clients| !clients.is_empty())
    }
}

/// The first policy entry that takes the query, in document order. A logic
/// key whose IP conditions are still open (`Pending`) is asked tentatively:
/// its answer is kept only if the answer's addresses settle the key, an
/// answer with no addresses (NXDOMAIN, CNAME-only) is kept as it stands,
/// and a settled no moves on to the next entry and finally the default
/// servers. A non-address query never triggers a pending key.
pub(crate) async fn policy_batch(
    policy: &[PolicyItem],
    req: &Message,
    query: &Query,
    domain: Option<&str>,
    identity: Option<&NetworkIdentity>,
    cx: Cx,
) -> io::Result<Option<Batch>> {
    let Some(domain) = domain else {
        return Ok(None);
    };
    let lowered = lowercase(domain);
    let address_query = matches!(query.query_type, RecordType::A | RecordType::AAAA);
    for item in policy {
        match item {
            PolicyItem::Trie(_) | PolicyItem::Matcher(_, _) => {
                if let Some(clients) = item.clients_for(domain) {
                    return batch_exchange(clients, req, cx).await.map(Some);
                }
            }
            PolicyItem::Logic(cond, clients) => {
                if clients.is_empty() {
                    continue;
                }
                match cond.eval(&lowered, identity, None) {
                    Verdict::Yes => {
                        return batch_exchange(clients, req, cx).await.map(Some);
                    }
                    Verdict::Pending if address_query => {
                        let batch = batch_exchange(clients, req, cx).await?;
                        let ips = msg::answer_ips(&batch.msg);
                        if ips.is_empty()
                            || cond.eval(&lowered, identity, Some(&ips)) == Verdict::Yes
                        {
                            return Ok(Some(batch));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(None)
}

/// What a `nameserver-policy` logic key decides for one query. `Pending`
/// means the parts known before answering (the name, the network) allow the
/// policy and only the answer's addresses can settle it: the policy servers
/// are asked, and their answer is kept only if it then reads `Yes`.
/// `Undecided` is a `SUBNET` field the host never reported; like a plain
/// no it does not match, and `NOT` cannot turn it into a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Yes,
    No,
    Undecided,
    Pending,
}

/// A compiled `nameserver-policy` logic key.
pub(crate) enum PolicyCond {
    Domain(DomainCond),
    Subnet(SubnetCond),
    Ip(Arc<dyn IpMatch>),
    RuleSet {
        domain: Arc<dyn DomainMatch>,
        /// `None` for a domain-behaviour set, which no address can match.
        ip: Option<Arc<dyn IpMatch>>,
    },
    And(Vec<PolicyCond>),
    Or(Vec<PolicyCond>),
    Not(Box<PolicyCond>),
}

impl PolicyCond {
    pub(crate) fn compile(cond: &Cond, env: &dyn RuleEnv, what: &str) -> Result<Self, DnsError> {
        let rule = |err: crate::RuleError| DnsError::rule(format!("{what}: {err}"), err);
        Ok(match cond {
            Cond::Domain(domain) => PolicyCond::Domain(DomainCond::Exact(domain.clone())),
            Cond::DomainSuffix(suffix) => PolicyCond::Domain(DomainCond::Suffix(suffix.clone())),
            Cond::DomainKeyword(word) => PolicyCond::Domain(DomainCond::Keyword(word.clone())),
            Cond::DomainRegex(pattern) => PolicyCond::Domain(DomainCond::Regex(
                compile_pattern(pattern, true)
                    .map_err(|err| DnsError::config(format!("{what}: {err}")))?,
            )),
            Cond::DomainWildcard(pattern) => {
                PolicyCond::Domain(DomainCond::Wildcard(pattern.clone()))
            }
            Cond::GeoSite(name) => {
                PolicyCond::Domain(DomainCond::Set(env.geosite(name).map_err(rule)?))
            }
            Cond::GeoIp(code) => {
                let code = code.to_ascii_lowercase();
                let lookup = if code == "lan" {
                    Arc::new(NoCountry) as Arc<dyn GeoIpLookup>
                } else {
                    env.geoip().map_err(rule)?
                };
                PolicyCond::Ip(Arc::new(GeoIpIs::new(lookup, code)))
            }
            Cond::IpCidr(cidr) | Cond::IpCidr6(cidr) => {
                PolicyCond::Ip(Arc::new(CidrSet::new(vec![*cidr])))
            }
            Cond::Subnet(subnet) => PolicyCond::Subnet(subnet.clone()),
            Cond::RuleSet(name) => PolicyCond::RuleSet {
                domain: env.domain_rule_set(name).map_err(rule)?,
                // A domain-behaviour set refuses the IP side; that is the
                // one failure that still leaves a usable policy.
                ip: env.ip_rule_set(name).ok(),
            },
            Cond::And(items) => PolicyCond::And(Self::compile_all(items, env, what)?),
            Cond::Or(items) => PolicyCond::Or(Self::compile_all(items, env, what)?),
            Cond::Not(inner) => PolicyCond::Not(Box::new(Self::compile(inner, env, what)?)),
            other => {
                return Err(DnsError::config(format!(
                    "{what}: rule type '{}' is not supported in a nameserver-policy key",
                    other.type_name()
                )));
            }
        })
    }

    fn compile_all(items: &[Cond], env: &dyn RuleEnv, what: &str) -> Result<Vec<Self>, DnsError> {
        items
            .iter()
            .map(|item| Self::compile(item, env, what))
            .collect()
    }

    fn has_subnet(&self) -> bool {
        match self {
            PolicyCond::Subnet(_) => true,
            PolicyCond::And(items) | PolicyCond::Or(items) => {
                items.iter().any(PolicyCond::has_subnet)
            }
            PolicyCond::Not(inner) => inner.has_subnet(),
            _ => false,
        }
    }

    /// `domain` is lower-cased by the caller. `ips` is `None` before the
    /// policy servers answer and the answer's addresses afterwards.
    ///
    /// A `SUBNET` condition is judged before its siblings wherever it sits
    /// in an `AND`: off that network (or with the network unreported) the
    /// whole key is settled without touching the other conditions, so a
    /// cellular query never reaches the policy servers.
    pub(crate) fn eval(
        &self,
        domain: &str,
        identity: Option<&NetworkIdentity>,
        ips: Option<&[IpAddr]>,
    ) -> Verdict {
        match self {
            PolicyCond::Domain(cond) => verdict(cond.matches(domain)),
            PolicyCond::Subnet(cond) => match identity.and_then(|id| cond.matches(id)) {
                Some(matched) => verdict(matched),
                None => Verdict::Undecided,
            },
            PolicyCond::Ip(matcher) => match ips {
                None => Verdict::Pending,
                Some(ips) => verdict(ips.iter().any(|ip| matcher.matches(*ip))),
            },
            PolicyCond::RuleSet { domain: set, ip } => {
                if set.matches(domain) {
                    return Verdict::Yes;
                }
                match (ip, ips) {
                    (None, _) => Verdict::No,
                    (Some(_), None) => Verdict::Pending,
                    (Some(matcher), Some(ips)) => {
                        verdict(ips.iter().any(|ip| matcher.matches(*ip)))
                    }
                }
            }
            PolicyCond::And(items) => {
                let mut pending = false;
                for item in subnet_first(items) {
                    match item.eval(domain, identity, ips) {
                        Verdict::Yes => {}
                        Verdict::Pending => pending = true,
                        settled => return settled,
                    }
                }
                if pending {
                    Verdict::Pending
                } else {
                    Verdict::Yes
                }
            }
            PolicyCond::Or(items) => {
                let mut rest = Verdict::No;
                for item in subnet_first(items) {
                    match item.eval(domain, identity, ips) {
                        Verdict::Yes => return Verdict::Yes,
                        Verdict::Pending => rest = Verdict::Pending,
                        Verdict::Undecided if rest == Verdict::No => rest = Verdict::Undecided,
                        _ => {}
                    }
                }
                rest
            }
            PolicyCond::Not(inner) => match inner.eval(domain, identity, ips) {
                Verdict::Yes => Verdict::No,
                Verdict::No => Verdict::Yes,
                kept => kept,
            },
        }
    }
}

fn verdict(matched: bool) -> Verdict {
    if matched { Verdict::Yes } else { Verdict::No }
}

/// The children carrying a `SUBNET` condition first, the rest in written
/// order: the network gate settles an `AND` before anything else runs.
fn subnet_first(items: &[PolicyCond]) -> impl Iterator<Item = &PolicyCond> {
    items
        .iter()
        .filter(|item| item.has_subnet())
        .chain(items.iter().filter(|item| !item.has_subnet()))
}

/// The cache and flight key of a query in a group whose policy may answer
/// differently per network: the network identity rides along, so switching
/// between Wi-Fi and cellular never serves the other network's answer.
pub(crate) fn cache_key(
    query: &Query,
    identity: Option<&NetworkIdentity>,
    logic_policy: bool,
) -> String {
    let mut key = msg::cache_key(query);
    if logic_policy {
        key.push('\0');
        match identity {
            None => key.push_str("net:unknown"),
            Some(id) => {
                key.push_str("net:");
                key.push_str(id.kind.map_or("?", |kind| kind.as_str()));
                key.push('|');
                key.push_str(id.ssid.as_deref().unwrap_or_default());
                key.push('|');
                key.push_str(id.bssid.as_deref().unwrap_or_default());
                key.push('|');
                for router in &id.routers {
                    key.push_str(&router.to_string());
                    key.push(',');
                }
                key.push('|');
                key.push_str(id.mcc_mnc.as_deref().unwrap_or_default());
                key.push('|');
                key.push_str(id.radio.as_deref().unwrap_or_default());
            }
        }
    }
    key
}
