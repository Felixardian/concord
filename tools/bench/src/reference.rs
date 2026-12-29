//! Which arm a case is judged against: sing-box's client where it has the feature, mihomo's where it has not.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cases::{self, Case};
use crate::core::{CoreSpec, Kind};
use crate::load::Workload;
use crate::plan::Plan;
use crate::singbox::{self, Gap};

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Reference {
    pub core: Option<String>,
    pub why: String,
}

impl Reference {
    fn choose(case: &Case, cores: &[CoreSpec]) -> Reference {
        match singbox::gap(case) {
            _ if cases::is_mitm(case.spec) => Reference {
                core: None,
                why: "only Concord has MITM".into(),
            },
            None => Reference::arm(Kind::Singbox, "sing-box runs this case".into(), cores),
            Some(gap @ Gap::Absent(_)) => Reference::arm(Kind::Mihomo, gap.to_string(), cores),
            Some(gap @ Gap::Unwritten(_)) => Reference {
                core: None,
                why: format!("{gap}; the comparison with it stays owed"),
            },
        }
    }

    fn arm(kind: Kind, mut why: String, cores: &[CoreSpec]) -> Reference {
        let arm = cores.iter().skip(1).find(|core| core.kind == kind);
        if arm.is_none() {
            why.push_str(&format!("; this run has no {kind:?} arm"));
        }
        Reference {
            core: arm.map(|core| core.name.clone()),
            why,
        }
    }
}

fn reads_large(kind: Kind) -> bool {
    matches!(kind, Kind::Concord | Kind::Mihomo)
}

/// The cores that run `case`: every one but a sing-box client that cannot take its node, unless that
/// is the subject, whose refusal is then the result. The large profile is only for the cores that read it.
pub fn arms(cores: &[CoreSpec], case: &Case, workload: Option<Workload>) -> Vec<usize> {
    let takes = |index: usize| match (cores[index].kind, workload) {
        (kind, Some(Workload::Large)) => reads_large(kind),
        (Kind::Singbox, _) => index == 0 || singbox::gap(case).is_none(),
        _ => true,
    };
    (0..cores.len()).filter(|&index| takes(index)).collect()
}

/// The arms that share the server at once. WireGuard's knows one client key and answers whichever core
/// used it last.
pub fn groups(arms: Vec<usize>, case: &Case, apart: bool) -> Vec<Vec<usize>> {
    if apart || case.name() == "wireguard" {
        return arms.into_iter().map(|core| vec![core]).collect();
    }
    vec![arms]
}

/// What each case, and `large`, is judged against by the cores that run it. Empty where no core is judged: a
/// comparison of servers, or of attached processes.
pub fn of(
    plan: &Plan,
    cores: &[CoreSpec],
    servers: &[String],
) -> Result<BTreeMap<String, Reference>, &'static str> {
    let mut references = BTreeMap::new();
    let large = !cores.is_empty() && plan.workloads.contains(&Workload::Large);
    if large && !cores.iter().any(|core| reads_large(core.kind)) {
        return Err("no core of this run reads the `large` profile; leave it out of --workloads");
    }
    if cores.is_empty() || !servers.is_empty() {
        return Ok(references);
    }
    if large {
        let why = "sing-box does not read this profile".into();
        let reference = Reference::arm(Kind::Mihomo, why, cores);
        references.insert(Workload::Large.name().into(), reference);
    }
    if plan.workloads.iter().any(|workload| workload.per_case()) {
        for spec in &plan.cases {
            let case = cases::build(*spec, "127.0.0.1", 0, 0, Path::new("certs"));
            references.insert(spec.name.into(), Reference::choose(&case, cores));
        }
    }
    Ok(references)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Tier;

    fn cores(kinds: &[Kind]) -> Vec<CoreSpec> {
        let core = |kind: &Kind| CoreSpec {
            name: format!("{kind:?}"),
            kind: *kind,
            source: String::new(),
            binary: Default::default(),
            sha256: String::new(),
            size: 0,
            version: None,
            server: None,
        };
        kinds.iter().map(core).collect()
    }

    fn plan(cases: &[&str], workloads: &[Workload]) -> Plan {
        Plan {
            cases: cases
                .iter()
                .map(|name| cases::find(name).unwrap())
                .collect(),
            workloads: workloads.to_vec(),
            ..Plan::tier(Tier::Quick)
        }
    }

    const CASES: [&str; 4] = ["vless-tls", "vless-jls", "openvpn", "mitm"];

    #[test]
    fn a_case_is_judged_against_sing_box_and_against_mihomo_only_where_sing_box_lacks_it() {
        let plan = plan(&CASES, &[Workload::TcpDown]);
        let judged = |kinds: &[Kind]| {
            let references = of(&plan, &cores(kinds), &[]).unwrap();
            CASES.map(|case| references[case].core.clone().unwrap_or_default())
        };
        let all = [Kind::Concord, Kind::Mihomo, Kind::Singbox];
        assert_eq!(judged(&all), ["Singbox", "Mihomo", "", ""]);
        assert_eq!(judged(&all[..2]), ["", "Mihomo", "", ""]);
        assert_eq!(
            judged(&[Kind::Singbox, Kind::Mihomo]),
            ["", "Mihomo", "", ""]
        );
        let references = of(&plan, &cores(&all[..2]), &[]).unwrap();
        assert!(references["vless-tls"].why.contains("no Singbox arm"));
        assert!(references["openvpn"].why.contains("stays owed"));
        assert!(!references.contains_key("large"));
        let server = ["server=concord:C".to_string()];
        assert!(of(&plan, &cores(&all), &server).unwrap().is_empty());
        assert!(of(&plan, &[], &[]).unwrap().is_empty());
    }

    #[test]
    fn the_large_profile_is_judged_among_the_cores_that_read_it() {
        let plan = plan(&["direct"], &[Workload::Large]);
        let all = cores(&[Kind::Concord, Kind::Singbox, Kind::Mihomo, Kind::Ssrust]);
        let references = of(&plan, &all, &[]).unwrap();
        assert_eq!(references["large"].core.as_deref(), Some("Mihomo"));
        assert_eq!(references.len(), 1);
        let direct = cases::build(plan.cases[0], "127.0.0.1", 0, 0, Path::new("certs"));
        assert_eq!(arms(&all, &direct, Some(Workload::Large)), [0, 2]);
        assert_eq!(arms(&all, &direct, None), [0, 1, 2, 3]);
        assert!(of(&plan, &cores(&[Kind::Singbox]), &[]).is_err());
    }

    #[test]
    fn a_sing_box_arm_sits_out_what_it_cannot_run_and_wireguard_runs_one_core_at_a_time() {
        let case = |name| {
            let spec = cases::find(name).unwrap();
            cases::build(spec, "127.0.0.1", 0, 0, Path::new("certs"))
        };
        let given = cores(&[Kind::Concord, Kind::Singbox, Kind::Mihomo]);
        assert_eq!(arms(&given, &case("vless-jls"), None), [0, 2]);
        assert_eq!(arms(&given[1..], &case("vless-jls"), None), [0, 1]);
        assert_eq!(groups(vec![0, 2], &case("direct"), false), [[0, 2]]);
        assert_eq!(groups(vec![0, 2], &case("direct"), true), [[0], [2]]);
        assert_eq!(groups(vec![0, 2], &case("wireguard"), false), [[0], [2]]);
    }
}
