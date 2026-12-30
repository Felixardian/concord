//! Deterministic replay of synthetic workloads against the smart state machine, with the time injected and
//! every outcome drawn from a hash of the node, the connection and the seed, so two revisions see the same
//! world. `cargo test -p concord-group smart::replay -- --ignored --nocapture` prints the comparison table.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::flow::FlowRef;
use super::tests::{SALT, base, names, settings};
use super::*;
use crate::TestUrl;
use crate::group::Members;
use crate::health::{History, NodeHealth, ProbeResult};

const DIAL_BUDGET: u64 = 5_000;
const RETRY_COST: u64 = 5_000;
const CLIENT_PATIENCE: u64 = 10_000;
const ATTEMPTS: usize = 5;
const PROBE_EVERY: u64 = 300_000;
const HOUR: u64 = 3_600_000;
/// Off the hour, when a site unused for that long only knows where to start.
const DEGRADED: u64 = HOUR + HOUR / 2;

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A uniform draw in [0, 1) that depends only on its keys.
fn draw(seed: u64, a: u64, b: u64, c: u64) -> f64 {
    let bits = mix(seed ^ mix(a ^ mix(b ^ mix(c))));
    (bits >> 11) as f64 / (1u64 << 53) as f64
}

fn jitter(ms: u64, u: f64) -> u64 {
    (ms as f64 * (0.9 + 0.2 * u)) as u64
}

#[derive(Clone, Copy)]
enum Dial {
    After(u64),
    Refused(u64),
    Hang,
}

#[derive(Clone, Copy)]
enum Reply {
    After(u64),
    Reset(u64),
    Silent,
}

/// What one attempt through `node` to `site` at `t` would meet. `u` and `v` are the attempt's own draws.
#[derive(Clone, Copy)]
struct At {
    node: usize,
    site: u64,
    t: u64,
    /// Which of two networks the device is on.
    net: u64,
    u: f64,
    v: f64,
}

struct Scenario {
    name: &'static str,
    nodes: usize,
    hours: u64,
    /// The site of a connection, from its uniform draws.
    site: fn(f64, f64, u64) -> u64,
    udp_share: f64,
    probe: fn(node: usize, t: u64, u: f64, net: u64) -> Option<u16>,
    dial: fn(At) -> Dial,
    reply: fn(At) -> Reply,
    udp: fn(At) -> Dial,
    udp_reply: fn(At) -> Reply,
    /// The local network is down: nothing corroborates a failure.
    outage: fn(t: u64) -> bool,
    /// How often the device moves to the other of its two networks.
    moves: Option<u64>,
    /// How often the core starts anew, with what it filed.
    restarts: Option<u64>,
    /// Eight connections at once this often.
    bursts: Option<u64>,
}

/// Mostly revisits of 200 sites, skewed to the first of them, with one connection in five to a site never
/// seen before.
fn browsing(u: f64, v: f64, conn: u64) -> u64 {
    if u < 0.2 {
        1_000_000 + conn
    } else {
        (v * v * 200.0) as u64
    }
}

fn long_tail(u: f64, v: f64, _: u64) -> u64 {
    if u < 0.7 {
        (v * 50.0) as u64
    } else {
        50 + (v * 7950.0) as u64
    }
}

fn plain_reply(at: At) -> Reply {
    Reply::After(jitter(60, at.v))
}

fn udp_ok(at: At) -> Dial {
    Dial::After(jitter(10, at.u))
}

fn up(_: u64) -> bool {
    false
}

fn two(node: usize, a: u64, b: u64) -> u64 {
    if node == 0 { a } else { b }
}

fn steady(at: At, a: u64, b: u64) -> Dial {
    Dial::After(jitter(two(at.node, a, b), at.u))
}

fn scenario(name: &'static str) -> Scenario {
    Scenario {
        name,
        nodes: 2,
        hours: 6,
        site: browsing,
        udp_share: 0.0,
        probe: |node, _, _, _| Some(two(node, 40, 75) as u16),
        dial: |at| steady(at, 45, 75),
        reply: plain_reply,
        udp: udp_ok,
        udp_reply: plain_reply,
        outage: up,
        moves: None,
        restarts: None,
        bursts: None,
    }
}

fn far_site(site: u64) -> bool {
    mix(site) % 10 < 3
}

fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();
    all.push(Scenario {
        dial: |at| {
            if at.node == 0 && at.v < 0.2 {
                Dial::After(jitter(1200, at.u))
            } else {
                steady(at, 50, 75)
            }
        },
        ..scenario("S1 slow tail on 20%")
    });
    all.push(Scenario {
        dial: |at| {
            if at.node == 0 && at.v < 0.2 {
                Dial::After(jitter(800, at.u))
            } else {
                steady(at, 50, 75)
            }
        },
        ..scenario("S1c slow tail on 20%, under the redial budget")
    });
    all.push(Scenario {
        probe: |node, _, _, _| Some(two(node, 40, 55) as u16),
        dial: |at| steady(at, 110, 60),
        ..scenario("S2 tests 2.75 times too fast")
    });
    all.push(Scenario {
        probe: |node, _, _, _| Some(two(node, 30, 80) as u16),
        dial: |at| {
            if far_site(at.site) {
                steady(at, 450, 120)
            } else {
                steady(at, 50, 80)
            }
        },
        ..scenario("S3 first site misleads")
    });
    all.push(Scenario {
        nodes: 20,
        probe: |node, _, _, _| {
            Some(if node < 2 {
                40 + node as u16 * 5
            } else {
                90 + node as u16
            })
        },
        dial: |at| {
            let ms = match at.node {
                0 | 1 if at.t >= HOUR => 600,
                0 => 45,
                1 => 50,
                node => 90 + node as u64,
            };
            Dial::After(jitter(ms, at.u))
        },
        ..scenario("S4 the first two degrade together")
    });
    all.push(Scenario {
        probe: |node, t, u, _| {
            if node == 0 && (2 * HOUR..5 * HOUR).contains(&t) {
                (u >= 0.12).then_some(260)
            } else {
                Some(two(node, 35, 65) as u16)
            }
        },
        dial: |at| {
            if at.node == 0 && (2 * HOUR..5 * HOUR).contains(&at.t) {
                if at.v < 0.12 {
                    Dial::Hang
                } else {
                    Dial::After(jitter(260, at.u))
                }
            } else {
                steady(at, 35, 65)
            }
        },
        hours: 8,
        ..scenario("S5 evening peak")
    });
    all.push(Scenario {
        nodes: 3,
        site: long_tail,
        probe: |node, _, _, _| Some(50 + node as u16 * 10),
        dial: |at| Dial::After(jitter(55 + at.node as u64 * 10, at.u)),
        ..scenario("S6 long tail of 8000 sites")
    });
    all.push(Scenario {
        probe: |node, _, _, _| Some(two(node, 60, 110) as u16),
        dial: |at| steady(at, 5, 10),
        reply: |at| {
            let ms = match at.node {
                0 if at.t >= DEGRADED => 700,
                0 => 60,
                _ => 110,
            };
            Reply::After(jitter(ms, at.v))
        },
        ..scenario("S7 lazy handshake, exit degrades")
    });
    all.push(Scenario {
        probe: |node, _, _, _| Some(two(node, 60, 110) as u16),
        dial: |at| steady(at, 5, 10),
        reply: |at| Reply::After(jitter(two(at.node, 700, 110), at.v)),
        ..scenario("S7b lazy handshake, exit slow from the start")
    });
    all.push(Scenario {
        reply: |at| {
            if at.node == 0 && at.t >= HOUR && at.u < 0.3 {
                Reply::Reset(50)
            } else {
                plain_reply(at)
            }
        },
        ..scenario("S8 30% cut before the first reply")
    });
    all.push(Scenario {
        udp_share: 0.4,
        udp: |at| {
            if at.node == 0 {
                Dial::Refused(30)
            } else {
                udp_ok(at)
            }
        },
        ..scenario("S9 UDP association fails")
    });
    all.push(Scenario {
        dial: |at| {
            if at.node == 0 && at.t % HOUR < 4_000 {
                Dial::After(900)
            } else {
                steady(at, 45, 75)
            }
        },
        ..scenario("S10a one spike an hour")
    });
    all.push(Scenario {
        dial: |at| {
            let drift = if at.t >= HOUR { 2 } else { 1 };
            steady(at, 45 * drift, 75 * drift)
        },
        ..scenario("S10b everything drifts to twice as slow")
    });
    all.push(Scenario {
        dial: |at| {
            let base = if far_site(at.site) { 300 } else { 0 };
            steady(at, base + 45, base + 75)
        },
        ..scenario("S10c 30% far sites, as far from every node")
    });
    all.push(Scenario {
        probe: |node, t, _, _| {
            (!(2 * HOUR..2 * HOUR + 120_000).contains(&t)).then_some(two(node, 40, 75) as u16)
        },
        dial: |at| {
            if (2 * HOUR..2 * HOUR + 120_000).contains(&at.t) {
                Dial::Hang
            } else {
                steady(at, 45, 75)
            }
        },
        outage: |t| (2 * HOUR..2 * HOUR + 120_000).contains(&t),
        ..scenario("S10d local network down for 2 minutes")
    });
    all.push(Scenario {
        probe: |node, _, u, _| {
            if node == 0 && u < 0.1 {
                Some(900)
            } else {
                Some(two(node, 40, 75) as u16)
            }
        },
        ..scenario("S10e 10% of tests spike, dials are steady")
    });
    all.push(Scenario {
        probe: |node, _, u, _| {
            if node == 0 && u < 0.3 {
                Some(800)
            } else {
                Some(two(node, 40, 75) as u16)
            }
        },
        dial: |at| {
            if at.node == 0 && at.v < 0.3 {
                Dial::After(jitter(800, at.u))
            } else {
                steady(at, 45, 75)
            }
        },
        ..scenario("S1b tests and dials share a 30% tail")
    });
    all.push(Scenario {
        reply: |at| {
            let far = if far_site(at.site) { 400 } else { 0 };
            Reply::After(jitter(60 + far + if at.v > 0.93 { 500 } else { 0 }, at.u))
        },
        ..scenario("S10f far first replies, origin slow at times")
    });
    all.push(Scenario {
        probe: |node, _, _, _| Some(two(node, 20, 60) as u16),
        dial: |at| steady(at, 600, 60),
        ..scenario("T1 tests too fast")
    });
    all.push(Scenario {
        probe: |node, _, _, _| Some(two(node, 20, 60) as u16),
        dial: |at| steady(at, 25, 60),
        reply: |at| {
            let ms = match (at.node, at.site < 10 && at.t >= DEGRADED) {
                (0, true) => 900,
                (0, false) => 50,
                _ => 80,
            };
            Reply::After(jitter(ms, at.v))
        },
        ..scenario("T2 some sites stay slow")
    });
    all.push(Scenario {
        dial: |at| {
            if at.node == 0 && (2 * HOUR..2 * HOUR + 30_000).contains(&at.t) {
                Dial::Refused(5)
            } else {
                steady(at, 45, 75)
            }
        },
        ..scenario("T4 removed and back")
    });
    all.push(Scenario {
        probe: |node, t, _, _| {
            (!(2 * HOUR..2 * HOUR + 600_000).contains(&t)).then_some(two(node, 40, 75) as u16)
        },
        dial: |at| {
            if (2 * HOUR..2 * HOUR + 600_000).contains(&at.t) {
                Dial::Hang
            } else {
                steady(at, 45, 75)
            }
        },
        outage: |t| (2 * HOUR..2 * HOUR + 600_000).contains(&t),
        ..scenario("T6 all bad for 10 minutes")
    });
    all.extend(learned_worlds());
    all.extend(slow_links());
    all.extend(silent_members());
    all
}

fn learned_worlds() -> Vec<Scenario> {
    vec![
        Scenario {
            probe: |node, _, _, _| Some(two(node, 40, 55) as u16),
            dial: |at| steady(at, 120, 60),
            reply: |at| Reply::After(jitter(two(at.node, 120, 60), at.v)),
            ..scenario("N1 always twice as slow")
        },
        Scenario {
            probe: |node, _, _, _| Some(two(node, 40, 60) as u16),
            dial: |at| steady(at, if far_site(at.site) { 130 } else { 50 }, 65),
            reply: |at| {
                let slow = at.node == 0 && far_site(at.site);
                Reply::After(jitter(if slow { 130 } else { 65 }, at.v))
            },
            ..scenario("N2 30% of sites always twice as slow")
        },
        Scenario {
            moves: Some(HOUR / 2),
            probe: |node, _, _, net| {
                Some(if net == 0 {
                    two(node, 30, 80)
                } else {
                    two(node, 80, 30)
                } as u16)
            },
            dial: |at| {
                let near = at.node as u64 == at.net;
                let ms = match (near, far_site(at.site + at.net * 7919)) {
                    (true, true) => 450,
                    (true, false) => 50,
                    (false, true) => 120,
                    (false, false) => 80,
                };
                Dial::After(jitter(ms, at.u))
            },
            ..scenario("N3 two networks, switched every half hour")
        },
        Scenario {
            restarts: Some(HOUR),
            probe: |node, _, _, _| Some(two(node, 30, 80) as u16),
            dial: |at| {
                if far_site(at.site) {
                    steady(at, 450, 120)
                } else {
                    steady(at, 50, 80)
                }
            },
            ..scenario("N4 restarted every hour")
        },
        Scenario {
            udp_share: 0.4,
            udp_reply: |at| {
                if at.node == 0 {
                    Reply::Silent
                } else {
                    plain_reply(at)
                }
            },
            ..scenario("N5 HTTP/3 dropped")
        },
        Scenario {
            udp_share: 0.4,
            udp_reply: |at| Reply::After(jitter(two(at.node, 600, 80), at.v)),
            ..scenario("N5b HTTP/3 slow")
        },
        Scenario {
            nodes: 8,
            probe: |node, _, _, _| Some(40 + node as u16 * 8),
            dial: |at| Dial::After(jitter((40 + at.node as u64 * 8) * 3, at.u)),
            reply: |at| Reply::After(jitter((40 + at.node as u64 * 8) * 2, at.v)),
            ..scenario("N8 unified delay, dials take 5 times the test")
        },
    ]
}

fn slow_links() -> Vec<Scenario> {
    fn near(at: At) -> u64 {
        jitter(45 + at.node as u64 * 12, at.u)
    }
    fn probe(node: usize, _: u64, _: f64, _: u64) -> Option<u16> {
        Some(40 + node as u16 * 12)
    }
    fn waking(at: At, slower: u64, lasts: u64) -> Dial {
        let asleep = at.t % 600_000 < lasts;
        Dial::After(near(at) + if asleep { slower } else { 0 })
    }
    /// Until `lasts` a member either refuses at once or answers only then.
    fn mixed(at: At, lasts: u64, refuses: bool) -> Dial {
        match lasts.checked_sub(at.t % 600_000) {
            Some(0) | None => Dial::After(near(at)),
            Some(_) if refuses => Dial::Refused(5),
            Some(left) => Dial::After(left + near(at)),
        }
    }
    let waking_radio = |name, nodes, dial| Scenario {
        nodes,
        hours: 12,
        probe,
        dial,
        bursts: Some(600_000),
        ..scenario(name)
    };
    vec![
        waking_radio("L1 radio wakes: 1.5 s slow for 2 s", 6, |at| {
            waking(at, 1500, 2000)
        }),
        Scenario {
            nodes: 6,
            probe,
            dial: |at| {
                let lost = if at.v < 0.0025 {
                    3000
                } else if at.v < 0.05 {
                    1000
                } else {
                    0
                };
                Dial::After(near(at) + lost)
            },
            ..scenario("L2 every node loses 5% of first packets")
        },
        Scenario {
            nodes: 6,
            probe: |node, t, _, _| (node > 1 || t < HOUR).then_some(40 + node as u16 * 12),
            dial: |at| {
                if at.node < 2 && at.t >= HOUR {
                    Dial::Hang
                } else {
                    Dial::After(near(at))
                }
            },
            ..scenario("L3 two nodes dead")
        },
        waking_radio("W2 two nodes, radio wakes: 3 s slow for 4 s", 2, |at| {
            waking(at, 3000, 4000)
        }),
        waking_radio(
            "W3 three nodes, radio wakes: 2.5 s slow for 10 s",
            3,
            |at| waking(at, 2500, 10_000),
        ),
        waking_radio("W5 five nodes, radio wakes: 3 s slow for 4 s", 5, |at| {
            waking(at, 3000, 4000)
        }),
        waking_radio(
            "M1 five nodes: the third refuses, the rest hang, back after 2.5 s",
            5,
            |at| mixed(at, 2500, at.node == 2),
        ),
        waking_radio(
            "M2 five nodes: the first two hang, the rest refuse, back after 1.5 s",
            5,
            |at| mixed(at, 1500, at.node > 1),
        ),
    ]
}

/// Members that pass their tests while connections through them do not open, or take longer than they used to.
fn silent_members() -> Vec<Scenario> {
    fn near(at: At) -> u64 {
        45 + at.node as u64 * 12 + (at.u * 10.0) as u64
    }
    fn changed(at: At, first: u64) -> Dial {
        match (at.node, at.t < HOUR) {
            (0, false) => Dial::After(first + (at.u * 10.0) as u64),
            (0, true) => Dial::After(near(at)),
            _ => Dial::Hang,
        }
    }
    let quiet = |name, nodes, dial| Scenario {
        nodes,
        hours: 6,
        probe: |node, _, _, _| Some(40 + node as u16 * 12),
        dial,
        ..scenario(name)
    };
    vec![
        quiet(
            "K1 two nodes: the first choice takes 400 ms, the other hangs",
            2,
            |at| changed(at, 400),
        ),
        quiet(
            "K2 two nodes: the first choice takes 800 ms, the other hangs",
            2,
            |at| changed(at, 800),
        ),
        quiet("K3 three nodes: the first two hang", 3, |at| {
            if at.node < 2 && at.t >= HOUR {
                Dial::Hang
            } else {
                Dial::After(near(at))
            }
        }),
        quiet(
            "K4 three nodes: all 2.5 s slow for 10 minutes each hour",
            3,
            |at| {
                let slow = at.t >= HOUR && at.t % HOUR < 600_000;
                Dial::After(near(at) + if slow { 2_500 } else { 0 })
            },
        ),
    ]
}

struct Conn {
    started: u64,
    site: u64,
    to: Traffic,
    tried: Vec<Arc<str>>,
    attempts: u64,
    redial: Redial<()>,
    /// The local network was slow, so nothing the connection waited counts.
    local: bool,
    node: usize,
    flow: u64,
    attempt_started: u64,
    dial: Duration,
    uploaded: u64,
}

#[derive(Clone)]
enum Event {
    Arrive(u64),
    Probe(Option<Vec<usize>>),
    Arbitrated(u64, usize, Option<usize>),
    Connected(u64),
    Failed(u64, FailKind),
    Answered(u64),
    Reset(u64, bool),
    Moved,
    Restarted,
}

#[derive(Default)]
struct Totals {
    waits: Vec<u64>,
    failed: u64,
    revisits: u64,
    switches: u64,
    /// Those that left a member as fast for the site as the one it went to.
    needless: u64,
    bindings: u64,
}

struct Sim<'a> {
    scenario: &'a Scenario,
    seed: u64,
    state: Arc<SmartState>,
    names: &'a [Arc<str>],
    members: &'a Members,
    health: Vec<NodeHealth>,
    url: TestUrl,
    view: CandidateView<'a>,
    t0: Stamp,
    queue: BinaryHeap<Reverse<(u64, u64, usize)>>,
    events: Vec<Event>,
    conns: HashMap<u64, Conn>,
    last: HashMap<SiteKey, usize>,
    net: u64,
    filed: Stored<'static>,
    totals: &'a mut Totals,
}

impl<'a> Sim<'a> {
    fn at(&self, t: u64) -> Stamp {
        self.t0.after(Duration::from_millis(t))
    }

    fn schedule(&mut self, t: u64, event: Event) {
        let slot = self.events.len();
        self.events.push(event);
        self.queue.push(Reverse((t, slot as u64, slot)));
    }

    fn act(&mut self, t: u64, actions: Actions) {
        let index = |name: &Arc<str>| self.names.iter().position(|n| n == name);
        let probe: Vec<usize> = actions.probe.iter().filter_map(index).collect();
        let arbitrate = actions.arbitrate.as_ref().and_then(|a| {
            Some((
                a.token,
                index(&a.suspect)?,
                a.witness.as_ref().and_then(index),
            ))
        });
        if !probe.is_empty() {
            self.schedule(t + 300, Event::Probe(Some(probe)));
        }
        if let Some((token, suspect, witness)) = arbitrate {
            self.schedule(t + 300, Event::Arbitrated(token, suspect, witness));
        }
    }

    fn test(&mut self, node: usize, t: u64) -> bool {
        let u = draw(self.seed, 7_000 + node as u64, t / 1000, 1);
        let result = (self.scenario.probe)(node, t, u, self.net);
        if let Some(health) = self.health.get(node) {
            health.record(
                History::Configured,
                &self.url,
                match result {
                    Some(delay) => ProbeResult::Completed {
                        delay,
                        matched: true,
                    },
                    None => ProbeResult::Failed,
                },
            );
        }
        result.is_some()
    }

    fn refresh(&mut self) {
        self.view = CandidateView::from_health_within(self.members, &self.health, &self.url, 0);
    }

    fn meets(&self, conn: u64, node: usize, site: u64, t: u64, draws: [u64; 2]) -> At {
        let [u, v] = draws.map(|key| draw(self.seed, conn, node as u64, key));
        At {
            node,
            site,
            t,
            net: self.net,
            u,
            v,
        }
    }

    /// The tunnel's dial loop.
    fn attempt(&mut self, id: u64, node: usize, t: u64) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let Some(name) = self.names.get(node).cloned() else {
            return;
        };
        conn.node = node;
        conn.attempt_started = t;
        conn.flow = self.state.flows.fetch_add(1, Ordering::Relaxed);
        conn.attempts += 1;
        if !conn.tried.contains(&name) {
            conn.tried.push(name.clone());
        }
        let udp = conn.to.network == Network::Udp;
        let tests = self.health.get(node).and_then(|h| h.delays_for(&self.url));
        let tests = tests.map(|delays| delays.median);
        let budget = if udp {
            Budget::default()
        } else {
            self.state.connect_budget(&name, conn.to.site, tests)
        };
        let now = self.t0.after(Duration::from_millis(t));
        let more = !udp
            && conn.tried.len() < ATTEMPTS
            && !self
                .state
                .live_untried(now, self.names.iter(), &conn.tried, |_| true)
                .is_empty();
        let room = Duration::from_millis((conn.started + DIAL_BUDGET).saturating_sub(t));
        let limit = conn.redial.begin(budget, more, room).unwrap_or(room);
        let deadline = t + limit.as_micros().div_ceil(1000) as u64;
        let (site, n) = (conn.site, conn.attempts);
        let at = self.meets(id, node, site, t, [10 + n, 20 + n]);
        let dial = if udp {
            (self.scenario.udp)(at)
        } else {
            (self.scenario.dial)(at)
        };
        let (when, event) = match dial {
            Dial::After(ms) if t + ms <= deadline => (t + ms, Event::Connected(id)),
            Dial::Refused(ms) => (t + ms, Event::Failed(id, FailKind::Refused)),
            Dial::After(_) | Dial::Hang => (deadline, Event::Failed(id, FailKind::Timeout)),
        };
        self.schedule(when, event);
    }

    /// `Attempt::settle`.
    fn settle(&mut self, verdict: Verdict<()>, to: Traffic, t: u64, connected: bool) {
        for held in verdict.slow {
            if verdict.local {
                if held.shortened {
                    self.state.dial_cut(&held.member);
                }
                continue;
            }
            let failed = Failed {
                kind: FailKind::Timeout,
                elapsed: held.elapsed,
                cut: held.cut,
            };
            let sure = connected || !(self.scenario.outage)(t);
            let actions = self
                .state
                .dial_failed(self.at(t), &held.member, to, failed, sure);
            self.act(t, actions);
        }
    }

    fn done(&mut self, id: u64, t: u64, failed: bool) {
        if let Some(conn) = self.conns.remove(&id) {
            let wait = t - conn.started + if failed { RETRY_COST } else { 0 };
            self.totals.waits.push(wait);
            self.totals.failed += u64::from(failed);
        }
    }

    /// What `site` waits through `node` on average, by the scenario.
    fn truth(&self, node: usize, site: u64, t: u64, udp: bool) -> f64 {
        const HANG: u64 = 5_000;
        let waits = (0..32).map(|k| {
            let at = At {
                node,
                site,
                t,
                net: self.net,
                u: (f64::from(k * 7 % 32) + 0.5) / 32.0,
                v: (f64::from(k) + 0.5) / 32.0,
            };
            let (dial, reply) = if udp {
                ((self.scenario.udp)(at), (self.scenario.udp_reply)(at))
            } else {
                ((self.scenario.dial)(at), (self.scenario.reply)(at))
            };
            match (dial, reply) {
                (Dial::After(ms), Reply::After(more)) => ms.min(HANG) + more,
                (Dial::After(ms), _) => ms.min(HANG) + HANG,
                _ => HANG,
            }
        });
        waits.sum::<u64>() as f64 / 32.0
    }

    fn arrive(&mut self, id: u64, t: u64) {
        let udp = draw(self.seed, id, 0, 3) < self.scenario.udp_share;
        let site = (self.scenario.site)(draw(self.seed, id, 0, 1), draw(self.seed, id, 0, 2), id);
        let name = format!("s{site}.test");
        let to = if udp {
            tests::udp(Some(&name))
        } else {
            tests::tcp(Some(&name))
        };
        let (node, actions) = self.state.pick(self.at(t), to, &self.view, None, true);
        self.act(t, actions);
        let seen = tests::key(&format!("{name} {udp} {}", self.net));
        match self.last.insert(seen, node) {
            Some(previous) => {
                self.totals.revisits += 1;
                if previous != node {
                    self.totals.switches += 1;
                    self.totals.bindings += 1;
                    let [from, to] = [previous, node].map(|node| self.truth(node, site, t, udp));
                    self.totals.needless += u64::from(from <= to * 1.1);
                }
            }
            None => self.totals.bindings += 1,
        }
        self.conns.insert(
            id,
            Conn {
                started: t,
                site,
                to,
                tried: Vec::new(),
                attempts: 0,
                redial: Redial::default(),
                local: false,
                node,
                flow: 0,
                attempt_started: t,
                dial: Duration::ZERO,
                uploaded: 0,
            },
        );
        self.attempt(id, node, t);
    }

    fn connected(&mut self, id: u64, t: u64) {
        let now = self.at(t);
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let Some(name) = self.names.get(conn.node).cloned() else {
            return;
        };
        conn.uploaded = t;
        conn.dial = Duration::from_millis(t - conn.attempt_started);
        let udp = conn.to.network == Network::Udp;
        let verdict = std::mem::take(&mut conn.redial).connected(conn.dial);
        conn.local = verdict.local;
        let (to, node, site, flow) = (conn.to, conn.node, conn.site, conn.flow);
        let (dial, local) = (conn.dial, conn.local);
        self.settle(verdict, to, t, true);
        if let Some(site) = to.site
            && !udp
            && !local
        {
            self.state
                .dial_succeeded(now, &name, Some((site, flow)), dial);
        }
        self.with_flow(id, |state, flow| state.flow_uploaded(flow, now));
        let at = self.meets(id, node, site, t, [30, 40]);
        let reply = if udp {
            (self.scenario.udp_reply)(at)
        } else {
            (self.scenario.reply)(at)
        };
        match reply {
            Reply::After(ms) if ms < CLIENT_PATIENCE => self.schedule(t + ms, Event::Answered(id)),
            Reply::After(_) | Reply::Silent => {
                self.schedule(t + CLIENT_PATIENCE, Event::Reset(id, true));
            }
            Reply::Reset(ms) => self.schedule(t + ms, Event::Reset(id, false)),
        }
    }

    fn with_flow<T>(&self, id: u64, run: impl FnOnce(&SmartState, &FlowRef<'_>) -> T) -> Option<T> {
        let conn = self.conns.get(&id)?;
        let flow = FlowRef {
            id: conn.flow,
            node: self.names.get(conn.node)?,
            site: conn.to.site?,
            network: conn.to.network,
            handshake: true,
            dial: (!conn.local).then_some(conn.dial),
            upload_at: Some(self.at(conn.uploaded)),
        };
        Some(run(&self.state, &flow))
    }

    fn failed(&mut self, id: u64, kind: FailKind, t: u64) {
        let now = self.at(t);
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let Some(name) = self.names.get(conn.node).cloned() else {
            return;
        };
        let to = conn.to;
        let elapsed = Duration::from_millis(t - conn.attempt_started);
        let tcp = to.network == Network::Tcp;
        if tcp && kind == FailKind::Timeout {
            conn.redial.ran_out(name, elapsed, ());
        } else {
            conn.redial.failed();
            let failed = Failed {
                kind,
                elapsed,
                cut: Cut::No,
            };
            let corroborated = !(self.scenario.outage)(t);
            let actions = self.state.dial_failed(now, &name, to, failed, corroborated);
            self.act(t, actions);
        }
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let mut next = None;
        if tcp && t < conn.started + DIAL_BUDGET {
            let room = Duration::from_millis(conn.started + DIAL_BUDGET - t);
            if conn.tried.len() < ATTEMPTS && conn.redial.has_time(room) {
                let order = self
                    .state
                    .retry_order(now, to.site, &self.view, &conn.tried);
                next = order.first().copied();
            }
            next = next.or_else(|| {
                let member = conn.redial.go_back()?;
                self.names.iter().position(|name| *name == member)
            });
        }
        match next {
            Some(node) => self.attempt(id, node, t),
            None => {
                let verdict = std::mem::take(&mut conn.redial).gave_up();
                self.settle(verdict, to, t, false);
                self.done(id, t, true);
            }
        }
    }

    fn ended(&mut self, id: u64, t: u64, gave_up: bool) {
        let now = self.at(t);
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let open = Duration::from_millis(t - conn.uploaded);
        let end = FlowEnd {
            download: 0,
            remote_first: None,
            cancelled: gave_up,
            remote_failed: (!gave_up).then_some(open),
        };
        let actions = self.with_flow(id, |state, flow| state.flow_ended(flow, now, false, &end));
        self.act(t, actions.unwrap_or_default());
        self.done(id, t, true);
    }

    fn answered(&mut self, id: u64, t: u64) {
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let elapsed = Duration::from_millis(t - conn.uploaded);
        let now = self.at(t);
        let actions = self.with_flow(id, |state, flow| {
            state.flow_answered(flow, now, Some(elapsed))
        });
        self.act(t, actions.unwrap_or_default());
        self.done(id, t, false);
    }

    fn file(&mut self) {
        let learned = self.state.sync_memory(self.filed.get(self.net, 0));
        self.filed.put(self.net, 0, learned);
    }

    fn moved(&mut self, t: u64) {
        self.file();
        self.net = 1 - self.net;
        self.state.reset_network(false);
        self.file();
        for node in 0..self.names.len() {
            self.test(node, t);
        }
        self.refresh();
    }

    fn restarted(&mut self, t: u64) {
        self.file();
        self.state = SmartState::new(settings(), SALT);
        self.health = self.names.iter().map(|_| NodeHealth::default()).collect();
        self.conns.clear();
        self.file();
        for node in 0..self.names.len() {
            self.test(node, t);
        }
        self.refresh();
    }

    fn run(&mut self) {
        while let Some(Reverse((t, _, slot))) = self.queue.pop() {
            let Some(event) = self.events.get(slot).cloned() else {
                continue;
            };
            match event {
                Event::Arrive(id) => self.arrive(id, t),
                Event::Probe(which) => {
                    let periodic = which.is_none();
                    let nodes = which.unwrap_or_else(|| (0..self.names.len()).collect());
                    let results: Vec<(Arc<str>, bool)> = nodes
                        .into_iter()
                        .filter_map(|node| {
                            let ok = self.test(node, t);
                            Some((self.names.get(node)?.clone(), ok))
                        })
                        .collect();
                    let actions = self.state.probe_round(self.at(t), &results);
                    self.refresh();
                    self.act(t, actions);
                    if periodic && t + PROBE_EVERY < self.scenario.hours * HOUR {
                        self.schedule(t + PROBE_EVERY, Event::Probe(None));
                    }
                }
                Event::Arbitrated(token, suspect, witness) => {
                    let suspect_ok = self.test(suspect, t);
                    let witness_ok = witness.is_some_and(|node| self.test(node, t));
                    self.refresh();
                    let actions = self
                        .state
                        .arbitrated(self.at(t), token, suspect_ok, witness_ok);
                    self.act(t, actions);
                }
                Event::Connected(id) => self.connected(id, t),
                Event::Failed(id, kind) => self.failed(id, kind, t),
                Event::Answered(id) => self.answered(id, t),
                Event::Reset(id, gave_up) => self.ended(id, t, gave_up),
                Event::Moved => self.moved(t),
                Event::Restarted => self.restarted(t),
            }
        }
    }
}

fn replay(scenario: &Scenario, seeds: u64) -> Totals {
    let mut totals = Totals::default();
    let list: Vec<String> = (0..scenario.nodes).map(|i| format!("n{i:02}")).collect();
    let names = names(&list.iter().map(String::as_str).collect::<Vec<_>>());
    let members = Members::for_test(&names, &vec![1.0; names.len()]);
    // The state compares member names by pointer, as the flows of a real chain carry them.
    let names: Vec<Arc<str>> = members.nodes().iter().map(|n| n.name().clone()).collect();
    let url = TestUrl::new("http://probe.test/").unwrap();
    for seed in 1..=seeds {
        let health: Vec<NodeHealth> = names.iter().map(|_| NodeHealth::default()).collect();
        let view = CandidateView::from_health_within(&members, &health, &url, 0);
        let mut sim = Sim {
            scenario,
            seed,
            state: SmartState::new(settings(), SALT),
            names: &names,
            members: &members,
            health,
            url: url.clone(),
            view,
            t0: base(),
            queue: BinaryHeap::new(),
            events: Vec::new(),
            conns: HashMap::new(),
            last: HashMap::new(),
            net: 0,
            filed: Stored::default(),
            totals: &mut totals,
        };
        sim.file();
        sim.schedule(0, Event::Probe(None));
        let end = scenario.hours * HOUR;
        for (every, event) in [
            (scenario.moves, Event::Moved),
            (scenario.restarts, Event::Restarted),
        ] {
            let every = every.unwrap_or(end);
            for t in (every..end).step_by(every as usize) {
                sim.schedule(t, event.clone());
            }
        }
        let mut t = 1_000;
        let mut id = 0;
        while t < end {
            sim.schedule(t, Event::Arrive(id));
            id += 1;
            t += 1_000 + (draw(seed, id, 0, 4) * 6_000.0) as u64;
        }
        if let Some(every) = scenario.bursts {
            for t in (every..end).step_by(every as usize) {
                for nth in 0..8 {
                    sim.schedule(t + nth * 150, Event::Arrive(id));
                    id += 1;
                }
            }
        }
        sim.run();
    }
    totals
}

fn percentile(sorted: &[u64], p: usize) -> u64 {
    let rank = (sorted.len() * p).div_ceil(100);
    sorted.get(rank.saturating_sub(1)).copied().unwrap_or(0)
}

fn row(out: &mut String, scenario: &Scenario, mut totals: Totals) {
    totals.waits.sort_unstable();
    let n = totals.waits.len();
    let mean = totals.waits.iter().sum::<u64>() as f64 / n as f64;
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {:.0} | {:.2}% | {:.2} | {:.2} | {:.1} |",
        scenario.name,
        n,
        percentile(&totals.waits, 50),
        percentile(&totals.waits, 90),
        percentile(&totals.waits, 99),
        mean,
        100.0 * totals.failed as f64 / n as f64,
        1000.0 * totals.switches as f64 / totals.revisits.max(1) as f64,
        1000.0 * totals.needless as f64 / totals.revisits.max(1) as f64,
        (totals.revisits + totals.bindings - totals.switches) as f64
            / totals.bindings.max(1) as f64,
    );
}

#[test]
fn a_replay_is_reproducible() {
    let all = scenarios();
    let mut short = scenario("short");
    short.hours = 1;
    short.dial = all.first().unwrap().dial;
    let (a, b) = (replay(&short, 1), replay(&short, 1));
    assert!(!a.waits.is_empty());
    assert_eq!(a.waits, b.waits);
    assert_eq!(a.switches, b.switches);
}

#[test]
#[ignore = "prints the synthetic comparison table"]
fn report() {
    let filter = std::env::var("SMART_REPLAY").unwrap_or_default();
    let mut out = String::from(
        "| Scenario | Connections | p50 ms | p90 ms | p99 ms | Mean ms | Failed | Site moves per 1000 returns | Of those, off a good node | Mean stay (connections) |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for scenario in scenarios()
        .iter()
        .filter(|s| filter.is_empty() || filter.split(',').any(|f| s.name.starts_with(f)))
    {
        row(&mut out, scenario, replay(scenario, 12));
    }
    println!("{out}");
}
