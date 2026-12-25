use concord_common::options::CONGESTION_CONTROLLERS;

use crate::bbr::{Bbr, Flow, RateSample, Window};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Congestion {
    #[default]
    Cubic,
    Reno,
    Bbr,
}

impl Congestion {
    pub const NAMES: &'static [&'static str] = &CONGESTION_CONTROLLERS;

    /// `bbr3` is not implemented; it runs as CUBIC and reports `false`, as any unknown name does.
    pub fn parse(name: &str) -> (Self, bool) {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "cubic" => (Congestion::Cubic, true),
            "reno" => (Congestion::Reno, true),
            "bbr" => (Congestion::Bbr, true),
            _ => (Congestion::Cubic, false),
        }
    }
}

const CUBIC_C: f64 = 0.4;
const CUBIC_BETA: f64 = 0.7;
const MAX_CWND: u32 = 4 << 20;

/// RFC 6928's initial window.
pub(crate) fn initial_window(mss: u32) -> u32 {
    (10 * mss).min((2 * mss).max(14_600))
}

#[derive(Default)]
struct Cubic {
    w_max: f64,
    k: f64,
    epoch_start: Option<u64>,
    origin: f64,
    w_est: f64,
}

impl Cubic {
    /// How far to grow for `acked` bytes, in 1024ths of a byte.
    fn grow(&mut self, cwnd: u32, mss: u32, acked: u32, now: u64, srtt: u64) -> u64 {
        let mss = f64::from(mss);
        let cwnd = f64::from(cwnd) / mss;
        let start = *self.epoch_start.get_or_insert_with(|| {
            if cwnd < self.w_max {
                self.k = ((self.w_max - cwnd) / CUBIC_C).cbrt();
                self.origin = self.w_max;
            } else {
                self.k = 0.0;
                self.origin = cwnd;
            }
            self.w_est = cwnd;
            now
        });
        let t = (now.saturating_sub(start) + srtt) as f64 / 1e6;
        let w_cubic = CUBIC_C * (t - self.k).powi(3) + self.origin;
        let alpha = 3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA);
        self.w_est += alpha * (f64::from(acked) / mss) / cwnd;
        let target = if w_cubic < self.w_est {
            self.w_est
        } else {
            w_cubic.clamp(cwnd, 1.5 * cwnd)
        };
        if target <= cwnd {
            return 0;
        }
        ((target - cwnd) / cwnd * f64::from(acked) * 1024.0) as u64
    }
}

/// Window growth and reduction. For CUBIC and Reno, loss detection and the window during
/// recovery live in the connection, and this only answers how much to grow on delivery and where
/// to cut on loss. BBR sets the window and the pacing rate itself on every ACK.
pub(crate) struct Controller {
    algorithm: Algorithm,
    pub cwnd: u32,
    pub ssthresh: u32,
    mss: u32,
    carry: u64,
}

enum Algorithm {
    Reno,
    Cubic(Cubic),
    Bbr(Box<Bbr>),
}

impl Controller {
    pub fn new(kind: Congestion, mss: u32, seed: u32, now: u64) -> Self {
        let cwnd = initial_window(mss);
        Controller {
            algorithm: match kind {
                Congestion::Reno => Algorithm::Reno,
                Congestion::Cubic => Algorithm::Cubic(Cubic::default()),
                Congestion::Bbr => Algorithm::Bbr(Box::new(Bbr::new(cwnd, seed, now))),
            },
            cwnd,
            ssthresh: u32::MAX,
            mss,
            carry: 0,
        }
    }

    /// Whether the controller owns the window and paces the sends: BBR.
    pub fn paced(&self) -> bool {
        self.bbr().is_some()
    }

    /// Bytes per second, under BBR.
    pub fn pacing_rate(&self) -> Option<u64> {
        self.bbr().map(Bbr::pacing_rate)
    }

    pub fn min_tso_segments(&self) -> u32 {
        self.bbr().map_or(1, Bbr::min_tso_segments)
    }

    fn bbr(&self) -> Option<&Bbr> {
        match &self.algorithm {
            Algorithm::Bbr(bbr) => Some(bbr),
            Algorithm::Reno | Algorithm::Cubic(_) => None,
        }
    }

    fn with_bbr<R>(&mut self, run: impl FnOnce(&mut Bbr, &mut Window) -> R) -> Option<R> {
        let Algorithm::Bbr(bbr) = &mut self.algorithm else {
            return None;
        };
        let mut window = Window {
            cwnd: self.cwnd,
            ssthresh: self.ssthresh,
        };
        let result = run(bbr, &mut window);
        self.cwnd = window.cwnd.min(MAX_CWND);
        self.ssthresh = window.ssthresh;
        Some(result)
    }

    /// BBR's model update on an ACK. Returns the delivered count to mark application-limited.
    pub fn on_rate_sample(&mut self, flow: &Flow, sample: &RateSample) -> Option<u64> {
        self.with_bbr(|bbr, window| bbr.on_ack(flow, window, sample))
            .flatten()
    }

    pub fn on_tx_start(&mut self, flow: &Flow) {
        self.with_bbr(|bbr, window| bbr.on_tx_start(flow, window));
    }

    /// The window on leaving fast recovery; BBR restores its own on the next ACK.
    pub fn end_recovery(&mut self) {
        if !self.paced() {
            self.cwnd = self.ssthresh.max(self.mss);
        }
    }

    /// A tail-loss probe repaired a real loss: reduce once, as on entering CWR.
    pub fn on_probe_loss(&mut self) {
        let ssthresh = self.on_loss();
        if !self.paced() {
            self.cwnd = ssthresh;
        }
    }

    pub fn set_mss(&mut self, mss: u32) {
        if self.cwnd == initial_window(self.mss) {
            self.cwnd = initial_window(mss);
        }
        self.mss = mss;
    }

    pub fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }

    /// Grows the window for `acked` newly delivered bytes. Only called while the window, not
    /// the application or the receiver, was what limited sending.
    pub fn on_ack(&mut self, acked: u32, now: u64, srtt: u64) {
        let mut acked = acked;
        if self.in_slow_start() {
            let room = self.ssthresh.saturating_sub(self.cwnd);
            let grow = acked.min(room);
            self.cwnd = self.cwnd.saturating_add(grow);
            acked -= grow;
            if acked == 0 {
                self.cwnd = self.cwnd.min(MAX_CWND);
                return;
            }
        }
        let cwnd = u64::from(self.cwnd.max(self.mss));
        let grow = match &mut self.algorithm {
            Algorithm::Reno => {
                self.carry += u64::from(acked);
                let steps = self.carry / cwnd;
                self.carry %= cwnd;
                steps * u64::from(self.mss)
            }
            Algorithm::Cubic(cubic) => {
                self.carry += cubic.grow(self.cwnd, self.mss, acked, now, srtt);
                let whole = self.carry / 1024;
                self.carry %= 1024;
                whole
            }
            Algorithm::Bbr(_) => 0,
        };
        self.cwnd = self
            .cwnd
            .saturating_add(u32::try_from(grow).unwrap_or(u32::MAX))
            .min(MAX_CWND);
    }

    /// Sets `ssthresh` for a loss in the current window and returns it. BBR keeps `ssthresh` and
    /// notes the window to restore after recovery.
    pub fn on_loss(&mut self) -> u32 {
        let floor = 2 * self.mss;
        self.carry = 0;
        let ssthresh = match &mut self.algorithm {
            Algorithm::Bbr(bbr) => {
                bbr.on_loss(self.cwnd);
                return self.ssthresh;
            }
            Algorithm::Reno => self.cwnd / 2,
            Algorithm::Cubic(state) => {
                let cwnd = f64::from(self.cwnd) / f64::from(self.mss);
                state.w_max = if cwnd < state.w_max {
                    cwnd * (1.0 + CUBIC_BETA) / 2.0
                } else {
                    cwnd
                };
                state.epoch_start = None;
                (f64::from(self.cwnd) * CUBIC_BETA) as u32
            }
        };
        self.ssthresh = ssthresh.max(floor);
        self.ssthresh
    }

    /// A retransmission timeout; `first` when it starts the loss episode.
    pub fn on_rto(&mut self, first: bool, flow: &Flow) {
        if first {
            self.on_loss();
        }
        self.cwnd = self.mss;
        if let Algorithm::Bbr(bbr) = &mut self.algorithm {
            bbr.on_rto(flow);
        }
    }

    /// Restarts the cubic epoch after the sender was idle, so time spent idle is not
    /// counted as time spent probing.
    pub fn on_idle(&mut self) {
        if let Algorithm::Cubic(cubic) = &mut self.algorithm {
            cubic.epoch_start = None;
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Rtt {
    pub srtt: u64,
    pub rttvar: u64,
    pub rto: u64,
    pub min_rtt: u64,
    min_stamp: u64,
    pub sampled: bool,
}

pub(crate) const INITIAL_RTO: u64 = 1_000_000;
/// Above the delayed-ACK timer of every kernel that can be the peer: Linux holds a lone
/// segment's ACK for 40 ms, Darwin for 100 ms and Windows for 200 ms.
pub(crate) const MIN_RTO: u64 = 300_000;
pub(crate) const MAX_RTO: u64 = 60_000_000;
const MIN_RTT_WINDOW: u64 = 300_000_000;
pub(crate) const CLOCK_GRANULARITY: u64 = 1_000;

impl Default for Rtt {
    fn default() -> Self {
        Rtt {
            srtt: 0,
            rttvar: 0,
            rto: INITIAL_RTO,
            min_rtt: u64::MAX,
            min_stamp: 0,
            sampled: false,
        }
    }
}

impl Rtt {
    pub fn sample(&mut self, rtt: u64, now: u64) {
        let rtt = rtt.max(1);
        if self.sampled {
            let diff = self.srtt.abs_diff(rtt);
            self.rttvar = (3 * self.rttvar + diff) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
        } else {
            self.srtt = rtt;
            self.rttvar = rtt / 2;
            self.sampled = true;
        }
        self.rto = (self.srtt + (4 * self.rttvar).max(CLOCK_GRANULARITY)).clamp(MIN_RTO, MAX_RTO);
        if rtt <= self.min_rtt || now.saturating_sub(self.min_stamp) > MIN_RTT_WINDOW {
            self.min_rtt = rtt;
            self.min_stamp = now;
        }
    }

    /// The smoothed RTT, or a conservative stand-in before the first sample.
    pub fn smoothed(&self) -> u64 {
        if self.sampled { self.srtt } else { 100_000 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_name_parses_as_implemented_to_its_own_variant() {
        let mut seen = Vec::new();
        for name in Congestion::NAMES {
            let (kind, implemented) = Congestion::parse(name);
            assert!(implemented, "{name}");
            assert!(!seen.contains(&kind), "{name} repeats a variant");
            seen.push(kind);
        }
    }

    #[test]
    fn slow_start_doubles_then_loss_cuts_by_beta() {
        let mut cc = Controller::new(Congestion::Cubic, 1000, 1, 0);
        assert_eq!(cc.cwnd, 10_000);
        cc.on_ack(10_000, 0, 1000);
        assert_eq!(cc.cwnd, 20_000);
        let ssthresh = cc.on_loss();
        assert_eq!(ssthresh, 14_000);
        cc.cwnd = ssthresh;
        let mut now = 0;
        for _ in 0..2000 {
            now += 10_000;
            cc.on_ack(1000, now, 10_000);
        }
        assert!(cc.cwnd > 20_000, "cubic regrows past w_max: {}", cc.cwnd);
    }

    #[test]
    fn reno_adds_one_segment_per_window() {
        let mut cc = Controller::new(Congestion::Reno, 1000, 1, 0);
        cc.ssthresh = 10_000;
        for _ in 0..10 {
            cc.on_ack(1000, 0, 1000);
        }
        assert_eq!(cc.cwnd, 11_000);
    }

    #[test]
    fn rto_follows_rfc6298_with_a_floor() {
        let mut rtt = Rtt::default();
        assert_eq!(rtt.rto, INITIAL_RTO);
        rtt.sample(1_000, 0);
        assert_eq!(rtt.rto, MIN_RTO);
        rtt.sample(1_000_000, 1);
        assert!(rtt.rto > 1_000_000);
        assert_eq!(rtt.min_rtt, 1_000);
    }
}
