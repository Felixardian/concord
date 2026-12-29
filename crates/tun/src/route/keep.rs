use std::convert::Infallible;
use std::future::pending;
use std::io;
use std::time::Duration;

use futures_util::{FutureExt, StreamExt};
use tokio::time::Instant;

use super::{Op, RouteBackend, RouteSession, RulePriority, Step};

const SETTLE: Duration = Duration::from_millis(250);
const RESTORE_EVERY: Duration = Duration::from_secs(5);
const RESTORE_BURST: u32 = 10;

struct Limiter {
    /// When every restore granted so far has been paid for.
    paid: Instant,
}

impl Limiter {
    fn reserve(&mut self) -> Duration {
        let now = Instant::now();
        self.paid = self.paid.max(now) + RESTORE_EVERY;
        (self.paid - now).saturating_sub(RESTORE_EVERY * RESTORE_BURST)
    }
}

fn kept_priority(step: &Step) -> Option<u32> {
    match step {
        Step::Rule(rule) => match rule.priority {
            RulePriority::Fixed(priority) => Some(priority),
            RulePriority::FromTable => None,
        },
        _ => None,
    }
}

impl<B: RouteBackend> RouteSession<B> {
    pub(super) fn watch_rules(&mut self) {
        let priorities: Vec<u32> = self.plan.steps.iter().filter_map(kept_priority).collect();
        if priorities.is_empty() {
            return;
        }
        match self.backend.rule_deletions(priorities) {
            Ok(deletions) => self.deletions = Some(deletions),
            Err(err) => tracing::warn!("[TUN] policy rules will not be watched: {err}"),
        }
    }

    /// Puts the session's own policy rules back when another program deletes them, as
    /// systemd-networkd does with every rule it did not add. Dropping it stops that.
    pub async fn keep_rules(&mut self) -> Infallible {
        let mut limiter = Limiter {
            paid: Instant::now(),
        };
        while let Some(deletions) = &mut self.deletions {
            if deletions.next().await.is_none() {
                tracing::warn!("[TUN] policy rules are no longer watched");
                break;
            }
            tokio::time::sleep(limiter.reserve() + SETTLE).await;
            while let Some(Some(())) = deletions.next().now_or_never() {}
            self.restore_rules().await;
        }
        pending().await
    }

    async fn restore_rules(&mut self) {
        let mut restored = 0;
        for step in self.held.iter().filter_map(|at| self.plan.steps.get(*at)) {
            if kept_priority(step).is_none() {
                continue;
            }
            match self.backend.apply(Op::Add, step).await {
                Ok(()) => restored += 1,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    tracing::warn!("[TUN] could not put back {}: {err}", step.describe());
                }
            }
        }
        if restored > 0 {
            tracing::warn!("[TUN] put back {restored} policy rules another program had deleted");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use concord_common::sync::lock;
    use futures_util::stream::{self, BoxStream};
    use tokio::sync::mpsc;

    use super::super::{Family, Plan, RuleAction, RuleSpec};
    use super::*;

    /// A host's policy rules, by description, with every rule asked of it and when.
    #[derive(Clone)]
    struct Host {
        start: Instant,
        rules: Arc<Mutex<BTreeSet<String>>>,
        asked: Arc<Mutex<Vec<(Duration, String)>>>,
        refuses: Option<&'static str>,
        deleted: mpsc::UnboundedSender<()>,
        deletions: Arc<Mutex<Option<mpsc::UnboundedReceiver<()>>>>,
    }

    impl Host {
        fn new() -> Self {
            let (deleted, deletions) = mpsc::unbounded_channel();
            Host {
                start: Instant::now(),
                rules: Arc::default(),
                asked: Arc::default(),
                refuses: None,
                deleted,
                deletions: Arc::new(Mutex::new(Some(deletions))),
            }
        }

        fn delete(&self, rules: &[&str]) {
            for rule in rules {
                assert!(lock(&self.rules).remove(*rule), "{rule} is not there");
                self.deleted.send(()).unwrap();
            }
        }

        fn rules(&self) -> Vec<String> {
            lock(&self.rules).iter().cloned().collect()
        }
    }

    #[async_trait::async_trait]
    impl RouteBackend for Host {
        async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()> {
            let rule = step.describe();
            assert_eq!(op, Op::Add);
            lock(&self.asked).push((self.start.elapsed(), rule.clone()));
            if self.refuses == Some(rule.as_str()) && !self.start.elapsed().is_zero() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if lock(&self.rules).insert(rule) {
                Ok(())
            } else {
                Err(io::ErrorKind::AlreadyExists.into())
            }
        }

        fn rule_deletions(&mut self, priorities: Vec<u32>) -> io::Result<BoxStream<'static, ()>> {
            assert_eq!(priorities, [9000, 9001, 32768]);
            let deletions = lock(&self.deletions).take().unwrap();
            Ok(Box::pin(stream::unfold(
                deletions,
                async |mut deletions| Some((deletions.recv().await?, deletions)),
            )))
        }
    }

    const RULES: [&str; 3] = [
        "rule 32768 V4 Table(2022)",
        "rule 9000 V4 Table(2022)",
        "rule 9001 V4 Table(2022)",
    ];

    async fn installed(host: &Host) -> RouteSession<Host> {
        let rule = |priority| {
            let action = RuleAction::Table(2022);
            Step::Rule(RuleSpec::new(Family::V4, priority, action))
        };
        let plan = Plan {
            steps: vec![
                Step::RpFilter {
                    ifname: "tun0".into(),
                },
                rule(RulePriority::Fixed(9000)),
                rule(RulePriority::Fixed(9001)),
                rule(RulePriority::Fixed(32768)),
            ],
            ..Plan::default()
        };
        let mut session = RouteSession::new(host.clone(), plan);
        session.install(None).await.unwrap();
        lock(&host.rules).remove("rp_filter on tun0");
        lock(&host.asked).clear();
        session
    }

    async fn kept_for(session: &mut RouteSession<Host>, time: Duration) {
        let kept = tokio::time::timeout(time, session.keep_rules()).await;
        assert!(kept.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_batch_of_deletions_is_put_back_once() {
        let host = Host::new();
        let mut session = installed(&host).await;
        host.delete(&RULES);
        kept_for(&mut session, Duration::from_secs(60)).await;
        assert_eq!(host.rules(), RULES);
        let asked = lock(&host.asked);
        assert_eq!(asked.len(), RULES.len(), "{asked:?}");
        assert!(asked.iter().all(|(at, _)| *at == SETTLE), "{asked:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_rule_that_cannot_go_back_leaves_the_others_theirs() {
        let mut host = Host::new();
        host.refuses = Some(RULES[1]);
        let mut session = installed(&host).await;
        host.delete(&RULES);
        kept_for(&mut session, Duration::from_secs(1)).await;
        assert_eq!(host.rules(), [RULES[0], RULES[2]]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_program_that_keeps_deleting_is_answered_ten_times_and_then_every_five_seconds() {
        let host = Host::new();
        let mut session = installed(&host).await;
        let fight = async {
            loop {
                if lock(&host.rules).contains(RULES[1]) {
                    host.delete(&[RULES[1]]);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            () = fight => {}
            () = kept_for(&mut session, Duration::from_secs(102)) => {}
        }
        let restores = lock(&host.asked).len() / RULES.len();
        assert!((29..=31).contains(&restores), "{restores} in 102 s");
    }

    #[tokio::test(start_paused = true)]
    async fn once_the_keeping_stops_deleted_rules_stay_gone() {
        let host = Host::new();
        let mut session = installed(&host).await;
        host.delete(&RULES);
        kept_for(&mut session, Duration::from_millis(100)).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(host.rules().is_empty());
    }
}
