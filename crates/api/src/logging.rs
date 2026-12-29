use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_common::{CoreEvent, EventSink, LogLevel, LogRecord};
use tracing::field::{Field, Visit};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

/// Whether log entries are wanted and from what level. Entries are produced only
/// while a `log.watch` subscription exists, from the profile's `log-level`, or
/// from a lower level a subscription that ignores it asked for.
pub struct LogGate {
    streaming: AtomicBool,
    level: AtomicU8,
    floor: AtomicU8,
    ignoring: Mutex<[usize; LogLevel::ALL.len()]>,
}

impl LogGate {
    pub fn new() -> Arc<Self> {
        Arc::new(LogGate {
            streaming: AtomicBool::new(false),
            level: AtomicU8::new(LogLevel::Info as u8),
            floor: AtomicU8::new(LogLevel::Silent as u8),
            ignoring: Mutex::new([0; LogLevel::ALL.len()]),
        })
    }

    pub fn set_streaming(&self, on: bool) {
        self.streaming.store(on, Ordering::SeqCst);
    }

    pub fn set_level(&self, level: LogLevel) {
        self.level.store(level as u8, Ordering::SeqCst);
    }

    pub(crate) fn level(&self) -> LogLevel {
        let level = self.level.load(Ordering::Relaxed);
        LogLevel::ALL
            .into_iter()
            .find(|known| *known as u8 == level)
            .unwrap_or_default()
    }

    pub(crate) fn wants(&self, level: LogLevel) -> bool {
        self.streaming.load(Ordering::Relaxed)
            && (level as u8 >= self.level.load(Ordering::Relaxed)
                || level as u8 >= self.floor.load(Ordering::Relaxed))
    }

    /// Opens the gate from `level` whatever the profile's level, until the hold is dropped.
    pub(crate) fn ignore_level_from(self: &Arc<Self>, level: LogLevel) -> IgnoreLevel {
        self.count_ignoring(level, |count| *count += 1);
        IgnoreLevel {
            gate: self.clone(),
            level,
        }
    }

    fn count_ignoring(&self, level: LogLevel, change: impl FnOnce(&mut usize)) {
        let mut ignoring = lock(&self.ignoring);
        if let Some(count) = ignoring.get_mut(level as usize) {
            change(count);
        }
        let floor = LogLevel::ALL
            .into_iter()
            .zip(ignoring.iter())
            .find_map(|(level, count)| (*count > 0).then_some(level))
            .unwrap_or(LogLevel::Silent);
        self.floor.store(floor as u8, Ordering::SeqCst);
    }
}

pub struct IgnoreLevel {
    gate: Arc<LogGate>,
    level: LogLevel,
}

impl Drop for IgnoreLevel {
    fn drop(&mut self) {
        self.gate
            .count_ignoring(self.level, |count| *count = count.saturating_sub(1));
    }
}

/// The level a line is published at, or none when it is dropped. easytier-core's crates log each
/// connection's handshake at INFO, every packet below that, and wrap both in spans.
/// Other libraries log each HTTP/2 frame below INFO, where only Concord's own lines are published.
fn level_of(metadata: &Metadata<'_>) -> Option<LogLevel> {
    match *metadata.level() {
        level if of_easytier(metadata) && (level > Level::INFO || metadata.is_span()) => None,
        level if level > Level::INFO && !metadata.target().starts_with("concord") => None,
        Level::ERROR => Some(LogLevel::Error),
        Level::WARN => Some(LogLevel::Warning),
        Level::INFO if !of_easytier(metadata) => Some(LogLevel::Info),
        _ => Some(LogLevel::Debug),
    }
}

fn of_easytier(metadata: &Metadata<'_>) -> bool {
    metadata.target().starts_with("easytier_")
}

/// Bridges `tracing` to the event bus. A failure to deliver an entry is reported
/// on stderr by the transport and never comes back through here, otherwise a send
/// failure would feed itself.
pub struct LogBridge {
    gate: Arc<LogGate>,
    sink: Arc<dyn EventSink>,
    stderr: bool,
}

impl LogBridge {
    pub fn new(gate: Arc<LogGate>, sink: Arc<dyn EventSink>, stderr: bool) -> Self {
        LogBridge { gate, sink, stderr }
    }
}

impl<S: Subscriber> Layer<S> for LogBridge {
    // The default turns `enabled` at a callsite's first hit into a permanent answer, which would
    // silence every line first reached before a `log.watch` opened.
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if level_of(metadata).is_some() {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        level_of(metadata)
            .is_some_and(|level| self.stderr && level == LogLevel::Error || self.gate.wants(level))
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let Some(level) = level_of(event.metadata()) else {
            return;
        };
        let wanted = self.gate.wants(level);
        let to_stderr = self.stderr && level == LogLevel::Error;
        if !wanted && !to_stderr {
            return;
        }
        let redacts = of_easytier(event.metadata());
        let text = if redacts { "[EasyTier] " } else { "" }.to_owned();
        let mut message = MessageVisitor { text, redacts };
        event.record(&mut message);
        hide_query_values(&mut message.text);
        if to_stderr {
            eprintln!("[ERROR] {}", message.text);
        }
        if wanted && self.sink.enabled() {
            self.sink.publish(CoreEvent::Log(LogRecord {
                level,
                payload: message.text,
            }));
        }
    }
}

/// A value in the query or the fragment of a URL may be a login.
fn hide_query_values(text: &mut String) {
    enum At {
        Text,
        Colon,
        Slash,
        Url,
        Name,
        Value,
        Fragment,
    }
    if !text.contains(['?', '#']) {
        return;
    }
    let mut at = At::Text;
    text.retain(|c| {
        let next = match (&at, c) {
            (At::Text | At::Colon | At::Slash, ':') => At::Colon,
            (At::Colon, '/') => At::Slash,
            (At::Slash, '/') => At::Url,
            (At::Text | At::Colon | At::Slash, _) => At::Text,
            (_, '"' | '<' | '>') => At::Text,
            (_, c) if c.is_whitespace() => At::Text,
            (At::Fragment, _) | (_, '#') => At::Fragment,
            (At::Url, '?') | (At::Name | At::Value, '&') => At::Name,
            (At::Name, '=') | (At::Value, _) => At::Value,
            (At::Name, _) => At::Name,
            (At::Url, _) => At::Url,
        };
        let keep = !matches!(
            (&at, &next),
            (At::Value, At::Value) | (At::Fragment, At::Fragment)
        );
        at = next;
        keep
    });
}

struct MessageVisitor {
    text: String,
    redacts: bool,
}

impl MessageVisitor {
    fn hides(&self, name: &str) -> bool {
        self.redacts && (name.contains("secret") || name.contains("password"))
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.text, "{value:?}");
        } else if self.hides(field.name()) {
            let _ = write!(self.text, " {}=<redacted>", field.name());
        } else {
            let _ = write!(self.text, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.text.push_str(value);
        } else if self.hides(field.name()) {
            let _ = write!(self.text, " {}=<redacted>", field.name());
        } else {
            let _ = write!(self.text, " {}={value}", field.name());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    use concord_common::sync::lock;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(LogLevel, String)>>);

    impl EventSink for Recorder {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::Log(record) = event {
                lock(&self.0).push((record.level, record.payload));
            }
        }
    }

    fn the_same_callsite() {
        tracing::info!("reached");
    }

    #[test]
    fn a_line_first_reached_with_the_gate_closed_is_delivered_once_it_opens() {
        let gate = LogGate::new();
        let sink = Arc::new(Recorder::default());
        let bridge = LogBridge::new(gate.clone(), sink.clone(), false);
        let subscriber = tracing_subscriber::registry().with(bridge);

        tracing::subscriber::with_default(subscriber, || {
            the_same_callsite();
            assert!(lock(&sink.0).is_empty());

            gate.set_streaming(true);
            the_same_callsite();
        });

        assert_eq!(*lock(&sink.0), [(LogLevel::Info, "reached".to_owned())]);
    }

    #[test]
    fn easytier_core_logs_its_info_as_debug_and_never_a_secret() {
        let gate = LogGate::new();
        gate.set_level(LogLevel::Debug);
        gate.set_streaming(true);
        let sink = Arc::new(Recorder::default());
        let bridge = LogBridge::new(gate, sink.clone(), false);
        let subscriber = tracing_subscriber::registry().with(bridge);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::error_span!(target: "easytier_core::peers", "packet");
            assert!(span.is_disabled());
            tracing::debug!(target: "easytier_core::peers", "each packet");
            tracing::info!(
                target: "easytier_core::config",
                network_secret = "s3cret",
                password = ?"s3cret",
                peer = 7,
                "joined"
            );
            tracing::warn!(target: "easytier_core::peers", "lost");
            tracing::info!(network_secret = "kept", "ours");
        });

        let joined = "[EasyTier] joined network_secret=<redacted> password=<redacted> peer=7";
        assert_eq!(
            *lock(&sink.0),
            [
                (LogLevel::Debug, joined.to_owned()),
                (LogLevel::Warning, "[EasyTier] lost".to_owned()),
                (LogLevel::Info, "ours network_secret=kept".to_owned()),
            ]
        );
    }

    #[test]
    fn a_line_keeps_the_names_of_a_query_and_neither_values_nor_fragment() {
        for (line, told) in [
            (
                "GET https://a.test/x?token=s3cret&id=7#k=v done",
                "GET https://a.test/x?token=&id=# done",
            ),
            (
                "\"https://a.test/?next=https://b.test/?key=s3cret\", why?=yes",
                "\"https://a.test/?next=\", why?=yes",
            ),
            (
                "to https://a.test/#/login/s3cret?k=v&x, ok",
                "to https://a.test/# ok",
            ),
            ("https://a.test/?id=7#s3cret", "https://a.test/?id=#"),
            ("is it a=b? c=d", "is it a=b? c=d"),
        ] {
            let mut text = line.to_owned();
            hide_query_values(&mut text);
            assert_eq!(text, told);
        }
    }
}
