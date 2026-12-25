use std::sync::{Arc, Mutex};

use concord_common::sync::lock;

/// What the engine's own diagnostics have said since a test first asked, on every thread, since a
/// script speaks from its own. A test looks for markers that are its alone.
#[derive(Clone, Default)]
pub(crate) struct Diagnostics(Arc<Mutex<String>>);

impl Diagnostics {
    pub(crate) fn installed() -> Diagnostics {
        static SAID: std::sync::LazyLock<Diagnostics> = std::sync::LazyLock::new(|| {
            let said = Diagnostics::default();
            tracing::subscriber::set_global_default(said.clone()).unwrap();
            said
        });
        SAID.clone()
    }

    pub(crate) fn text(&self) -> String {
        lock(&self.0).clone()
    }
}

impl tracing::field::Visit for Diagnostics {
    fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        writeln!(lock(&self.0), "{value:?}").unwrap();
    }
}

impl tracing::Subscriber for Diagnostics {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("concord_mitm")
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut self.clone());
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

struct WarningCapture(Arc<Mutex<Vec<String>>>);

struct Message<'a>(&'a mut String);

impl tracing::field::Visit for Message<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            *self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for WarningCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = String::new();
        event.record(&mut Message(&mut text));
        lock(&self.0).push(text);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The warnings this thread logs until the guard drops.
pub(crate) fn capture_warnings() -> (Arc<Mutex<Vec<String>>>, tracing::subscriber::DefaultGuard) {
    let warnings = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(WarningCapture(warnings.clone()));
    (warnings, guard)
}
