pub use concord_proto::types::{
    MitmBodyReplacement as BodyReplacementView, MitmBodyRewrite as BodyRewriteView,
    MitmHeader as HeaderView, MitmHeaderAction as HeaderAction,
    MitmHeaderRewrite as HeaderRewriteView, MitmHostEntry as HostEntryView, MitmHosts as HostsView,
    MitmLineView as LineView, MitmMapLocal as MapLocalView, MitmPhase as Phase,
    MitmScript as ScriptView, MitmScriptKind as ScriptViewKind, MitmSourceEntry as SourceEntryView,
    MitmSources as SourcesView, MitmUrlRewrite as UrlRewriteView,
};

pub(crate) fn phase(response: bool) -> Phase {
    if response {
        Phase::Response
    } else {
        Phase::Request
    }
}

pub(crate) fn header_keyword(action: HeaderAction) -> &'static str {
    match action {
        HeaderAction::HeaderAdd => "header-add",
        HeaderAction::HeaderDel => "header-del",
        HeaderAction::HeaderReplace => "header-replace",
        HeaderAction::HeaderReplaceRegex => "header-replace-regex",
        HeaderAction::HeaderTextReplace => "header-text-replace",
    }
}
