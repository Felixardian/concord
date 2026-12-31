//! Rules read from a line, and each list asked on its own.

use std::path::Path;

use super::*;

pub(crate) fn parse_url_rewrite(line: &str) -> Result<UrlRewrite, LineError> {
    compile_url_rewrite(
        &concord_config::mitm::parse_url_rewrite(line)?,
        &Arc::default(),
    )
}

pub(crate) fn parse_header_rewrite(line: &str) -> Result<HeaderRewrite, LineError> {
    compile_header_rewrite(
        &concord_config::mitm::parse_header_rewrite(line)?,
        &Arc::default(),
    )
}

pub(crate) fn parse_body_rewrite(line: &str) -> Result<BodyRewrite, LineError> {
    let def = concord_config::mitm::parse_body_rewrite(line)?;
    let prepared = match &def.action {
        BodyActionDef::JqFile(name) => {
            PreparedResources::read_whole(&ResourceDir::from_dir(""), "jq file", name)
        }
        _ => PreparedResources::default(),
    };
    compile_body_rewrite(&def, &prepared, &mut UsedFiles::default(), &Arc::default())
}

pub(crate) fn parse_map_local(
    line: &str,
    resources: &Path,
    request: bool,
) -> Result<(MapLocal, LineView), LineError> {
    let def = concord_config::mitm::parse_map_local(line, request)?;
    let dir = ResourceDir::from_dir(resources);
    let prepared = match &def.body {
        MapLocalBody::File { base64: false } => PreparedResources::read_local(&dir, &def.data),
        MapLocalBody::File { base64: true } => {
            PreparedResources::read_whole(&dir, "data", &def.data)
        }
        _ => PreparedResources::default(),
    };
    compile_map_local(&def, &prepared, &mut UsedFiles::default(), &Arc::default())
}

impl Rules {
    pub(crate) fn rewrite_url(
        &self,
        url: &str,
        heads: &Heads<'_>,
    ) -> Option<(&UrlRewrite, String)> {
        let scan = self.scan_request(url);
        self.rewrite_url_from(&scan, url, heads)
    }

    pub(crate) fn map_local(&self, url: &str, heads: &Heads<'_>) -> Option<&MapLocal> {
        let scan = self.scan_request(url);
        self.map_local_from(&scan, url, heads)
    }

    pub(crate) fn request_mock(&self, url: &str, heads: &Heads<'_>) -> Option<&MapLocal> {
        let scan = self.scan_request(url);
        self.request_mock_from(&scan, url, heads)
    }

    /// The header rewrites for an exchange, picked before any of them runs so that each
    /// condition reads the head as the phase began.
    pub(crate) fn header_rewrites_for(
        &self,
        url: &str,
        response: bool,
        heads: &Heads<'_>,
    ) -> Vec<&HeaderRewrite> {
        if response {
            let plan = self.prepare_response(url);
            self.response_rules_from(&plan, heads).0
        } else {
            let scan = self.scan_request(url);
            self.request_header_rewrites_from(&scan, url, heads)
        }
    }

    pub(crate) fn body_rewrites_for(
        &self,
        url: &str,
        response: bool,
        heads: &Heads<'_>,
    ) -> Vec<Arc<BodyRewrite>> {
        if response {
            let plan = self.prepare_response(url);
            self.response_rules_from(&plan, heads).1
        } else {
            let scan = self.scan_request(url);
            self.request_body_rewrites_from(&scan, url, heads)
        }
    }

    /// The first script whose URL and conditions match; one whose conditions do not
    /// leaves the turn to the next.
    pub(crate) fn script_for(
        &self,
        url: &str,
        response: bool,
        heads: &Heads<'_>,
    ) -> Option<&std::sync::Arc<Script>> {
        if response {
            let plan = self.prepare_response(url);
            self.response_rules_from(&plan, heads).2
        } else {
            let scan = self.scan_request(url);
            self.request_script_from(&scan, url, heads)
        }
    }
}
