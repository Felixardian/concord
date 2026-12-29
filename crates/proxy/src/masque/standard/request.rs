use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::addr::authority;
use concord_config::proxy::ConnectIpOpts;
use http::header::{AUTHORIZATION, HOST, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, StatusCode, Uri};

use crate::connect_ip::PROTOCOL;
use crate::connect_ip::template::Template;
use crate::ctx::BuildError;

const HTTPS_PORT: u16 = 443;

/// The request for a tunnel, whichever version carries it.
pub(super) struct Asked {
    uri: Uri,
    authority: String,
    headers: HeaderMap,
}

impl Asked {
    pub(super) fn new(opts: &ConnectIpOpts) -> Result<Self, BuildError> {
        let refuse = |name: &str, why: &dyn std::fmt::Display| {
            BuildError::invalid(format!("masque header {name:?}: {why}"))
        };
        let mut headers = HeaderMap::new();
        for (name, value) in &opts.headers {
            let key = HeaderName::try_from(name).map_err(|err| refuse(name, &err))?;
            let value = HeaderValue::try_from(value).map_err(|err| refuse(name, &err))?;
            let added = headers.try_insert(key, value);
            added.map_err(|err| refuse(name, &err))?;
        }
        if !opts.username.is_empty() {
            let pair = STANDARD.encode(format!("{}:{}", opts.username, opts.password));
            let value = HeaderValue::try_from(format!("Basic {pair}"))
                .map_err(|err| refuse("Authorization", &err))?;
            let added = headers.try_insert(AUTHORIZATION, value);
            added.map_err(|err| refuse("Authorization", &err))?;
        }
        let host = headers.remove(HOST).filter(|host| !host.is_empty());
        let authority = match &host {
            Some(host) => host
                .to_str()
                .map_err(|err| refuse("Host", &err))?
                .to_owned(),
            None => authority(opts.server.trim_matches(['[', ']']), opts.port, HTTPS_PORT),
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority.as_str())
            .path_and_query(Template::parse(&opts.path)?.expand())
            .build()
            .map_err(|err| BuildError::invalid(format!("masque request: {err}")))?;
        let added = headers.try_insert("capsule-protocol", HeaderValue::from_static("?1"));
        added.map_err(|err| refuse("Capsule-Protocol", &err))?;
        Ok(Asked {
            uri,
            authority,
            headers,
        })
    }

    /// An extended CONNECT, whose `:protocol` each version has a type of its own for.
    pub(super) fn connect<P: Clone + Send + Sync + 'static>(&self, protocol: P) -> Request<()> {
        let mut request = Request::new(());
        *request.method_mut() = Method::CONNECT;
        *request.uri_mut() = self.uri.clone();
        *request.headers_mut() = self.headers.clone();
        request.extensions_mut().insert(protocol);
        request
    }

    pub(super) fn upgrade(&self) -> Vec<u8> {
        let path = self.uri.path_and_query().map_or("/", |path| path.as_str());
        let mut head = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: {PROTOCOL}\r\n",
            self.authority
        )
        .into_bytes();
        let own = |name: &HeaderName| matches!(name.as_str(), "connection" | "upgrade");
        for (name, value) in self.headers.iter().filter(|(name, _)| !own(name)) {
            for part in [name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"] {
                head.extend_from_slice(part);
            }
        }
        head.extend_from_slice(b"\r\n");
        head
    }
}

/// Whether the `head` of an HTTP/1.1 response switches to the protocol asked for.
pub(super) fn upgraded(head: &[u8]) -> io::Result<()> {
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let status = lines.next().and_then(|line| line.split(' ').nth(1));
    let status = status
        .and_then(|code| StatusCode::from_bytes(code.as_bytes()).ok())
        .ok_or_else(|| io::Error::other("malformed HTTP response"))?;
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return Err(refusal(status));
    }
    let upgrade = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
        .map_or("", |(_, value)| value.trim());
    if !upgrade.eq_ignore_ascii_case(PROTOCOL) {
        return Err(io::Error::other(format!(
            "unexpected upgrade protocol {upgrade:?}"
        )));
    }
    Ok(())
}

pub(super) fn refusal(status: StatusCode) -> io::Error {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED => io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the MASQUE server refused the credentials ({status})"),
        ),
        StatusCode::METHOD_NOT_ALLOWED => {
            io::Error::other("the MASQUE server does not allow the method")
        }
        status => io::Error::other(format!("unexpected status {status} from the MASQUE server")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_headers_than_a_request_holds_are_a_configuration_error() {
        let with = |count: usize| {
            let headers = (0..count).map(|number| (format!("x-{number}"), String::new()));
            Asked::new(&ConnectIpOpts {
                server: "masque.test".to_owned(),
                port: 443,
                username: "alice".to_owned(),
                path: "/.well-known/masque/ip/*/*/".to_owned(),
                headers: headers.collect(),
                ..ConnectIpOpts::default()
            })
        };
        assert!(with(20_000).is_ok());
        assert!(with(30_000).is_err());
    }
}
