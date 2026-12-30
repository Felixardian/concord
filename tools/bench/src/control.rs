//! The host side of the desktop core's control connection: JSON-RPC calls over `crates/ipc`.

use std::time::Duration;

use concord_ipc::{Connection, FramedChannel, FramedWriter, Token};
use concord_message::{Incoming, MessageChannel, MessageReader, MessageWriter};
use serde_json::{Value, json};
use tokio::sync::mpsc;

const CALL_TIMEOUT: Duration = Duration::from_secs(120);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(20);

type Stream = Box<dyn Connection>;

/// A 32-digit lowercase hex session token, as `concord` reads it from stdin.
pub fn token() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

pub struct Control {
    writer: FramedWriter<Stream>,
    responses: mpsc::UnboundedReceiver<Value>,
    reader: tokio::task::JoinHandle<()>,
    next: u64,
}

impl Drop for Control {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Control {
    pub async fn open(mut stream: Stream, token: &str) -> Result<Control, String> {
        let handshake = async { concord_ipc::respond(&mut stream, &Token::parse(token)?).await };
        handshake
            .await
            .map_err(|e| format!("control handshake: {e}"))?;
        let (mut reader, writer) = FramedChannel::host(stream).split();
        let (feed, responses) = mpsc::unbounded_channel();
        let reader = tokio::spawn(async move {
            while let Ok(Some(Incoming::Message(message))) = reader.recv().await {
                if let Ok(value) = serde_json::from_slice::<Value>(&message)
                    && value.get("id").is_some()
                    && feed.send(value).is_err()
                {
                    return;
                }
            }
        });
        let mut control = Control {
            writer,
            responses,
            reader,
            next: 0,
        };
        control
            .call(
                "core.hello",
                json!({"protocol": {"min": 1, "max": 1}, "client": {"name": "concord-bench", "version": env!("CARGO_PKG_VERSION")}}),
            )
            .await?;
        Ok(control)
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next += 1;
        let id = self.next;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.writer
            .send(serde_json::to_vec(&message).map_err(|e| e.to_string())?)
            .await
            .map_err(|_| format!("{method}: control connection closed"))?;
        let wait = async {
            loop {
                let response = self.responses.recv().await?;
                if response["id"] == json!(id) {
                    return Some(response);
                }
            }
        };
        let response = tokio::time::timeout(CALL_TIMEOUT, wait)
            .await
            .map_err(|_| format!("{method}: no answer in {CALL_TIMEOUT:?}"))?
            .ok_or_else(|| format!("{method}: control connection closed"))?;
        match response.get("error") {
            Some(error) => Err(format!("{method}: {error}")),
            None => Ok(response["result"].clone()),
        }
    }
}

/// Where the core dials back: a Unix socket, a named pipe on Windows, or on
/// Android a loopback TCP port, since SELinux keeps the shell user from creating
/// socket files. `concord` reads an all-digit address as such a port.
pub struct Endpoint {
    pub address: String,
    listener: Listener,
}

enum Listener {
    #[cfg(all(unix, not(target_os = "android")))]
    Unix(tokio::net::UnixListener),
    #[cfg(target_os = "android")]
    Tcp(tokio::net::TcpListener),
    #[cfg(windows)]
    Pipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl Endpoint {
    pub fn bind() -> Result<Endpoint, String> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let tag = format!(
            "cb{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        #[cfg(all(unix, not(target_os = "android")))]
        {
            // The home directory can be deeper than the 104 bytes a socket path may take on macOS.
            let path = std::env::temp_dir().join(format!("{tag}.sock"));
            let _ = std::fs::remove_file(&path);
            let listener = tokio::net::UnixListener::bind(&path)
                .map_err(|e| format!("bind {}: {e}", path.display()))?;
            Ok(Endpoint {
                address: path.to_string_lossy().into_owned(),
                listener: Listener::Unix(listener),
            })
        }
        #[cfg(target_os = "android")]
        {
            let _ = tag;
            let std = std::net::TcpListener::bind(("127.0.0.1", 0))
                .map_err(|e| format!("bind control port: {e}"))?;
            std.set_nonblocking(true).map_err(|e| e.to_string())?;
            let port = std.local_addr().map_err(|e| e.to_string())?.port();
            let listener = tokio::net::TcpListener::from_std(std).map_err(|e| e.to_string())?;
            Ok(Endpoint {
                address: port.to_string(),
                listener: Listener::Tcp(listener),
            })
        }
        #[cfg(windows)]
        {
            let address = format!(r"\\.\pipe\concord-bench-{tag}");
            let pipe = tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(&address)
                .map_err(|e| format!("pipe {address}: {e}"))?;
            Ok(Endpoint {
                address,
                listener: Listener::Pipe(pipe),
            })
        }
    }

    pub async fn accept(self) -> Result<Stream, String> {
        let address = self.address;
        let accepted = async move {
            match self.listener {
                #[cfg(all(unix, not(target_os = "android")))]
                Listener::Unix(listener) => {
                    let (stream, _) = listener
                        .accept()
                        .await
                        .map_err(|e| format!("accept: {e}"))?;
                    let _ = std::fs::remove_file(&address);
                    Ok::<Stream, String>(Box::new(stream))
                }
                #[cfg(target_os = "android")]
                Listener::Tcp(listener) => {
                    let _ = address;
                    let (stream, _) = listener
                        .accept()
                        .await
                        .map_err(|e| format!("accept: {e}"))?;
                    Ok::<Stream, String>(Box::new(stream))
                }
                #[cfg(windows)]
                Listener::Pipe(pipe) => {
                    let _ = address;
                    pipe.connect()
                        .await
                        .map_err(|e| format!("pipe connect: {e}"))?;
                    Ok::<Stream, String>(Box::new(pipe))
                }
            }
        };
        tokio::time::timeout(ACCEPT_TIMEOUT, accepted)
            .await
            .map_err(|_| "the core never dialled the control endpoint".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_the_control_ends_the_connection_so_the_core_exits() {
        let text = token();
        let shared = Token::parse(&text).unwrap();
        let (host, mut core) = tokio::io::duplex(4096);
        let core_side = tokio::spawn(async move {
            concord_ipc::initiate(&mut core, &shared).await.unwrap();
            let (mut reader, mut writer) = FramedChannel::new(core).split();
            reader.recv().await.unwrap().unwrap();
            let reply = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
            writer
                .send(serde_json::to_vec(&reply).unwrap())
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), reader.recv()).await
        });
        let control = Control::open(Box::new(host), &text).await.unwrap();
        drop(control);
        assert!(matches!(core_side.await.unwrap(), Ok(Ok(None))));
    }
}
