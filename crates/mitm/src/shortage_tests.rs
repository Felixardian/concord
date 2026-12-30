//! What a host with little memory leaves undone, and what it does all the same.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use concord_common::H2WindowLimit;
use concord_common::intercept::Offer;
use concord_common::sync::lock;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::capture::BodyPart;
use crate::limits::{HostCeilings, PRESSURE_NO_BODIES};
use crate::script::testkit::{Behavior, FakeProgram, FakeRuntime, granted_program, sync_program};
use crate::script::{ScriptResponse, ScriptResult};
use crate::testing::{
    Rig, Service, TestServer, Wire, capture_warnings, decrypting, echo, rig_within, start_server,
    start_service, with_ca,
};

struct Small {
    rig: Rig,
    /// The heaps the script ran with.
    heaps: Arc<Mutex<Vec<u64>>>,
    _server: TestServer,
}

async fn small(memory: u64) -> Small {
    let server = start_server(true, &["http/1.1", "h2"], echo()).await;
    small_before(server, crate::limits::tests::ceilings(), memory)
}

/// A host held to `ceilings` in front of `server`, with a script that answers `scripted`.
fn small_before(server: TestServer, ceilings: HostCeilings, memory: u64) -> Small {
    let heaps = Arc::new(Mutex::new(Vec::new()));
    let seen = heaps.clone();
    let mut runtime = FakeRuntime::default();
    let endless: Behavior = Arc::new(|_, _| Box::pin(std::future::pending()));
    runtime
        .0
        .insert("endless".to_string(), Arc::new(FakeProgram(endless)));
    runtime.0.insert(
        "ads".to_string(),
        granted_program(move |_, grant| {
            lock(&seen).push(grant.memory);
            Ok(ScriptResult {
                body: Some(b"scripted".to_vec()),
                ..ScriptResult::default()
            })
        }),
    );
    for (script, answers) in [("grows", false), ("answers", true)] {
        let large = vec![b'x'; 64 << 10];
        let program = sync_program(move |_| {
            let mut result = ScriptResult::default();
            if answers {
                result.response = Some(ScriptResponse {
                    status: 200,
                    header: Default::default(),
                    body: Some(large.clone().into()),
                    trailers: None,
                });
            } else {
                result.body = Some(large.clone());
            }
            Ok(result)
        });
        runtime.0.insert(script.to_string(), program);
    }
    let rig = with_ca(rig_within(
        server.addr,
        Some(Arc::new(runtime)),
        Some(ceilings),
        Some(memory),
    ));
    std::fs::create_dir_all(rig.resources()).unwrap();
    for script in ["ads", "endless", "grows", "answers"] {
        std::fs::write(rig.resources().join(format!("{script}.js")), script).unwrap();
    }
    Small {
        rig,
        heaps,
        _server: server,
    }
}

const FULL: u64 = 1;
const ROOMY: u64 = u64::MAX;

fn on_bodies() -> serde_json::Value {
    decrypting(json!({
        "script": [r"Ads = type=http-response,pattern=^https://example\.test/s,script-path=ads.js,requires-body=1"],
        "body-rewrite": [r"http-response ^https://example\.test/r example other"],
    }))
}

#[tokio::test]
async fn a_script_on_a_body_waits_for_no_memory_and_is_named_while_a_rewrite_runs() {
    let small = small(FULL).await;
    let rig = &small.rig;
    assert!(rig.config(on_bodies()).await.is_empty());
    rig.mitm.set_capture(true);
    let mut client = rig.client().await;
    let (warnings, guard) = capture_warnings();
    for _ in 0..2 {
        assert_eq!(client.get("/s").await.text(), "example.test|/s||");
        assert_eq!(client.get("/r").await.text(), "other.test|/r||");
    }
    drop(guard);
    assert!(lock(&small.heaps).is_empty());
    let warnings = lock(&warnings);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("script Ads left"), "{warnings:?}");
    let listed = rig.mitm.exchanges("conn-1").exchanges;
    let skipped = |id| {
        let actions = rig.mitm.exchange(id).unwrap().actions;
        actions
            .iter()
            .filter(|action| action.kind == "skipped")
            .count()
    };
    assert_eq!(listed.len(), 4);
    for exchange in listed {
        let is_script = exchange.path == "/s";
        assert_eq!(skipped(exchange.id), usize::from(is_script));
    }
}

#[tokio::test]
async fn work_on_a_body_runs_while_memory_is_left() {
    let small = small(ROOMY).await;
    assert!(small.rig.config(on_bodies()).await.is_empty());
    let mut client = small.rig.client().await;
    let (warnings, guard) = capture_warnings();
    assert_eq!(client.get("/s").await.text(), "scripted");
    assert_eq!(client.get("/r").await.text(), "other.test|/r||");
    drop(guard);
    assert_eq!(*lock(&small.heaps), [12 << 20]);
    assert!(lock(&warnings).is_empty());
}

#[tokio::test]
async fn rules_and_scripts_that_read_no_body_run_with_no_memory_left() {
    let small = small(FULL).await;
    let section = decrypting(json!({
        "url-rewrite": [r"^https://example\.test/ad _ reject"],
        "map-local": [r#"^https://example\.test/mock data-type=text data="mocked""#],
        "script": [r"Ads = type=http-request,pattern=^https://example\.test/s,script-path=ads.js"],
    }));
    assert!(small.rig.config(section).await.is_empty());
    small.rig.mitm.set_capture(true);
    let mut client = small.rig.client().await;
    let (warnings, guard) = capture_warnings();
    client.get("/ad").await;
    assert_eq!(client.get("/mock").await.text(), "mocked");
    client.get("/s").await;
    drop(guard);
    let closed = lock(&small.rig.dialer.closed).clone();
    let chains: Vec<&str> = closed.iter().map(|(_, chain)| chain[0].as_str()).collect();
    assert_eq!(chains, ["REJECT", "MAP-LOCAL"]);
    assert_eq!(*lock(&small.heaps), [4 << 20]);
    assert!(lock(&warnings).is_empty());
}

#[tokio::test]
async fn a_memory_limit_without_ceilings_holds_a_jq_rewrite_too() {
    let server = start_server(true, &["http/1.1"], echo()).await;
    let rig = with_ca(rig_within(server.addr, None, None, Some(FULL)));
    let section = decrypting(json!({
        "body-rewrite": [r"http-response-jq ^https://example\.test/r '.a = 1'"],
    }));
    assert!(rig.config(section).await.is_empty());
    let mut client = rig.client().await;
    let (warnings, guard) = capture_warnings();
    assert_eq!(client.get("/r").await.text(), "example.test|/r||");
    drop(guard);
    let warnings = lock(&warnings);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("more memory than is left"),
        "{warnings:?}"
    );
}

#[tokio::test]
async fn pressure_that_pauses_the_work_names_it_too() {
    let small = small(ROOMY).await;
    assert!(small.rig.config(on_bodies()).await.is_empty());
    small.rig.mitm.set_pressure(PRESSURE_NO_BODIES);
    let mut client = small.rig.client().await;
    let (warnings, guard) = capture_warnings();
    client.get("/s").await;
    client.get("/r").await;
    drop(guard);
    let warnings = lock(&warnings);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains("script Ads"), "{warnings:?}");
    assert!(warnings[1].contains("body rewrite"), "{warnings:?}");
}

#[tokio::test]
async fn a_body_past_the_limit_is_named() {
    let small = small(ROOMY).await;
    let section = decrypting(json!({
        "script": [r"Ads = type=http-response,pattern=^https://example\.test/s,script-path=ads.js,requires-body=1"],
        "body-rewrite": [
            r"http-response ^https://example\.test/r example other",
        ],
    }));
    assert!(small.rig.config(section).await.is_empty());
    let mut client = small.rig.client().await;
    for (path, work) in [("/s", "script Ads"), ("/r", "body rewrite of the profile")] {
        let sent = "z".repeat(1 << 20);
        let (warnings, guard) = capture_warnings();
        let request = client.request("POST", path, &[], &sent);
        let text = client.send(request).await.unwrap().text();
        drop(guard);
        assert_eq!(text, format!("example.test|{path}||{sent}"));
        let warnings = lock(&warnings);
        assert_eq!(warnings.len(), 1, "{path}: {warnings:?}");
        assert!(
            warnings
                .iter()
                .all(|it| it.contains(work) && it.contains("too large"))
        );
        assert!(lock(&small.heaps).is_empty());
    }
}

#[tokio::test]
async fn a_rewrite_that_grows_past_the_limit_is_named_with_the_script_it_holds_up() {
    let small = small(ROOMY).await;
    let section = decrypting(json!({
        "script": [r"Ads = type=http-response,pattern=^https://example\.test/g,script-path=ads.js,requires-body=1"],
        "body-rewrite": [r"http-response ^https://example\.test/g z zzzzzzzz"],
    }));
    assert!(small.rig.config(section).await.is_empty());
    let mut client = small.rig.client().await;
    let (warnings, guard) = capture_warnings();
    let request = client.request("POST", "/g", &[], &"z".repeat(200 << 10));
    client.send(request).await.unwrap();
    drop(guard);
    let warnings = lock(&warnings);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains("too large"), "{warnings:?}");
    assert!(warnings[1].contains("script Ads"), "{warnings:?}");
    assert!(lock(&small.heaps).is_empty());
}

#[tokio::test]
async fn a_connection_past_the_session_limit_is_named() {
    let small = small(ROOMY).await;
    let section = decrypting(json!({"limits": {"max-sessions": 1}}));
    assert!(small.rig.config(section).await.is_empty());
    let mut first = small.rig.client().await;
    first.get("/").await;
    let engine = small.rig.mitm.engine().unwrap();
    let (warnings, guard) = capture_warnings();
    assert!(engine.core.enter_session("second.test").is_none());
    drop(guard);
    let warnings = lock(&warnings);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("second.test is not decrypted"),
        "{warnings:?}"
    );
}

#[tokio::test]
async fn a_connection_that_finds_the_body_buffer_full_is_named() {
    let small = small(ROOMY).await;
    assert!(small.rig.config(decrypting(json!({}))).await.is_empty());
    let hello = crate::engine_tests::hello("example.test", &["http/1.1"]);
    let malformed = [0x16, 9, 9, 0, 1, 0];
    let bodies = small.rig.mitm.engine().unwrap().core.shared.bodies.clone();
    for (wire, full, named) in [(&malformed[..], false, 0), (&hello[..], true, 1)] {
        let _full = full.then(|| bodies.try_acquire(bodies.available_permits()).unwrap());
        let (warnings, guard) = capture_warnings();
        for _ in 0..2 {
            let to = crate::testing::flow("example.test", 443);
            let (mut client, offer) = crate::testing::offer_on(small.rig.mitm.interceptor(), to);
            client.write_all(wire).await.unwrap();
            let Offer::Declined { mut stream, head } = offer.await.unwrap() else {
                panic!("the connection was not passed on");
            };
            let mut passed = head.to_vec();
            drop(client);
            stream.read_to_end(&mut passed).await.unwrap();
            assert_eq!(passed, wire);
        }
        drop(guard);
        let warnings = lock(&warnings);
        assert_eq!(warnings.len(), named, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .all(|it| it.contains("example.test is not decrypted")
                    && it.contains("fill the buffer")),
            "{warnings:?}"
        );
    }
}

#[tokio::test]
async fn an_unread_answer_holds_no_more_than_the_hosts_window() {
    const PIECE: usize = 16 << 10;
    let sent = Arc::new(AtomicUsize::new(0));
    let counted = sent.clone();
    let service: Service = Arc::new(move |_| {
        let sent = counted.clone();
        Box::pin(async move {
            let pieces = futures_util::stream::repeat_with(move || {
                sent.fetch_add(PIECE, Ordering::Relaxed);
                Ok(Frame::data(Bytes::from_static(&[b'x'; PIECE])))
            });
            http::Response::new(BodyExt::boxed(StreamBody::new(pieces)))
        })
    });
    let server = start_service(&["h2"], service).await;
    let ceilings = HostCeilings {
        upstream_windows: H2WindowLimit::new(64 << 10, 64 << 10).unwrap(),
        ..crate::limits::tests::ceilings()
    };
    let small = small_before(server, ceilings, ROOMY);
    let section = decrypting(json!({"h2": true}));
    assert!(small.rig.config(section).await.is_empty());
    let mut client = small.rig.client().await;
    let request = client.request("GET", "/", &[], "");
    let Wire::H1(sender) = &mut client.wire else {
        panic!("an HTTP/1.1 client");
    };
    let _unread = sender.send_request(request).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = sent.load(Ordering::Relaxed);
    // Hyper's own window alone lets 2 MiB through.
    assert!((PIECE..2 << 20).contains(&sent), "{sent}");
}

#[tokio::test]
async fn work_that_finds_the_body_buffer_full_is_named() {
    let small = small(ROOMY).await;
    assert!(small.rig.config(on_bodies()).await.is_empty());
    let mut client = small.rig.client().await;
    let bodies = small.rig.mitm.engine().unwrap().core.shared.bodies.clone();
    let _full = bodies.try_acquire(bodies.available_permits()).unwrap();
    let (warnings, guard) = capture_warnings();
    for path in ["/s", "/r"] {
        let text = client.get(path).await.text();
        assert_eq!(text, format!("example.test|{path}||"));
    }
    drop(guard);
    let warnings = lock(&warnings);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains("script Ads left"), "{warnings:?}");
    assert!(
        warnings[1].contains("body rewrite of the profile left"),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().all(|it| it.contains("fill the buffer")),
        "{warnings:?}"
    );
}

fn on_jq() -> serde_json::Value {
    decrypting(json!({
        "script": [
            r"Ads = type=http-response,pattern=^https://example\.test/s,script-path=ads.js,requires-body=1,timeout=1",
            r"Slow = type=http-response,pattern=^https://example\.test/e,script-path=endless.js,timeout=1",
        ],
        "body-rewrite": [r"http-response-jq ^https://example\.test/j '.a = 1'"],
    }))
}

/// Asks for `path`, which passes on as it came with one warning and one `skipped` action.
async fn undone(small: &Small, client: &mut crate::testing::Client, path: &str) -> String {
    small.rig.mitm.set_capture(true);
    let (warnings, guard) = capture_warnings();
    let text = client.get(path).await.text();
    drop(guard);
    assert_eq!(text, format!("example.test|{path}||"));
    let listed = small.rig.mitm.exchanges("conn-1").exchanges;
    let kinds: Vec<_> = listed
        .iter()
        .flat_map(|it| small.rig.mitm.exchange(it.id).unwrap().actions)
        .map(|action| action.kind)
        .collect();
    assert_eq!(kinds, ["skipped"]);
    let mut warnings = lock(&warnings);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    warnings.remove(0)
}

#[tokio::test]
async fn a_jq_rewrite_and_a_script_wait_for_the_same_slot_and_are_named() {
    for (path, work) in [("/j", "body rewrite of the profile"), ("/s", "script Ads")] {
        let small = small(ROOMY).await;
        assert!(small.rig.config(on_jq()).await.is_empty());
        let mut client = small.rig.client().await;
        let shared = small.rig.mitm.engine().unwrap().core.shared.clone();
        let script = match path {
            "/j" => shared.script_pool.enter(Duration::from_secs(1)).await,
            _ => None,
        };
        let jq = (path == "/s").then(|| shared.jq.slots.try_acquire(1).unwrap());
        assert!(script.is_some() || jq.is_some());
        let warning = undone(&small, &mut client, path).await;
        assert!(
            warning.contains(work) && warning.contains("no turn"),
            "{warning}"
        );
    }
}

#[tokio::test]
async fn a_jq_rewrite_with_no_memory_left_is_named() {
    let small = small(FULL).await;
    assert!(small.rig.config(on_jq()).await.is_empty());
    let mut client = small.rig.client().await;
    let warning = undone(&small, &mut client, "/j").await;
    assert!(warning.contains("more memory than is left"), "{warning}");
}

#[tokio::test]
async fn a_script_that_runs_out_of_time_is_named() {
    let small = small(ROOMY).await;
    assert!(small.rig.config(on_jq()).await.is_empty());
    let mut client = small.rig.client().await;
    let warning = undone(&small, &mut client, "/e").await;
    assert!(warning.contains("script Slow"), "{warning}");
    assert!(warning.contains("did not finish in time"), "{warning}");
}

/// Little left gives a script a heap below its slot's, and the same script in the whole slot is its
/// own to blame.
#[cfg(feature = "script")]
#[tokio::test]
async fn a_script_that_runs_out_of_a_shrunk_heap_is_named() {
    let hungry = [
        ("arrays", "new Array(1000).fill(1)"),
        ("objects", "{}"),
        ("strings", "String(all.length).repeat(100)"),
    ];
    for (memory, listed, told) in [
        (FULL, &["skipped"][..], "more memory than is left"),
        (ROOMY, &[], "the script ran out of memory"),
    ] {
        let server = start_server(true, &["http/1.1"], echo()).await;
        let ceilings = Some(crate::limits::tests::ceilings());
        let rig = with_ca(rig_within(server.addr, None, ceilings, Some(memory)));
        std::fs::create_dir_all(rig.resources()).unwrap();
        for (name, item) in hungry {
            let source = format!("const all = []; for (;;) all.push({item});");
            std::fs::write(rig.resources().join(format!("{name}.js")), source).unwrap();
        }
        let scripts = hungry.map(|(name, _)| {
            format!(r"{name} = type=http-request,pattern=^https://example\.test/{name},script-path={name}.js")
        });
        let section = decrypting(json!({ "script": scripts }));
        assert!(rig.config(section).await.is_empty());
        rig.mitm.set_capture(true);
        let mut client = rig.client().await;
        for (name, _) in hungry {
            let (warnings, guard) = capture_warnings();
            let text = client.get(&format!("/{name}")).await.text();
            drop(guard);
            assert_eq!(text, format!("example.test|/{name}||"));
            let warnings = lock(&warnings);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains(told), "{name}: {warnings:?}");
            let last = rig.mitm.exchanges("conn-1").exchanges;
            let last = last.iter().max_by_key(|exchange| exchange.id).unwrap();
            let actions = rig.mitm.exchange(last.id).unwrap().actions;
            let kinds: Vec<_> = actions.iter().map(|action| action.kind).collect();
            assert_eq!(kinds, listed, "{name}");
        }
    }
}

#[tokio::test]
async fn a_body_a_script_returned_that_finds_the_buffer_full_is_named() {
    let section = decrypting(json!({"script": [
        r"Grows = type=http-request,pattern=^https://example\.test/q,script-path=grows.js,requires-body=1",
        r"Grows = type=http-response,pattern=^https://example\.test/s,script-path=grows.js,requires-body=1",
        r"Grows = type=http-request,pattern=^https://example\.test/w,script-path=answers.js",
    ]}));
    for path in ["/q", "/s", "/w"] {
        let small = small(ROOMY).await;
        assert!(small.rig.config(section.clone()).await.is_empty());
        let mut client = small.rig.client().await;
        let bodies = small.rig.mitm.engine().unwrap().core.shared.bodies.clone();
        let left = 32 << 10;
        let _full = bodies
            .try_acquire(bodies.available_permits() - left)
            .unwrap();
        let warning = undone(&small, &mut client, path).await;
        assert!(warning.contains("script Grows left"), "{warning}");
        assert!(warning.contains("fill the buffer"), "{warning}");
    }
}

#[cfg(feature = "script")]
#[tokio::test]
async fn the_engine_keeps_the_script_store_within_the_hosts() {
    let ceilings = crate::limits::tests::ceilings();
    for (ceilings, kept) in [(None, "true,true"), (Some(ceilings), "true,false")] {
        let server = start_server(true, &["http/1.1"], echo()).await;
        let rig = with_ca(rig_within(server.addr, None, ceilings, None));
        std::fs::create_dir_all(rig.resources()).unwrap();
        let source = "const put = key => $persistentStore.write('x'.repeat(600 << 10), key);\
                      $done(`${put('a')},${put('b')}`)";
        std::fs::write(rig.resources().join("store.js"), source).unwrap();
        let section =
            json!({"enable": true, "script": ["Store = type=generic,script-path=store.js"]});
        assert!(rig.config(section).await.is_empty());
        let output = rig.mitm.run_script("Store").await.unwrap();
        assert!(format!("{output:?}").contains(kept), "{output:?}");
    }
}

#[tokio::test]
async fn a_validation_names_the_limits_the_host_lowers() {
    let small = small(ROOMY).await;
    let section = json!({"limits": {"max-body-size": 8 << 20, "max-sessions": 4}});
    let answer = small
        .rig
        .mitm
        .validate(&serde_json::from_value(section).unwrap());
    let issues = &answer.issues["limits"];
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(
        issues[0].message.starts_with("max-body-size: 8388608"),
        "{issues:?}"
    );
}

#[tokio::test]
async fn a_captured_body_is_decoded_only_within_what_is_left() {
    let brotli = [&[0xa0, 0x00, 0x10][..], b"brotli body", &[0x03]].concat();
    for (memory, is_short) in [(FULL, true), (ROOMY, false)] {
        let served = brotli.clone();
        let service: Service = Arc::new(move |_| {
            let body = http_body_util::Full::new(Bytes::from(served.clone()));
            let mut answer = http::Response::new(body.map_err(|never| match never {}).boxed());
            let coding = http::HeaderValue::from_static("br");
            answer.headers_mut().insert("content-encoding", coding);
            Box::pin(async move { answer })
        });
        let server = start_service(&["http/1.1"], service).await;
        let small = small_before(server, crate::limits::tests::ceilings(), memory);
        let rig = &small.rig;
        assert!(rig.config(decrypting(json!({}))).await.is_empty());
        rig.mitm.set_capture(true);
        let mut client = rig.client().await;
        assert_eq!(client.get("/").await.body, brotli);
        let id = rig.mitm.exchanges("conn-1").exchanges[0].id;
        let read = |response| rig.mitm.body(id, response, BodyPart::WHOLE);
        assert_eq!(read(true).is_err(), is_short);
        if let Ok(body) = read(true) {
            assert_eq!(body.unwrap().data, b"brotli body");
        }
        assert!(read(false).unwrap().unwrap().data.is_empty());
    }
}
