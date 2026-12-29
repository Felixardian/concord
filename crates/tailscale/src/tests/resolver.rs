//! A split route's resolver that is asked over HTTP.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use hickory_proto::op::ResponseCode;
use http::header::CONTENT_TYPE;
use http::{Request, Response};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;

use super::network::{a_records, found};
use super::{Net, Running};
use crate::dns::{Question, address};
use crate::testing::TestEnv;
use crate::{Env as _, NodeView};

async fn answer(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let query = request.into_body().collect().await.unwrap().to_bytes();
    let question = Question::read(&query).unwrap();
    let record = address("10.3.0.8".parse().unwrap());
    let reply = question
        .reply(ResponseCode::NoError, [record], None)
        .unwrap();
    let response = Response::builder().header(CONTENT_TYPE, "application/dns-message");
    Ok(response.body(Full::new(Bytes::from(reply))).unwrap())
}

async fn http_resolver() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let served =
                http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(answer));
            tokio::spawn(served);
        }
    });
    at
}

#[tokio::test]
async fn a_kept_connection_goes_with_the_route_the_network_and_the_identity() {
    let net = Net::start().await;
    let server = http_resolver().await;
    let resolver = json!([{ "Addr": format!("http://{server}/dns-query") }]);
    net.control
        .set_dns(json!({ "Proxied": true, "Routes": { "corp.example.": resolver } }));
    let mut machine = net.machine("alice");
    machine.accept_routes = true;
    let tailnet = Arc::<AtomicUsize>::default();
    let dials = tailnet.clone();
    machine.env.on_dial_tailnet(move |to| {
        dials.fetch_add(1, Ordering::SeqCst);
        async move { TestEnv::new().dial_gateway(to).await }
    });
    let mut node = machine.start();
    node.running().await;
    // How often the resolver has been dialed past the tailnet, and through it.
    let twice = async |node: &Running| {
        for _ in 0..2 {
            let answer = a_records(node, "db.corp.example").await;
            assert_eq!(answer, found("10.3.0.8"));
        }
        let dialed = machine.env.dialed();
        let past = dialed.iter().filter(|(_, port)| *port == server.port());
        (past.count(), tailnet.load(Ordering::SeqCst))
    };
    assert_eq!(twice(&node).await, (1, 0));

    let route = format!("{}/32", server.ip());
    net.control.set_peers(json!([{
        "ID": 50,
        "StableID": "router",
        "Name": "router.fake.test.",
        "User": 1,
        "Key": format!("nodekey:{}", "5".repeat(64)),
        "Addresses": ["100.64.0.50/32"],
        "AllowedIPs": ["100.64.0.50/32", route],
        "PrimaryRoutes": [route],
        "Online": true,
        "MachineAuthorized": true,
    }]));
    net.control.refresh();
    let routed = |view: &NodeView| {
        view.digest
            .peers
            .iter()
            .any(|p| p.routes == [route.as_str()])
    };
    node.until("the route", routed).await;
    assert_eq!(twice(&node).await, (1, 1));

    node.node.link_changed();
    assert_eq!(twice(&node).await, (1, 2));

    let old = node.view.borrow().epoch;
    net.control.set_user(2, "other@fake.test");
    node.until("a new identity", |view| view.epoch > old).await;
    assert_eq!(twice(&node).await, (1, 3));
    node.stop().await;
}
