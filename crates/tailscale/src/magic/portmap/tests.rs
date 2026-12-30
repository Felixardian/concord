use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::super::direct::Direct;
use super::super::direct::tests::checked;
use super::*;
use crate::testing::TestEnv;
use crate::types::{EndpointKind, LocalEndpoint};

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
const PORT: u16 = 41641;
const V1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const LEGACY: &str = "urn:dslforum-org:service:WANIPConnection:1";
const WANTED: Wanted = Wanted {
    port: Some(PORT),
    transport: Transport::Any,
};

#[derive(Clone, Debug)]
struct Asked {
    path: String,
    action: String,
    body: String,
}

/// Its answers to the packets and to the requests, `None` for no UPnP.
struct Router {
    env: Arc<TestEnv>,
    /// Holds the ports, which are the same for every router.
    _tasks: JoinSet<()>,
    web: u16,
    heard: watch::Receiver<Vec<Vec<u8>>>,
    asked: watch::Receiver<Vec<Asked>>,
}

/// Waits for the router of another test to leave `port`.
async fn listen(env: &TestEnv, port: u16) -> UdpSocket {
    let bound = async {
        loop {
            match env.bind_udp(false, port).await {
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(10)).await;
                }
                bound => return bound.unwrap(),
            }
        }
    };
    let bound = timeout(Duration::from_secs(60), bound).await;
    bound.unwrap_or_else(|_| panic!("another program holds UDP port {port}"))
}

async fn check(client: &mut Client, wanted: Wanted) {
    if let Some(network) = client.settle(wanted).await {
        let with_upnp = wanted.transport == Transport::Any;
        client.renew(network, with_upnp).await;
    }
}

type Page = (u16, String);
type Pages = Arc<dyn Fn(&Asked) -> Page + Send + Sync>;

impl Router {
    async fn start(
        packets: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
        pages: Option<Pages>,
    ) -> Self {
        let env = Arc::new(TestEnv::new());
        env.set_router(Some((HERE, HERE)));
        let pxp = listen(&env, pxp::PORT).await;
        let discovery = listen(&env, upnp::DISCOVERY_PORT).await;
        let mut tasks = JoinSet::new();
        let web = TcpListener::bind((HERE, 0)).await.unwrap();
        let web_port = web.local_addr().unwrap().port();
        let (heard_tx, heard) = watch::channel(Vec::new());
        tasks.spawn(async move {
            let mut packet = [0; 1500];
            while let Ok((len, from)) = pxp.recv_from(&mut packet).await {
                let answer = packets(&packet[..len]);
                heard_tx.send_modify(|heard| heard.push(packet[..len].to_vec()));
                if let Some(answer) = answer {
                    pxp.send_to(&answer, from).await.unwrap();
                }
            }
        });
        let (asked_tx, asked) = watch::channel(Vec::new());
        if let Some(pages) = pages {
            tasks.spawn(async move {
                // Not the address the router is asked at.
                let offer = format!(
                    "HTTP/1.1 200 OK\r\nLocation: http://192.0.2.1:{web_port}/desc.xml\r\n\
                     ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1\r\n\r\n"
                );
                let mut packet = [0; 1500];
                while let Ok((_, from)) = discovery.recv_from(&mut packet).await {
                    discovery.send_to(offer.as_bytes(), from).await.unwrap();
                }
            });
            tasks.spawn(serve(web, pages, Arc::new(asked_tx)));
        }
        Self {
            env,
            _tasks: tasks,
            web: web_port,
            heard,
            asked,
        }
    }

    fn client(&self) -> Client {
        Client::new(self.env.clone())
    }

    fn gateway(&self) -> Gateway<'_> {
        Gateway {
            env: &*self.env,
            address: HERE,
        }
    }

    fn offer(&self) -> Offer {
        let text = format!(
            "HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1:{}/desc.xml\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            self.web
        );
        Offer::parse(text.as_bytes()).unwrap()
    }

    /// Waits until it was sent `packet` this many times.
    async fn hears(&self, packet: &[u8], times: usize) {
        let count = |heard: &Vec<Vec<u8>>| heard.iter().filter(|one| *one == packet).count();
        let mut heard = self.heard.clone();
        let done = heard.wait_for(|heard| count(heard) >= times);
        let done = timeout(Duration::from_secs(30), done).await;
        assert!(done.is_ok(), "{packet:?} in {:?}", self.heard.borrow());
        assert_eq!(count(&self.heard.borrow()), times);
    }

    fn actions(&self) -> Vec<String> {
        let asked = self.asked.borrow();
        let actions = asked.iter().filter(|asked| !asked.action.is_empty());
        actions
            .map(|asked| {
                let (_, action) = asked.action.trim_matches('"').split_once('#').unwrap();
                action.to_owned()
            })
            .collect()
    }
}

async fn serve(web: TcpListener, pages: Pages, log: Arc<watch::Sender<Vec<Asked>>>) {
    while let Ok((stream, _)) = web.accept().await {
        let (pages, log) = (pages.clone(), log.clone());
        let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let (pages, log) = (pages.clone(), log.clone());
            async move {
                let (head, body) = request.into_parts();
                let action = head.headers.get("soapaction");
                let asked = Asked {
                    path: head.uri.path().to_owned(),
                    action: action.map_or("", |it| it.to_str().unwrap()).to_owned(),
                    body: String::from_utf8(body.collect().await.unwrap().to_bytes().into())
                        .unwrap(),
                };
                let (status, text) = pages(&asked);
                log.send_modify(|log| log.push(asked));
                if status == 0 {
                    std::future::pending::<()>().await;
                }
                let mut response = Response::new(Full::new(Bytes::from(text.clone())));
                *response.status_mut() = StatusCode::from_u16(status).unwrap();
                if matches!(status, 302 | 307) {
                    let to = text.parse().unwrap();
                    response.headers_mut().insert("location", to);
                }
                Ok::<_, Infallible>(response)
            }
        });
        tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
    }
}

/// `services` by type and control URL.
fn description(services: &[(&str, &str)]) -> String {
    let list: String = services
        .iter()
        .map(|(kind, control)| {
            format!(
                "<service><serviceType>{kind}</serviceType>\
                 <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>\
                 <controlURL>{control}</controlURL><eventSubURL>/evt</eventSubURL></service>"
            )
        })
        .collect();
    format!(
        "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>\
         <friendlyName>A &amp; B</friendlyName><serviceList><service><serviceType>\
         urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3</controlURL>\
         </service></serviceList><deviceList><device><serviceList>{list}</serviceList></device>\
         </deviceList></device></root>"
    )
}

fn soap(value: &str) -> Page {
    let text = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
         <s:Body><u:Response>{value}</u:Response></s:Body></s:Envelope>"
    );
    (200, text)
}

fn fault(code: u16) -> Page {
    let (_, text) = soap(&format!(
        "<detail><UPnPError><errorCode>{code}</errorCode></UPnPError></detail>"
    ));
    (500, text)
}

/// What a router that is online answers.
fn online(asked: &Asked) -> Page {
    let external = "<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>";
    match asked.action.trim_matches('"').split_once('#') {
        Some((_, "GetStatusInfo")) => soap("<NewConnectionStatus>Connected</NewConnectionStatus>"),
        Some((_, "GetExternalIPAddress")) => soap(external),
        Some((_, "AddAnyPortMapping")) => soap("<NewReservedPort>5000</NewReservedPort>"),
        Some(_) => soap(""),
        None => (404, String::new()),
    }
}

fn with_service(
    kind: &'static str,
    answers: impl Fn(&Asked) -> Page + Send + Sync + 'static,
) -> Option<Pages> {
    Some(Arc::new(move |asked| match asked.path.as_str() {
        "/desc.xml" => (200, description(&[(kind, "/ctl")])),
        _ => answers(asked),
    }))
}

fn external(client: &Client) -> Option<String> {
    let mapped = client.told.borrow().mapped;
    mapped.map(|(external, _)| external.to_string())
}

/// As a router with NAT-PMP answers, for mappings of `lifetime` seconds.
fn pmp(packet: &[u8], epoch: u32, lifetime: u32) -> Option<Vec<u8>> {
    let mut answer = match packet {
        [0, 0] => vec![0, 128, 0, 0],
        [0, 1, ..] => vec![0, 129, 0, 0],
        _ => return None,
    };
    answer.extend(epoch.to_be_bytes());
    if let [0, 1, _, _, high, low, ..] = packet {
        answer.extend([*high, *low]);
        answer.extend(5000_u16.to_be_bytes());
        answer.extend(lifetime.to_be_bytes());
    } else {
        answer.extend([203, 0, 113, 9]);
    }
    Some(answer)
}

#[tokio::test]
async fn nat_pmp_maps_the_port_renews_it_and_withdraws_it() {
    let router = Router::start(|packet| pmp(packet, 10, 0), None).await;
    let mut client = router.client();
    check(&mut client, WANTED).await;
    assert_eq!(external(&client).as_deref(), Some("203.0.113.9:5000"));
    let expected = Mappers {
        pmp: true,
        ..Mappers::default()
    };
    assert_eq!(client.told.borrow().mappers, expected);
    router.hears(&pxp::pmp_map(PORT, 0, LIFETIME), 1).await;
    // A lease of nothing is past its half at once.
    check(&mut client, WANTED).await;
    router.hears(&pxp::pmp_map(PORT, 5000, LIFETIME), 1).await;
    client.withdraw().await;
    router.hears(&pxp::pmp_map(PORT, 5000, 0), 1).await;
}

#[tokio::test]
async fn pcp_maps_the_port_and_names_the_mapping_by_one_nonce() {
    for (external_ip, any) in [
        ("::ffff:203.0.113.9", IpAddr::from(Ipv4Addr::UNSPECIFIED)),
        ("2001:db8::9", Ipv6Addr::UNSPECIFIED.into()),
    ] {
        let external_ip: Ipv6Addr = external_ip.parse().unwrap();
        let answers = move |packet: &[u8]| {
            let [2, operation, rest @ ..] = packet else {
                return None;
            };
            let mut answer = vec![2, operation | 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
            answer.resize(24, 0);
            if *operation == 1 {
                answer.extend(&rest[22..38]);
                answer.extend([0xa2, 0xa9, 0x13, 0x88]);
                answer.extend(external_ip.octets());
            }
            Some(answer)
        };
        let router = Router::start(answers, None).await;
        let mut client = router.client();
        check(&mut client, WANTED).await;
        let expected = SocketAddr::new(external_ip.to_canonical(), 5000);
        assert_eq!(external(&client), Some(expected.to_string()));
        let Some(How::Pcp { nonce, .. }) = client.mapping.as_ref().map(|held| &held.how) else {
            panic!("mapped by something else");
        };
        let request =
            |external: SocketAddr, lifetime| pxp::pcp_map(HERE, PORT, external, lifetime, nonce);
        let made = request((Ipv4Addr::UNSPECIFIED, 0).into(), LIFETIME);
        let renewed = request((Ipv4Addr::UNSPECIFIED, 5000).into(), LIFETIME);
        let withdrawn = request((any, 0).into(), 0);
        router.hears(&made, 1).await;
        check(&mut client, WANTED).await;
        router.hears(&renewed, 1).await;
        client.withdraw().await;
        router.hears(&withdrawn, 1).await;
    }
}

#[tokio::test]
async fn a_router_that_started_again_is_asked_for_a_new_mapping() {
    let epoch = Arc::new(AtomicU32::new(100));
    let now = epoch.clone();
    let answers = move |packet: &[u8]| pmp(packet, now.load(Ordering::SeqCst), LIFETIME);
    let router = Router::start(answers, None).await;
    let mut client = router.client();
    check(&mut client, WANTED).await;
    epoch.store(200, Ordering::SeqCst);
    client.pmp = None;
    check(&mut client, WANTED).await;
    let new = pxp::pmp_map(PORT, 0, LIFETIME);
    router.hears(&new, 1).await;
    epoch.store(5, Ordering::SeqCst);
    client.pmp = None;
    check(&mut client, WANTED).await;
    router.hears(&new, 2).await;
}

#[tokio::test]
async fn a_mapping_of_another_port_or_network_is_withdrawn() {
    let router = Router::start(|packet| pmp(packet, 10, LIFETIME), None).await;
    let mut client = router.client();
    check(&mut client, WANTED).await;
    let other = Wanted {
        port: Some(PORT + 1),
        ..WANTED
    };
    check(&mut client, other).await;
    router.hears(&pxp::pmp_map(PORT, 5000, 0), 1).await;
    router.hears(&pxp::pmp_map(PORT + 1, 0, LIFETIME), 1).await;
    router.env.set_router(None);
    check(&mut client, other).await;
    assert_eq!(*client.told.borrow(), State::default());
    router.env.set_router(Some((HERE, HERE)));
    check(&mut client, Wanted::default()).await;
    assert_eq!(*client.told.borrow(), State::default());
    router.hears(&pxp::pmp_map(PORT + 1, 5000, 0), 1).await;
}

#[tokio::test]
async fn a_mapping_that_is_over_is_not_told_while_its_withdrawal_waits() {
    let pages = with_service(V1, |asked| {
        if asked.action.contains("DeletePortMapping") {
            return (0, String::new());
        }
        online(asked)
    });
    let router = Router::start(|_| None, pages).await;
    let mut client = router.client();
    let mut told = client.told.subscribe();
    check(&mut client, WANTED).await;
    assert!(told.borrow_and_update().mapped.is_some());
    let other = Wanted {
        port: Some(PORT + 1),
        ..WANTED
    };
    let mut moving = pin!(client.settle(other));
    tokio::select! {
        _ = &mut moving => panic!("the withdrawal is over"),
        shown = told.changed() => shown.unwrap(),
    }
    assert_eq!(*told.borrow(), State::default());
}

#[tokio::test]
async fn the_routers_mapping_is_the_first_endpoint_while_it_lasts() {
    let pages = with_service(V1, online);
    let router = Router::start(|packet| pmp(packet, 10, LIFETIME), pages).await;
    let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
    let mut direct = Direct::new(router.env.clone(), tasks);
    let expected = LocalEndpoint {
        addr: "203.0.113.9:5000".parse().unwrap(),
        kind: EndpointKind::PortMapped,
    };
    let map = Arc::default();
    direct.install(Some(&map), Transport::WithoutUpnp, Instant::now());
    let mut told = checked(&mut direct).await;
    while told.endpoints.first() != Some(&expected) {
        told = checked(&mut direct).await;
    }
    let only_pmp = Mappers {
        pmp: true,
        ..Mappers::default()
    };
    assert_eq!(told.mappers, only_pmp);
    let mut own = told.endpoints.iter().map(|endpoint| endpoint.addr).skip(1);
    let port = own.find(SocketAddr::is_ipv4).unwrap().port();
    router.hears(&pxp::pmp_map(port, 0, LIFETIME), 1).await;

    // A new address is told at once, and so is the loss of one.
    router.env.set_router(None);
    direct.check(Instant::now());
    while told.endpoints.contains(&expected) {
        told = checked(&mut direct).await;
    }
    router.env.set_router(Some((HERE, HERE)));
    direct.check(Instant::now());
    while told.endpoints.first() != Some(&expected) {
        told = checked(&mut direct).await;
    }

    direct.check(Instant::now() + Duration::from_secs(LIFETIME.into()));
    let told = checked(&mut direct).await;
    assert!(!told.endpoints.contains(&expected));
}

#[tokio::test]
async fn a_node_kept_to_the_relays_holds_its_mapping_until_it_stops() {
    let router = Router::start(|packet| pmp(packet, 10, 0), None).await;
    let mut client = router.client();
    check(&mut client, WANTED).await;
    let relay_only = Wanted {
        port: None,
        transport: Transport::RelayOnly,
    };
    let made = router.heard.borrow().len();
    check(&mut client, relay_only).await;
    assert_eq!(*client.told.borrow(), State::default());
    assert_eq!(router.heard.borrow().len(), made);
    client.withdraw().await;
    router.hears(&pxp::pmp_map(PORT, 5000, 0), 1).await;
}

#[tokio::test]
async fn a_control_url_is_resolved_and_a_redirect_followed_as_by_go() {
    for (status, control, expected) in [
        (200, "../../ctl?a=1", Some("/ctl")),
        (302, "/moved", Some("/ctl")),
        (307, "/moved", None),
    ] {
        let pages = move |asked: &Asked| match asked.path.as_str() {
            "/a/b/desc.xml" => (200, description(&[(V1, control)])),
            "/moved" => (status, "/a/../ctl".to_owned()),
            _ if status == 302 => soap("<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>"),
            _ => online(asked),
        };
        let router = Router::start(|_| None, Some(Arc::new(pages))).await;
        let gateway = router.gateway();
        let text = format!(
            "HTTP/1.1 200 OK\r\nLocation: http://192.0.2.1:{}/a/b/desc.xml\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            router.web
        );
        let offer = Offer::parse(text.as_bytes()).unwrap();
        let services = gateway.services(&offer).await.unwrap();
        let own = SocketAddr::from((HERE, PORT));
        let mapped = gateway.map(&services, own, 5000).await;
        assert_eq!(mapped.is_ok(), expected.is_some(), "{control} {status}");
        let last = router.asked.borrow().last().unwrap().path.clone();
        assert_eq!(last, expected.unwrap_or("/moved"));
    }
}

#[tokio::test]
async fn upnp_is_for_a_router_that_does_not_answer_the_others() {
    let refused = |packet: &[u8]| {
        let mut answer = pmp(packet, 10, LIFETIME)?;
        if packet.len() > 2 {
            answer[3] = 2;
        }
        Some(answer)
    };
    let router = Router::start(refused, with_service(V2, online)).await;
    let mut client = router.client();
    check(&mut client, WANTED).await;
    assert_eq!(external(&client), None);
    assert!(router.asked.borrow().is_empty());
    drop(router);

    for (transport, expected) in [
        (Transport::WithoutUpnp, None),
        (Transport::Any, Some("203.0.113.9:5000")),
    ] {
        let router = Router::start(|_| None, with_service(V2, online)).await;
        let mut client = router.client();
        check(
            &mut client,
            Wanted {
                transport,
                ..WANTED
            },
        )
        .await;
        assert_eq!(external(&client).as_deref(), expected);
        assert_eq!(client.told.borrow().mappers.upnp, expected.is_some());
    }
}

#[tokio::test]
async fn upnp_requests_are_gos() {
    let gos: Value =
        serde_json::from_str(include_str!("../../../testdata/port-mapping.json")).unwrap();
    assert_eq!(gos["searches"], serde_json::json!(upnp::SEARCHES));
    let own = SocketAddr::from((HERE, PORT));
    for (name, kind) in [
        ("WANIPConnection:1", V1),
        ("WANIPConnection:2", V2),
        ("legacy WANIPConnection:1", LEGACY),
    ] {
        let expected = gos["soap"][name].as_array().unwrap();
        let body = expected[1]["body"].as_str().unwrap();
        let (_, wanted) = body.split_once("<NewExternalPort>").unwrap();
        let wanted = wanted.split('<').next().unwrap().parse().unwrap();

        let router = Router::start(|_| None, with_service(kind, online)).await;
        let gateway = router.gateway();
        let services = gateway.services(&router.offer()).await.unwrap();
        let mapped = gateway.map(&services, own, wanted).await;
        let (external, used) = mapped.unwrap();
        gateway.withdraw(&used, external.port()).await.unwrap();
        let asked = router.asked.borrow();
        let ours: Vec<&Asked> = asked.iter().skip(1).collect();
        assert_eq!(ours.len(), expected.len());
        for (ours, gos) in ours.into_iter().zip(expected) {
            assert_eq!(gos["action"], ours.action);
            assert_eq!(gos["body"], ours.body);
        }
    }
}

#[tokio::test]
async fn a_router_that_only_maps_for_ever_is_asked_to() {
    for code in [402, 725, 718] {
        let pages = with_service(V1, move |asked| {
            if asked.body.contains("<NewLeaseDuration>7200<") {
                fault(code)
            } else {
                online(asked)
            }
        });
        let router = Router::start(|_| None, pages).await;
        let gateway = router.gateway();
        let services = gateway.services(&router.offer()).await.unwrap();
        let own = SocketAddr::from((HERE, PORT));
        let mapped = gateway.map(&services, own, 80).await;
        assert_eq!(mapped.is_ok(), code != 718, "{code}");
        // Ports below 1024 are not asked for.
        assert!(mapped.is_err() || mapped.unwrap().0.port() >= 1024);
    }
}

#[tokio::test]
async fn an_answer_that_is_not_whole_soap_is_a_failure() {
    let (_, whole) = soap("");
    let cut = whole.strip_suffix("</s:Envelope>").unwrap().to_owned();
    let crossed = whole.replace("</s:Body>", "</s:Other>");
    let page = "<html><body>Sign in</body></html>".to_owned();
    let trailing = format!("{whole}\n<");
    let fault = whole.replace(
        "</s:Body>",
        "<s:Fault><faultstring>UPnPError</faultstring></s:Fault></s:Body>",
    );
    let answers = [
        (whole, true),
        (trailing, true),
        (String::new(), false),
        (cut, false),
        (crossed, false),
        (page, false),
        (fault, false),
    ];
    for (answer, good) in answers {
        let said = answer.clone();
        let pages = with_service(V1, move |asked| match asked.action.as_str() {
            action if action.contains("PortMapping") => (200, said.clone()),
            _ => online(asked),
        });
        let router = Router::start(|_| None, pages).await;
        let gateway = router.gateway();
        let services = gateway.services(&router.offer()).await.unwrap();
        let own = SocketAddr::from((HERE, PORT));
        let mapped = gateway.map(&services, own, 5000).await;
        assert_eq!(mapped.is_ok(), good, "{answer}");
        let withdrawn = gateway.withdraw(&services[0], 5000).await;
        assert_eq!(withdrawn.is_ok(), good, "{answer}");
    }
}

#[tokio::test]
async fn the_service_that_is_online_with_a_public_address_is_used() {
    // The status and the address of the first service and of the second, and which is asked.
    for (first, second, used) in [
        (("Connected", "203.0.113.1"), ("Up", "203.0.113.2"), "/1"),
        (("Disconnected", ""), ("Up", "203.0.113.2"), "/2"),
        (("Up", "10.0.0.1"), ("Up", "203.0.113.2"), "/2"),
        (("Up", "10.0.0.1"), ("Up", "10.0.0.2"), "/1"),
        (("Up", "none"), ("Up", "10.0.0.2"), "/2"),
        (("Disconnected", "203.0.113.1"), ("Down", ""), "/1"),
    ] {
        let router = Router::start(
            |_| None,
            Some(Arc::new(move |asked| {
                let (status, address) = match asked.path.as_str() {
                    "/desc.xml" => return (200, description(&[(V1, "1"), (V1, "/2")])),
                    "/1" => first,
                    _ => second,
                };
                if asked.action.contains("GetStatusInfo") {
                    soap(&format!(
                        "<NewConnectionStatus>{status}</NewConnectionStatus>"
                    ))
                } else {
                    let tag = "NewExternalIPAddress";
                    soap(&format!("<{tag}>{address}</{tag}>"))
                }
            })),
        )
        .await;
        let gateway = router.gateway();
        let services = gateway.services(&router.offer()).await.unwrap();
        assert_eq!(services.len(), 2);
        let own = SocketAddr::from((HERE, PORT));
        gateway.map(&services, own, 0).await.unwrap();
        let asked = router.asked.borrow();
        let last = asked.last().unwrap();
        assert!(last.action.contains("AddPortMapping"));
        assert_eq!(last.path, used, "{first:?} {second:?}");
    }
}

#[tokio::test]
async fn nothing_is_asked_of_another_host_than_the_router() {
    for elsewhere in [
        "http://192.0.2.1/ctl",
        "http://router.test/ctl",
        "https://127.0.0.1/ctl",
    ] {
        let to = elsewhere.to_owned();
        let pages = move |asked: &Asked| match asked.path.as_str() {
            "/desc.xml" => (200, description(&[(V1, &to)])),
            _ => (302, to.clone()),
        };
        let router = Router::start(|_| None, Some(Arc::new(pages))).await;
        let gateway = router.gateway();
        assert_eq!(gateway.services(&router.offer()).await.unwrap(), []);
        let text = format!(
            "HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1:{}/moved\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            router.web
        );
        let moved = Offer::parse(text.as_bytes()).unwrap();
        assert!(gateway.services(&moved).await.is_err(), "{elsewhere}");
        assert_eq!(router.asked.borrow().len(), 2);
    }
}

#[test]
fn offers_are_told_apart_and_put_in_order() {
    let offer = |usn: &str, location: &str, st: &str| {
        let text = format!(
            "HTTP/1.1 200 OK\r\nlocation: {location}\r\nST: urn:schemas-upnp-org:{st}:1\r\n\
             USN: {usn}\r\nServer: a\r\n\r\n"
        );
        Offer::parse(text.as_bytes())
    };
    let gateway = "device:InternetGatewayDevice";
    assert_eq!(offer("1", "http://10.0.0.1/", "device:MediaServer"), None);
    assert_eq!(Offer::parse(upnp::SEARCHES[1].as_bytes()), None);
    let [a, b, c] = [("1", "/a"), ("2", "/b"), ("2", "/a")]
        .map(|(usn, location)| offer(usn, location, gateway).unwrap());
    let mut offers = vec![a.clone(), b.clone(), c.clone(), c.clone()];
    Offer::sort(&mut offers);
    assert_eq!(offers, [c, b, a]);
}

#[tokio::test]
async fn the_mapping_of_a_mapper_that_is_dropped_is_withdrawn_in_time() {
    withdrawn(false).await;
}

#[tokio::test]
async fn a_withdrawal_under_way_outlasts_its_mapper() {
    withdrawn(true).await;
}

/// With `moved`, the mapper is dropped while it withdraws the mapping of an earlier port.
async fn withdrawn(moved: bool) {
    let pages = with_service(V1, |asked| {
        if asked.action.contains("DeletePortMapping") {
            // Never answered.
            return (0, String::new());
        }
        online(asked)
    });
    let router = Router::start(|_| None, pages).await;
    let tracker = TaskTracker::new();
    let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
    let mut mapper = Mapper::start(router.env.clone(), &tasks);
    mapper.check(WANTED);
    while mapper.state().mapped.is_none() {
        let changed = timeout(Duration::from_secs(30), mapper.changed()).await;
        changed.expect("a mapping");
    }
    if moved {
        let port = Some(PORT + 1);
        mapper.check(Wanted { port, ..WANTED });
    }
    let mut mapper = moved.then_some(mapper);
    let mut asked = router.asked.clone();
    let deleting = asked.wait_for(|asked| {
        let last = asked.last().unwrap();
        last.action.contains("DeletePortMapping")
    });
    let deleting = timeout(Duration::from_secs(30), deleting).await;
    assert!(
        deleting.is_ok_and(|asked| asked.is_ok()),
        "{:?}",
        router.actions()
    );
    tokio::time::pause();
    let asked_at = Instant::now();
    mapper.take();
    tracker.close();
    let ended = timeout(WITHDRAW_TIMEOUT * 2, tracker.wait()).await;
    ended.expect("the end of a withdrawal that is not answered");
    assert!(asked_at.elapsed() > WITHDRAW_TIMEOUT / 2);
}
