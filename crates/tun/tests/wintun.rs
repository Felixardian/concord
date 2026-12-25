#![cfg(windows)]

use std::future::poll_fn;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::thread::ThreadId;
use std::time::Duration;

use concord_common::sync::lock;
use concord_tun::{Prefix, TunDevice, TunOptions};
use tokio::time::timeout;

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn the_compiled_in_wintun_creates_a_device_twice() {
    let options = TunOptions {
        device: Some("concord-wintun-probe".to_owned()),
        inet4_address: Prefix::new([198, 18, 255, 1].into(), 30)
            .into_iter()
            .collect(),
        ..TunOptions::default()
    };
    for _ in 0..2 {
        let device = TunDevice::create(&options).unwrap();
        assert_eq!(device.name(), "concord-wintun-probe");
    }
}

/// The adapter's IPv4 addresses as `address/length`, one per line.
fn ipv4_on(alias: &str) -> String {
    let script = format!(
        "Get-NetIPAddress -InterfaceAlias '{alias}' -AddressFamily IPv4 | \
         ForEach-Object {{ \"$($_.IPAddress)/$($_.PrefixLength)\" }}"
    );
    let shown = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&shown.stdout).into_owned()
}

fn has_every_prefix(name: &str, list: &[([u8; 4], u8)]) {
    let options = TunOptions {
        device: Some(name.to_owned()),
        inet4_address: list
            .iter()
            .filter_map(|(addr, len)| Prefix::new((*addr).into(), *len))
            .collect(),
        ..TunOptions::default()
    };
    let device = TunDevice::create(&options).unwrap();
    let shown = ipv4_on(device.name());
    for (addr, len) in list {
        let [a, b, c, d] = addr;
        let expected = format!("{a}.{b}.{c}.{d}/{len}");
        assert!(
            shown.lines().any(|line| line.trim() == expected),
            "{expected} is not on {name}: {shown}"
        );
    }
}

/// The adapter's MTU in one family, empty when it has no interface of that family.
fn mtu_on(alias: &str, family: &str) -> String {
    let script =
        format!("(Get-NetIPInterface -InterfaceAlias '{alias}' -AddressFamily {family}).NlMtu");
    let shown = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&shown.stdout).trim().to_owned()
}

fn with_mtu_1400(name: &str, v4: [u8; 4], v6: Option<&str>) -> TunDevice {
    let options = TunOptions {
        device: Some(name.to_owned()),
        mtu: 1400,
        inet4_address: Prefix::new(v4.into(), 30).into_iter().collect(),
        inet6_address: v6.and_then(Prefix::parse).into_iter().collect(),
        ..TunOptions::default()
    };
    TunDevice::create(&options).unwrap()
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_device_without_an_ipv6_address_leaves_the_ipv6_mtu_alone() {
    let device = with_mtu_1400("concord-wintun-mtu4", [198, 18, 251, 1], None);
    assert_eq!(mtu_on(device.name(), "IPv4"), "1400");
    assert_ne!(mtu_on(device.name(), "IPv6"), "1400");
}

#[tokio::test]
#[ignore = "needs administrator rights, IPv6 enabled, and creates a wintun adapter"]
async fn a_device_with_an_ipv6_address_sets_both_mtus() {
    let device = with_mtu_1400(
        "concord-wintun-mtu6",
        [198, 18, 250, 1],
        Some("fdfe:dcba:9877::1/126"),
    );
    assert_eq!(mtu_on(device.name(), "IPv4"), "1400");
    assert_eq!(mtu_on(device.name(), "IPv6"), "1400");
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_single_ipv4_prefix_is_on_the_adapter() {
    has_every_prefix("concord-wintun-one", &[([198, 18, 254, 1], 30)]);
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn every_ipv4_prefix_is_on_the_adapter() {
    has_every_prefix(
        "concord-wintun-two",
        &[([198, 18, 253, 1], 30), ([198, 18, 252, 1], 30)],
    );
}

/// The adapter's interface GUID, lower-case and without braces.
fn guid_on(alias: &str) -> String {
    let script = format!("(Get-NetAdapter -Name '{alias}').InterfaceGuid");
    let shown = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&shown.stdout)
        .trim()
        .trim_matches(['{', '}'])
        .to_ascii_lowercase()
}

fn created_guid(device: Option<&str>) -> (String, String) {
    let options = TunOptions {
        device: device.map(str::to_owned),
        inet4_address: Prefix::new([198, 18, 245, 1].into(), 30)
            .into_iter()
            .collect(),
        ..TunOptions::default()
    };
    let device = TunDevice::create(&options).unwrap();
    (device.name().to_owned(), guid_on(device.name()))
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn an_adapter_keeps_the_guid_of_its_name_across_recreation() {
    let named = "concord-wintun-guid";
    for _ in 0..2 {
        assert_eq!(
            created_guid(Some(named)).1,
            "1cb491f3-c9cd-c55e-55eb-bf228c3f8a09"
        );
    }
    assert_eq!(
        created_guid(Some("concord-wintun-guid2")).1,
        "57cafd76-21f9-5ba4-aef4-455cb071b421"
    );
    let (name, guid) = created_guid(None);
    assert_eq!(name, "tun0");
    assert_eq!(guid, "0dccc63e-5622-3880-1e09-7cc9c46ad7b4");
}

/// Every wintun export takes at most three register-sized arguments, so one signature forwards
/// them all.
const REFUSING_WINTUN: &str = r#"
use std::ffi::c_void;
use std::io::Write;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn SetLastError(code: u32);
}

type Export = unsafe extern "C" fn(usize, usize, usize) -> usize;

fn real(name: &str) -> Export {
    let path: Vec<u16> = REAL.encode_utf16().chain([0]).collect();
    unsafe {
        let export = GetProcAddress(LoadLibraryW(path.as_ptr()), name.as_ptr());
        std::mem::transmute::<*mut c_void, Export>(export)
    }
}

macro_rules! forward {
    ($($name:ident)*) => {$(
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(a: usize, b: usize, c: usize) -> usize {
            unsafe { real(concat!(stringify!($name), "\0"))(a, b, c) }
        }
    )*};
}

forward! {
    WintunAllocateSendPacket WintunCloseAdapter WintunDeleteDriver WintunEndSession
    WintunGetAdapterLUID WintunGetReadWaitEvent WintunGetRunningDriverVersion WintunOpenAdapter
    WintunReceivePacket WintunReleaseReceivePacket WintunSendPacket WintunSetLogger
}

// Kept in a file: each create loads this DLL anew.
fn note(log: &str, line: &str) -> usize {
    let before = std::fs::read_to_string(log).unwrap_or_default().lines().count();
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(log).unwrap();
    writeln!(log, "{line}").unwrap();
    before
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn WintunStartSession(adapter: usize, capacity: usize) -> usize {
    unsafe {
        let code = session_refusal(note(&format!("{LOG}.sessions"), "session"));
        if code != 0 {
            SetLastError(code);
            return 0;
        }
        real("WintunStartSession\0")(adapter, capacity, 0)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn WintunCreateAdapter(name: *const u16, kind: usize, guid: usize) -> usize {
    unsafe {
        let length = (0..).take_while(|&at| *name.add(at) != 0).count();
        let text = String::from_utf16(std::slice::from_raw_parts(name, length)).unwrap();
        let asked = if guid == 0 { "system" } else { "requested" };
        let code = refusal(note(LOG, &format!("{text} {asked}")), &text, guid != 0);
        if code != 0 {
            SetLastError(code);
            return 0;
        }
        real("WintunCreateAdapter\0")(name as usize, kind, guid)
    }
}
"#;

/// A `wintun.dll` that refuses some creations and hands every other call to the real one.
struct RefusingWintun(std::path::PathBuf);

impl RefusingWintun {
    /// `refusal` is the body of `fn(call: usize, name: &str, requested: bool) -> u32`: the error
    /// for the `call`th creation, or 0 to let it through. `requested` tells whether it names a GUID.
    /// `session_refusal` is the same for the `call`th session.
    fn build(test: &str, refusal: &str, session_refusal: &str) -> Self {
        let dir = std::env::current_exe().unwrap().with_file_name(test);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("wintun_real.dll");
        std::fs::copy(DLL, &real).unwrap();
        let shim = Self(dir.join("wintun.dll"));
        let source = dir.join("shim.rs");
        let (real, log) = (real.to_str().unwrap(), shim.log());
        std::fs::write(
            &source,
            format!(
                "{REFUSING_WINTUN}\nconst REAL: &str = {real:?};\nconst LOG: &str = {log:?};\n\
                 #[allow(unused_variables)]\n\
                 fn refusal(call: usize, name: &str, requested: bool) -> u32 {{ {refusal} }}\n\
                 #[allow(unused_variables)]\n\
                 fn session_refusal(call: usize) -> u32 {{ {session_refusal} }}\n"
            ),
        )
        .unwrap();
        let rustc = Command::new("rustc")
            .args(["--edition", "2024", "--crate-type", "cdylib", "-o"])
            .arg(&shim.0)
            .arg(&source)
            .status()
            .unwrap();
        assert!(rustc.success());
        shim
    }

    /// `None` in the test's own process, once the same test has passed in a child: wintun refuses
    /// to work beside a second copy of itself in one process, and the shim keeps its copy loaded.
    fn in_child(test: &str, refusal: &str) -> Option<Self> {
        Self::in_child_with_sessions(test, refusal, "0")
    }

    fn in_child_with_sessions(test: &str, refusal: &str, session_refusal: &str) -> Option<Self> {
        const SHIM: &str = "CONCORD_TEST_WINTUN_SHIM";
        if let Some(shim) = std::env::var_os(SHIM) {
            return Some(Self(shim.into()));
        }
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "--exact", test])
            .env(SHIM, Self::build(test, refusal, session_refusal).0)
            .status()
            .unwrap();
        assert!(child.success());
        None
    }

    fn log(&self) -> std::path::PathBuf {
        self.0.with_file_name("creations.log")
    }

    fn create(&self, device: Option<&str>) -> std::io::Result<TunDevice> {
        TunDevice::create(&TunOptions {
            device: device.map(str::to_owned),
            inet4_address: Prefix::new([198, 18, 243, 1].into(), 30)
                .into_iter()
                .collect(),
            wintun_path: Some(self.0.clone()),
            ..TunOptions::default()
        })
    }

    /// Each creation asked for so far, as `name requested` or `name system`.
    fn creations(&self) -> Vec<String> {
        std::fs::read_to_string(self.log())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn an_unnamed_adapter_that_cannot_be_created_takes_the_next_name() {
    let Some(wintun) = RefusingWintun::in_child(
        "an_unnamed_adapter_that_cannot_be_created_takes_the_next_name",
        r#"if name == "tun0" { 5 } else { 0 }"#,
    ) else {
        return;
    };
    let device = wintun.create(None).unwrap();
    assert_eq!(device.name(), "tun1");
    assert_eq!(guid_on("tun1"), "28e250a9-5b51-79a3-c81a-ddbd57e6205d");
}

const REFUSED: &str = "concord-wintun-refused";
const REFUSED_GUID: &str = "70462072-9701-3386-f9e4-3e03af6fe77a";

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_named_adapter_whose_guid_fails_is_created_under_a_system_guid() {
    let Some(wintun) = RefusingWintun::in_child(
        "a_named_adapter_whose_guid_fails_is_created_under_a_system_guid",
        "if requested { 2 } else { 0 }",
    ) else {
        return;
    };
    let device = wintun.create(Some(REFUSED)).unwrap();
    assert_eq!(device.name(), REFUSED);
    let guid = guid_on(REFUSED);
    assert!(!guid.is_empty() && guid != REFUSED_GUID, "{guid}");
    assert_eq!(
        wintun.creations(),
        [format!("{REFUSED} requested"), format!("{REFUSED} system")]
    );
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_named_adapter_that_fails_both_ways_reports_both_and_can_start_again() {
    let Some(wintun) = RefusingWintun::in_child(
        "a_named_adapter_that_fails_both_ways_reports_both_and_can_start_again",
        "if call < 2 { 2 } else { 0 }",
    ) else {
        return;
    };
    let error = wintun.create(Some(REFUSED)).err().unwrap().to_string();
    assert_eq!(error.matches("(os error 2)").count(), 2, "{error}");
    assert_eq!(
        wintun.creations(),
        [format!("{REFUSED} requested"), format!("{REFUSED} system")]
    );
    let device = wintun.create(Some(REFUSED)).unwrap();
    assert_eq!(device.name(), REFUSED);
}

#[tokio::test]
#[ignore = "needs administrator rights"]
async fn a_guid_another_adapter_holds_is_not_traded_for_a_system_one() {
    let Some(wintun) = RefusingWintun::in_child(
        "a_guid_another_adapter_holds_is_not_traded_for_a_system_one",
        "0x8007_00B7",
    ) else {
        return;
    };
    let error = wintun.create(Some(REFUSED)).err().unwrap().to_string();
    assert!(error.contains("os error -2147024713"), "{error}");
    assert_eq!(wintun.creations(), vec![format!("{REFUSED} requested"); 5]);
}

#[tokio::test]
#[ignore = "needs administrator rights"]
async fn a_held_guid_that_then_fails_otherwise_is_not_traded_either() {
    let Some(wintun) = RefusingWintun::in_child(
        "a_held_guid_that_then_fails_otherwise_is_not_traded_either",
        "if call == 0 { 0x8007_00B7 } else { 2 }",
    ) else {
        return;
    };
    let error = wintun.create(Some(REFUSED)).err().unwrap().to_string();
    assert!(error.contains("(os error 2)"), "{error}");
    assert_eq!(wintun.creations(), vec![format!("{REFUSED} requested"); 2]);
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn an_adapter_that_fails_after_its_creation_is_removed_and_can_start_again() {
    let Some(wintun) = RefusingWintun::in_child_with_sessions(
        "an_adapter_that_fails_after_its_creation_is_removed_and_can_start_again",
        "0",
        "if call == 0 { 8 } else { 0 }",
    ) else {
        return;
    };
    let error = wintun.create(Some(REFUSED)).err().unwrap().to_string();
    assert!(error.starts_with("start the session: "), "{error}");
    assert_eq!(wintun.creations(), [format!("{REFUSED} requested")]);
    assert_eq!(guid_on(REFUSED), "");
    let _device = wintun.create(Some(REFUSED)).unwrap();
    assert_eq!(guid_on(REFUSED), REFUSED_GUID);
}

/// Keeps the text of every `error` event, FlClash's default level.
#[derive(Clone, Default)]
struct Errors(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl tracing::Subscriber for Errors {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::ERROR
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 += &format!("{value:?}");
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        lock(&self.0).push(text.0);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Kills a process that holds an adapter, then points the device instance it leaves behind at a
/// service that does not exist, so that wintun waits for it in vain.
fn leave_a_broken_instance(name: &str, guid: &str) {
    let mut holder = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", BROKEN_INSTANCE_TEST])
        .env(HOLD, "1")
        .spawn()
        .unwrap();
    let ready = (0..60).any(|_| {
        std::thread::sleep(SETTLE);
        guid_on(name) == guid
    });
    holder.kill().unwrap();
    holder.wait().unwrap();
    assert!(ready, "the holder never created {name}");
    let instance = format!(
        r"HKLM\SYSTEM\CurrentControlSet\Enum\SWD\Wintun\{{{}}}",
        guid.to_uppercase()
    );
    let broken = Command::new("reg")
        .args([
            "add",
            &instance,
            "/v",
            "Service",
            "/d",
            "concord-none",
            "/f",
        ])
        .status()
        .unwrap();
    assert!(broken.success());
}

const HOLD: &str = "CONCORD_TEST_WINTUN_HOLD";
const BROKEN_INSTANCE_TEST: &str =
    "a_broken_device_instance_is_passed_over_with_a_system_guid_and_its_status_logged";

#[tokio::test]
#[ignore = "needs administrator rights, creates a wintun adapter and waits 15 seconds for it"]
async fn a_broken_device_instance_is_passed_over_with_a_system_guid_and_its_status_logged() {
    let options = TunOptions {
        device: Some(REFUSED.to_owned()),
        inet4_address: Prefix::new([198, 18, 243, 1].into(), 30)
            .into_iter()
            .collect(),
        ..TunOptions::default()
    };
    if std::env::var_os(HOLD).is_some() {
        let _device = TunDevice::create(&options).unwrap();
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    leave_a_broken_instance(REFUSED, REFUSED_GUID);
    let errors = Errors::default();
    let _logged = tracing::subscriber::set_default(errors.clone());
    let device = TunDevice::create(&options).unwrap();
    assert_eq!(device.name(), REFUSED);
    let guid = guid_on(REFUSED);
    assert!(!guid.is_empty() && guid != REFUSED_GUID, "{guid}");
    let errors = lock(&errors.0);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("ntstatus: 0xC0000034")),
        "{errors:?}"
    );
}

const LIMIT: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_millis(500);
const PROBE: &[u8] = b"concord-wintun-read-probe";

#[cfg(target_arch = "x86_64")]
const DLL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/wintun/amd64/wintun.dll"
);
#[cfg(target_arch = "aarch64")]
const DLL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/wintun/arm64/wintun.dll"
);

/// The tun-rs device itself, which `TunDevice` does not hand out: `198.18.<net>.1/30`.
fn reading_device(name: &str, net: u8) -> tun_rs::AsyncDevice {
    tun_rs::DeviceBuilder::new()
        .name(name)
        .wintun_file(DLL.to_owned())
        .ipv4(Ipv4Addr::new(198, 18, net, 1), 30, None)
        .build_async()
        .unwrap()
}

/// Reads until the probe datagram, skipping what Windows sends on a new adapter.
async fn read_probe(device: &tun_rs::AsyncDevice) {
    let mut buf = vec![0; 65_536];
    loop {
        let len = poll_fn(|cx| device.poll_recv(cx, &mut buf)).await.unwrap();
        if buf[..len].ends_with(PROBE) {
            return;
        }
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "the probe has to enter the TUN, which a protected socket would not"
)]
async fn send_probes(net: u8) {
    loop {
        tokio::time::sleep(SETTLE / 5).await;
        // The address cannot be bound until Windows has finished adding it.
        if let Ok(socket) = UdpSocket::bind((Ipv4Addr::new(198, 18, net, 1), 0)) {
            let _ = socket.send_to(PROBE, (Ipv4Addr::new(198, 18, net, 2), 9));
        }
    }
}

async fn probe_arrives(device: &tun_rs::AsyncDevice, net: u8) {
    timeout(LIMIT, async {
        tokio::select! {
            () = read_probe(device) => {}
            () = send_probes(net) => {}
        }
    })
    .await
    .expect("the probe never reached the device");
}

async fn read_error(device: Arc<tun_rs::AsyncDevice>) -> std::io::Error {
    let mut buf = vec![0; 65_536];
    loop {
        if let Err(err) = poll_fn(|cx| device.poll_recv(cx, &mut buf)).await {
            return err;
        }
    }
}

struct Record {
    inner: Waker,
    threads: Arc<Mutex<Vec<ThreadId>>>,
}

impl Wake for Record {
    fn wake(self: Arc<Self>) {
        lock(&self.threads).push(std::thread::current().id());
        self.inner.wake_by_ref();
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_waiting_read_is_woken_by_the_runtime_thread() {
    let device = reading_device("concord-wintun-wake", 249);
    let threads = Arc::new(Mutex::new(Vec::new()));
    let mut buf = vec![0; 65_536];
    let read = poll_fn(|cx| {
        let waker = Waker::from(Arc::new(Record {
            inner: cx.waker().clone(),
            threads: Arc::clone(&threads),
        }));
        let mut cx = Context::from_waker(&waker);
        loop {
            let len = ready!(device.poll_recv(&mut cx, &mut buf)).unwrap();
            if buf[..len].ends_with(PROBE) {
                return Poll::Ready(());
            }
        }
    });
    timeout(LIMIT, async {
        tokio::select! {
            biased;
            () = read => {}
            () = send_probes(249) => {}
        }
    })
    .await
    .expect("the probe never reached the device");
    let threads = lock(&threads);
    assert!(!threads.is_empty(), "the read never had to wait");
    let runtime = std::thread::current().id();
    assert!(
        threads.iter().all(|thread| *thread == runtime),
        "another thread waited for the read: {threads:?}, the runtime is {runtime:?}"
    );
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_cancelled_read_leaves_the_device_readable() {
    let device = reading_device("concord-wintun-cancel", 246);
    let mut buf = vec![0; 65_536];
    for _ in 0..3 {
        let _ = timeout(SETTLE / 5, poll_fn(|cx| device.poll_recv(cx, &mut buf))).await;
    }
    probe_arrives(&device, 246).await;
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn disabling_the_device_ends_a_waiting_read() {
    let device = Arc::new(reading_device("concord-wintun-stop", 248));
    let reader = tokio::spawn(read_error(Arc::clone(&device)));
    tokio::time::sleep(SETTLE * 4).await;
    assert!(!reader.is_finished());
    device.enabled(false).unwrap();
    timeout(LIMIT, reader)
        .await
        .expect("the read outlived the session")
        .unwrap();
    device.enabled(true).unwrap();
    probe_arrives(&device, 248).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs administrator rights and removes a wintun adapter"]
async fn removing_the_adapter_ends_a_waiting_read() {
    let name = "concord-wintun-gone";
    let device = Arc::new(reading_device(name, 247));
    let reader = tokio::spawn(read_error(Arc::clone(&device)));
    tokio::time::sleep(SETTLE * 4).await;
    assert!(!reader.is_finished());
    let script = format!("pnputil /remove-device (Get-NetAdapter -Name '{name}').PnPDeviceID");
    let removed = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stdout)
    );
    let err = timeout(LIMIT, reader)
        .await
        .expect("the read outlived the adapter")
        .unwrap();
    println!("the read ended with: {err}");
}
