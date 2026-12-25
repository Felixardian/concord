use serde_json::{Value, json};

use super::UUID;

const PRIVATE_KEY: &str = "4FPB64XuuLf_4rH6cRUelA49KX6LfpmlVNKDKuionHo";
const PUBLIC_KEY: &str = "gnP8rteYQcQdsEDGFqm53nwdrL6HcBB6tZ4hd1c7nh4";
const SHORT_ID: &str = "0123456789abcdef";

pub(super) fn vision(host: &str, dest: u16) -> (&'static str, &'static str, String, Value) {
    let server = format!(
        "    users:\n      - username: a\n        uuid: {UUID}\n        flow: xtls-rprx-vision\n    \
         reality-config:\n      dest: {host}:{dest}\n      private-key: {PRIVATE_KEY}\n      \
         short-id: [{SHORT_ID}]\n      server-names: [localhost]\n"
    );
    let client = json!({
        "uuid": UUID, "flow": "xtls-rprx-vision", "tls": true, "servername": "localhost",
        "client-fingerprint": "chrome",
        "reality-opts": {"public-key": PUBLIC_KEY, "short-id": SHORT_ID},
    });
    ("vless", "vless", server, client)
}
