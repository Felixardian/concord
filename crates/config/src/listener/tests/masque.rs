use serde_json::{Value, json};

use super::{one, skipped};
use crate::listener::ListenerKind;

fn listener(users: Value) -> Value {
    json!({
        "name": "masque-in",
        "type": "masque",
        "port": 443,
        "network": ["h2", "h1"],
        "address": ["10.0.0.1/24"],
        "users": users,
    })
}

#[test]
fn users_that_cannot_sign_in_do_not_open_the_listener_to_anyone() {
    let unusable = skipped(listener(
        json!([{"username": "al:ice", "password": "secret"}]),
    ));
    assert!(
        unusable.contains("none of its users can sign in"),
        "{unusable}"
    );

    let ListenerKind::Masque(open) = one(listener(json!([]))).kind else {
        panic!("masque")
    };
    assert!(open.users.is_empty());
}
