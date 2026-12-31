use super::*;

#[test]
fn server_hello_is_laid_out_as_gos() {
    let hello = build_server_hello(&[0xaa, 0xbb], 0x1301, GROUP_X25519, &[7, 8, 9]).unwrap();
    let wire = [
        &[2, 0, 0, 59, 3, 3][..],
        &[0; 32],
        &[2, 0xaa, 0xbb, 0x13, 0x01, 0, 0, 17],
        &[0, 43, 0, 2, 3, 4],
        &[0, 51, 0, 7, 0, 29, 0, 3, 7, 8, 9],
    ];
    assert_eq!(hello, wire.concat());
}

#[test]
fn encrypted_extensions_are_laid_out_as_gos() {
    let all = build_encrypted_extensions(Some("h3"), Some(&[1, 2, 3]), true).unwrap();
    let wire = [
        &[0, 16, 0, 5, 0, 3, 2, b'h', b'3'][..],
        &[0, 57, 0, 3, 1, 2, 3],
        &[0, 0, 0, 0],
    ];
    assert_eq!(all, wire.concat());
    assert!(
        build_encrypted_extensions(Some(""), None, false)
            .unwrap()
            .is_empty()
    );
    let long = "a".repeat(256);
    let refused = build_encrypted_extensions(Some(&long), None, false).unwrap_err();
    assert_eq!(refused.to_string(), "JLS: ALPN too long");
}

#[test]
fn a_session_ticket_is_laid_out_as_gos() {
    let ticket = build_new_session_ticket(32).unwrap();
    assert_eq!(
        ticket[..8],
        [4, 0, 0, 118, 0, 0x09, 0x3a, 0x80],
        "type, length and lifetime"
    );
    assert_eq!(ticket[12..15], [0, 0, 105], "nonce and label length");
    assert_eq!(ticket.len(), 122);
    assert_eq!(ticket[120..], [0, 0], "extensions");
}
