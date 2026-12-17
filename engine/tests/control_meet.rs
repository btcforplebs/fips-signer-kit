//! meet/1 plumbing on loopback: the engine runs as a kept node key (same
//! npub after a restart), and the control socket lists links and adds a
//! meeting node at run time. One test per process: the engine is a
//! process-wide singleton.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use fips::Identity;
use fips_signer_engine::testkit;

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn status_npub() -> String {
    let s: serde_json::Value = serde_json::from_str(&fips_signer_engine::status()).unwrap();
    s["npub"].as_str().unwrap().to_string()
}

/// npubs in `show_peers`, waiting up to 30 s for `want` to appear.
fn wait_for_peer(want: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let line = fips_signer_engine::control("show_peers", "");
        assert!(!line.starts_with("error:"), "show_peers: {line}");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["status"], "ok", "{line}");
        let peers: Vec<String> = v["data"]["peers"].as_array().unwrap().iter().filter_map(|p| p["npub"].as_str().map(String::from)).collect();
        if peers.iter().any(|p| p == want) || Instant::now() > deadline {
            return peers;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn a_kept_key_and_a_meeting_node_added_over_control() {
    let _ = tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into())).try_init();
    let a_addr = format!("127.0.0.1:{}", free_udp_port());
    let a_npub = testkit::hop(Identity::generate(), &a_addr, &[]).unwrap();
    let m_addr = format!("127.0.0.1:{}", free_udp_port());
    let m_npub = testkit::hop(Identity::generate(), &m_addr, &[]).unwrap();

    let dir = std::env::temp_dir().join(format!("fsk-ctl-{}", std::process::id()));
    let sock = dir.join("ctl.sock");
    let key = "42".repeat(32);
    let want_npub = Identity::from_secret_bytes(&[0x42; 32]).unwrap().npub();
    let opts = serde_json::json!({
        "public_seeds": false,
        "test_peers": [{ "npub": a_npub, "addr": a_addr }],
        "node_key": key,
        "control_socket": sock.to_str().unwrap(),
    })
    .to_string();

    assert_eq!(fips_signer_engine::start(&opts), 0);
    assert_eq!(status_npub(), want_npub, "runs as the kept key");

    // The configured peer shows up in the link list.
    assert!(wait_for_peer(&a_npub).contains(&a_npub));

    // Refused before the socket: not on the allow list, or not UDP to an IPv4 literal.
    assert_eq!(fips_signer_engine::control("show_status", ""), "error:-1");
    let bad = serde_json::json!({ "npub": m_npub, "address": "localhost:1", "transport": "udp" }).to_string();
    assert_eq!(fips_signer_engine::control("connect", &bad), "error:-1");

    // A meeting node added at run time links up.
    let p = serde_json::json!({ "npub": m_npub, "address": m_addr, "transport": "udp" }).to_string();
    let r = fips_signer_engine::control("connect", &p);
    assert!(r.contains("\"ok\""), "connect: {r}");
    let peers = wait_for_peer(&m_npub);
    assert!(peers.contains(&m_npub) && peers.contains(&a_npub), "{peers:?}");

    // show_links answers too (the L8 link log reads it).
    let links = fips_signer_engine::control("show_links", "");
    assert!(links.contains("\"links\""), "{links}");

    // Restart: same key, same npub.
    fips_signer_engine::stop();
    assert_eq!(fips_signer_engine::control("show_peers", ""), "error:-2");
    assert_eq!(fips_signer_engine::start(&opts), 0);
    assert_eq!(status_npub(), want_npub, "same npub after a restart");
    fips_signer_engine::stop();
    let _ = std::fs::remove_dir_all(&dir);
}
