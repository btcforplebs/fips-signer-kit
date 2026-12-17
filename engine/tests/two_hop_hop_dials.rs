//! The signer is two hops away (client -> hop -> door), so the client node
//! never meets it in a handshake and must learn its key from the `.fips` DNS
//! answer. All UDP is on 127.0.0.1. One test per process: the engine is a
//! process-wide singleton.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use fips::Identity;
use fips_signer_engine::testkit;

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A loopback "door" that answers any request with a fixed body.
fn door_server() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = s.read(&mut buf) else { return };
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                let path = String::from_utf8_lossy(&head).split_whitespace().nth(1).unwrap_or("").to_string();
                let body = format!("door saw path {path}");
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
        }
    });
    addr
}

fn fetch(url: &str) -> std::io::Result<String> {
    // url = ws://127.0.0.1:<port>/<token>
    let rest = url.strip_prefix("ws://").unwrap();
    let (hostport, token) = rest.split_once('/').unwrap();
    let mut s = TcpStream::connect(hostport)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(s, "GET /{token}/hello HTTP/1.1\r\nHost: x\r\n\r\n")?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}

#[test]
fn the_hop_dials_the_door_like_the_emulator_run() {
    let _ = tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into())).try_init();
    // As on the emulator: the door listens, and the hop dials it.
    let door_port = free_udp_port();
    let door_addr = format!("127.0.0.1:{door_port}");
    let (door_npub, _door) = testkit::door(Identity::generate(), &door_addr, &[], door_server()).unwrap();
    let hop_port = free_udp_port();
    let hop_addr = format!("127.0.0.1:{hop_port}");
    let hop_npub = testkit::hop(Identity::generate(), &hop_addr, &[(door_npub.clone(), door_addr.clone())]).unwrap();
    std::thread::sleep(Duration::from_secs(2));

    let opts = format!(r#"{{"public_seeds":false,"test_peers":[{{"npub":"{hop_npub}","addr":"{hop_addr}"}}]}}"#);
    assert_eq!(fips_signer_engine::start(&opts), 0);

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last;
    let mut tries = 0;
    loop {
        tries += 1;
        let url = fips_signer_engine::dial(&door_npub, 80);
        assert!(url.starts_with("ws://127.0.0.1:"), "dial: {url}");
        match fetch(&url) {
            Ok(body) if body.contains("door saw path /hello") => {
                eprintln!("reached the door through the hop after {tries} tries");
                break;
            }
            Ok(body) => last = body,
            Err(e) => last = e.to_string(),
        }
        assert!(Instant::now() < deadline, "never reached the door: {last}");
        std::thread::sleep(Duration::from_millis(500));
    }
    let status = fips_signer_engine::status();
    assert!(status.contains("\"running\":true") && status.contains("fips-mesh 0.5.4"), "{status}");
    fips_signer_engine::stop();
    assert!(fips_signer_engine::status().contains("\"running\":false"));
}
