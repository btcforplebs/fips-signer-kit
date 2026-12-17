//! A transit FIPS node for the emulator check: the client app and the signer
//! both link to it, so the signer is two hops from the client.
//!
//!     mesh_hop --bind 127.0.0.1:47200 [--peer <npub>@<ip:port>]...
//!
//! Prints its npub, then runs until killed. Bind it to loopback only.

use fips::Identity;

fn main() {
    let mut bind = None;
    let mut peers = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--bind" => bind = args.next(),
            "--peer" => {
                let p = args.next().expect("--peer npub@ip:port");
                let (n, addr) = p.split_once('@').expect("--peer npub@ip:port");
                peers.push((n.to_string(), addr.to_string()));
            }
            _ => panic!("unknown argument {a}"),
        }
    }
    let bind = bind.expect("--bind ip:port");
    let ip: std::net::SocketAddr = bind.parse().expect("--bind must be ip:port");
    assert!(ip.ip().is_loopback(), "bind a test hop to loopback only");
    let _ = tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into())).try_init();
    let npub = fips_signer_engine::testkit::hop(Identity::generate(), &bind, &peers).expect("hop");
    println!("hop npub {npub} on {bind}");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
