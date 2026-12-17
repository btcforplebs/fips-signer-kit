//! Test nodes for the two-hop checks (`tests/two_hop.rs`, `examples/mesh_hop.rs`).
//! Not part of the engine: nothing in the library calls these.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use fips::{Identity, Node};

use crate::engine::mesh_config;
use crate::node;
use crate::vendor::stack;

fn peers_yaml(peers: &[(String, String)]) -> String {
    if peers.is_empty() {
        return "peers: []\n".into();
    }
    let mut s = String::from("peers:\n");
    for (npub, addr) in peers {
        s.push_str(&format!(
            "  - npub: \"{npub}\"\n    addresses:\n      - transport: udp\n        addr: \"{addr}\"\n    connect_policy: auto_connect\n"
        ));
    }
    s
}

fn yaml(leaf: bool, bind: &str, peers: &[(String, String)]) -> String {
    format!(
        "node:\n  leaf_only: {leaf}\n  control:\n    enabled: false\n  rendezvous:\n    nostr:\n      enabled: false\n      advertise: false\ndns:\n  enabled: false\ntransports:\n  udp:\n    bind_addr: \"{bind}\"\n    advertise_on_nostr: false\n    public: false\n{}",
        peers_yaml(peers)
    )
}

/// A transit node (not a leaf) on `bind`, no TUN. Runs until the process ends.
pub fn hop(identity: Identity, bind: &str, peers: &[(String, String)]) -> Result<String> {
    let config = mesh_config(&yaml(false, bind, peers))?;
    let npub = identity.npub();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new().name("test-hop".into()).spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let mut node = Node::with_identity(identity, config).expect("hop node");
            node.start().await.expect("hop start");
            let _ = ready_tx.send(());
            let _ = node.run_rx_loop().await;
        });
    })?;
    ready_rx.recv_timeout(std::time::Duration::from_secs(30)).context("hop did not start")?;
    Ok(npub)
}

/// A leaf that shares `forward` (a loopback TCP server) on mesh port 80, the
/// way Amber FIPS shares its bunker door.
pub fn door(identity: Identity, bind: &str, peers: &[(String, String)], forward: SocketAddr) -> Result<(String, Arc<stack::Control>)> {
    let config = mesh_config(&yaml(true, bind, peers))?;
    let s = node::spawn(identity, config)?;
    let ctl = stack::Control::new();
    let c = ctl.clone();
    let (to_mesh, from_mesh) = s.tun;
    let (address, mtu) = (s.address, s.mtu);
    std::thread::spawn(move || {
        let _ = stack::run_with(address, mtu, to_mesh, from_mesh, &c);
    });
    anyhow::ensure!(ctl.set_serve(Some(forward)), "serve");
    std::mem::forget(s.stop);
    Ok((s.npub, ctl))
}
