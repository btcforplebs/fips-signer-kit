//! A FIPS node on its own thread and tokio runtime, with an app-owned TUN:
//! the node hands mesh IPv6 packets to the caller instead of a kernel TUN
//! device, so no VpnService is involved. From Amber FIPS (tools/fips/src/node.rs
//! at btcforplebs/amber-fips 7b9a3e09, MIT), itself adapted from Nostr Vault's
//! fips-v2-android/src/node.rs (MIT, The HAVEN Contributors). Change here: the
//! node's `.fips` DNS responder address is read after `start` and handed back,
//! because that is the only moment the node can be asked (fips-mesh 0.5.4
//! `Node::dns_local_addr`).

use std::net::Ipv6Addr;
use std::time::Duration;

use anyhow::{Context, Result};
use fips::upper::tun::TunOutboundTx;
use fips::{Config, Identity, Node};

pub(crate) struct Spawned {
    pub npub: String,
    pub address: Ipv6Addr,
    pub mtu: usize,
    pub tun: (TunOutboundTx, std::sync::mpsc::Receiver<Vec<u8>>),
    /// Where the node's `.fips` DNS responder listens (loopback).
    pub dns: Option<std::net::SocketAddr>,
    pub stop: tokio::sync::oneshot::Sender<()>,
    pub thread: std::thread::JoinHandle<()>,
}

/// Start a node that runs as `identity`. The key never goes in `config`, and
/// the running npub is checked against `identity`'s before this returns.
pub(crate) fn spawn(identity: Identity, config: Config) -> Result<Spawned> {
    let expected = identity.npub();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::Builder::new().name("fips-signer-node".into()).spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow::anyhow!("runtime: {e}")));
                return;
            }
        };
        rt.block_on(async move {
            let mut node = match Node::with_identity(identity, config) {
                Ok(n) => n,
                Err(e) => {
                    let _ = ready_tx.send(Err(anyhow::anyhow!("Node::with_identity: {e}")));
                    return;
                }
            };
            let tun = node.enable_app_owned_tun();
            let npub = node.npub();
            let address = node.identity().address().to_ipv6();
            let mtu = node.effective_ipv6_mtu() as usize;
            if let Err(e) = node.start().await {
                let _ = ready_tx.send(Err(anyhow::anyhow!("start: {e}")));
                return;
            }
            let dns = node.dns_local_addr();
            let _ = ready_tx.send(Ok((npub, address, mtu, tun, dns)));
            if let Err(e) = node
                .run_rx_loop_with_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
            {
                tracing::warn!("fips rx loop ended: {e}");
            }
            if let Err(e) = node.stop().await {
                tracing::warn!("fips stop: {e}");
            }
        });
    })?;

    let (npub, address, mtu, tun, dns) = ready_rx.recv_timeout(Duration::from_secs(30)).context("node did not report ready")??;
    if npub != expected {
        let _ = stop_tx.send(());
        let _ = thread.join();
        anyhow::bail!("node key changed: started as {npub}, expected {expected}");
    }
    Ok(Spawned { npub, address, mtu, tun, dns, stop: stop_tx, thread })
}
