//! The built-in engine: one client-only FIPS node in the app's process,
//! upstream `fips-mesh` 0.5.4 with an app-owned TUN (no VpnService), and a
//! token-gated loopback listener per signer that splices to the signer's
//! door over the mesh.
//!
//! Finding a signer by npub. A FIPS address is a hash of the npub, so the
//! node cannot send to it until it knows the signer's public key; without it
//! the first packet is refused with "no route". On fips-mesh 0.5.4 an app
//! fills that cache through the node's own `.fips` DNS responder: it asks
//! the responder for `<npub>.fips` (AAAA), and the answer registers the
//! identity (upstream `Node::dns_local_addr` docs and its test
//! `dns_responder_serves_a_proxying_embedder`). So the responder runs on
//! 127.0.0.1 with a kernel-chosen port, and `dial` asks it before every
//! dial. No fork, no private node call.

use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use fips::{Config, Identity, PeerIdentity};
use serde::{Deserialize, Serialize};

use crate::node;
use crate::vendor::stack;

/// The vendored stack's serve side uses this; the kit never serves.
pub const MESH_PORT: u16 = 80;

pub const ERR_CONFIG: i32 = -1;
pub const ERR_NOT_RUNNING: i32 = -2;
pub const ERR_DNS: i32 = -4;
pub const ERR_START: i32 = -5;

/// Public FIPS nodes the engine dials out to. A signer is reached by its
/// npub through them. Same nodes as Amber FIPS and Nostr Vault.
pub const PUBLIC_SEEDS: &[(&str, &str)] = &[
    ("npub1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkd", "fips1.iris.to:51820"),
    ("npub1zv3qmj7xz7znehyqwzpc26fcjxtcf7tpxeevxx93ymgm6kw7gjpqp9npvh", "fips2.iris.to:51820"),
];

/// A peer a test names instead of the public nodes.
#[derive(Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct TestPeer {
    pub npub: String,
    /// `ip:port`, an IP literal (a test runs on loopback or the emulator's
    /// host alias 10.0.2.2).
    pub addr: String,
}

/// What the app may set; everything else is fixed in [`config_yaml`].
#[derive(Deserialize, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    /// Dial out to [`PUBLIC_SEEDS`]. On by default.
    pub public_seeds: bool,
    /// Tests only: peers to dial instead of (or as well as) the seeds. The
    /// Kotlin library only passes these from a debuggable app.
    pub test_peers: Vec<TestPeer>,
    /// The node's secret key, 64 hex, so the npub stays the same across
    /// restarts (the app keeps it). None: a fresh key for this run.
    pub node_key: Option<NodeKey>,
    /// A Unix socket path in the app's private files for the node's control
    /// socket. Set: `control` can list links and add meeting-node peers
    /// (meet/1). None: no control socket.
    pub control_socket: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self { public_seeds: true, test_peers: Vec::new(), node_key: None, control_socket: None }
    }
}

/// The node's secret key as the app passes it: wiped on drop, never printed.
#[derive(Deserialize, PartialEq)]
#[serde(transparent)]
pub struct NodeKey(String);

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeKey(..)")
    }
}

impl Drop for NodeKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

struct Running {
    npub: String,
    started: Instant,
    dns: SocketAddr,
    ctl: Arc<stack::Control>,
    stack_thread: std::thread::JoinHandle<()>,
    stop: tokio::sync::oneshot::Sender<()>,
    node_thread: std::thread::JoinHandle<()>,
    dials: u64,
    control: Option<std::path::PathBuf>,
    /// Test peers were named: control may connect to private addresses.
    allow_private: bool,
}

static STATE: Mutex<Option<Running>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<Running>> {
    STATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// The node's config: a leaf, Nostr off, control socket off, UDP out only
/// (no listening port), and the `.fips` DNS responder on 127.0.0.1 with a
/// port the kernel picks. Every caller value is parsed and re-encoded before
/// it reaches the text.
pub fn config_yaml(opts: &Options) -> Result<String> {
    let mut peers = String::new();
    if opts.public_seeds {
        for (npub, addr) in PUBLIC_SEEDS {
            peers.push_str(&peer_yaml(npub, addr, false)?);
        }
    }
    for p in &opts.test_peers {
        peers.push_str(&peer_yaml(&p.npub, &p.addr, true)?);
    }
    anyhow::ensure!(!peers.is_empty(), "no peers: turn on public_seeds or name a test peer");
    let control = match &opts.control_socket {
        None => "enabled: false".to_string(),
        Some(path) => format!("enabled: true\n    socket_path: {}", control_path(path)?),
    };
    Ok(format!(
        r#"node:
  leaf_only: true
  control:
    {control}
  rendezvous:
    nostr:
      enabled: false
      advertise: false
dns:
  enabled: true
  bind_addr: "127.0.0.1"
  port: 0
transports:
  udp:
    outbound_only: true
    advertise_on_nostr: false
    public: false
peers:
{peers}"#
    ))
}

/// The control socket path, JSON-quoted for the YAML: absolute, a `.sock`
/// file, and short enough for `sun_path` (108 bytes with the NUL).
fn control_path(path: &str) -> Result<String> {
    anyhow::ensure!(path.starts_with('/') && path.ends_with(".sock"), "control socket must be an absolute .sock path");
    anyhow::ensure!(path.len() < 100, "control socket path too long for a Unix socket");
    anyhow::ensure!(!path.contains("/../") && !path.chars().any(char::is_control), "control socket path");
    Ok(serde_json::to_string(path)?)
}

/// The node identity: the app's kept key, or a fresh one.
fn identity(opts: &Options) -> Result<Identity> {
    let Some(NodeKey(hex)) = opts.node_key.as_ref() else { return Ok(Identity::generate()) };
    anyhow::ensure!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()), "node_key must be 64 hex");
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    Identity::from_secret_bytes(&bytes).map_err(|e| anyhow::anyhow!("node_key: {e}"))
}

fn peer_yaml(npub: &str, addr: &str, ip_only: bool) -> Result<String> {
    let npub = PeerIdentity::from_npub(npub).with_context(|| format!("peer npub {npub:?}"))?.npub();
    let (host, port) = addr.rsplit_once(':').context("peer address needs host:port")?;
    let port: u16 = port.parse().context("peer port")?;
    anyhow::ensure!(port != 0, "peer port 0");
    let host = if ip_only {
        let ip: std::net::IpAddr = host.trim_matches(|c| c == '[' || c == ']').parse().context("test peer needs an IP literal")?;
        match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        }
    } else {
        anyhow::ensure!(!host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'), "seed host {host:?}");
        host.to_string()
    };
    Ok(format!("  - npub: \"{npub}\"\n    addresses:\n      - transport: udp\n        addr: \"{host}:{port}\"\n    connect_policy: auto_connect\n"))
}

pub fn mesh_config(yaml: &str) -> Result<Config> {
    let config: Config = serde_yaml::from_str(yaml).context("mesh config")?;
    config.validate().context("mesh config")?;
    Ok(config)
}

/// Start the engine as the app's kept node key (or a fresh one that never
/// leaves this process). A second start while running is a no-op.
pub fn start(opts: &Options) -> Result<()> {
    let mut state = state();
    if state.is_some() {
        return Ok(());
    }
    let config = mesh_config(&config_yaml(opts)?)?;
    let node::Spawned { npub, address, mtu, tun, dns, stop, thread: node_thread } = node::spawn(identity(opts)?, config)?;
    let Some(dns) = dns else {
        let _ = stop.send(());
        let _ = node_thread.join();
        anyhow::bail!("the node's .fips DNS responder did not start");
    };
    anyhow::ensure!(dns.ip().is_loopback(), "DNS responder is not on loopback");
    tracing::info!(npub = %short(&npub), mtu, "fips signer engine started");
    let ctl = stack::Control::new();
    let stack_ctl = ctl.clone();
    let (to_mesh, from_mesh) = tun;
    let stack_thread = std::thread::Builder::new().name("fips-signer-stack".into()).spawn(move || {
        if let Err(e) = stack::run_with(address, mtu, to_mesh, from_mesh, &stack_ctl) {
            tracing::warn!("fips stack stopped: {e:#}");
        }
    });
    let stack_thread = match stack_thread {
        Ok(t) => t,
        Err(e) => {
            let _ = stop.send(());
            let _ = node_thread.join();
            return Err(e.into());
        }
    };
    let control = opts.control_socket.as_ref().map(std::path::PathBuf::from);
    if let Some(path) = &control {
        // The node binds it from its rx loop, just after start: wait for it
        // so the first `control` call does not race the bind.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if !path.exists() {
            tracing::warn!("fips control socket did not appear");
        }
    }
    *state = Some(Running { npub, started: Instant::now(), dns, ctl, stack_thread, stop, node_thread, dials: 0, control, allow_private: !opts.test_peers.is_empty() });
    Ok(())
}

/// The loopback URL that reaches `npub`'s mesh `port`: `ws://127.0.0.1:<p>/<token>`.
/// The token is a secret: never log the URL.
pub fn dial(npub: &str, port: u16) -> std::result::Result<String, i32> {
    if port == 0 {
        return Err(ERR_CONFIG);
    }
    let peer = PeerIdentity::from_npub(npub).map_err(|_| ERR_CONFIG)?;
    let want = peer.address().to_ipv6();
    let (dns, ctl) = {
        let mut state = state();
        let Some(run) = state.as_mut() else { return Err(ERR_NOT_RUNNING) };
        run.dials += 1;
        (run.dns, run.ctl.clone())
    };
    // Every dial asks again: the identity cache is bounded, and an entry
    // can be gone by the next sign request.
    match resolve(dns, &peer.npub(), Duration::from_secs(2)) {
        Ok(got) if got == want => {}
        Ok(_) => return Err(ERR_DNS),
        Err(e) => {
            tracing::warn!("fips dns: {e:#}");
            return Err(ERR_DNS);
        }
    }
    let reader = ctl.connect_port_to(want, port).map_err(|_| ERR_START)?;
    Ok(reader.url().replacen("http://", "ws://", 1))
}

/// Control commands the app may send: list links and peers, add or drop a
/// meeting node. Everything else, and any connect that is not UDP to a
/// public IPv4 literal (docs/MEET.md section 3 blocked list), is refused
/// here, before the socket. A run with test peers (debuggable apps and the
/// loopback tests) may also connect to private addresses.
const CONTROL_ALLOWED: &[&str] = &["show_peers", "show_links", "connect", "disconnect"];

/// One control request (`{"command":…,"params":…}`), answered with the
/// node's JSON response line. `Err` codes as for `dial`.
pub fn control(command: &str, params: Option<serde_json::Value>) -> std::result::Result<String, i32> {
    if !CONTROL_ALLOWED.contains(&command) {
        return Err(ERR_CONFIG);
    }
    if command == "connect" {
        let p = params.as_ref().ok_or(ERR_CONFIG)?;
        let npub = p.get("npub").and_then(|v| v.as_str()).ok_or(ERR_CONFIG)?;
        PeerIdentity::from_npub(npub).map_err(|_| ERR_CONFIG)?;
        let addr = p.get("address").and_then(|v| v.as_str()).ok_or(ERR_CONFIG)?;
        let sa: std::net::SocketAddrV4 = addr.parse().map_err(|_| ERR_CONFIG)?;
        if sa.port() == 0 || p.get("transport").and_then(|v| v.as_str()) != Some("udp") {
            return Err(ERR_CONFIG);
        }
        let allow_private = state().as_ref().is_some_and(|r| r.allow_private);
        if !allow_private && !public_ipv4(*sa.ip()) {
            return Err(ERR_CONFIG);
        }
    }
    let path = {
        let state = state();
        let Some(run) = state.as_ref() else { return Err(ERR_NOT_RUNNING) };
        run.control.clone().ok_or(ERR_CONFIG)?
    };
    let req = serde_json::json!({ "command": command, "params": params }).to_string();
    control_call(&path, &req).map_err(|e| {
        tracing::warn!("fips control {command}: {e:#}");
        ERR_START
    })
}

/// Not in any docs/MEET.md section 3 blocked range.
pub fn public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    const BLOCKED: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8), ([10, 0, 0, 0], 8), ([100, 64, 0, 0], 10), ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16), ([172, 16, 0, 0], 12), ([192, 0, 2, 0], 24), ([192, 168, 0, 0], 16),
        ([198, 51, 100, 0], 24), ([203, 0, 113, 0], 24), ([224, 0, 0, 0], 4), ([240, 0, 0, 0], 4),
    ];
    let v = u32::from(ip);
    BLOCKED.iter().all(|(first, len)| v & (u32::MAX << (32 - len)) != u32::from_be_bytes(*first))
}

#[cfg(unix)]
fn control_call(path: &std::path::Path, req: &str) -> Result<String> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(path).context("control connect")?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    s.write_all(req.as_bytes())?;
    s.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(s.take(4 << 20)).read_line(&mut line).context("control read")?;
    anyhow::ensure!(!line.is_empty(), "control closed without an answer");
    Ok(line.trim_end().to_string())
}

#[cfg(not(unix))]
fn control_call(_path: &std::path::Path, _req: &str) -> Result<String> {
    anyhow::bail!("no Unix sockets here")
}

pub fn stop() {
    let Some(run) = state().take() else { return };
    run.ctl.stop();
    let _ = run.stack_thread.join();
    let _ = run.stop.send(());
    let _ = run.node_thread.join();
    tracing::info!("fips signer engine stopped");
}

#[derive(Serialize)]
struct Status {
    running: bool,
    engine: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    npub: Option<String>,
    uptime_s: u64,
    dials: u64,
}

pub fn status_json() -> String {
    let state = state();
    let status = match state.as_ref() {
        None => Status { running: false, engine: ENGINE, npub: None, uptime_s: 0, dials: 0 },
        Some(run) => Status {
            running: true,
            engine: ENGINE,
            npub: Some(run.npub.clone()),
            uptime_s: run.started.elapsed().as_secs(),
            dials: run.dials,
        },
    };
    serde_json::to_string(&status).unwrap_or_else(|_| "{\"running\":false}".into())
}

pub const ENGINE: &str = "fips-mesh 0.5.4";

fn short(npub: &str) -> &str {
    npub.get(..12).unwrap_or(npub)
}

// ── .fips DNS (one AAAA query to the node's own responder) ──────────────

/// A DNS query for `<npub>.fips` AAAA, recursion not asked.
pub fn aaaa_query(id: u16, npub: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + npub.len() + 12);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // flags 0, 1 question
    for label in [npub, "fips"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 28, 0, 1]); // AAAA, IN
    q
}

/// The first AAAA address in a reply to query `id`, or an error.
pub fn parse_aaaa(id: u16, msg: &[u8]) -> Result<Ipv6Addr> {
    anyhow::ensure!(msg.len() >= 12, "short reply");
    anyhow::ensure!(u16::from_be_bytes([msg[0], msg[1]]) == id, "reply to another query");
    anyhow::ensure!(msg[2] & 0x80 != 0, "not a reply");
    let rcode = msg[3] & 0x0f;
    anyhow::ensure!(rcode == 0, "rcode {rcode}");
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(msg, i)? + 4;
    }
    for _ in 0..an {
        i = skip_name(msg, i)?;
        anyhow::ensure!(i + 10 <= msg.len(), "short answer");
        let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let len = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
        i += 10;
        anyhow::ensure!(i + len <= msg.len(), "short rdata");
        if rtype == 28 && len == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&msg[i..i + 16]);
            return Ok(Ipv6Addr::from(b));
        }
        i += len;
    }
    anyhow::bail!("no AAAA in the reply")
}

fn skip_name(msg: &[u8], mut i: usize) -> Result<usize> {
    loop {
        let len = *msg.get(i).context("name runs off the end")? as usize;
        if len == 0 {
            return Ok(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Ok(i + 2);
        }
        i += 1 + len;
    }
}

fn resolve(dns: SocketAddr, npub: &str, timeout: Duration) -> Result<Ipv6Addr> {
    let sock = UdpSocket::bind(("127.0.0.1", 0)).context("dns socket")?;
    sock.set_read_timeout(Some(timeout))?;
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    let id = u16::from_be_bytes(id);
    sock.send_to(&aaaa_query(id, npub), dns).context("dns send")?;
    let mut buf = [0u8; 512];
    loop {
        let (n, from) = sock.recv_from(&mut buf).context("dns: no answer")?;
        if from != dns {
            continue;
        }
        return parse_aaaa(id, &buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(raw: &str) -> Options {
        serde_json::from_str(raw).unwrap()
    }

    #[test]
    fn the_default_is_seeds_out_only_nostr_off_dns_on_loopback() {
        let yaml = config_yaml(&Options::default()).unwrap();
        let cfg = mesh_config(&yaml).unwrap();
        assert!(!cfg.node.rendezvous.nostr.enabled && !cfg.node.rendezvous.nostr.advertise);
        assert_eq!(cfg.peers.len(), PUBLIC_SEEDS.len());
        assert!(cfg.dns.enabled);
        assert_eq!(cfg.dns.bind_addr(), "127.0.0.1");
        assert_eq!(cfg.dns.port(), 0);
        assert!(yaml.contains("outbound_only: true") && yaml.contains("leaf_only: true"), "{yaml}");
        assert!(yaml.contains("control:\n    enabled: false"), "{yaml}");
    }

    #[test]
    fn options_outside_the_set_are_refused() {
        for bad in [r#"{"nostr":true}"#, r#"{"relays":["wss://r"]}"#, r#"{"share":80}"#, r#"{"udp_bind":"0.0.0.0"}"#, "nope"] {
            assert!(serde_json::from_str::<Options>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_peers_must_be_ip_literals_and_no_peers_is_an_error() {
        let n = PUBLIC_SEEDS[0].0;
        assert!(config_yaml(&opts(&format!(r#"{{"public_seeds":false,"test_peers":[{{"npub":"{n}","addr":"10.0.2.2:47200"}}]}}"#))).is_ok());
        assert!(config_yaml(&opts(&format!(r#"{{"public_seeds":false,"test_peers":[{{"npub":"{n}","addr":"evil.example:1"}}]}}"#))).is_err());
        assert!(config_yaml(&opts(&format!(r#"{{"public_seeds":false,"test_peers":[{{"npub":"{n}","addr":"10.0.0.1:0"}}]}}"#))).is_err());
        assert!(config_yaml(&opts(r#"{"public_seeds":false,"test_peers":[{"npub":"npub1nope","addr":"10.0.0.1:1"}]}"#)).is_err());
        assert!(config_yaml(&opts(r#"{"public_seeds":false}"#)).is_err());
    }

    #[test]
    fn the_dns_query_and_answer_round_trip() {
        let npub = PUBLIC_SEEDS[0].0;
        let q = aaaa_query(0x1234, npub);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(q[12] as usize, npub.len());
        // Answer: the query echoed, one AAAA with a compression pointer.
        let mut a = q.clone();
        a[2] = 0x84; // reply, authoritative
        a[7] = 1; // one answer
        a.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        let want: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        a.extend_from_slice(&want.octets());
        assert_eq!(parse_aaaa(0x1234, &a).unwrap(), want);
        assert!(parse_aaaa(0x1235, &a).is_err(), "another query's answer");
        let mut nx = a.clone();
        nx[3] = 3;
        assert!(parse_aaaa(0x1234, &nx).is_err(), "NXDOMAIN");
        assert!(parse_aaaa(0x1234, &a[..20]).is_err(), "truncated");
    }

    /// Same vector as the Kotlin VectorsTest.npubToMeshAddressMatchesTheEngine.
    #[test]
    fn the_mesh_address_of_a_seed() {
        let a = PeerIdentity::from_npub(PUBLIC_SEEDS[0].0).unwrap().address().to_ipv6();
        assert_eq!(a, "fd72:c592:6d93:9e92:d875:44a6:5c5a:1328".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn node_key_keeps_the_npub_and_bad_keys_are_refused() {
        let k = "11".repeat(32);
        let a = identity(&opts(&format!(r#"{{"node_key":"{k}"}}"#))).unwrap();
        let b = identity(&opts(&format!(r#"{{"node_key":"{k}"}}"#))).unwrap();
        assert_eq!(a.npub(), b.npub());
        assert_ne!(identity(&Options::default()).unwrap().npub(), a.npub());
        for bad in ["11", &"zz".repeat(32), &"00".repeat(32)] {
            assert!(identity(&opts(&format!(r#"{{"node_key":"{bad}"}}"#))).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_control_socket_is_off_unless_named_and_checked() {
        let on = config_yaml(&opts(r#"{"control_socket":"/data/user/0/x/no_backup/fipssigner/ctl.sock"}"#)).unwrap();
        let cfg = mesh_config(&on).unwrap();
        assert!(cfg.node.control.enabled);
        assert_eq!(cfg.node.control.socket_path, "/data/user/0/x/no_backup/fipssigner/ctl.sock");
        for bad in ["relative.sock", "/tmp/x", "/a/../b.sock", &format!("/{}.sock", "a".repeat(100)), "/a\nb.sock"] {
            let raw = serde_json::json!({ "control_socket": bad }).to_string();
            assert!(config_yaml(&opts(&raw)).is_err(), "{bad}");
        }
    }

    #[test]
    fn control_refuses_unlisted_commands_and_non_public_connects() {
        assert_eq!(control("show_status", None), Err(ERR_CONFIG));
        assert_eq!(control("set_config", None), Err(ERR_CONFIG));
        let n = PUBLIC_SEEDS[0].0;
        for (addr, t) in [
            ("fips1.iris.to:1", "udp"),
            ("1.2.3.4:0", "udp"),
            ("[::1]:1", "udp"),
            ("1.2.3.4:1", "tcp"),
            ("127.0.0.1:1", "udp"),
            ("10.1.2.3:1", "udp"),
            ("192.168.1.5:1", "udp"),
            ("100.100.0.1:1", "udp"),
            ("239.1.1.1:1", "udp"),
        ] {
            let p = serde_json::json!({ "npub": n, "address": addr, "transport": t });
            assert_eq!(control("connect", Some(p)), Err(ERR_CONFIG), "{addr} {t}");
        }
        let ok = serde_json::json!({ "npub": n, "address": "45.0.0.1:2121", "transport": "udp" });
        assert_eq!(control("connect", Some(ok)), Err(ERR_NOT_RUNNING));
    }

    #[test]
    fn public_ipv4_matches_the_meet_blocked_list() {
        for ok in ["45.0.0.1", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0", "203.0.114.10", "223.255.255.255"] {
            assert!(public_ipv4(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["0.1.2.3", "10.9.9.9", "100.64.0.1", "127.0.0.1", "169.254.9.9", "172.20.0.5", "192.0.2.1", "192.168.5.5", "198.51.100.4", "203.0.113.9", "239.1.1.1", "250.1.1.1"] {
            assert!(!public_ipv4(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn dial_before_start_and_bad_input() {
        assert_eq!(dial(PUBLIC_SEEDS[0].0, 80), Err(ERR_NOT_RUNNING));
        assert_eq!(dial("npub1nope", 80), Err(ERR_CONFIG));
        assert_eq!(dial(PUBLIC_SEEDS[0].0, 0), Err(ERR_CONFIG));
    }
}
