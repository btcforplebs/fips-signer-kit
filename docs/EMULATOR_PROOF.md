# Emulator proof: built-in engine to Amber Mesh Bunker, two hops, no relay

Run 2026-12-17 on an Android 16 (API 36) arm64 emulator with throwaway keys.
Nothing left the emulator: both apps had
`iptables`/`ip6tables -I OUTPUT -m owner --uid-owner <uid> ! -o lo -j REJECT`.

## Setup

| Piece | Build | Where |
|---|---|---|
| Signer | Amber free debug, btcforplebs/amber-fips `7b9a3e09` (PR #2 head), upstream fips-mesh 0.5.4 | UDP bound `127.0.0.1:47100` (`files/fips_test_udp`) |
| Hop | `engine/examples/mesh_hop.rs`, arm64, a transit node with Amber as its only configured peer | `127.0.0.1:47200`, run from `adb shell` |
| Client | `kotlin/sample` debug + `libfips_signer_engine.so` (sha256 `100a6ad4…e176`), built-in engine | its only peer is the hop (`BuiltInEngine.useTestPeers`) |

The link used is Amber's with `fips_addr` removed, which is the production
shape: `bunker://<signer>?fips=<amber node npub>&fips_port=80&secret=…`.
The client is **not** a peer of Amber's node, so it can only learn Amber's
key from its own `.fips` DNS answer, then route through the hop.

## Result

```
07:29:39.512 FipsSigner  Session established (initiator, XK) src=npub19ej0...0fkm   <- client to Amber's node, via the hop
07:29:39.566 Amber       Decrypted request … method connect                          <- user approved in Amber
07:30:25.366 FipsSample  RESULT connected path=BuiltIn ms=47113 user=2bf4d49a
07:30:25.627 FipsSample  RESULT signed id=819ad5c3… pubkey=2bf4d49a ms=260 engine={"running":true,"engine":"fips-mesh 0.5.4",…}
```

Second run with the **saved link (no secret)**: all five calls, no approval
prompt.

```
07:31:03.820 RESULT connected path=BuiltIn ms=1664 user=2bf4d49a saved_has_secret=false
07:31:04.053 RESULT signed id=f6b61c51… pubkey=2bf4d49a ms=233
07:31:04.514 RESULT nip44 roundtrip=true ctlen=132        <- nip44_encrypt then nip44_decrypt on Amber
```

`2bf4d49a` is the prefix of Amber's account key (npub1906dfx…). A later
`FipsTransport.Auto` run (no FIPS app installed) picked `BuiltIn` and passed
the same three steps; connect took 719 ms.

Egress counters after the runs: sample uid 0 packets rejected (it sent
nothing off the emulator); Amber's uid 18 + 2 rejected (its own tries at the
public seeds and relays).

## Mutation: without the `.fips` lookup

Same setup, engine rebuilt with the DNS step in `engine::dial` replaced by the
bare address:

```
07:33:47.128 RESULT error Unreachable: Could not reach the signer over FIPS: SocketTimeoutException.
```

No session was established in the 120 s wait. With the lookup restored the
rebuilt `.so` had the same sha256 as before and connected in 807 ms.

## Also seen

- Without the network security config in section 2 of the Android guide,
  `connect` fails at once with
  `NoMesh: … network security config blocks ws:// to 127.0.0.1 and .fips`.
- Amber's debug link (with `fips_addr=127.0.0.1:47100`) is refused as
  `BrokenLink: address is not a private or mesh IP`.

## Not covered

- The FIPS app (VPN) path: no VPN profile was installed for this run. Its
  detection and the address check are unit-level only.
- The public seeds: the run used a loopback hop so it could stay off the
  internet.
- A real phone.

## Repeat it

```sh
cd engine && ./build.sh arm64-v8a
cargo ndk -t aarch64-linux-android --platform 26 build --release --locked --example mesh_hop
cd ../kotlin && ./gradlew :sample:assembleDebug
adb install amber-free-arm64-v8a-debug.apk; adb install sample/build/outputs/apk/debug/sample-debug.apk
adb shell run-as com.greenart7c3.nostrsigner.debug sh -c 'mkdir -p files; echo 127.0.0.1:47100 > files/fips_test_udp'
# Amber: create an account, turn on the FIPS bunker, add an nsecbunker "Over FIPS mesh"
adb push mesh_hop /data/local/tmp/ && adb shell /data/local/tmp/mesh_hop --bind 127.0.0.1:47200 --peer <amber-node-npub>@127.0.0.1:47100
adb shell "am start -n com.btcforplebs.fipssigner.sample/.MainActivity --es mode builtin \
  --es test_peer <hop-npub>@127.0.0.1:47200 --es link '<link without fips_addr>'"
adb logcat -s FipsSample   # RESULT lines
```
