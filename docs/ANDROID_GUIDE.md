# fips-signer for Android: developer guide

The Kotlin library lets an Android Nostr app use a remote signer (NIP-46)
that is reachable **only over the FIPS mesh**: Amber Mesh Bunker on Android,
Meshign on iPhone, or any signer that hands out a `bunker://…?fips=` link.
The app asks the signer for the user's pubkey, signatures and NIP-44
encryption. The user's secret key never leaves the signer.

There is no relay in the path. The library has no relay code at all.

## 1. What the user needs

Nothing extra. The library gets onto the mesh one of two ways, and picks by
itself (`FipsTransport.Auto`):

- **Arjen's FIPS app, if it is on.** [FIPS for Android](https://github.com/Origami74/fips-android)
  (`org.fips.node`) runs one FIPS node for the whole phone. With
  **Apps › "Let other apps use this node"** switched on, its VPN routes the
  mesh addresses (`fd00::/8`) and answers `.fips` names (its DNS server is
  `fd00::53`). Your app then dials `ws://<node-npub>.fips:<port>` like any
  other host.
- **Otherwise, the built-in engine.** The library carries a small FIPS node
  (upstream `fips-mesh` 0.5.4 from crates.io, client only) that runs inside
  your app's process. It needs no VPN, no VpnService and no permission
  beyond `INTERNET`. It reaches the mesh through the public FIPS nodes
  (`fips1.iris.to`, `fips2.iris.to`, UDP 51820, dialled out only).

And, as on every platform, **a FIPS signer** somewhere on the mesh and its
pairing link.

Android 8.0 (API 26) or later. Kotlin 2.x, JDK 17.

## 2. Add it with Gradle

There is no Maven release yet. Build the engine, then include the module:

```sh
git clone https://github.com/btcforplebs/fips-signer-kit
cd fips-signer-kit/engine
./build.sh            # arm64-v8a and x86_64; needs rustup, cargo-ndk, NDK 28.2.13676358
```

```kotlin
// settings.gradle.kts
include(":fipssigner")
project(":fipssigner").projectDir = file("../fips-signer-kit/kotlin/fipssigner")

// app/build.gradle.kts
dependencies { implementation(project(":fipssigner")) }
```

The library depends on OkHttp 4.12, kotlinx-coroutines 1.10 and ACINQ's
`secp256k1-kmp` 0.24. The engine adds about 13.6 MB per ABI
(`libfips_signer_engine.so`, arm64-v8a), less inside a compressed APK. An app
that only wants the FIPS app path can drop the `.so`: `Auto` then uses the
FIPS app or fails with `NoMesh`.

### Network security config (needed)

The socket is `ws://`: to `127.0.0.1` for the built-in engine (the path is a
128-bit token), or to a `.fips` name for the FIPS app. The mesh encrypts every
packet end to end, and NIP-44 is inside that. Android blocks cleartext by
default, so allow exactly those two:

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="false">127.0.0.1</domain>
        <domain includeSubdomains="true">fips</domain>
    </domain-config>
</network-security-config>
```

```xml
<application android:networkSecurityConfig="@xml/network_security_config" …>
```

Without it, `connect` fails at once with `NoMesh("this app's network security
config blocks ws:// to 127.0.0.1 and .fips…")`. Do not turn on cleartext for
everything.

The library's own manifest adds `INTERNET`, `ACCESS_NETWORK_STATE` and a
`<queries>` entry for `org.fips.node`.

## 3. The link

The same link as on iOS:

```
bunker://<signer-pubkey-hex>?fips=<node-npub>&fips_port=<port>&secret=<one-time-secret>
```

- `fips=` is the npub of the **signer's FIPS node**, not the user's key.
- `fips_port`: 80 for Amber Mesh Bunker, 4846 for Meshign. No port means 80.
- `secret` works once. After a good connect the library gives you the link
  without it.

```kotlin
try {
    val link = FipsSignerLink.parse(pasted)       // signerPubkey, node, port, secret
} catch (e: FipsSignerException.NotFips) {
    // Not a FIPS link: hand it to your normal NIP-46 code, if you have any.
} catch (e: FipsSignerException.BrokenLink) {
    // Names FIPS but breaks a rule. Refuse it whole; never fall back to its relay=.
}
```

`FipsSignerLink.namesFips(text)` tells you without parsing whether a pasted
string is meant for this library; `parseOrNull` returns null instead of
throwing. Every case in [`vectors/links.json`](../vectors/links.json) runs in
the tests, the same file the Swift tests run.

A debug build of Amber Mesh Bunker adds `fips_addr=127.0.0.1:<port>` for
on-device tests. A loopback address is not a mesh address, so that link is
**broken** here; remove the `fips_addr` part to test (section 11).

## 4. The five calls

```kotlin
val signer = FipsSigner.connect(context, link, clientKey = appClientKey) {
    showWakingHint()                                   // once, after 4 s with no answer
}
val saved   = signer.savedLink                         // store this, not the pasted link
val pubkey  = signer.getPublicKey()                    // 64 lower-case hex
val signed  = signer.signEvent("""{"kind":1,"content":"hi","tags":[]}""")
val payload = signer.nip44Encrypt(peerHex, "hi")
val text    = signer.nip44Decrypt(peerHex, payload)
signer.close()
```

All calls are `suspend` and run on `Dispatchers.IO` inside.

| Call | What it does |
|---|---|
| `FipsSigner.connect(context, link, clientKey, transport, wait, onWaking)` | Gets onto the mesh, opens the socket and sends NIP-46 `connect`. Accepts only `"ack"` or the secret echoed back. |
| `getPublicKey()` | The user's pubkey. Cached after the first answer. |
| `signEvent(unsignedJson)` | `kind`, `content`, `tags`, optional `created_at` (filled with now if missing). Returns the signed event JSON. |
| `nip44Encrypt(peerPubkey, plaintext)` | NIP-44 v2, done by the signer with the user's key. |
| `nip44Decrypt(peerPubkey, payload)` | The reverse. |

`close()` drops the socket, and stops the built-in engine when the last signer
using it closes. `signer.path` says which way it went: `FipsTransport.Vpn` or
`FipsTransport.BuiltIn`.

**`clientKey`** is your app's own 32-byte NIP-46 client secret key, not the
user's key. Make it once per pairing, keep it in the Android Keystore (or
encrypted prefs), and reuse it with the saved link.

**Reconnecting later:** `FipsSignerLink.parse(saved.toUri())` and `connect`
with the same client key. The saved link has no secret, and the signer knows
your client key.

## 5. How the signer is found, and the 120 s wake

**Auto-detect.** `FipsTransport.Auto` (the default) uses the FIPS app when
both hold:

1. `org.fips.node` is installed, and
2. a VPN network is up whose routes include `fd00::/8`.

Only then is a `.fips` name sent to the system resolver, and the answer must
be the node's own mesh address (`fd` + the first 15 bytes of
sha256(node key)), or nothing is dialled. Otherwise `Auto` starts the built-in
engine. Force one with `FipsTransport.Vpn` or `FipsTransport.BuiltIn`. The
library never starts a second engine while the FIPS app path is up, and never
stops an engine it did not start.

**The built-in engine, step by step:**

1. Start a leaf node with a throwaway key made inside Rust (it never leaves
   the engine). Nostr off, no listening port, control socket off.
2. Ask the node's own `.fips` DNS responder (on `127.0.0.1`, a port the
   kernel picks) for `<node-npub>.fips`. That answer is what teaches the node
   the signer's key; a mesh address is a hash, and without the key the first
   packet gets "no route". This is upstream's documented path for embedders
   (`Node::dns_local_addr` in fips-mesh 0.5.4); no fork and no private call.
3. Open a token-gated loopback listener that splices to `<signer node>:<port>`
   over the mesh, and hand OkHttp `ws://127.0.0.1:<p>/<token>`.

If the socket cannot open yet (the path is still forming, or the phone is
waking), `connect` tries again every second until `wait` runs out.

The signer is usually a phone that may be locked:

- `connect` waits up to **120 s** for the first answer (`wait` to change it).
- `onWaking` is called once if there is no answer after **4 s**.
- Every later call waits up to **60 s**.

A call that runs out of time throws `Timeout`; a socket that closes throws
`Unreachable`.

The FIPS app also offers a Binder API (`org.fips.NODE`) that hands an app a
raw packet pipe. This library does not use it: it would need the FIPS app's
native `share::Client` in your app, and the VPN path already serves any app.

## 6. Security defaults

Always on, with no switch:

- **Mesh only.** No relay code path; `relay=` is ignored; a broken FIPS link
  is refused whole.
- **No addresses from the link.** `fips_addr=` is checked (private or mesh
  ranges only, at most 4, one bad entry breaks the link) and never dialled.
- **`.fips` goes only to the FIPS app's resolver**, and its answer must match
  the npub.
- **Every reply is checked:** kind 24133, from the signer key in the link, id
  and signature verify, `p`-tagged to your client key, NIP-44 v2, and answering
  a 128-bit request id this session sent. Anything else is skipped.
- **`connect` must answer `ack` or the secret; `getPublicKey` 64 hex.**
- **Signed events are checked** (id, signature, the user's pubkey, and kind,
  content, tags, created_at as asked).
- **NIP-44 v2 only.** NIP-04 is never sent and NIP-04 replies are dropped.
- **Store `savedLink`,** which has no secret; `toString()` never prints it.
- **Built-in engine:** loopback only, a fresh 128-bit path token per signer,
  a throwaway node key that never leaves Rust, test peers refused in
  non-debuggable apps.
- **Nothing sensitive is logged:** no secret, key, token URL, plaintext or
  ciphertext.

## 7. The size limit (about 40 KB)

Same rule as iOS. Signer doors take frames of at most 64 KiB (65,536 bytes),
and that is the limit that bites. A request travels as a NIP-44 v2 payload
inside a kind 24133 event, and NIP-44 pads its plaintext: above 32 KiB, in
8 KiB steps. A padded 49,152 bytes is already more than 65,536 once it is
base64-encoded and wrapped in the event. So the largest request that fits is
about **40,960 bytes of NIP-46 request plaintext**, and the event you sign sits
inside that request as a JSON string, so its quotes are escaped a second time.

Before anything is sent, a request whose frame would be over 65,536 bytes (or
whose plaintext is over NIP-44 v2's 65,535) throws
`FipsSignerException.TooLarge(bytes, limit)`. `bytes` is the size of the frame
or plaintext that failed, not the size of your event. Its message reads:
"This request is too large to send over FIPS (66056 bytes; the limit is
65536). Long follow lists and articles need NIP-44 v3, which is not supported
yet."

What hits it (measured against the test door, docs/CONTRACT.md section 4):

- a follow list (kind 3) of **about 500 people**;
- fewer with relay hints or petnames on the tags;
- big mute lists and long articles (over roughly 40 KB of event JSON).

Show the message, or keep those events smaller. There is no NIP-04 fallback.
NIP-44 v3 is a separate lane.

Replies over 128 KiB close the socket.

## 8. Errors

One sealed class, `FipsSignerException`, with the same cases as Swift:

| Case | When | What to tell the user |
|---|---|---|
| `NotFips` | not a FIPS link | handle it as an ordinary link, or say it is not supported |
| `BrokenLink(reason)` | names FIPS but breaks a rule | ask for a fresh link |
| `NoMesh(reason)` | `Vpn` forced but the FIPS app's VPN is off; the engine `.so` is missing; or the network security config blocks `ws://` | the reason says which |
| `Unreachable(reason)` | the socket could not open in `wait`, or it closed | the signer's phone may be off the mesh |
| `Timeout` | no answer in time | the signer may be asleep or asking the user to approve |
| `Refused(reason)` | the signer said no, or a bad `connect` answer | show the message |
| `BadReply(reason)` | an answer failed a check | treat as an attack or a bug; do not retry blindly |
| `TooLarge(bytes, limit)` | section 7 | show the message |

`NoTree` is in the class for parity but v1 never throws it: from outside the
engine, "no public node answered" and "the signer's phone is asleep" look the
same, so both end as `Unreachable` after `wait`.

## 9. A minimal sample

```kotlin
class SignerModel(private val app: Context, private val clientKey: ByteArray) {
    var signer: FipsSigner? = null

    suspend fun pair(pasted: String): String = try {
        val link = FipsSignerLink.parse(pasted)
        val s = FipsSigner.connect(app, link, clientKey) { /* show "Waking your signer…" */ }
        signer = s
        saveLink(s.savedLink.toUri())                   // no secret in it
        "Signed in as ${s.getPublicKey().take(8)}… over ${s.path}"
    } catch (e: FipsSignerException) {
        e.message ?: "FIPS error"
    }

    suspend fun postHello(): String {
        val s = signer ?: return "Pair first"
        val signed = s.signEvent("""{"kind":1,"content":"hello from the mesh","tags":[]}""")
        publish(signed)                                  // your relay code, as usual
        return "Signed"
    }

    private fun saveLink(uri: String) { /* your storage */ }
    private fun publish(eventJson: String) { /* your relay code */ }
}
```

The repo ships a one-screen sample app in
[`kotlin/sample`](../kotlin/sample): paste a link, pick Auto / Built-in /
FIPS app, Connect, Sign a kind 1, Encrypt and decrypt a note.

## 10. Pairing with Amber Mesh Bunker

Amber's FIPS bunker (btcforplebs/amber-fips PR #2) runs a FIPS node inside
Amber with Nostr off and serves its NIP-46 door on mesh port 80.

1. On the signer's phone: Amber › Settings › Relays › **FIPS bunker (no
   relays)** on. Then Applications › Connect app › **Add a nsecbunker**, name
   it, tick **Over FIPS mesh (no relays)**, Create.
2. Amber shows `bunker://<signer-hex>?fips=<node-npub>&fips_port=80&secret=…`.
3. In your app: parse it and `connect`. Amber asks the user to approve the new
   app (a notification); until they do, `connect` waits and `onWaking` fires.
4. Store `savedLink`. Later connects send no secret and Amber answers at once.

Pairing with Meshign on an iPhone works the same way, with `fips_port=4846`.

## 11. Testing

```sh
cd kotlin && ./gradlew :fipssigner:testDebugUnitTest   # JVM: vectors + fake door
cd engine && cargo test --locked                        # engine, incl. two-hop tests on 127.0.0.1
```

- **JVM tests** (18): all 65 link vectors, all 128 NIP-44 v2 vectors, the npub
  to mesh address vector shared with Rust, and all five calls against an
  in-process fake door, with one negative test per reply check.
- **Engine tests**: two tests start a hop and a door node on `127.0.0.1` and
  reach the door **two hops away** by npub. The client never meets the door
  in a handshake, so it can only learn its key from the `.fips` answer; with
  that step removed the door is never reached.
- **Emulator**: [docs/EMULATOR_PROOF.md](EMULATOR_PROOF.md) has the run
  against Amber Mesh Bunker and the commands to repeat it.

To point the built-in engine at a test node instead of the public ones, in a
debuggable app only: `BuiltInEngine.useTestPeers(context, listOf(npub to "127.0.0.1:47200"))`
before `connect`.
