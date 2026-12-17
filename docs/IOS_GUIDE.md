# FipsSignerKit for iOS: developer guide

FipsSignerKit lets an iOS, iPadOS or macOS Nostr app use a remote signer
(NIP-46) that is reachable **only over the FIPS mesh**: Meshign on iPhone,
Amber Mesh Bunker on Android, or any signer that hands out a
`bunker://…?fips=` link. The app asks the signer for the user's pubkey,
signatures and NIP-44 encryption. The user's secret key never leaves the
signer.

There is no relay in the path. The library has no relay code at all.

## 1. What the user needs

- **FIPS Node, installed and turned on, on the same device as your app.**
  FIPS Node runs the device's FIPS node in a VPN tunnel. It routes the mesh
  addresses (`fd00::/8`) and answers `.fips` names for every app on the
  device.
- **A FIPS signer** somewhere on the mesh (for example Meshign on their phone)
  and its pairing link.

Your app needs **no mesh engine, no Network Extension and no VPN
entitlement**. FipsSignerKit opens a plain WebSocket to
`ws://<node-npub>.fips:<port>`, and FIPS Node does the rest. If FIPS Node is
off, `connect` fails with `FipsSignerError.noMesh("FIPS Node is not running…")`,
so you can tell the user what to do.

Platforms: iOS 17, iPadOS 17, macOS 14 or later. Swift 5.9 or later.

## 2. Add it with SwiftPM

In Xcode: **File › Add Package Dependencies…**, enter
`https://github.com/btcforplebs/fips-signer-kit`, and add the
`FipsSignerKit` library to your app target.

Or in `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/btcforplebs/fips-signer-kit.git", branch: "main"),
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "FipsSignerKit", package: "fips-signer-kit"),
    ]),
]
```

There are no tagged releases yet, so pin a branch or a commit. The one
dependency is `swift-secp256k1` 0.23.0 (the same one Meshign uses).

### App Transport Security

The socket is `ws://` (the mesh encrypts every packet end to end, so there is
no TLS on top). iOS's App Transport Security can block cleartext loads to a
name it does not consider local. If `connect` fails with an ATS error
(`-1022`), add an exception for the `fips` domain to your `Info.plist`:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSExceptionDomains</key>
    <dict>
        <key>fips</key>
        <dict>
            <key>NSIncludesSubdomains</key><true/>
            <key>NSExceptionAllowsInsecureHTTPLoads</key><true/>
        </dict>
    </dict>
</dict>
```

Keep the exception to `fips`. Do not turn on `NSAllowsArbitraryLoads` for this.

## 3. The link

A FIPS signer link is a NIP-46 bunker link that names a FIPS node instead of
a relay:

```
bunker://<signer-pubkey-hex>?fips=<node-npub>&fips_port=<port>&secret=<one-time-secret>
```

- `<signer-pubkey-hex>` is the signer's NIP-46 key.
- `fips=` is the npub of the **signer's FIPS node**. It is the node's own
  key, not the user's Nostr key.
- `fips_port` is the mesh port of the signer's door: 4846 for Meshign. With no
  port the default is 80 (Amber Mesh Bunker and older links).
- `secret` works once. After a good connect the library gives you the link
  without it.

Parse it before you connect:

```swift
import FipsSignerKit

do {
    let link = try FipsSignerLink(pasted)
    // link.signer, link.node, link.port, link.secret
} catch FipsSignerError.notFips {
    // Not a FIPS link (a relay bunker link, nostrconnect://, …).
    // Hand it to your normal NIP-46 code, if you have any.
} catch FipsSignerError.brokenLink(let why) {
    // It names FIPS but breaks a rule. Refuse it whole; never fall back to its relay=.
}
```

`FipsSignerLink.namesFips(_:)` tells you, without parsing, whether a pasted
string is meant for this library. `FipsSignerLink.parse(_:)` returns `nil`
instead of throwing.

The parser follows [docs/CONTRACT.md](CONTRACT.md) section 1. Every case in
[`vectors/links.json`](../vectors/links.json) runs in the tests.

## 4. The five calls

```swift
let signer = try await FipsSigner.connect(link, clientKey: appClientKey) {
    // Called once if the signer has not answered after 4 s.
    showWakingHint()            // "Waking your signer…"
}
let savedLink = signer.savedLink                     // store this, not the pasted link
let pubkey    = try await signer.getPublicKey()      // 64 lower-case hex
let signed    = try await signer.signEvent(unsignedEventJSON)
let payload   = try await signer.nip44Encrypt(peer: peerHex, plaintext: "hi")
let text      = try await signer.nip44Decrypt(peer: peerHex, payload: payload)
await signer.close()
```

| Call | What it does |
|---|---|
| `FipsSigner.connect(_:clientKey:wait:onWaking:)` | Opens the socket and sends NIP-46 `connect`. Accepts only `"ack"` or the secret echoed back. |
| `getPublicKey()` | The user's pubkey. Cached after the first answer. |
| `signEvent(_:)` | Takes an unsigned event as JSON (`kind`, `content`, `tags`, usually `created_at`) and returns the signed event JSON. |
| `nip44Encrypt(peer:plaintext:)` | NIP-44 v2, done by the signer with the user's key. |
| `nip44Decrypt(peer:payload:)` | The reverse. |

`close()` drops the socket. `FipsSigner` is an actor, so calls from several
tasks are safe.

**`clientKey`** is your app's own 32-byte NIP-46 client secret key, not the
user's key. Make it once per pairing, keep it in the Keychain, and use the
same one with the saved link. The library never stores it.

**Reconnecting later:** parse `savedLink` and call `connect` with the same
client key. The secret was spent on the first connect, so the saved link has
none, and the signer knows your client key.

## 5. How the signer is found, and the 120 s wake

The library dials `ws://<node-npub>.fips:<port>`. FIPS Node answers the
`<node-npub>.fips` lookup with the node's mesh address (in `fd00::/8`) and
finds a route to it across the mesh. Your app never sees or stores an IP
address, and the link carries none.

The signer is usually a phone, and a phone may be locked with its radio
asleep. So the first answer can take a while:

- `connect` waits up to **120 s** for the signer's first answer (`wait:` to
  change it).
- If there is no answer after **4 s**, `onWaking` is called once. Show
  "Waking your signer…" so the user does not think the app is stuck.
- Every later call waits up to **60 s**.

A call that runs out of time throws `.timeout`. A socket that closes throws
`.unreachable`.

## 6. Security defaults

These are always on. There is no switch to turn them off.

- **Mesh only.** No relay code path. A link's `relay=` is ignored. A link
  that names FIPS but is broken is refused whole, never downgraded to a relay.
- **No addresses from the link.** The signer is reached by its node npub.
  Older `fips_addr=` entries are checked (private or mesh ranges only, at most
  4, one bad entry breaks the link) and never dialed.
- **Every reply is checked.** A reply is used only if it is kind 24133 from
  the signer key in the link, its id and signature verify, it is addressed to
  your client key, it decrypts as NIP-44 v2, and it answers a request id this
  session sent (128-bit random). Anything else is skipped.
- **`connect` must answer `ack` or the secret.**
- **`getPublicKey` must answer 64 lower-case hex.**
- **Signed events are checked** against what you asked for: the id is
  recomputed, the signature verified, the pubkey is the user's, and kind,
  content, tags and created_at match.
- **NIP-44 v2 only.** NIP-04 is never sent, and NIP-04 replies are dropped
  unread.
- **Store `savedLink`,** which has no secret.
- **Nothing sensitive is logged:** no secret, key, plaintext or ciphertext.
  Logs carry at most an 8-character prefix of a pubkey or npub.

## 7. The size limit (about 40 KB)

Signer doors take frames of at most 64 KiB (65,536 bytes), and that is the
limit that bites. A request travels as a NIP-44 v2 payload inside a kind 24133
event, and NIP-44 pads its plaintext: above 32 KiB, in 8 KiB steps. A padded
49,152 bytes is already more than 65,536 once it is base64-encoded and wrapped
in the event. So the largest request that fits is about **40,960 bytes of
NIP-46 request plaintext**, and the event you sign sits inside that request as
a JSON string, so its quotes are escaped a second time.

Before anything is sent, a request whose frame would be over 65,536 bytes (or
whose plaintext is over NIP-44 v2's 65,535) throws:

```swift
FipsSignerError.tooLarge(bytes: Int, limit: Int)
```

`bytes` is the size of the frame or plaintext that failed, not the size of your
event. Its message reads: "This request is too large to send over FIPS (66056
bytes; the limit is 65536). Long follow lists and articles need NIP-44 v3,
which is not supported yet."

What hits it, measured against the test door:

- a follow list (kind 3) of **about 500 people**: 530 bare `["p", hex]` tags
  fit and 531 do not;
- fewer with relay hints or petnames: with a relay hint on every tag, 374 fit;
- big mute lists and long articles (over roughly 40 KB of event JSON).

Show the message, or keep those events smaller. There is no NIP-04 fallback.
NIP-44 v3 is the planned fix.

Replies over 128 KiB close the socket.

## 8. Errors

| Case | When | What to tell the user |
|---|---|---|
| `.notFips` | not a FIPS link | handle it as an ordinary link, or say it is not supported |
| `.brokenLink(reason)` | names FIPS but breaks a rule | ask for a fresh link |
| `.noMesh(reason)` | `<npub>.fips` does not resolve: FIPS Node is off | "Turn on FIPS Node, then try again." (the reason says this) |
| `.unreachable(reason)` | the socket could not open, or closed | the signer's phone may be off the mesh |
| `.timeout` | no answer in time | the signer may be asleep or asking the user to approve |
| `.refused(message)` | the signer said no, or a bad `connect` answer | show the message |
| `.badReply(reason)` | an answer failed a check | treat as an attack or a bug, do not retry blindly |
| `.tooLarge(bytes, limit)` | section 7 | show the message |

`.noTree` exists for the Android built-in engine and is never thrown on Apple.
Every case has a plain-language `errorDescription`.

## 9. A minimal sample

```swift
import SwiftUI
import FipsSignerKit

@MainActor
final class SignerModel: ObservableObject {
    @Published var status = "Paste a FIPS signer link"
    private var signer: FipsSigner?

    // Your app's NIP-46 client key: 32 random bytes, kept in the Keychain.
    let clientKey: Data

    init(clientKey: Data) { self.clientKey = clientKey }

    func pair(_ pasted: String) async {
        do {
            let link = try FipsSignerLink(pasted)
            status = "Connecting…"
            let signer = try await FipsSigner.connect(link, clientKey: clientKey) {
                Task { @MainActor in self.status = "Waking your signer…" }
            }
            self.signer = signer
            saveToKeychain(signer.savedLink)        // no secret in it
            status = "Signed in as \(try await signer.getPublicKey().prefix(8))…"
        } catch {
            status = error.localizedDescription
        }
    }

    func postHello() async {
        guard let signer else { return }
        let unsigned = #"{"kind":1,"content":"hello from the mesh","tags":[],"created_at":\#(Int(Date().timeIntervalSince1970))}"#
        do {
            let signed = try await signer.signEvent(unsigned)
            publish(signed)                          // send it to your relays as usual
            status = "Signed"
        } catch {
            status = error.localizedDescription
        }
    }

    private func saveToKeychain(_ link: String) { /* your Keychain code */ }
    private func publish(_ eventJSON: String) { /* your relay code */ }
}
```

The package also ships a one-screen sample, `FipsSignerSampleUI`. See
[Examples/FipsSignerSample](../Examples/FipsSignerSample/README.md).

Signing goes over the mesh. Publishing the signed event is your app's normal
relay code; the library does not do it.

## 10. Pairing with Meshign

[Meshign](https://github.com/btcforplebs/meshign) is a NIP-46 signer for
iPhone that works only over the FIPS mesh. It runs inside the FIPS Node
tunnel, so it signs while the phone is locked and Meshign is closed.

1. On the signer's iPhone: install **FIPS Node** and turn it on, then open
   Meshign, create or import an account, and tap **Connect**.
2. Meshign shows a link (and a QR code) like
   `bunker://<signer-pubkey-hex>?fips=<node-npub>&fips_port=4846&secret=<one-time-secret>`.
3. In your app: the user pastes or scans it, and you call `FipsSignerLink(_:)`
   then `FipsSigner.connect`. Your app's device needs FIPS Node on too. It can
   be the same iPhone or another device.
4. Meshign may ask the user to approve the new app. Until they tap, your
   `connect` waits (up to 120 s); `onWaking` fires after 4 s.
5. Store `savedLink`. The secret is now spent, and Meshign changes it for the
   next pairing.

Each paired app gets a trust level in Meshign. A request that needs the user's
tap waits in Meshign's inbox, so a `signEvent` can take until the user
approves it, or end in `.timeout` after 60 s.

## 11. Testing without a phone

The test suite drives all five calls against a fake signer door on
`127.0.0.1` and runs the shared link and NIP-44 v2 vectors:

```sh
swift test
```

The fake door and the vectors are the same ones the Kotlin library uses. The
wire is described in [docs/CONTRACT.md](CONTRACT.md) section 3.
