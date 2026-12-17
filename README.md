# fips-signer-kit

> **Beta: test with us.** This kit is new and still changing. Try it with throwaway keys, and tell us what breaks: [open an issue](https://github.com/btcforplebs/fips-signer-kit/issues).

Drop-in libraries for Nostr apps that use a remote signer (NIP-46) reachable
only over the FIPS mesh: Meshign on iPhone, Amber Mesh Bunker on Android, or
any signer that hands out a `bunker://…?fips=` link. No relays in the path.

| Platform | Library | Status | Guide |
|---|---|---|---|
| iOS, iPadOS, macOS | `FipsSignerKit` (SwiftPM, this repo's root) | ready for early adopters | [docs/IOS_GUIDE.md](docs/IOS_GUIDE.md) |
| Android | Kotlin library (`kotlin/fipssigner`) with a built-in mesh engine (`engine/`, fips-mesh 0.5.4), or Arjen's FIPS app when its VPN is on | ready for early adopters | [docs/ANDROID_GUIDE.md](docs/ANDROID_GUIDE.md) |

On Apple platforms the app needs **FIPS Node** installed and turned on; the
library carries no mesh engine. On Android nothing extra is needed: the
library uses Arjen's FIPS app when its VPN is on, and its own built-in engine
otherwise.

Both libraries keep the same contract and run the same test vectors:
[docs/CONTRACT.md](docs/CONTRACT.md), [vectors/](vectors/).

```swift
let link   = try FipsSignerLink(pasted)
let signer = try await FipsSigner.connect(link, clientKey: appClientKey) { showWakingHint() }
let signed = try await signer.signEvent(unsignedEventJSON)
```

```kotlin
val link   = FipsSignerLink.parse(pasted)
val signer = FipsSigner.connect(context, link, clientKey = appClientKey) { showWakingHint() }
val signed = signer.signEvent(unsignedEventJson)
```

Start with the [iOS developer guide](docs/IOS_GUIDE.md) or the
[Android developer guide](docs/ANDROID_GUIDE.md).

MIT licensed. See [LICENSE](LICENSE).
