# fips-signer-kit

> **Beta: test with us.** This kit is new and still changing. Try it with throwaway keys, and tell us what breaks: [open an issue](https://github.com/btcforplebs/fips-signer-kit/issues).

Drop-in libraries for Nostr apps that use a remote signer (NIP-46) reachable
only over the FIPS mesh: Meshign on iPhone, Amber Mesh Bunker on Android, or
any signer that hands out a `bunker://…?fips=` link. No relays in the path.

| Platform | Library | Status | Guide |
|---|---|---|---|
| iOS, iPadOS, macOS | `FipsSignerKit` (SwiftPM, this repo's root) | ready for early adopters | [docs/IOS_GUIDE.md](docs/IOS_GUIDE.md) |
| Android | Kotlin library with a built-in mesh engine | in progress | coming |

On Apple platforms the app needs **FIPS Node** installed and turned on; the
library carries no mesh engine.

Both libraries keep the same contract and run the same test vectors:
[docs/CONTRACT.md](docs/CONTRACT.md), [vectors/](vectors/).

```swift
let link   = try FipsSignerLink(pasted)
let signer = try await FipsSigner.connect(link, clientKey: appClientKey) { showWakingHint() }
let signed = try await signer.signEvent(unsignedEventJSON)
```

Start with the [iOS developer guide](docs/IOS_GUIDE.md).

MIT licensed. See [LICENSE](LICENSE).
