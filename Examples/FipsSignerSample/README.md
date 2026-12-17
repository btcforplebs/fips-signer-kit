# FipsSignerSample (iOS)

One screen: paste a FIPS signer link, Connect, Get public key, Sign a kind 1.
It shows "Waking your signer…" when the signer takes more than 4 s to answer
(a locked phone).

The view lives in the package as the `FipsSignerSampleUI` library, so it is
compiled with the rest. To run it:

1. In Xcode, make a new iOS App (iOS 17 or later).
2. File > Add Package Dependencies…, add this repository, and pick both
   `FipsSignerKit` and `FipsSignerSampleUI`.
3. Replace the app's body:

```swift
import SwiftUI
import FipsSignerSampleUI

@main
struct SampleApp: App {
    var body: some Scene {
        WindowGroup { FipsSignerSampleView() }
    }
}
```

4. Install FIPS Node on the same device and turn it on. It routes the mesh
   (fd00::/8) and answers `.fips` names, which is all the library needs.
   Without it, Connect says "FIPS Node is not running".

The sample makes a new client key each launch. A real app keeps its client
key in the Keychain and stores `signer.savedLink` (the link without its
spent secret).
