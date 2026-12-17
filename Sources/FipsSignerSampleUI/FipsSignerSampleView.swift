import SwiftUI
import Security
import FipsSignerKit

/// The sample: paste a FIPS signer link, connect, read the pubkey, sign a
/// kind 1. Drop `FipsSignerSampleView()` into any app's `WindowGroup`.
/// Needs FIPS Node running on the device.
public struct FipsSignerSampleView: View {
    @State private var linkText = ""
    @State private var signer: FipsSigner?
    @State private var status = "Paste a FIPS signer link (bunker://…?fips=…)."
    @State private var waking = false
    @State private var busy = false
    /// The app's own NIP-46 client key. A real app keeps one in the Keychain.
    private let clientKey: Data = {
        var b = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &b)
        return Data(b)
    }()

    public init() {}

    public var body: some View {
        Form {
            Section("Signer link") {
                TextField("bunker://…", text: $linkText, axis: .vertical)
                    .font(.system(.footnote, design: .monospaced))
                    .autocorrectionDisabled()
                Button("Connect") { run(connect) }.disabled(busy || linkText.isEmpty)
            }
            Section("Calls") {
                Button("Get public key") { run(getPublicKey) }.disabled(busy || signer == nil)
                Button("Sign a kind 1") { run(signNote) }.disabled(busy || signer == nil)
            }
            Section {
                if waking { Text("Waking your signer… unlock it if it asks.").foregroundStyle(.orange) }
                Text(status).font(.footnote).textSelection(.enabled)
            }
        }
    }

    private func run(_ work: @escaping () async throws -> String) {
        busy = true
        Task {
            do { status = try await work() } catch { status = error.localizedDescription }
            waking = false
            busy = false
        }
    }

    private func connect() async throws -> String {
        let link = try FipsSignerLink(linkText)
        if let old = signer { await old.close() }
        signer = try await FipsSigner.connect(link, clientKey: clientKey) {
            Task { @MainActor in waking = true }
        }
        // Store savedLink, not the pasted text: its secret is spent.
        linkText = signer?.savedLink ?? ""
        return "Connected."
    }

    private func getPublicKey() async throws -> String {
        guard let signer else { return "Not connected." }
        return "Pubkey: " + (try await signer.getPublicKey())
    }

    private func signNote() async throws -> String {
        guard let signer else { return "Not connected." }
        let now = Int(Date().timeIntervalSince1970)
        let unsigned = #"{"kind":1,"content":"Signed over FIPS","tags":[],"created_at":\#(now)}"#
        return "Signed: " + (try await signer.signEvent(unsigned))
    }
}
