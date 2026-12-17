import Foundation
import os

/// The NIP-46 client on one socket (CONTRACT sections 3-5): NIP-44 v2 only,
/// replies checked before use, nothing secret logged.
actor NIP46Session {
    /// NIP-44 v2's plaintext limit.
    static let maxPlaintext = 65_535
    /// Amber FIPS's door frame limit.
    static let maxOutboundFrame = 65_536

    private static let log = Logger(subsystem: "FipsSignerKit", category: "nip46")

    private let wire: FipsWire
    private let signer: String
    private let clientKey: Data
    let clientPubkey: String
    private let conversationKey: Data
    private let sub: String

    private var pending: [String: CheckedContinuation<String, Error>] = [:]
    private var timers: [String: Task<Void, Never>] = [:]
    private var reader: Task<Void, Never>?
    private var ended: FipsSignerError?

    init(wire: FipsWire, signer: String, clientKey: Data) throws {
        guard clientKey.count == 32, let pub = try? Keys.publicKeyHex(clientKey) else {
            throw FipsSignerError.brokenLink("the client key must be a 32-byte secret key")
        }
        guard let signerKey = Data(hex: signer), signerKey.count == 32,
              let ck = try? NIP44.getConversationKey(privateKey: clientKey, publicKey: signerKey) else {
            throw FipsSignerError.brokenLink("the signer pubkey is not a valid key")
        }
        self.wire = wire
        self.signer = signer
        self.clientKey = clientKey
        self.clientPubkey = pub
        self.conversationKey = ck
        self.sub = Keys.random(8).hexString
    }

    /// Starts reading and asks the door for our replies: the `REQ` goes on
    /// the same socket as every request, since the door answers only the
    /// connection that proved the client key.
    func open() async throws {
        reader = Task { [wire] in
            do {
                while !Task.isCancelled {
                    let text = try await wire.receive()
                    self.handle(text)
                }
            } catch {
                self.end(URLSessionWire.map(error))
            }
        }
        let filter: [String: Any] = ["kinds": [24133], "#p": [clientPubkey], "since": Int(Date().timeIntervalSince1970) - 10]
        try await wire.send(try Self.json(["REQ", sub, filter]))
    }

    func close() {
        end(.unreachable("closed"))
    }

    /// One NIP-46 call. `onWaking` fires once after `wakingAfter` seconds
    /// with no answer.
    func call(_ method: String, _ params: [String], timeout: Double,
              wakingAfter: Double? = nil, onWaking: (@Sendable () -> Void)? = nil) async throws -> String {
        if let ended { throw ended }
        let id = Keys.random(16).hexString
        let plaintext = try Self.json(["id": id, "method": method, "params": params])
        let plainBytes = plaintext.utf8.count
        guard plainBytes <= Self.maxPlaintext else {
            throw FipsSignerError.tooLarge(bytes: plainBytes, limit: Self.maxPlaintext)
        }
        let content: String
        do {
            content = try NIP44.encrypt(plaintext: plaintext, conversationKey: conversationKey, nonce: Keys.random(32))
        } catch {
            throw FipsSignerError.tooLarge(bytes: plainBytes, limit: Self.maxPlaintext)
        }
        let event = try NostrEvent.sign(secretKey: clientKey, createdAt: Int(Date().timeIntervalSince1970),
                                        kind: 24133, tags: [["p", signer]], content: content)
        let frame = try Self.json(["EVENT", event.jsonObject])
        let frameBytes = frame.utf8.count
        guard frameBytes <= Self.maxOutboundFrame else {
            throw FipsSignerError.tooLarge(bytes: frameBytes, limit: Self.maxOutboundFrame)
        }
        Self.log.debug("nip46 \(method, privacy: .public) to \(String(self.signer.prefix(8)), privacy: .public)")

        return try await withCheckedThrowingContinuation { cont in
            pending[id] = cont
            timers[id] = Task { [weak self] in
                if let wakingAfter, let onWaking {
                    try? await Task.sleep(nanoseconds: UInt64(wakingAfter * 1e9))
                    guard !Task.isCancelled, await self?.isPending(id) == true else { return }
                    onWaking()
                    try? await Task.sleep(nanoseconds: UInt64(max(0, timeout - wakingAfter) * 1e9))
                } else {
                    try? await Task.sleep(nanoseconds: UInt64(timeout * 1e9))
                }
                guard !Task.isCancelled else { return }
                await self?.resolve(id, .failure(FipsSignerError.timeout))
            }
            Task { [wire] in
                do { try await wire.send(frame) } catch { self.resolve(id, .failure(URLSessionWire.map(error))) }
            }
        }
    }

    private func isPending(_ id: String) -> Bool { pending[id] != nil }

    private func resolve(_ id: String, _ result: Result<String, Error>) {
        timers.removeValue(forKey: id)?.cancel()
        pending.removeValue(forKey: id)?.resume(with: result)
    }

    private func end(_ error: FipsSignerError) {
        if ended == nil { ended = error }
        reader?.cancel()
        wire.close()
        for id in Array(pending.keys) { resolve(id, .failure(error)) }
    }

    // MARK: Replies

    private func handle(_ text: String) {
        guard text.utf8.count <= maxInboundFrame else {
            end(.unreachable("the signer sent a frame over 128 KiB"))
            return
        }
        guard let reply = check(text) else { return }
        if let error = reply.error {
            resolve(reply.id, .failure(FipsSignerError.refused(error)))
        } else {
            resolve(reply.id, .success(reply.result))
        }
    }

    struct Reply { let id: String; let result: String; let error: String? }

    /// The reply in `text` when it passes every check in CONTRACT section 3
    /// (audit N4), else nil: a frame that fails is skipped, never an error.
    func check(_ text: String) -> Reply? {
        guard let arr = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [Any],
              arr.count >= 3, arr[0] as? String == "EVENT", arr[1] as? String == sub,
              let ev = NostrEvent(json: arr[2]) else { return nil }
        guard ev.kind == 24133 else { return nil }
        // From the signer the link names, and no one else.
        guard ev.pubkey == signer else { return nil }
        guard ev.idIsValid else { return nil }
        guard ev.sigIsValid else { return nil }
        guard ev.tags.contains(where: { $0.count >= 2 && $0[0] == "p" && $0[1] == clientPubkey }) else { return nil }
        // NIP-04 is dropped unread. (NIP-44 decryption below fails on it too, so
        // a mutation test cannot tell this line is there; it keeps the rule explicit.)
        guard !ev.content.contains("?iv=") else { return nil }
        guard let plain = try? NIP44.decrypt(payload: ev.content, conversationKey: conversationKey),
              let body = (try? JSONSerialization.jsonObject(with: Data(plain.utf8))) as? [String: Any],
              let id = body["id"] as? String, pending[id] != nil else { return nil }
        let error = (body["error"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        if error == nil {
            guard let result = body["result"] as? String else { return nil }
            // An auth URL is skipped: the signer is the user's phone, there is nothing to open.
            if result == "auth_url" { return nil }
            return Reply(id: id, result: result, error: nil)
        }
        return Reply(id: id, result: "", error: error)
    }

    static func json(_ object: Any) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.withoutEscapingSlashes])
        return String(decoding: data, as: UTF8.self)
    }
}
