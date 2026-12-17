import Foundation

/// A connection to a FIPS-only NIP-46 signer (Clave FIPS, Amber FIPS),
/// reached over FIPS Node: `ws://<node-npub>.fips:<port>`. FIPS Node routes
/// fd00::/8 and answers `.fips` names on iPhone, iPad and Mac, so this
/// library carries no mesh engine and no relay code.
///
/// ```swift
/// let link = try FipsSignerLink(pasted)
/// let signer = try await FipsSigner.connect(link, clientKey: appKey) { showWakingHint() }
/// store(signer.savedLink)                 // the link without its secret
/// let pubkey = try await signer.getPublicKey()
/// let signed = try await signer.signEvent(#"{"kind":1,"content":"hi","tags":[],"created_at":1700000000}"#)
/// ```
public actor FipsSigner {
    /// How long a call after `connect` waits.
    static let defaultCallTimeout: Double = 60
    /// When `onWaking` fires.
    static let defaultWakingDelay: Double = 4

    /// The link without its secret: what an app stores after a good connect (audit N7).
    public nonisolated let savedLink: String
    /// The link this signer was connected with (its secret already spent).
    public nonisolated let link: FipsSignerLink

    private let session: NIP46Session
    private let callTimeout: Double
    private var userPubkey: String?

    private init(link: FipsSignerLink, session: NIP46Session, callTimeout: Double) {
        self.link = link
        self.savedLink = link.withoutSecret
        self.session = session
        self.callTimeout = callTimeout
    }

    /// Opens the socket through FIPS Node and sends NIP-46 `connect`.
    ///
    /// - Parameters:
    ///   - clientKey: the app's own 32-byte NIP-46 client secret key (not the
    ///     user's key). Borrowed per call, never stored.
    ///   - wait: how long the first answer may take. The signer may be a
    ///     locked phone waking up, so the default is 120 s.
    ///   - onWaking: called once if there is no answer after 4 s.
    public static func connect(_ link: FipsSignerLink, clientKey: Data, wait: Duration = .seconds(120),
                               onWaking: (@Sendable () -> Void)? = nil) async throws -> FipsSigner {
        guard let url = URL(string: "ws://\(link.node).fips:\(link.port)") else {
            throw FipsSignerError.brokenLink("the node npub does not make a host name")
        }
        return try await open(link, clientKey: clientKey, wire: URLSessionWire(url: url), wait: wait.seconds,
                              onWaking: onWaking, callTimeout: defaultCallTimeout, wakingDelay: defaultWakingDelay)
    }

    /// Test only: the same as `connect`, to a door on this machine's loopback.
    /// Refuses any host but 127.0.0.1 and ::1.
    static func connect(_ link: FipsSignerLink, clientKey: Data, loopbackURL: URL, wait: Double,
                        onWaking: (@Sendable () -> Void)? = nil,
                        callTimeout: Double = defaultCallTimeout,
                        wakingDelay: Double = defaultWakingDelay) async throws -> FipsSigner {
        guard loopbackURL.scheme == "ws", let host = loopbackURL.host,
              host == "127.0.0.1" || host == "::1" || host == "[::1]" else {
            throw FipsSignerError.unreachable("a test URL must be ws:// on loopback")
        }
        return try await open(link, clientKey: clientKey, wire: URLSessionWire(url: loopbackURL), wait: wait,
                              onWaking: onWaking, callTimeout: callTimeout, wakingDelay: wakingDelay)
    }

    private static func open(_ link: FipsSignerLink, clientKey: Data, wire: FipsWire, wait: Double,
                             onWaking: (@Sendable () -> Void)?, callTimeout: Double,
                             wakingDelay: Double) async throws -> FipsSigner {
        let session: NIP46Session
        do {
            session = try NIP46Session(wire: wire, signer: link.signer, clientKey: clientKey)
        } catch {
            wire.close()
            throw error
        }
        do {
            try await session.open()
            let secret = link.secret ?? ""
            let answer = try await session.call("connect", [link.signer, secret], timeout: wait,
                                                wakingAfter: wakingDelay, onWaking: onWaking)
            // Audit N3: "ack", or the secret echoed back. Nothing else.
            guard answer == "ack" || (!secret.isEmpty && answer == secret) else {
                throw FipsSignerError.refused("the signer did not accept the connection")
            }
        } catch {
            await session.close()
            throw error
        }
        return FipsSigner(link: link, session: session, callTimeout: callTimeout)
    }

    /// The user's pubkey, 64 lower-case hex (audit N5).
    public func getPublicKey() async throws -> String {
        if let userPubkey { return userPubkey }
        let answer = try await session.call("get_public_key", [], timeout: callTimeout)
        guard answer.isLowerHex64 else { throw FipsSignerError.badReply("get_public_key did not answer a pubkey") }
        userPubkey = answer
        return answer
    }

    /// Signs `unsignedJSON` (an event with `kind`, `content`, `tags` and
    /// usually `created_at`) and returns the signed event JSON. The answer is
    /// checked: its id is recomputed, its signature verified, its pubkey is
    /// `getPublicKey()`, and kind, content, tags and created_at are the ones
    /// asked for.
    public func signEvent(_ unsignedJSON: String) async throws -> String {
        guard let asked = (try? JSONSerialization.jsonObject(with: Data(unsignedJSON.utf8))) as? [String: Any],
              let kind = NostrEvent.int(asked["kind"]), let content = asked["content"] as? String,
              let tags = NostrEvent.tags(asked["tags"] ?? [Any]()) else {
            throw FipsSignerError.refused("the event to sign needs kind, content and tags")
        }
        let createdAt = asked["created_at"].flatMap(NostrEvent.int)
        if asked["created_at"] != nil, createdAt == nil {
            throw FipsSignerError.refused("the event's created_at is not a number")
        }
        let pubkey = try await getPublicKey()
        let answer = try await session.call("sign_event", [unsignedJSON], timeout: callTimeout)
        guard let signed = NostrEvent(json: try? JSONSerialization.jsonObject(with: Data(answer.utf8))) else {
            throw FipsSignerError.badReply("sign_event did not answer an event")
        }
        guard signed.idIsValid else { throw FipsSignerError.badReply("the signed event's id is wrong") }
        guard signed.sigIsValid else { throw FipsSignerError.badReply("the signed event's signature is invalid") }
        guard signed.pubkey == pubkey else { throw FipsSignerError.badReply("the event was signed by another key") }
        guard signed.kind == kind, signed.content == content, signed.tags == tags,
              createdAt == nil || signed.createdAt == createdAt else {
            throw FipsSignerError.badReply("the signed event is not the one asked for")
        }
        return answer
    }

    /// NIP-44 v2 encryption to `peer` (64 hex), done by the signer with the user's key.
    public func nip44Encrypt(peer: String, plaintext: String) async throws -> String {
        let answer = try await session.call("nip44_encrypt", [peer, plaintext], timeout: callTimeout)
        guard !answer.isEmpty else { throw FipsSignerError.badReply("nip44_encrypt answered nothing") }
        return answer
    }

    /// NIP-44 v2 decryption of `payload` from `peer` (64 hex), done by the signer.
    public func nip44Decrypt(peer: String, payload: String) async throws -> String {
        try await session.call("nip44_decrypt", [peer, payload], timeout: callTimeout)
    }

    /// Drops the socket and the session. The secret was already spent on connect.
    public func close() async {
        await session.close()
    }
}

extension Duration {
    var seconds: Double {
        let c = components
        return Double(c.seconds) + Double(c.attoseconds) / 1e18
    }
}
