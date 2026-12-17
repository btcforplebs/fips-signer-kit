import XCTest
@testable import FipsSignerKit

/// The five calls end to end against `FakeSigner` on 127.0.0.1, and one test
/// per reply check proving it bites (CONTRACT sections 2-5).
final class SignerTests: XCTestCase {
    let clientKey = Keys.random(32)
    var fakes: [FakeSigner] = []

    override func tearDown() {
        fakes.forEach { $0.stop() }
        fakes = []
    }

    func fake(_ mode: FakeSigner.Mode = .honest) throws -> (FakeSigner, FipsSignerLink, URL) {
        let f = FakeSigner(mode: mode)
        fakes.append(f)
        let port = try f.start()
        // The path stands in for the loopback token the Android engine uses.
        return (f, f.link(port: port), URL(string: "ws://127.0.0.1:\(port)/0123456789abcdef")!)
    }

    func connect(_ mode: FakeSigner.Mode = .honest, wait: Double = 5, callTimeout: Double = 5)
        async throws -> (FakeSigner, FipsSigner) {
        let (f, link, url) = try fake(mode)
        let s = try await FipsSigner.connect(link, clientKey: clientKey, loopbackURL: url, wait: wait, callTimeout: callTimeout)
        return (f, s)
    }

    func expect(_ expected: FipsSignerError, _ work: () async throws -> Void,
                file: StaticString = #filePath, line: UInt = #line) async {
        do {
            try await work()
            XCTFail("expected \(expected), got success", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? FipsSignerError, expected, file: file, line: line)
        }
    }

    // MARK: The five calls

    func testAllFiveCalls() async throws {
        let (f, s) = try await connect()
        // connect spent the secret; the saved link carries none.
        XCTAssertFalse(s.savedLink.contains("secret"))
        XCTAssertEqual(try FipsSignerLink(s.savedLink).signer, f.signerPubkey)

        let pubkey = try await s.getPublicKey()
        XCTAssertEqual(pubkey, f.userPubkey)

        let unsigned = #"{"kind":1,"content":"hello \"mesh\"\nline two","tags":[["t","fips"]],"created_at":1700000000}"#
        let signedJSON = try await s.signEvent(unsigned)
        let signed = try XCTUnwrap(NostrEvent(json: try JSONSerialization.jsonObject(with: Data(signedJSON.utf8))))
        XCTAssertEqual(signed.pubkey, f.userPubkey)
        XCTAssertEqual(signed.content, "hello \"mesh\"\nline two")
        XCTAssertTrue(signed.idIsValid && signed.sigIsValid)

        let peerKey = Keys.random(32)
        let peer = try Keys.publicKeyHex(peerKey)
        let payload = try await s.nip44Encrypt(peer: peer, plaintext: "a secret for peer")
        // The peer can read it with its own key: it really is NIP-44 v2 from the user.
        XCTAssertEqual(try NIP44.decrypt(privateKey: peerKey, publicKey: Data(hex: f.userPubkey)!, payload: payload),
                       "a secret for peer")
        let back = try await s.nip44Decrypt(peer: peer, payload: payload)
        XCTAssertEqual(back, "a secret for peer")

        XCTAssertEqual(f.methods, ["connect", "get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"])
        await s.close()
        await expect(.unreachable("closed")) { _ = try await s.nip44Decrypt(peer: peer, payload: payload) }
    }

    func testWakingHintFiresOnceForASlowSigner() async throws {
        let (_, link, url) = try fake(.slowConnect(0.8))
        let count = Counter()
        let s = try await FipsSigner.connect(link, clientKey: clientKey, loopbackURL: url, wait: 5,
                                             onWaking: { count.bump() }, wakingDelay: 0.2)
        XCTAssertEqual(count.value, 1)
        await s.close()
    }

    func testNoWakingHintForAQuickSigner() async throws {
        let (_, link, url) = try fake()
        let count = Counter()
        let s = try await FipsSigner.connect(link, clientKey: clientKey, loopbackURL: url, wait: 5,
                                             onWaking: { count.bump() }, wakingDelay: 1)
        try await Task.sleep(nanoseconds: 1_300_000_000)
        XCTAssertEqual(count.value, 0)
        await s.close()
    }

    // MARK: Each reply check bites (audit N3, N4, N5)

    func testReplyFromAnotherKeyIsIgnored() async throws {
        await expect(.timeout) { _ = try await self.connect(.wrongPubkey, wait: 1.5) }
    }

    func testReplyWithABadSignatureIsIgnored() async throws {
        await expect(.timeout) { _ = try await self.connect(.badSignature, wait: 1.5) }
    }

    func testReplyTaggedToSomeoneElseIsIgnored() async throws {
        await expect(.timeout) { _ = try await self.connect(.wrongP, wait: 1.5) }
    }

    func testReplyWithAnUnknownIdIsIgnored() async throws {
        await expect(.timeout) { _ = try await self.connect(.unknownId, wait: 1.5) }
    }

    func testNip04ReplyIsDroppedUnread() async throws {
        await expect(.timeout) { _ = try await self.connect(.nip04, wait: 1.5) }
    }

    func testABadConnectAnswerIsRefused() async throws {
        await expect(.refused("the signer did not accept the connection")) { _ = try await self.connect(.badConnect) }
    }

    func testASignerErrorIsRefused() async throws {
        await expect(.refused("not today")) { _ = try await self.connect(.refuse("not today")) }
    }

    func testASignedEventThatIsNotTheOneAskedForIsABadReply() async throws {
        let (_, s) = try await connect(.alteredContent)
        await expect(.badReply("the signed event is not the one asked for")) {
            _ = try await s.signEvent(#"{"kind":1,"content":"exactly this","tags":[],"created_at":1700000000}"#)
        }
        await s.close()
    }

    // MARK: Sizes (CONTRACT section 4)

    func testTooLargeForNip44() async throws {
        let (f, s) = try await connect()
        let big = String(repeating: "x", count: 70_000)
        do {
            _ = try await s.signEvent(#"{"kind":3,"content":"\#(big)","tags":[],"created_at":1}"#)
            XCTFail("sent a request over NIP-44's limit")
        } catch let FipsSignerError.tooLarge(bytes, limit) {
            XCTAssertEqual(limit, 65_535)
            XCTAssertGreaterThan(bytes, 70_000)
            XCTAssertTrue(FipsSignerError.tooLarge(bytes: bytes, limit: limit).localizedDescription.contains("NIP-44 v3"))
        }
        XCTAssertFalse(f.methods.contains("sign_event"), "nothing was sent")
        await s.close()
    }

    func testTooLargeForTheDoorFrame() async throws {
        let (_, s) = try await connect()
        // Under NIP-44's limit, but base64 makes the frame bigger than 64 KiB.
        let mid = String(repeating: "y", count: 52_000)
        do {
            _ = try await s.signEvent(#"{"kind":3,"content":"\#(mid)","tags":[],"created_at":1}"#)
            XCTFail("sent a frame over the door's limit")
        } catch let FipsSignerError.tooLarge(bytes, limit) {
            XCTAssertEqual(limit, 65_536)
            XCTAssertGreaterThan(bytes, 65_536)
        }
        await s.close()
    }

    /// Pins the number docs/IOS_GUIDE.md section 7 gives developers: a kind 3
    /// with 530 bare p tags fits, 531 does not, and the frame check fires.
    func testFollowListCeilingIsAbout500() async throws {
        let (_, s) = try await connect()
        func follows(_ n: Int) -> String {
            let tags = (0..<n).map { i in #"["p","\#(String(format: "%064x", i))"]"# }.joined(separator: ",")
            return #"{"kind":3,"content":"","tags":[\#(tags)],"created_at":1}"#
        }
        _ = try await s.signEvent(follows(530))
        do {
            _ = try await s.signEvent(follows(531))
            XCTFail("531 follows should not fit")
        } catch let FipsSignerError.tooLarge(_, limit) {
            XCTAssertEqual(limit, 65_536, "the frame limit is the one that bites")
        }
        await s.close()
    }

    // MARK: Transport

    func testATestURLMustBeLoopback() async throws {
        let (_, link, _) = try fake()
        await expect(.unreachable("a test URL must be ws:// on loopback")) {
            _ = try await FipsSigner.connect(link, clientKey: self.clientKey,
                                             loopbackURL: URL(string: "ws://relay.example.com:80/")!, wait: 1)
        }
    }

    func testAnUnresolvableFipsNameIsNoMesh() {
        XCTAssertEqual(URLSessionWire.map(URLError(.cannotFindHost)),
                       .noMesh("FIPS Node is not running. Turn it on, then try again."))
        XCTAssertEqual(URLSessionWire.map(URLError(.dnsLookupFailed)),
                       .noMesh("FIPS Node is not running. Turn it on, then try again."))
        XCTAssertEqual(URLSessionWire.map(URLError(.cannotConnectToHost)), .unreachable("network error -1004"))
    }

    func testANobodyHomePortIsUnreachableNotAHang() async throws {
        let (_, link, _) = try fake()
        // A port nothing listens on: the socket fails, and the call ends at once.
        let start = Date()
        do {
            _ = try await FipsSigner.connect(link, clientKey: clientKey, loopbackURL: URL(string: "ws://127.0.0.1:1/")!, wait: 10)
            XCTFail("connected to nothing")
        } catch let FipsSignerError.unreachable(why) {
            XCTAssertFalse(why.contains("127.0.0.1"), "the URL never goes in a message")
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    func testABadClientKeyIsRefusedBeforeDialing() async throws {
        let (_, link, url) = try fake()
        await expect(.brokenLink("the client key must be a 32-byte secret key")) {
            _ = try await FipsSigner.connect(link, clientKey: Data([1, 2, 3]), loopbackURL: url, wait: 1)
        }
    }
}

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func bump() { lock.lock(); n += 1; lock.unlock() }
    var value: Int { lock.lock(); defer { lock.unlock() }; return n }
}
