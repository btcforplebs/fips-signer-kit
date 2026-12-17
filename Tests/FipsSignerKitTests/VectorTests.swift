import XCTest
import CryptoKit
@testable import FipsSignerKit

/// The shared vectors in `vectors/`, the same files the Kotlin tests read.
final class VectorTests: XCTestCase {
    static let vectors = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("vectors")

    func load(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: Self.vectors.appendingPathComponent(name))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    // MARK: Links

    func testValidLinks() throws {
        let valid = try XCTUnwrap(load("links.json")["valid"] as? [[String: Any]])
        XCTAssertGreaterThan(valid.count, 10)
        for v in valid {
            let uri = v["uri"] as! String
            let link: FipsSignerLink
            do { link = try FipsSignerLink(uri) } catch { XCTFail("\(uri): \(error)"); continue }
            XCTAssertEqual(link.signer, v["signer"] as? String, uri)
            XCTAssertEqual(link.node, v["node"] as? String, uri)
            XCTAssertEqual(Int(link.port), v["port"] as? Int, uri)
            XCTAssertEqual(link.addrs, v["addrs"] as? [String], uri)
            XCTAssertEqual(link.secret, v["secret"] as? String, uri)
            XCTAssertTrue(FipsSignerLink.namesFips(uri), uri)
            // The saved form drops the secret and parses back to the same link.
            let saved = try FipsSignerLink(link.withoutSecret)
            XCTAssertNil(saved.secret)
            XCTAssertFalse(link.withoutSecret.contains("secret"))
            XCTAssertEqual([saved.signer, saved.node] + saved.addrs, [link.signer, link.node] + link.addrs)
            XCTAssertEqual(saved.port, link.port)
        }
    }

    func testBrokenLinksAreRefusedWhole() throws {
        let broken = try XCTUnwrap(load("links.json")["broken"] as? [[String: Any]])
        XCTAssertGreaterThan(broken.count, 40)
        for v in broken {
            let uri = v["uri"] as! String
            XCTAssertTrue(FipsSignerLink.namesFips(uri), uri)
            XCTAssertNil(FipsSignerLink.parse(uri), "\(uri): \(v["why"] ?? "")")
            do {
                _ = try FipsSignerLink(uri)
            } catch let FipsSignerError.brokenLink(why) {
                XCTAssertFalse(why.isEmpty)
                continue
            } catch {
                XCTFail("\(uri): \(error)")
                continue
            }
        }
    }

    func testNotFipsLinks() throws {
        let notFips = try XCTUnwrap(load("links.json")["not_fips"] as? [String])
        for uri in notFips {
            XCTAssertThrowsError(try FipsSignerLink(uri), uri) { XCTAssertEqual($0 as? FipsSignerError, .notFips, uri) }
        }
    }

    // MARK: NIP-44 v2

    var v2: [String: Any] { get throws { try XCTUnwrap(load("nip44.vectors.json")["v2"] as? [String: Any]) } }

    func hex(_ s: Any?) -> Data { Data(hex: s as! String)! }

    func testConversationKeys() throws {
        let valid = try XCTUnwrap((try v2["valid"] as? [String: Any])?["get_conversation_key"] as? [[String: Any]])
        XCTAssertGreaterThan(valid.count, 30)
        for v in valid {
            let ck = try NIP44.getConversationKey(privateKey: hex(v["sec1"]), publicKey: hex(v["pub2"]))
            XCTAssertEqual(ck.hexString, v["conversation_key"] as? String)
        }
        let invalid = try XCTUnwrap((try v2["invalid"] as? [String: Any])?["get_conversation_key"] as? [[String: Any]])
        XCTAssertGreaterThan(invalid.count, 5)
        for v in invalid {
            XCTAssertThrowsError(try NIP44.getConversationKey(privateKey: hex(v["sec1"]), publicKey: hex(v["pub2"])),
                                 v["note"] as? String ?? "")
        }
    }

    func testMessageKeys() throws {
        let mk = try XCTUnwrap((try v2["valid"] as? [String: Any])?["get_message_keys"] as? [String: Any])
        let ck = hex(mk["conversation_key"])
        let keys = try XCTUnwrap(mk["keys"] as? [[String: Any]])
        XCTAssertGreaterThan(keys.count, 10)
        for k in keys {
            let r = NIP44.getMessageKeys(conversationKey: ck, nonce: hex(k["nonce"]))
            XCTAssertEqual(r.chachaKey.hexString, k["chacha_key"] as? String)
            XCTAssertEqual(r.chachaNonce.hexString, k["chacha_nonce"] as? String)
            XCTAssertEqual(r.hmacKey.hexString, k["hmac_key"] as? String)
        }
    }

    func testPaddedLengths() throws {
        let pl = try XCTUnwrap((try v2["valid"] as? [String: Any])?["calc_padded_len"] as? [[Int]])
        XCTAssertGreaterThan(pl.count, 10)
        for p in pl { XCTAssertEqual(NIP44.calcPaddedLen(p[0]), p[1], "\(p[0])") }
    }

    func testEncryptDecrypt() throws {
        let ed = try XCTUnwrap((try v2["valid"] as? [String: Any])?["encrypt_decrypt"] as? [[String: Any]])
        XCTAssertGreaterThan(ed.count, 5)
        for v in ed {
            let pub2 = try Keys.publicKeyHex(hex(v["sec2"]))
            let ck = try NIP44.getConversationKey(privateKey: hex(v["sec1"]), publicKey: Data(hex: pub2)!)
            XCTAssertEqual(ck.hexString, v["conversation_key"] as? String)
            let payload = try NIP44.encrypt(plaintext: v["plaintext"] as! String, conversationKey: ck, nonce: hex(v["nonce"]))
            XCTAssertEqual(payload, v["payload"] as? String)
            XCTAssertEqual(try NIP44.decrypt(payload: payload, conversationKey: ck), v["plaintext"] as? String)
        }
    }

    func testLongMessages() throws {
        let long = try XCTUnwrap((try v2["valid"] as? [String: Any])?["encrypt_decrypt_long_msg"] as? [[String: Any]])
        XCTAssertGreaterThan(long.count, 0)
        for v in long {
            let plaintext = String(repeating: v["pattern"] as! String, count: v["repeat"] as! Int)
            XCTAssertEqual(Data(SHA256.hash(data: Data(plaintext.utf8))).hexString, v["plaintext_sha256"] as? String)
            let ck = hex(v["conversation_key"])
            let payload = try NIP44.encrypt(plaintext: plaintext, conversationKey: ck, nonce: hex(v["nonce"]))
            XCTAssertEqual(Data(SHA256.hash(data: Data(payload.utf8))).hexString, v["payload_sha256"] as? String)
            XCTAssertEqual(try NIP44.decrypt(payload: payload, conversationKey: ck), plaintext)
        }
    }

    func testInvalidMessageLengths() throws {
        let lens = try XCTUnwrap((try v2["invalid"] as? [String: Any])?["encrypt_msg_lengths"] as? [Int])
        XCTAssertGreaterThan(lens.count, 2)
        let ck = Data(repeating: 1, count: 32), nonce = Data(repeating: 2, count: 32)
        for n in lens {
            XCTAssertThrowsError(try NIP44.encrypt(plaintext: String(repeating: "a", count: n), conversationKey: ck, nonce: nonce), "\(n)")
        }
    }

    func testInvalidDecrypts() throws {
        let bad = try XCTUnwrap((try v2["invalid"] as? [String: Any])?["decrypt"] as? [[String: Any]])
        XCTAssertGreaterThan(bad.count, 5)
        for v in bad {
            XCTAssertThrowsError(try NIP44.decrypt(payload: v["payload"] as! String, conversationKey: hex(v["conversation_key"])),
                                 v["note"] as? String ?? "")
        }
    }

    // MARK: NIP-01

    func testEventIdAndSignatureRoundTrip() throws {
        let key = Keys.random(32)
        let ev = try NostrEvent.sign(secretKey: key, createdAt: 1_700_000_000, kind: 1,
                                     tags: [["t", "a\"b\\c\nd"]], content: "line\none\u{01}é")
        XCTAssertTrue(ev.idIsValid)
        XCTAssertTrue(ev.sigIsValid)
        var tampered = ev
        tampered.content += "!"
        XCTAssertFalse(tampered.idIsValid)
        var badSig = ev
        badSig.sig = String(badSig.sig.dropLast()) + (badSig.sig.hasSuffix("0") ? "1" : "0")
        XCTAssertFalse(badSig.sigIsValid)
        // JSON.stringify escaping, as NIP-01 serializes.
        XCTAssertEqual(NostrEvent.escape("a\"b\\c\nd\u{01}\u{1f}é/"), "a\\\"b\\\\c\\nd\\u0001\\u001fé/")
    }
}
