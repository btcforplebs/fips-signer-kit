import Foundation
import CryptoKit
import Security
import P256K

/// A Nostr event (NIP-01): just what the NIP-46 client needs.
struct NostrEvent: Equatable {
    var id: String
    var pubkey: String
    var createdAt: Int
    var kind: Int
    var tags: [[String]]
    var content: String
    var sig: String

    /// The NIP-01 serialization the id is the SHA-256 of.
    static func serialize(pubkey: String, createdAt: Int, kind: Int, tags: [[String]], content: String) -> String {
        let t = tags.map { "[" + $0.map { "\"" + escape($0) + "\"" }.joined(separator: ",") + "]" }.joined(separator: ",")
        return "[0,\"\(pubkey)\",\(createdAt),\(kind),[\(t)],\"\(escape(content))\"]"
    }

    static func computeId(pubkey: String, createdAt: Int, kind: Int, tags: [[String]], content: String) -> Data {
        Data(SHA256.hash(data: Data(serialize(pubkey: pubkey, createdAt: createdAt, kind: kind, tags: tags, content: content).utf8)))
    }

    /// JSON string escaping as JSON.stringify does it (NIP-01).
    static func escape(_ s: String) -> String {
        var out = ""
        out.reserveCapacity(s.utf8.count)
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            default:
                if u.value < 0x20 {
                    out += String(format: "\\u%04x", u.value)
                } else {
                    out.unicodeScalars.append(u)
                }
            }
        }
        return out
    }

    /// Signs a new event with `secretKey` (32 bytes).
    static func sign(secretKey: Data, createdAt: Int, kind: Int, tags: [[String]], content: String) throws -> NostrEvent {
        let key = try P256K.Schnorr.PrivateKey(dataRepresentation: secretKey)
        let pubkey = Data(key.xonly.bytes).hexString
        let id = computeId(pubkey: pubkey, createdAt: createdAt, kind: kind, tags: tags, content: content)
        var msg = Array(id)
        var aux = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, 32, &aux) == errSecSuccess else { throw NIP44Error.randomGenerationFailed }
        let sig = try key.signature(message: &msg, auxiliaryRand: &aux, strict: true)
        return NostrEvent(id: id.hexString, pubkey: pubkey, createdAt: createdAt, kind: kind, tags: tags,
                          content: content, sig: sig.dataRepresentation.hexString)
    }

    /// True when `id` is the NIP-01 hash of the event.
    var idIsValid: Bool {
        id == NostrEvent.computeId(pubkey: pubkey, createdAt: createdAt, kind: kind, tags: tags, content: content).hexString
    }

    /// True when `sig` is a valid BIP-340 signature of `id` by `pubkey`.
    var sigIsValid: Bool {
        guard let pk = Data(hex: pubkey), pk.count == 32, let s = Data(hex: sig), s.count == 64,
              let idData = Data(hex: id), idData.count == 32,
              let signature = try? P256K.Schnorr.SchnorrSignature(dataRepresentation: s) else { return false }
        var msg = Array(idData)
        return P256K.Schnorr.XonlyKey(dataRepresentation: pk).isValid(signature, for: &msg)
    }

    // MARK: JSON

    var jsonObject: [String: Any] {
        ["id": id, "pubkey": pubkey, "created_at": createdAt, "kind": kind, "tags": tags, "content": content, "sig": sig]
    }

    init(id: String, pubkey: String, createdAt: Int, kind: Int, tags: [[String]], content: String, sig: String) {
        self.id = id; self.pubkey = pubkey; self.createdAt = createdAt; self.kind = kind
        self.tags = tags; self.content = content; self.sig = sig
    }

    /// From a decoded JSON object; nil when a field is missing or the wrong type.
    init?(json: Any?) {
        guard let o = json as? [String: Any],
              let id = o["id"] as? String, let pubkey = o["pubkey"] as? String,
              let createdAt = Self.int(o["created_at"]), let kind = Self.int(o["kind"]),
              let content = o["content"] as? String, let sig = o["sig"] as? String,
              let tags = Self.tags(o["tags"]) else { return nil }
        self.init(id: id, pubkey: pubkey, createdAt: createdAt, kind: kind, tags: tags, content: content, sig: sig)
    }

    static func int(_ v: Any?) -> Int? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        guard d == d.rounded(), abs(d) < 9.0e15 else { return nil }
        return n.intValue
    }

    static func tags(_ v: Any?) -> [[String]]? {
        guard let arr = v as? [Any] else { return nil }
        var out: [[String]] = []
        for t in arr {
            guard let row = t as? [Any] else { return nil }
            var r: [String] = []
            for x in row {
                guard let s = x as? String else { return nil }
                r.append(s)
            }
            out.append(r)
        }
        return out
    }
}

enum Keys {
    /// The x-only public key, 64 hex, of a 32-byte secret key.
    static func publicKeyHex(_ secretKey: Data) throws -> String {
        Data(try P256K.Schnorr.PrivateKey(dataRepresentation: secretKey).xonly.bytes).hexString
    }

    static func random(_ n: Int) -> Data {
        var b = [UInt8](repeating: 0, count: n)
        precondition(SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess, "no randomness")
        return Data(b)
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        guard hex.count % 2 == 0, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        var out = Data(capacity: hex.count / 2)
        var it = hex.makeIterator()
        while let a = it.next(), let b = it.next() {
            guard let byte = UInt8(String([a, b]), radix: 16) else { return nil }
            out.append(byte)
        }
        self = out
    }
}

extension String {
    var isLowerHex64: Bool { count == 64 && allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) } }
}
