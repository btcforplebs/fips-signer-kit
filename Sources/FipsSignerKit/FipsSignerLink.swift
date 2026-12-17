import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// A FIPS signer link: a NIP-46 bunker link that names a FIPS node instead of
/// a relay (docs/CONTRACT.md section 1).
///
/// ```
/// bunker://<signer-hex>?fips=<node-npub>&fips_port=<port>&secret=<secret>
/// ```
///
/// Twin of the Kotlin `FipsSignerLink`, and of Nostr Vault's `BunkerURI`
/// (MIT), plus `secret` and the one-port / one-node rules. Every case in
/// `vectors/links.json` runs against it.
public struct FipsSignerLink: Equatable, Sendable {
    /// The signer's pubkey, 64 lower-case hex (the NIP-46 remote signer key).
    public let signer: String
    /// The signer's FIPS node, `npub1…`.
    public let node: String
    /// The mesh TCP port of the signer's door: 4846 for Clave FIPS, 80 for Amber FIPS and older links.
    public let port: UInt16
    /// Older links' `fips_addr` entries. Checked, never dialed in v1: the signer is reached by its npub.
    public let addrs: [String]
    /// The one-time connect secret, if the link carries one.
    public let secret: String?

    /// The most `fips_addr` entries a link may carry.
    public static let maxFipsAddrs = 4

    /// Parses `uri`. Throws `FipsSignerError.notFips` when it is not a FIPS
    /// link, and `.brokenLink` when it names FIPS but breaks a rule.
    public init(_ uri: String) throws {
        var text = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.hasPrefix("bunker:") else { throw FipsSignerError.notFips }
        if !text.hasPrefix("bunker://") { text = "bunker://" + text.dropFirst("bunker:".count) }
        guard Self.namesFips(text) else { throw FipsSignerError.notFips }

        let body = String(text.dropFirst("bunker://".count))
        let head: Substring
        let query: Substring
        if let q = body.firstIndex(of: "?") {
            head = body[..<q]
            query = body[body.index(after: q)...]
        } else {
            head = Substring(body)
            query = ""
        }
        var pubkey = String(head)
        while pubkey.hasSuffix("/") { pubkey.removeLast() }
        pubkey = pubkey.lowercased()
        guard pubkey.count == 64, pubkey.allSatisfy({ $0.isHexDigit && $0.isASCII }) else {
            throw FipsSignerError.brokenLink("the signer pubkey is not 64 hex characters")
        }

        guard let params = Self.decodeQuery(query) else {
            throw FipsSignerError.brokenLink("the link has a bad % escape")
        }
        func values(_ key: String) -> [String] { params.filter { $0.0 == key }.map(\.1) }

        let nodes = values("fips").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard nodes.count == 1, let node = nodes.first, Self.isNpub(node) else {
            throw FipsSignerError.brokenLink("it needs exactly one fips=<npub>")
        }

        let ports = values("fips_port")
        guard ports.count <= 1 else { throw FipsSignerError.brokenLink("it has more than one fips_port") }
        var port: UInt16?
        if let raw = ports.first {
            // A port that is there but bad is a broken link, not port 80.
            let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !t.isEmpty, t.allSatisfy({ $0.isASCII && $0.isNumber }), let p = UInt16(t), p > 0 else {
                throw FipsSignerError.brokenLink("fips_port is not a port")
            }
            port = p
        }

        // Each address would be dialed over UDP, so whoever wrote the link
        // would choose where this device sends packets. One that is not
        // private or mesh breaks the whole link (audit N1).
        let addrs = values("fips_addr").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard addrs.count <= Self.maxFipsAddrs else {
            throw FipsSignerError.brokenLink("it has more than \(Self.maxFipsAddrs) fips_addr entries")
        }
        guard addrs.allSatisfy(Self.isMeshHostPort) else {
            throw FipsSignerError.brokenLink("a fips_addr is not a private or mesh address")
        }
        guard !addrs.isEmpty || port != nil else {
            throw FipsSignerError.brokenLink("it names neither fips_port nor fips_addr")
        }

        self.signer = pubkey
        self.node = node
        self.port = port ?? 80
        self.addrs = addrs
        self.secret = values("secret").first
    }

    /// The link, or nil when `uri` is not a FIPS link or is broken.
    public static func parse(_ uri: String) -> FipsSignerLink? { try? FipsSignerLink(uri) }

    /// The link as text without its secret: what an app stores after a good connect (audit N7).
    public var withoutSecret: String {
        var items = ["fips=\(node)", "fips_port=\(port)"]
        let allowed = CharacterSet.urlQueryAllowed.subtracting(CharacterSet(charactersIn: "&=+?#"))
        items += addrs.map { "fips_addr=" + ($0.addingPercentEncoding(withAllowedCharacters: allowed) ?? $0) }
        return "bunker://\(signer)?" + items.joined(separator: "&")
    }

    /// Whether `uri` names a FIPS part at all (`fips`, `fips_addr`,
    /// `fips_port`, compared decoded and case-insensitively), parseable or
    /// not. One that does but does not parse is a broken FIPS link (audit N6).
    public static func namesFips(_ uri: String) -> Bool {
        let text = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let q = text.firstIndex(of: "?") else { return false }
        return text[text.index(after: q)...].split(separator: "&").contains { part in
            let raw = String(part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
            let key = (decode(raw) ?? raw).trimmingCharacters(in: .whitespaces).lowercased()
            return key == "fips" || key == "fips_addr" || key == "fips_port"
        }
    }

    /// `ip:port` (IPv6 as `[ip]:port`) with a port 1-65535 and an IP that
    /// stays off the internet: 10/8, 172.16/12, 192.168/16, 100.64/10, or
    /// IPv6 fc00::/7 (which holds the mesh's fd00::/8). No names, no public,
    /// loopback or link-local addresses, no zone, no leading zeros.
    public static func isMeshHostPort(_ s: String) -> Bool {
        guard let colon = s.lastIndex(of: ":") else { return false }
        let portText = s[s.index(after: colon)...]
        guard !portText.isEmpty, portText.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = Int(portText), (1...65535).contains(port) else { return false }
        let host = String(s[..<colon])
        if host.hasPrefix("["), host.hasSuffix("]") {
            let v6 = String(host.dropFirst().dropLast())
            // Literal only: hex and colons, and at least one colon.
            guard v6.contains(":"), v6.allSatisfy({ $0.isHexDigit || $0 == ":" }),
                  let b = ipBytes(v6, v6: true) else { return false }
            return b[0] & 0xfe == 0xfc
        }
        guard let b = ipBytes(host, v6: false) else { return false }
        return b[0] == 10
            || (b[0] == 172 && b[1] & 0xf0 == 16)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 100 && b[1] & 0xc0 == 64)
    }

    private static func ipBytes(_ host: String, v6: Bool) -> [UInt8]? {
        guard !host.isEmpty, host.allSatisfy(\.isASCII), !host.contains("%") else { return nil }
        if v6 {
            var a = in6_addr()
            guard inet_pton(AF_INET6, host, &a) == 1 else { return nil }
            return withUnsafeBytes(of: a) { Array($0) }
        }
        var a = in_addr()
        guard inet_pton(AF_INET, host, &a) == 1 else { return nil }
        let b = withUnsafeBytes(of: a) { Array($0) }
        // Dotted decimal as written, no leading zeros (010.x).
        return b.map(String.init).joined(separator: ".") == host ? b : nil
    }

    private static func isNpub(_ s: String) -> Bool {
        s.count == 63 && s.hasPrefix("npub1")
            && s.dropFirst(5).allSatisfy { "023456789acdefghjklmnpqrstuvwxyz".contains($0) }
    }

    /// Form decoding, as Kotlin's URLDecoder does it: `+` is a space, and a
    /// bad `%` escape is nil.
    static func decode(_ s: String) -> String? {
        s.replacingOccurrences(of: "+", with: " ").removingPercentEncoding
    }

    /// Keys lower-cased and trimmed, values decoded; nil on any bad escape.
    private static func decodeQuery(_ q: Substring) -> [(String, String)]? {
        var out: [(String, String)] = []
        for part in q.split(separator: "&") where !part.isEmpty {
            let kv = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let k = decode(String(kv[0])) else { return nil }
            guard let v = decode(kv.count > 1 ? String(kv[1]) : "") else { return nil }
            out.append((k.trimmingCharacters(in: .whitespaces).lowercased(), v))
        }
        return out
    }
}
