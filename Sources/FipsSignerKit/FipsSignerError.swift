import Foundation

/// Everything a FIPS signer call can fail with (docs/CONTRACT.md section 6).
/// The Kotlin library has the same cases.
public enum FipsSignerError: Error, Equatable, LocalizedError, Sendable {
    /// Not a FIPS bunker link at all.
    case notFips
    /// The link names FIPS but breaks a rule; refused whole, its relay never used.
    case brokenLink(String)
    /// No way onto the mesh: FIPS Node is not running (`<npub>.fips` does not resolve).
    case noMesh(String)
    /// Built-in engine only (Android): no public node answered. Never thrown on Apple.
    case noTree
    /// The socket could not open, or it closed.
    case unreachable(String)
    /// No answer in time.
    case timeout
    /// The signer answered with an error, or a bad `connect` answer.
    case refused(String)
    /// An answer that fails a check.
    case badReply(String)
    /// The request is bigger than NIP-44 v2 or the signer's door can carry.
    case tooLarge(bytes: Int, limit: Int)

    public var errorDescription: String? {
        switch self {
        case .notFips: return "This is not a FIPS signer link."
        case .brokenLink(let why): return "This FIPS signer link is broken: \(why)"
        case .noMesh(let why): return why
        case .noTree: return "Could not join the FIPS mesh: no public node answered."
        case .unreachable(let why): return "Could not reach the signer over FIPS: \(why)"
        case .timeout: return "The signer did not answer in time."
        case .refused(let why): return "The signer refused: \(why)"
        case .badReply(let why): return "The signer's answer failed a check: \(why)"
        case .tooLarge(let bytes, let limit):
            return "This request is too large to send over FIPS (\(bytes) bytes; the limit is \(limit)). "
                + "Long follow lists and articles need NIP-44 v3, which is not supported yet."
        }
    }
}
