import Foundation

/// One WebSocket to the signer's door, carrying text frames.
protocol FipsWire: AnyObject, Sendable {
    func send(_ text: String) async throws
    func receive() async throws -> String
    func close()
}

/// The largest frame the library accepts from a signer (CONTRACT section 4).
let maxInboundFrame = 131_072

/// `URLSessionWebSocketTask` to `ws://<npub>.fips:<port>`. On iPhone, iPad
/// and Mac, FIPS Node answers `.fips` names and routes fd00::/8, so the
/// socket needs nothing else.
final class URLSessionWire: FipsWire, @unchecked Sendable {
    private let session: URLSession
    private let task: URLSessionWebSocketTask

    init(url: URL) {
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        session = URLSession(configuration: config)
        task = session.webSocketTask(with: url)
        // A bigger frame fails the socket, which ends every call (CONTRACT section 4).
        task.maximumMessageSize = maxInboundFrame
        task.resume()
    }

    func send(_ text: String) async throws {
        do { try await task.send(.string(text)) } catch { throw Self.map(error) }
    }

    func receive() async throws -> String {
        do {
            switch try await task.receive() {
            case .string(let s): return s
            case .data(let d): return String(decoding: d, as: UTF8.self)
            @unknown default: return ""
            }
        } catch {
            throw Self.map(error)
        }
    }

    func close() {
        task.cancel(with: .normalClosure, reason: nil)
        session.invalidateAndCancel()
    }

    /// A name that does not resolve means FIPS Node is not running (there is
    /// no other resolver for `.fips`). Never puts the URL in the message.
    static func map(_ error: Error) -> FipsSignerError {
        if let e = error as? FipsSignerError { return e }
        if let u = error as? URLError {
            switch u.code {
            case .cannotFindHost, .dnsLookupFailed:
                return .noMesh("FIPS Node is not running. Turn it on, then try again.")
            case .notConnectedToInternet:
                return .noMesh("This device is offline, and FIPS Node is not connected.")
            case .timedOut:
                return .timeout
            default:
                return .unreachable("network error \(u.code.rawValue)")
            }
        }
        let ns = error as NSError
        if ns.domain == NSPOSIXErrorDomain, ns.code == Int(EMSGSIZE) {
            return .unreachable("the signer sent a frame over 128 KiB")
        }
        return .unreachable("\(ns.domain) \(ns.code)")
    }
}
