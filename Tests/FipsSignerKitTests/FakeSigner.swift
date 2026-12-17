import Foundation
import Network
@testable import FipsSignerKit

/// A FIPS signer's door, faked on 127.0.0.1: a WebSocket that speaks the
/// door's NIP-01 subset (REQ / EVENT for kind 24133) and answers NIP-46 as
/// Clave FIPS and Amber FIPS do. `mode` makes it misbehave in one way, so a
/// test can prove the client's check for that way bites.
final class FakeSigner: @unchecked Sendable {
    enum Mode {
        case honest
        /// Reply signed by another key (claiming that key), content still from the real signer.
        case wrongPubkey
        /// Reply with one signature character flipped.
        case badSignature
        /// Reply `p`-tagged to someone else.
        case wrongP
        /// Reply carrying an id we never sent.
        case unknownId
        /// Reply in NIP-04 form.
        case nip04
        /// `connect` answered with something other than "ack" or the secret.
        case badConnect
        /// `sign_event` answered with a validly signed event whose content was changed.
        case alteredContent
        /// Every answer is an error.
        case refuse(String)
        /// `connect` answered after this many seconds.
        case slowConnect(Double)
    }

    let mode: Mode
    let signerKey = Keys.random(32)
    let userKey = Keys.random(32)
    private let otherKey = Keys.random(32)
    private var listener: NWListener!
    private let queue = DispatchQueue(label: "fake-signer")
    private var connections: [NWConnection] = []
    private(set) var methods: [String] = []
    private var sub: String?

    var signerPubkey: String { try! Keys.publicKeyHex(signerKey) }
    var userPubkey: String { try! Keys.publicKeyHex(userKey) }

    init(mode: Mode = .honest) { self.mode = mode }

    /// Starts on 127.0.0.1 and an OS-chosen port; returns the port.
    func start() throws -> UInt16 {
        let params = NWParameters.tcp
        let ws = NWProtocolWebSocket.Options()
        ws.autoReplyPing = true
        params.defaultProtocolStack.applicationProtocols.insert(ws, at: 0)
        // Loopback only, never 0.0.0.0.
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
        }
        listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success, let port = listener.port?.rawValue else {
            throw NSError(domain: "FakeSigner", code: 1)
        }
        return port
    }

    func stop() {
        listener?.cancel()
        queue.sync { connections.forEach { $0.cancel() } }
    }

    func link(port: UInt16, secret: String? = "s3cret") -> FipsSignerLink {
        var uri = "bunker://\(signerPubkey)?fips=npub1flm7qjj49h2uj72adtza5s5dytmu49c4mkfu4z4p9tewfcwhuy7s60nkut&fips_port=\(port)"
        if let secret { uri += "&secret=\(secret)" }
        return try! FipsSignerLink(uri)
    }

    private func accept(_ c: NWConnection) {
        connections.append(c)
        c.start(queue: queue)
        receive(c)
    }

    private func receive(_ c: NWConnection) {
        c.receiveMessage { [weak self] data, _, _, error in
            guard let self, error == nil else { return }
            if let data, let text = String(data: data, encoding: .utf8) { self.handle(text, on: c) }
            self.receive(c)
        }
    }

    private func send(_ text: String, on c: NWConnection) {
        let meta = NWProtocolWebSocket.Metadata(opcode: .text)
        let ctx = NWConnection.ContentContext(identifier: "text", metadata: [meta])
        c.send(content: Data(text.utf8), contentContext: ctx, isComplete: true, completion: .contentProcessed { _ in })
    }

    private func handle(_ text: String, on c: NWConnection) {
        guard let arr = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [Any],
              let verb = arr.first as? String else { return }
        if verb == "REQ", arr.count >= 2 {
            sub = arr[1] as? String
            send(#"["EOSE",""# + (sub ?? "") + #""]"#, on: c)
            return
        }
        guard verb == "EVENT", arr.count >= 2, let ev = NostrEvent(json: arr[1]), ev.idIsValid, ev.sigIsValid,
              let clientKey = Data(hex: ev.pubkey),
              let ck = try? NIP44.getConversationKey(privateKey: signerKey, publicKey: clientKey),
              let plain = try? NIP44.decrypt(payload: ev.content, conversationKey: ck),
              let req = (try? JSONSerialization.jsonObject(with: Data(plain.utf8))) as? [String: Any],
              let id = req["id"] as? String, let method = req["method"] as? String else { return }
        let params = req["params"] as? [String] ?? []
        methods.append(method)
        // Noise a real door sends: never an error for the client.
        send(#"["OK",""# + ev.id + #"",true,""]"#, on: c)
        send(#"["NOTICE","hello"]"#, on: c)

        var body: [String: Any] = ["id": id]
        do {
            body["result"] = try answer(method, params, client: ev.pubkey)
        } catch {
            body["error"] = "\(error)"
        }
        if case .refuse(let why) = mode { body = ["id": id, "error": why] }
        if case .unknownId = mode { body["id"] = Keys.random(16).hexString }

        let payload = try! NIP46Session.json(body)
        var content = try! NIP44.encrypt(plaintext: payload, conversationKey: ck, nonce: Keys.random(32))
        if case .nip04 = mode { content = "c29tZXRoaW5n?iv=AAAAAAAAAAAAAAAAAAAAAA==" }
        var pTag = ev.pubkey
        if case .wrongP = mode { pTag = try! Keys.publicKeyHex(otherKey) }
        var replyKey = signerKey
        if case .wrongPubkey = mode { replyKey = otherKey }
        var reply = try! NostrEvent.sign(secretKey: replyKey, createdAt: Int(Date().timeIntervalSince1970),
                                         kind: 24133, tags: [["p", pTag]], content: content)
        if case .badSignature = mode {
            let flipped: Character = reply.sig.first == "0" ? "1" : "0"
            reply.sig = String(flipped) + reply.sig.dropFirst()
        }
        let frame = try! NIP46Session.json(["EVENT", sub ?? "", reply.jsonObject])
        if case .slowConnect(let s) = mode, method == "connect" {
            queue.asyncAfter(deadline: .now() + s) { self.send(frame, on: c) }
        } else {
            send(frame, on: c)
        }
    }

    private func answer(_ method: String, _ params: [String], client: String) throws -> String {
        switch method {
        case "connect":
            if case .badConnect = mode { return "nope" }
            return "ack"
        case "get_public_key":
            return userPubkey
        case "sign_event":
            let o = try JSONSerialization.jsonObject(with: Data(params[0].utf8)) as! [String: Any]
            var content = o["content"] as! String
            if case .alteredContent = mode { content += " (changed)" }
            let ev = try NostrEvent.sign(secretKey: userKey,
                                         createdAt: NostrEvent.int(o["created_at"]) ?? Int(Date().timeIntervalSince1970),
                                         kind: NostrEvent.int(o["kind"])!, tags: NostrEvent.tags(o["tags"])!, content: content)
            return try NIP46Session.json(ev.jsonObject)
        case "nip44_encrypt":
            return try NIP44.encrypt(privateKey: userKey, publicKey: Data(hex: params[0])!, plaintext: params[1])
        case "nip44_decrypt":
            return try NIP44.decrypt(privateKey: userKey, publicKey: Data(hex: params[0])!, payload: params[1])
        default:
            throw NSError(domain: "unknown method", code: 1)
        }
    }
}
