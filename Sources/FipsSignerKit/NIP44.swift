// NIP-44 v2, lifted from Clave (https://github.com/DocNR/clave, MIT License,
// Shared/LightCrypto.swift as carried in btcforplebs/clave-fips). Changes:
// NIP-04 removed (this library never sends or reads it), the type renamed
// to NIP44 and `calcPaddedLen` made internal for the test vectors.

import Foundation
import CryptoKit
import Security
import P256K

enum NIP44 {
    /// Largest plaintext NIP-44 v2 carries.
    static let maxPlaintext = 65535

    static func decrypt(privateKey: Data, publicKey: Data, payload: String) throws -> String {
        let conversationKey = try getConversationKey(privateKey: privateKey, publicKey: publicKey)
        return try decrypt(payload: payload, conversationKey: conversationKey)
    }

    static func encrypt(privateKey: Data, publicKey: Data, plaintext: String) throws -> String {
        let conversationKey = try getConversationKey(privateKey: privateKey, publicKey: publicKey)
        var nonceBytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, 32, &nonceBytes) == errSecSuccess else {
            throw NIP44Error.randomGenerationFailed
        }
        let nonce = Data(nonceBytes)
        return try encrypt(plaintext: plaintext, conversationKey: conversationKey, nonce: nonce)
    }

    // MARK: - Conversation Key (ECDH + HKDF)

    static func getConversationKey(privateKey: Data, publicKey: Data) throws -> Data {
        let compressedPubkey: Data
        if publicKey.count == 32 {
            compressedPubkey = Data([0x02]) + publicKey
        } else if publicKey.count == 33 {
            compressedPubkey = publicKey
        } else {
            throw NIP44Error.invalidPublicKey
        }

        let privKey = try P256K.KeyAgreement.PrivateKey(
            dataRepresentation: privateKey,
            format: .compressed
        )

        let pubKey = try P256K.KeyAgreement.PublicKey(
            dataRepresentation: compressedPubkey,
            format: .compressed
        )

        // ECDH returns compressed point (33 bytes: prefix + 32-byte x)
        // NIP-44 needs unhashed x-coordinate only (drop the prefix byte)
        let sharedPoint = privKey.sharedSecretFromKeyAgreement(with: pubKey)
        let sharedData = sharedPoint.withUnsafeBytes { Data($0) }
        let sharedX: Data
        if sharedData.count == 33 {
            sharedX = Data(sharedData.dropFirst())
        } else if sharedData.count == 32 {
            sharedX = sharedData
        } else {
            throw NIP44Error.invalidPublicKey
        }

        let salt = Data("nip44-v2".utf8)
        let conversationKey = hkdfExtract(salt: salt, ikm: sharedX)
        return conversationKey
    }

    // MARK: - Encrypt

    static func encrypt(plaintext: String, conversationKey: Data, nonce: Data) throws -> String {
        guard conversationKey.count == 32 else { throw NIP44Error.invalidConversationKey }
        guard nonce.count == 32 else { throw NIP44Error.invalidNonce }

        let (chachaKey, chachaNonce, hmacKey) = getMessageKeys(conversationKey: conversationKey, nonce: nonce)
        let padded = try pad(plaintext: plaintext)
        let ciphertext = chacha20(key: chachaKey, nonce: chachaNonce, data: padded)
        let mac = hmacAAD(key: hmacKey, message: ciphertext, aad: nonce)

        var result = Data()
        result.append(0x02)
        result.append(nonce)
        result.append(ciphertext)
        result.append(mac)

        return result.base64EncodedString()
    }

    // MARK: - Decrypt

    static func decrypt(payload: String, conversationKey: Data) throws -> String {
        guard !payload.isEmpty else { throw NIP44Error.emptyPayload }
        guard payload.first != "#" else { throw NIP44Error.unsupportedVersion }

        // Handle base64 with or without padding
        var b64 = payload
        let remainder = b64.count % 4
        if remainder != 0 {
            b64 += String(repeating: "=", count: 4 - remainder)
        }
        guard let data = Data(base64Encoded: b64) else {
            throw NIP44Error.invalidBase64
        }

        guard data.count >= 99 && data.count <= 65603 else {
            throw NIP44Error.invalidPayloadSize
        }

        let version = data[0]
        guard version == 0x02 else {
            throw NIP44Error.unsupportedVersion
        }

        let nonce = data[1..<33]
        let ciphertext = data[33..<(data.count - 32)]
        let mac = data[(data.count - 32)...]

        let (chachaKey, chachaNonce, hmacKey) = getMessageKeys(conversationKey: conversationKey, nonce: Data(nonce))

        let calculatedMAC = hmacAAD(key: hmacKey, message: Data(ciphertext), aad: Data(nonce))
        let macData = Data(mac)
        guard constantTimeEqual(calculatedMAC, macData) else {
            throw NIP44Error.invalidMAC
        }

        let padded = chacha20(key: chachaKey, nonce: chachaNonce, data: Data(ciphertext))
        return try unpad(padded: padded)
    }

    // MARK: - Message Keys (HKDF-expand)

    static func getMessageKeys(conversationKey: Data, nonce: Data) -> (chachaKey: Data, chachaNonce: Data, hmacKey: Data) {
        let keys = hkdfExpand(prk: conversationKey, info: nonce, length: 76)
        let chachaKey = keys[0..<32]
        let chachaNonce = keys[32..<44]
        let hmacKey = keys[44..<76]
        return (Data(chachaKey), Data(chachaNonce), Data(hmacKey))
    }

    // MARK: - HKDF (RFC 5869)

    private static func hkdfExtract(salt: Data, ikm: Data) -> Data {
        let key = SymmetricKey(data: salt)
        let code = HMAC<CryptoKit.SHA256>.authenticationCode(for: ikm, using: key)
        return Data(code)
    }

    private static func hkdfExpand(prk: Data, info: Data, length: Int) -> Data {
        var output = Data()
        var t = Data()
        var counter: UInt8 = 1

        while output.count < length {
            var input = t
            input.append(info)
            input.append(counter)
            let key = SymmetricKey(data: prk)
            let code = HMAC<CryptoKit.SHA256>.authenticationCode(for: input, using: key)
            t = Data(code)
            output.append(t)
            counter += 1
        }

        return Data(output.prefix(length))
    }

    // MARK: - HMAC-SHA256 with AAD

    private static func hmacAAD(key: Data, message: Data, aad: Data) -> Data {
        var input = Data()
        input.append(aad)
        input.append(message)
        let symKey = SymmetricKey(data: key)
        let code = HMAC<CryptoKit.SHA256>.authenticationCode(for: input, using: symKey)
        return Data(code)
    }

    // MARK: - Constant-time comparison

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var result: UInt8 = 0
        for i in 0..<a.count {
            result |= a[a.startIndex + i] ^ b[b.startIndex + i]
        }
        return result == 0
    }

    // MARK: - Padding (NIP-44)

    static func calcPaddedLen(_ unpaddedLen: Int) -> Int {
        if unpaddedLen <= 32 { return 32 }
        let nextPower = 1 << (Int(log2(Double(unpaddedLen - 1))) + 1)
        let chunk: Int
        if nextPower <= 256 {
            chunk = 32
        } else {
            chunk = nextPower / 8
        }
        return chunk * (((unpaddedLen - 1) / chunk) + 1)
    }

    private static func pad(plaintext: String) throws -> Data {
        let unpadded = Data(plaintext.utf8)
        let unpaddedLen = unpadded.count
        guard unpaddedLen >= 1 && unpaddedLen <= 65535 else {
            throw NIP44Error.invalidPlaintextLength
        }
        let paddedLen = calcPaddedLen(unpaddedLen)
        var result = Data()
        result.append(UInt8((unpaddedLen >> 8) & 0xFF))
        result.append(UInt8(unpaddedLen & 0xFF))
        result.append(unpadded)
        result.append(Data(count: paddedLen - unpaddedLen))
        return result
    }

    private static func unpad(padded: Data) throws -> String {
        guard padded.count >= 2 else { throw NIP44Error.invalidPadding }
        let unpaddedLen = Int(padded[padded.startIndex]) << 8 | Int(padded[padded.startIndex + 1])
        guard unpaddedLen > 0 else { throw NIP44Error.invalidPadding }
        let unpaddedStart = padded.startIndex + 2
        let unpaddedEnd = unpaddedStart + unpaddedLen
        guard unpaddedEnd <= padded.endIndex else { throw NIP44Error.invalidPadding }
        guard padded.count == 2 + calcPaddedLen(unpaddedLen) else { throw NIP44Error.invalidPadding }
        let unpadded = padded[unpaddedStart..<unpaddedEnd]
        guard let str = String(data: Data(unpadded), encoding: .utf8) else {
            throw NIP44Error.invalidUTF8
        }
        return str
    }

    // MARK: - ChaCha20 (RFC 8439, counter=0)

    static func chacha20(key: Data, nonce: Data, data: Data) -> Data {
        var state = [UInt32](repeating: 0, count: 16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574

        for i in 0..<8 {
            let offset = i * 4
            state[4 + i] = UInt32(key[key.startIndex + offset])
                | (UInt32(key[key.startIndex + offset + 1]) << 8)
                | (UInt32(key[key.startIndex + offset + 2]) << 16)
                | (UInt32(key[key.startIndex + offset + 3]) << 24)
        }

        state[12] = 0

        for i in 0..<3 {
            let offset = i * 4
            state[13 + i] = UInt32(nonce[nonce.startIndex + offset])
                | (UInt32(nonce[nonce.startIndex + offset + 1]) << 8)
                | (UInt32(nonce[nonce.startIndex + offset + 2]) << 16)
                | (UInt32(nonce[nonce.startIndex + offset + 3]) << 24)
        }

        var output = Data(count: data.count)
        var offset = 0

        while offset < data.count {
            var working = state
            for _ in 0..<10 {
                quarterRound(&working, 0, 4, 8, 12)
                quarterRound(&working, 1, 5, 9, 13)
                quarterRound(&working, 2, 6, 10, 14)
                quarterRound(&working, 3, 7, 11, 15)
                quarterRound(&working, 0, 5, 10, 15)
                quarterRound(&working, 1, 6, 11, 12)
                quarterRound(&working, 2, 7, 8, 13)
                quarterRound(&working, 3, 4, 9, 14)
            }

            for i in 0..<16 {
                working[i] = working[i] &+ state[i]
            }

            let blockSize = min(64, data.count - offset)
            for i in 0..<blockSize {
                let wordIndex = i / 4
                let byteIndex = i % 4
                let keystreamByte = UInt8((working[wordIndex] >> (byteIndex * 8)) & 0xFF)
                output[offset + i] = data[data.startIndex + offset + i] ^ keystreamByte
            }

            offset += 64
            state[12] = state[12] &+ 1
        }

        return output
    }

    private static func quarterRound(_ state: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        state[a] = state[a] &+ state[b]; state[d] ^= state[a]; state[d] = (state[d] << 16) | (state[d] >> 16)
        state[c] = state[c] &+ state[d]; state[b] ^= state[c]; state[b] = (state[b] << 12) | (state[b] >> 20)
        state[a] = state[a] &+ state[b]; state[d] ^= state[a]; state[d] = (state[d] << 8) | (state[d] >> 24)
        state[c] = state[c] &+ state[d]; state[b] ^= state[c]; state[b] = (state[b] << 7) | (state[b] >> 25)
    }
}

enum NIP44Error: Error, Equatable {
    case invalidPublicKey
    case invalidConversationKey
    case invalidNonce
    case emptyPayload
    case unsupportedVersion
    case invalidBase64
    case invalidPayloadSize
    case invalidMAC
    case invalidPadding
    case invalidPlaintextLength
    case invalidUTF8
    case randomGenerationFailed
}
