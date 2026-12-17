package com.btcforplebs.fipssigner

import fr.acinq.secp256k1.Secp256k1
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal object Hex {
    fun encode(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun decode(s: String): ByteArray {
        require(s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "not hex" }
        return ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    fun isLowerHex(s: String, bytes: Int): Boolean = s.length == bytes * 2 && s.all { it in '0'..'9' || it in 'a'..'f' }
}

internal object Keys {
    private val random = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    /** The x-only public key (32 bytes) of a 32-byte secret key. */
    fun xOnly(secret: ByteArray): ByteArray {
        require(secret.size == 32 && Secp256k1.secKeyVerify(secret)) { "bad secret key" }
        return Secp256k1.pubKeyCompress(Secp256k1.pubkeyCreate(secret)).copyOfRange(1, 33)
    }

    fun sign(hash: ByteArray, secret: ByteArray): ByteArray = Secp256k1.signSchnorr(hash, secret, randomBytes(32))

    fun verify(sig: ByteArray, hash: ByteArray, xOnly: ByteArray): Boolean =
        runCatching { sig.size == 64 && xOnly.size == 32 && Secp256k1.verifySchnorr(sig, hash, xOnly) }.getOrDefault(false)

    /** The x coordinate of secret * point(xOnly with even y): NIP-44's shared x. */
    fun sharedX(secret: ByteArray, xOnly: ByteArray): ByteArray {
        require(xOnly.size == 32) { "bad public key" }
        val point = Secp256k1.pubkeyParse(byteArrayOf(2) + xOnly)
        return Secp256k1.pubKeyCompress(Secp256k1.pubKeyTweakMul(point, secret)).copyOfRange(1, 33)
    }

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
}

/** NIP-44 v2. NIP-04 is not here on purpose (docs/CONTRACT.md section 3). */
internal object Nip44 {
    const val MAX_PLAINTEXT = 65535

    fun conversationKey(secret: ByteArray, peerXOnly: ByteArray): ByteArray =
        hkdfExtract("nip44-v2".toByteArray(), Keys.sharedX(secret, peerXOnly))

    fun messageKeys(conversationKey: ByteArray, nonce: ByteArray): Triple<ByteArray, ByteArray, ByteArray> {
        val k = hkdfExpand(conversationKey, nonce, 76)
        return Triple(k.copyOfRange(0, 32), k.copyOfRange(32, 44), k.copyOfRange(44, 76))
    }

    fun calcPaddedLen(len: Int): Int {
        require(len >= 1) { "empty" }
        if (len <= 32) return 32
        val nextPower = 1 shl (32 - Integer.numberOfLeadingZeros(len - 1))
        val chunk = if (nextPower <= 256) 32 else nextPower / 8
        return chunk * ((len - 1) / chunk + 1)
    }

    fun encrypt(plaintext: String, conversationKey: ByteArray, nonce: ByteArray = Keys.randomBytes(32)): String {
        val p = plaintext.toByteArray(Charsets.UTF_8)
        require(p.isNotEmpty()) { "empty plaintext" }
        if (p.size > MAX_PLAINTEXT) throw FipsSignerException.TooLarge(p.size, MAX_PLAINTEXT)
        val padded = ByteArray(2 + calcPaddedLen(p.size))
        padded[0] = (p.size shr 8).toByte()
        padded[1] = p.size.toByte()
        p.copyInto(padded, 2)
        val (key, chachaNonce, hmacKey) = messageKeys(conversationKey, nonce)
        val ct = ChaCha20.xor(key, chachaNonce, padded)
        val mac = hmac(hmacKey, nonce + ct)
        return Base64.getEncoder().encodeToString(byteArrayOf(2) + nonce + ct + mac)
    }

    fun decrypt(payload: String, conversationKey: ByteArray): String {
        require(payload.isNotEmpty() && payload[0] != '#') { "unknown encryption version" }
        require(payload.length in 132..87472) { "invalid payload length" }
        val data = Base64.getDecoder().decode(payload)
        require(data.size in 99..65603) { "invalid data length" }
        require(data[0].toInt() == 2) { "unknown version ${data[0]}" }
        val nonce = data.copyOfRange(1, 33)
        val ct = data.copyOfRange(33, data.size - 32)
        val mac = data.copyOfRange(data.size - 32, data.size)
        val (key, chachaNonce, hmacKey) = messageKeys(conversationKey, nonce)
        require(MessageDigest.isEqual(hmac(hmacKey, nonce + ct), mac)) { "invalid MAC" }
        val padded = ChaCha20.xor(key, chachaNonce, ct)
        val len = ((padded[0].toInt() and 0xff) shl 8) or (padded[1].toInt() and 0xff)
        require(len >= 1 && padded.size == 2 + calcPaddedLen(len)) { "invalid padding" }
        return String(padded, 2, len, Charsets.UTF_8)
    }

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray) = hmac(salt, ikm)

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, len: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var t = ByteArray(0)
        var i = 1
        while (out.size() < len) {
            t = hmac(prk, t + info + byteArrayOf(i.toByte()))
            out.write(t)
            i++
        }
        return out.toByteArray().copyOf(len)
    }
}

/** ChaCha20 (RFC 8439), counter starting at 0, as NIP-44 uses it. */
internal object ChaCha20 {
    fun xor(key: ByteArray, nonce: ByteArray, data: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == 12)
        val state = IntArray(16)
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574
        for (i in 0 until 8) state[4 + i] = le(key, i * 4)
        for (i in 0 until 3) state[13 + i] = le(nonce, i * 4)
        val out = ByteArray(data.size)
        val block = ByteArray(64)
        var counter = 0
        var off = 0
        while (off < data.size) {
            state[12] = counter++
            val x = state.copyOf()
            repeat(10) {
                qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15)
                qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14)
            }
            for (i in 0 until 16) {
                val v = x[i] + state[i]
                block[i * 4] = v.toByte(); block[i * 4 + 1] = (v ushr 8).toByte()
                block[i * 4 + 2] = (v ushr 16).toByte(); block[i * 4 + 3] = (v ushr 24).toByte()
            }
            val n = minOf(64, data.size - off)
            for (i in 0 until n) out[off + i] = (data[off + i].toInt() xor block[i].toInt()).toByte()
            off += n
        }
        return out
    }

    private fun le(b: ByteArray, o: Int) =
        (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8) or ((b[o + 2].toInt() and 0xff) shl 16) or ((b[o + 3].toInt() and 0xff) shl 24)

    private fun qr(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 16)
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 12)
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 8)
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 7)
    }
}
