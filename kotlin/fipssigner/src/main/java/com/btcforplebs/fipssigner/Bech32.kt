package com.btcforplebs.fipssigner

import java.net.Inet6Address
import java.net.InetAddress

/** npub decoding (BIP-173 bech32, checksum checked) and the FIPS address of a node. */
internal object Bech32 {
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    /** The 32-byte x-only key in an npub, or null if it is not a valid npub. */
    fun npubKey(npub: String): ByteArray? {
        val s = npub.lowercase()
        val sep = s.lastIndexOf('1')
        if (s != npub || sep < 1 || s.substring(0, sep) != "npub" || s.length - sep < 7) return null
        val data = s.substring(sep + 1).map { CHARSET.indexOf(it).takeIf { i -> i >= 0 } ?: return null }
        if (polymod(expand("npub") + data) != 1) return null
        val bytes = convert(data.dropLast(6)) ?: return null
        return bytes.takeIf { it.size == 32 }
    }

    /** The npub of a 32-byte x-only key. */
    fun npub(key: ByteArray): String {
        require(key.size == 32) { "an npub holds 32 bytes" }
        val data = ArrayList<Int>(52)
        var acc = 0
        var bits = 0
        for (b in key) {
            acc = (acc shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                data.add((acc shr bits) and 31)
            }
        }
        if (bits > 0) data.add((acc shl (5 - bits)) and 31)
        val pm = polymod(expand("npub") + data + List(6) { 0 }) xor 1
        val chk = (0 until 6).map { (pm shr (5 * (5 - it))) and 31 }
        return "npub1" + (data + chk).joinToString("") { CHARSET[it].toString() }
    }

    /** fd00::/8 address of a node: 0xfd then the first 15 bytes of sha256(x-only key) (fips-mesh identity/address.rs). */
    fun fipsAddress(npub: String): Inet6Address? {
        val key = npubKey(npub) ?: return null
        val h = Keys.sha256(key)
        return InetAddress.getByAddress(byteArrayOf(0xfd.toByte()) + h.copyOfRange(0, 15)) as Inet6Address
    }

    private fun expand(hrp: String) = hrp.map { it.code shr 5 } + 0 + hrp.map { it.code and 31 }

    private fun polymod(values: List<Int>): Int {
        val gen = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        var chk = 1
        for (v in values) {
            val b = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0 until 5) if ((b ushr i) and 1 == 1) chk = chk xor gen[i]
        }
        return chk
    }

    private fun convert(data: List<Int>): ByteArray? {
        var acc = 0
        var bits = 0
        val out = java.io.ByteArrayOutputStream()
        for (v in data) {
            acc = (acc shl 5) or v
            bits += 5
            while (bits >= 8) {
                bits -= 8
                out.write((acc shr bits) and 0xff)
            }
        }
        if (bits >= 5 || ((acc shl (8 - bits)) and 0xff) != 0) return null
        return out.toByteArray()
    }
}
