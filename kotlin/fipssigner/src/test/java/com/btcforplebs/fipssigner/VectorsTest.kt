package com.btcforplebs.fipssigner

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.util.Base64

/** vectors/links.json and vectors/nip44.vectors.json: the same files the Swift tests run. */
class VectorsTest {
    private fun vectors(name: String) = JSONObject(File("../../vectors/$name").readText())

    @Test
    fun linkVectors() {
        val v = vectors("links.json")
        val valid = v.getJSONArray("valid")
        for (i in 0 until valid.length()) {
            val c = valid.getJSONObject(i)
            val uri = c.getString("uri")
            val l = try { FipsSignerLink.parse(uri) } catch (e: FipsSignerException) { fail("$uri: $e"); return }
            assertEquals(uri, c.getString("signer"), l.signerPubkey)
            assertEquals(uri, c.getString("node"), l.node)
            assertEquals(uri, c.getInt("port"), l.port)
            assertEquals(uri, c.getJSONArray("addrs").let { a -> (0 until a.length()).map { a.getString(it) } }, l.addrs)
            assertEquals(uri, if (c.isNull("secret")) null else c.getString("secret"), l.secret)
            // Written back out and read again: the same link.
            assertEquals(uri, l, FipsSignerLink.parse(l.toUri()))
        }
        val broken = v.getJSONArray("broken")
        for (i in 0 until broken.length()) {
            val uri = broken.getJSONObject(i).getString("uri")
            try {
                FipsSignerLink.parse(uri)
                fail("parsed a broken link: $uri")
            } catch (_: FipsSignerException.BrokenLink) {
            }
        }
        val notFips = v.getJSONArray("not_fips")
        for (i in 0 until notFips.length()) {
            val uri = notFips.getString(i)
            try {
                FipsSignerLink.parse(uri)
                fail("parsed a non-FIPS link: $uri")
            } catch (_: FipsSignerException.NotFips) {
            }
        }
        assertEquals(14 + 45 + 6, valid.length() + broken.length() + notFips.length())
    }

    @Test
    fun theLinkNeverPrintsItsSecret() {
        val l = FipsSignerLink.parse("bunker://${"ab".repeat(32)}?fips=npub1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkd&fips_port=80&secret=hunter2")
        assertFalse(l.toString().contains("hunter2"))
        assertEquals(null, l.withoutSecret().secret)
        assertFalse(l.withoutSecret().toUri().contains("secret"))
    }

    @Test
    fun nip44Vectors() {
        val v2 = vectors("nip44.vectors.json").getJSONObject("v2")
        val valid = v2.getJSONObject("valid")
        var n = 0
        valid.getJSONArray("get_conversation_key").forEachObject { c ->
            val got = Nip44.conversationKey(Hex.decode(c.getString("sec1")), Hex.decode(c.getString("pub2")))
            assertEquals(c.getString("conversation_key"), Hex.encode(got)); n++
        }
        val mk = valid.getJSONObject("get_message_keys")
        val ck = Hex.decode(mk.getString("conversation_key"))
        mk.getJSONArray("keys").forEachObject { c ->
            val (k, nonce, h) = Nip44.messageKeys(ck, Hex.decode(c.getString("nonce")))
            assertEquals(c.getString("chacha_key"), Hex.encode(k))
            assertEquals(c.getString("chacha_nonce"), Hex.encode(nonce))
            assertEquals(c.getString("hmac_key"), Hex.encode(h)); n++
        }
        valid.getJSONArray("calc_padded_len").let { a ->
            for (i in 0 until a.length()) {
                val p = a.getJSONArray(i)
                assertEquals(p.getInt(1), Nip44.calcPaddedLen(p.getInt(0))); n++
            }
        }
        valid.getJSONArray("encrypt_decrypt").forEachObject { c ->
            val ck2 = Nip44.conversationKey(Hex.decode(c.getString("sec1")), Keys.xOnly(Hex.decode(c.getString("sec2"))))
            assertEquals(c.getString("conversation_key"), Hex.encode(ck2))
            val payload = Nip44.encrypt(c.getString("plaintext"), ck2, Hex.decode(c.getString("nonce")))
            assertEquals(c.getString("payload"), payload)
            assertEquals(c.getString("plaintext"), Nip44.decrypt(payload, ck2)); n++
        }
        valid.getJSONArray("encrypt_decrypt_long_msg").forEachObject { c ->
            val pt = c.getString("pattern").repeat(c.getInt("repeat"))
            val payload = Nip44.encrypt(pt, Hex.decode(c.getString("conversation_key")), Hex.decode(c.getString("nonce")))
            assertEquals(c.getString("payload_sha256"), Hex.encode(Keys.sha256(payload.toByteArray())))
            assertEquals(c.getString("plaintext_sha256"), Hex.encode(Keys.sha256(pt.toByteArray()))); n++
        }
        val invalid = v2.getJSONObject("invalid")
        invalid.getJSONArray("encrypt_msg_lengths").let { a ->
            for (i in 0 until a.length()) {
                val len = a.getInt(i)
                try {
                    Nip44.encrypt("a".repeat(len), ByteArray(32))
                    fail("encrypted $len bytes")
                } catch (_: Exception) {
                }
                n++
            }
        }
        invalid.getJSONArray("get_conversation_key").forEachObject { c ->
            try {
                Nip44.conversationKey(Hex.decode(c.getString("sec1")), Hex.decode(c.getString("pub2")))
                fail(c.getString("note"))
            } catch (_: Exception) {
            }
            n++
        }
        invalid.getJSONArray("decrypt").forEachObject { c ->
            try {
                Nip44.decrypt(c.getString("payload"), Hex.decode(c.getString("conversation_key")))
                fail(c.getString("note"))
            } catch (_: Exception) {
            }
            n++
        }
        assertTrue("ran $n vectors", n > 50)
        println("nip44 vectors run: $n")
    }

    @Test
    fun npubToMeshAddressMatchesTheEngine() {
        // engine/src/engine.rs test the_mesh_address_of_a_seed computes the same.
        assertEquals(
            java.net.InetAddress.getByName("fd72:c592:6d93:9e92:d875:44a6:5c5a:1328"),
            Bech32.fipsAddress("npub1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkd"),
        )
        assertEquals(null, Bech32.fipsAddress("npub1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkq")) // checksum
        assertEquals(null, Bech32.fipsAddress("nsec1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkd"))
    }

    private fun JSONArray.forEachObject(f: (JSONObject) -> Unit) {
        for (i in 0 until length()) f(getJSONObject(i))
    }

    @Suppress("unused")
    private val b64 = Base64.getDecoder()
}
