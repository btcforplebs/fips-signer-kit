package com.btcforplebs.fipssigner.meet

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** vectors/meet.json: the same file the Swift FIPS Node and meet_gen.py --check run. */
class MeetVectorsTest {
    private val v = JSONObject(File("../../vectors/meet.json").readText())

    private fun strings(a: JSONArray) = (0 until a.length()).map { a.getString(it) }

    @Test
    fun everySetMatches() {
        assertEquals("meet/1", v.getString("version"))
        assertEquals(Meet.SALT, v.getString("salt"))
        assertEquals(Meet.PICKS, v.getInt("picks"))
        assertEquals(Meet.MAX_TRIES, v.getInt("max_tries"))
        val sets = v.getJSONArray("sets")
        for (i in 0 until sets.length()) {
            val set = sets.getJSONObject(i)
            val name = set.getString("name")
            val ads = set.getJSONArray("adverts").let { a -> (0 until a.length()).map { a.getJSONObject(it) } }
            val r = Meet.rank(ads, set.getLong("now"), set.getString("self"), strings(set.getJSONArray("skip")).toSet())
            val want = set.getJSONObject("expect")
            assertEquals(name, strings(want.getJSONArray("order")), r.order)
            assertEquals(name, strings(want.getJSONArray("scores")), r.scores)
            assertEquals(name, strings(want.getJSONArray("tries")), r.tries.map { it.npub })
            assertEquals(name, strings(want.getJSONArray("picks")), r.picks.map { it.npub })
            val rej = want.getJSONObject("rejected")
            assertEquals(name, rej.keys().asSequence().associateWith { rej.getString(it) }, r.rejected.toMap())
            // Every try dials an address its advert names, and it is public UDP.
            for (t in r.tries) assertTrue("$name ${t.addr}", Meet.publicUdp(t.addr))
        }
        assertEquals(8, sets.length())
    }

    @Test
    fun theTriesDialTheAdvertsFirstPublicUdpEndpoint() {
        // filters set: one advert passes on its second endpoint.
        val set = (0 until v.getJSONArray("sets").length()).map { v.getJSONArray("sets").getJSONObject(it) }.first { it.getString("name") == "filters" }
        val ads = (0 until set.getJSONArray("adverts").length()).map { set.getJSONArray("adverts").getJSONObject(it) }
        val r = Meet.rank(ads, set.getLong("now"), set.getString("self"))
        for (t in r.tries) {
            val ad = ads.first { com.btcforplebs.fipssigner.Bech32.npub(com.btcforplebs.fipssigner.Hex.decode(it.getString("pubkey"))) == t.npub }
            val eps = JSONObject(ad.getString("content")).getJSONArray("endpoints")
            val first = (0 until eps.length()).map { eps.getJSONObject(it) }.first { it.optString("transport") == "udp" && Meet.publicUdp(it.optString("addr")) }
            assertEquals(first.getString("addr"), t.addr)
        }
    }

    @Test
    fun strictJsonRefusesWhatOrgJsonWouldForgive() {
        val ok = """{"identifier":"fips-overlay-v1","version":1,"endpoints":[{"transport":"udp","addr":"45.0.0.1:1"}]}"""
        assertTrue(StrictJson.isValid(ok))
        assertTrue(StrictJson.isValid(" [1, -0.5e+3, true, null, \"\\u00e9\\n\"] "))
        for (bad in listOf("{identifier:'fips-overlay-v1'}", "{\"a\":1,}", "{\"a\":1} x", "{\"a\":01}", "{\"a\":\"\t\"}", "/*c*/{}", "{\"a\":NaN}", "{\"a\":.5}", "")) {
            assertFalse(bad, StrictJson.isValid(bad))
        }
        val lenient = """{identifier:"fips-overlay-v1",version:1,endpoints:[{transport:"udp",addr:"45.0.0.1:2121"}]}"""
        val ad = JSONObject()
            .put("id", "00".repeat(32)).put("pubkey", "11".repeat(32)).put("created_at", 1).put("kind", Meet.KIND)
            .put("tags", JSONArray("""[["d","fips-overlay-v1"],["protocol","fips-overlay-v1"],["expiration","9999999999"]]"""))
            .put("content", lenient)
        assertEquals("content", Meet.rank(listOf(ad), 100, null).rejected.values.single())
        assertEquals(1, Meet.rank(listOf(ad.put("content", ok)), 100, null).tries.size)
        // version must equal 1: the vectors cover 2, 1.5 and "1"; below 1 is out too, 1.0 is in.
        for ((ver, kept) in listOf("0" to false, "0.5" to false, "true" to false, "1.0" to true, "1e0" to true)) {
            ad.put("content", ok.replace("\"version\":1", "\"version\":$ver"))
            assertEquals(ver, kept, Meet.rank(listOf(ad), 100, null).tries.isNotEmpty())
        }
    }

    @Test
    fun expirationComparesTheNumber() {
        assertTrue(Meet.laterThan("0001797500001", 1797500000))
        assertFalse(Meet.laterThan("1797500000", 1797500000))
        assertFalse(Meet.laterThan("0000000000000000000", 0))
        assertTrue(Meet.laterThan("9".repeat(25), 1797500000))
        assertFalse(Meet.laterThan("１７９７５００００１", 1)) // full-width digits are not ASCII
        assertFalse(Meet.laterThan("", 0))
    }
}
