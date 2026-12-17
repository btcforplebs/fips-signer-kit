package com.btcforplebs.fipssigner.meet

import com.btcforplebs.fipssigner.Hex
import com.btcforplebs.fipssigner.Keys
import com.btcforplebs.fipssigner.NostrEvent
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections

/** meet/1 steps 1 and 5 on the JVM: the read (REQ only, checked events, 24 h cache) and the in-order dial. */
class MeetRunTest {
    // ── dial ────────────────────────────────────────────────────────────

    private class FakeMesh(val linksUp: Set<String>, already: Set<String> = emptySet()) : MeshControl {
        val linked = Collections.synchronizedSet(already.toMutableSet())
        val connects = mutableListOf<String>()
        val disconnects = mutableListOf<String>()
        override fun connect(node: MeetNode): Boolean {
            connects += node.npub
            if (node.npub in linksUp) linked += node.npub
            return true
        }
        override fun disconnect(npub: String) { disconnects += npub }
        override fun linked(): Set<String> = linked.toSet()
    }

    private val tries = (1..6).map { MeetNode("n$it", "45.0.0.$it:2121") }

    @Test
    fun dialsInOrderUntilTwoAreUpAndSkipsTheFailures() = runBlocking<Unit> {
        var t = 0L
        val mesh = FakeMesh(linksUp = setOf("n2", "n4", "n5"))
        val skip = MeetSkipList()
        val up = MeetDialer(mesh, skip, perTryMs = 1000, pollMs = 100, now = { t.also { t += 100 } }).dial(tries)
        assertEquals(listOf("n2", "n4"), up)
        assertEquals(listOf("n1", "n2", "n3", "n4"), mesh.connects) // n5, n6 never dialed
        assertEquals(listOf("n1", "n3"), mesh.disconnects)
        assertEquals(setOf("n1", "n3"), skip.current(t))
        assertEquals(emptySet<String>(), skip.current(t + 10 * 60 * 1000L)) // 10 min, then dialed again
    }

    @Test
    fun linksStillUpAreKeptAndNotRedialed() = runBlocking<Unit> {
        val mesh = FakeMesh(linksUp = setOf("n1", "n3"), already = setOf("n3"))
        val up = MeetDialer(mesh, MeetSkipList(), perTryMs = 300, pollMs = 50).dial(tries)
        assertEquals(listOf("n1", "n3"), up)
        assertEquals(listOf("n1"), mesh.connects)
    }

    @Test
    fun pinnedSkipsStayUntilCleared() {
        val s = MeetSkipList()
        s.pinned = setOf("m1", "m2")
        assertEquals(setOf("m1", "m2"), s.current(Long.MAX_VALUE / 2))
        s.pinned = emptySet()
        assertTrue(s.current(0).isEmpty())
    }

    // ── read ────────────────────────────────────────────────────────────

    private val nodeSecret = Hex.decode("33".repeat(32))

    private fun advert(secret: ByteArray = nodeSecret, addr: String = "45.0.0.9:2121") = JSONObject(
        NostrEvent.sign(
            secret, 1797499940, Meet.KIND,
            listOf(listOf("d", Meet.D_TAG), listOf("protocol", Meet.D_TAG), listOf("expiration", "1797503600")),
            """{"identifier":"fips-overlay-v1","version":1,"endpoints":[{"transport":"udp","addr":"$addr"}]}""",
        ).toJson(),
    )

    /** A relay that records what it was sent and answers a REQ with [events] then EOSE. */
    private fun relay(events: List<JSONObject>, sent: MutableList<String>): MockWebServer {
        val server = MockWebServer()
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, text: String) {
                sent += text
                val a = JSONArray(text)
                if (a.getString(0) == "REQ") {
                    val sub = a.getString(1)
                    events.forEach { webSocket.send(JSONArray().put("EVENT").put(sub).put(it).toString()) }
                    webSocket.send(JSONArray().put("EOSE").put(sub).toString())
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(1000, null)
            }
        }))
        server.start()
        return server
    }

    private fun ws(s: MockWebServer) = "ws://${s.hostName}:${s.port}/"

    @Test
    fun readsOnlyWithReqKeepsCheckedEventsAndCaches() = runBlocking<Unit> {
        val good = advert()
        val forged = JSONObject(advert(secret = Hex.decode("44".repeat(32))).toString()).put("content", "{}") // id no longer matches
        val sent = Collections.synchronizedList(mutableListOf<String>())
        val a = relay(listOf(good, forged), sent)
        val b = relay(listOf(good), sent)
        val dir = Files.createTempDirectory("meet").toFile()
        val cache = File(dir, "c.json")
        val r = MeetReader(OkHttpClient(), cache, listOf(ws(a), ws(b)), waitMs = 3000).read(nowMs = 1_000_000)!!
        assertEquals(2, r.relaysAnswered)
        assertFalse(r.fromCache)
        assertEquals(listOf(good.getString("id")), r.adverts.map { it.getString("id") }) // deduped, forged dropped
        // Only REQ (with the meet/1 filter) and CLOSE went out: never EVENT.
        Thread.sleep(200)
        assertTrue(sent.isNotEmpty())
        for (m in sent) assertTrue(m, JSONArray(m).getString(0) in setOf("REQ", "CLOSE"))
        val req = sent.map(::JSONArray).first { it.getString(0) == "REQ" }
        assertEquals(Meet.FILTER.toString(), req.getJSONObject(2).toString())
        assertTrue(cache.exists())
        a.shutdown(); b.shutdown()

        // No relay answers: the cached set, for up to 24 h; then nothing.
        val dead = listOf("ws://127.0.0.1:9/")
        val cached = MeetReader(OkHttpClient(), cache, dead, waitMs = 1000).read(nowMs = 1_000_000 + MeetReader.CACHE_MS - 1)!!
        assertTrue(cached.fromCache)
        assertEquals(0, cached.relaysAnswered)
        assertEquals(listOf(good.getString("id")), cached.adverts.map { it.getString("id") })
        assertNull(MeetReader(OkHttpClient(), cache, dead, waitMs = 1000).read(nowMs = 1_000_000 + MeetReader.CACHE_MS + 1))
        assertNull(MeetReader(OkHttpClient(), null, dead, waitMs = 1000).read())
        dir.deleteRecursively()
    }

    @Test
    fun aFloodOfBigAdvertsStopsAtTheByteCap() = runBlocking<Unit> {
        val pad = "x".repeat(50_000)
        val big = (1..30).map { i ->
            JSONObject(NostrEvent.sign(Hex.decode("%064x".format(i + 100)), 1797499940, Meet.KIND, listOf(listOf("d", Meet.D_TAG)), pad).toJson())
        }
        val a = relay(big, mutableListOf())
        val r = MeetReader(OkHttpClient(), null, listOf(ws(a)), waitMs = 5000).read()!!
        assertEquals(1, r.relaysAnswered)
        assertTrue("${r.adverts.size}", r.adverts.size in 1..(MeetReader.MAX_RELAY_BYTES / 50_000))
        a.shutdown()
    }

    @Test
    fun aReadAdvertRanksAndDialsItsAddress() = runBlocking<Unit> {
        val sent = mutableListOf<String>()
        val a = relay(listOf(advert()), sent)
        val r = MeetReader(OkHttpClient(), null, listOf(ws(a)), waitMs = 3000).read()!!
        val ranked = Meet.rank(r.adverts, 1797500000, null)
        assertEquals(listOf(MeetNode(com.btcforplebs.fipssigner.Bech32.npub(Keys.xOnly(nodeSecret)), "45.0.0.9:2121")), ranked.picks)
        a.shutdown()
    }
}
