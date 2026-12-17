package com.btcforplebs.fipssigner.meet

import com.btcforplebs.fipssigner.NostrEvent
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** What one advert read gave: the events, how many relays answered, and whether they came from the cache. */
data class MeetRead(val adverts: List<JSONObject>, val relaysAnswered: Int, val fromCache: Boolean, val ms: Long)

/**
 * Step 1 of meet/1: REQ the advert filter from [relays] in parallel, up to
 * [waitMs] each, then go with whatever arrived. Only REQ and CLOSE are ever
 * sent (never EVENT). Events whose id or signature does not check are
 * dropped here. When no relay answers, the last good set is used for at most
 * 24 h ([cacheFile]); with no cache either, the read is null.
 */
class MeetReader(
    private val client: OkHttpClient,
    private val cacheFile: File?,
    private val relays: List<String> = Meet.RELAYS,
    private val waitMs: Long = 5000,
) {
    suspend fun read(nowMs: Long = System.currentTimeMillis()): MeetRead? {
        val t0 = System.currentTimeMillis()
        val per = coroutineScope { relays.map { url -> async { readOne(url) } }.awaitAll() }
        val answered = per.count { it != null }
        val ms = System.currentTimeMillis() - t0
        if (answered > 0) {
            val byId = LinkedHashMap<String, JSONObject>()
            for (list in per) list?.forEach { byId.putIfAbsent(it.getString("id"), it) }
            val events = byId.values.toList()
            saveCache(events, nowMs)
            return MeetRead(events, answered, false, ms)
        }
        val cached = loadCache(nowMs) ?: return null
        return MeetRead(cached, 0, true, ms)
    }

    /** One relay: the checked events before EOSE (or the wait), or null when it never answered. */
    private suspend fun readOne(url: String): List<JSONObject>? {
        val inbox = Channel<String>(Channel.UNLIMITED)
        val sub = "meet1"
        val ws = client.newWebSocket(
            Request.Builder().url(url).build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    webSocket.send(JSONArray().put("REQ").put(sub).put(Meet.FILTER).toString())
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    if (text.length <= MAX_FRAME) inbox.trySend(text)
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    inbox.close()
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    inbox.close()
                }
            },
        )
        val got = ArrayList<JSONObject>()
        var answered = false
        var bytes = 0
        withTimeoutOrNull(waitMs) {
            for (text in inbox) {
                val msg = try { JSONArray(text) } catch (_: Exception) { continue }
                when (msg.optString(0)) {
                    "EVENT" -> {
                        if (msg.optString(1) != sub) continue
                        val o = msg.optJSONObject(2) ?: continue
                        answered = true
                        bytes += text.length
                        if (bytes > MAX_RELAY_BYTES) break // a flood of big adverts: keep what came first
                        if (got.size < MAX_EVENTS && checks(o)) got.add(o)
                    }
                    "EOSE" -> if (msg.optString(1) == sub) {
                        answered = true
                        break
                    }
                }
            }
        }
        ws.send(JSONArray().put("CLOSE").put(sub).toString())
        ws.close(1000, null)
        return if (answered) got else null
    }

    private fun checks(o: JSONObject): Boolean = try {
        NostrEvent.parse(o).verifies()
    } catch (_: Exception) {
        false
    }

    private fun saveCache(events: List<JSONObject>, nowMs: Long) {
        val f = cacheFile ?: return
        if (events.isEmpty()) return
        runCatching {
            f.parentFile?.mkdirs()
            val tmp = File(f.path + ".tmp")
            tmp.writeText(JSONObject().put("saved_ms", nowMs).put("events", JSONArray(events)).toString())
            tmp.renameTo(f)
        }
    }

    private fun loadCache(nowMs: Long): List<JSONObject>? {
        val f = cacheFile ?: return null
        return runCatching {
            val o = JSONObject(f.readText())
            val age = nowMs - o.getLong("saved_ms")
            if (age < 0 || age > CACHE_MS) return null
            val a = o.getJSONArray("events")
            (0 until a.length()).map { a.getJSONObject(it) }.filter(::checks)
        }.getOrNull()
    }

    companion object {
        const val CACHE_MS = 24L * 3600 * 1000
        private const val MAX_FRAME = 65536
        private const val MAX_EVENTS = 5000

        /** Per relay; ~770 real adverts were about 0.5 MB on 2026-12-17. */
        internal const val MAX_RELAY_BYTES = 1_048_576
    }
}
