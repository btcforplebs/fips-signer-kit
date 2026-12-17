package com.btcforplebs.fipssigner

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration

/**
 * A NIP-46 client on one [Wire] (docs/CONTRACT.md sections 3-5). NIP-44 v2
 * only; every reply is checked before it is used (audit N4).
 */
internal class Nip46Session(
    private val wire: Wire,
    private val clientSecret: ByteArray,
    private val signerPubkey: String,
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    val clientPubkey: String = Hex.encode(Keys.xOnly(clientSecret))
    private val conversationKey = Nip44.conversationKey(clientSecret, Hex.decode(signerPubkey))
    private val subId = Hex.encode(Keys.randomBytes(8))
    private val pending = ConcurrentHashMap<String, CompletableDeferred<String>>()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var closedWith: FipsSignerException? = null
    private val reader: Job

    /** Replies dropped by a check, by reason. For tests and the sample's debug line. */
    val dropped = ConcurrentHashMap<String, Int>()

    init {
        val filter = JSONObject().put("kinds", JSONArray().put(24133)).put("#p", JSONArray().put(clientPubkey)).put("since", now() - 10)
        wire.send(JSONArray().put("REQ").put(subId).put(filter).toString())
        reader = scope.launch {
            try {
                for (frame in wire.incoming) handle(frame)
                fail(FipsSignerException.Unreachable("the signer closed the connection"))
            } catch (e: FipsSignerException) {
                fail(e)
            } catch (e: Exception) {
                fail(FipsSignerException.Unreachable(e.javaClass.simpleName))
            }
        }
    }

    /**
     * Sends [method] and waits up to [timeout] for its answer. [onWaking]
     * runs once if nothing came back after 4 s.
     */
    suspend fun call(method: String, params: List<String>, timeout: Duration, onWaking: (() -> Unit)? = null): String {
        closedWith?.let { throw it }
        val id = Hex.encode(Keys.randomBytes(16))
        val plaintext = JSONObject().put("id", id).put("method", method).put("params", JSONArray(params)).toString()
        val plainBytes = plaintext.toByteArray(Charsets.UTF_8).size
        if (plainBytes > Nip44.MAX_PLAINTEXT) throw FipsSignerException.TooLarge(plainBytes, Nip44.MAX_PLAINTEXT)
        val event = NostrEvent.sign(clientSecret, now(), 24133, listOf(listOf("p", signerPubkey)), Nip44.encrypt(plaintext, conversationKey))
        val frame = "[\"EVENT\",${event.toJson()}]"
        val frameBytes = frame.toByteArray(Charsets.UTF_8).size
        if (frameBytes > MAX_OUTBOUND_FRAME) throw FipsSignerException.TooLarge(frameBytes, MAX_OUTBOUND_FRAME)

        val answer = CompletableDeferred<String>()
        pending[id] = answer
        val hint = onWaking?.let { cb -> scope.launch { delay(WAKING_HINT_MS); if (answer.isActive) cb() } }
        try {
            if (!wire.send(frame)) {
                throw FipsSignerException.Unreachable((closedWith as? FipsSignerException.Unreachable)?.reason ?: "the connection is closed", sent = false)
            }
            val raw = withTimeoutOrNull(timeout) { answer.await() } ?: throw FipsSignerException.Timeout()
            val o = JSONObject(raw)
            val error = o.optString("error", "")
            if (error.isNotEmpty()) throw FipsSignerException.Refused(error)
            if (!o.has("result")) throw FipsSignerException.BadReply("no result")
            return o.getString("result")
        } finally {
            hint?.cancel()
            pending.remove(id)
        }
    }

    private fun handle(frame: String) {
        val a = try { JSONArray(frame) } catch (_: Exception) { return drop("not json") }
        if (a.optString(0) != "EVENT" || a.optString(1) != subId) return // OK, EOSE, NOTICE, other subs
        val ev = try { NostrEvent.parse(a.getJSONObject(2)) } catch (_: Exception) { return drop("bad event") }
        if (ev.kind != 24133) return drop("kind")
        if (ev.pubkey != signerPubkey) return drop("pubkey")
        if (ev.tags.none { it.size >= 2 && it[0] == "p" && it[1] == clientPubkey }) return drop("p tag")
        if (!ev.verifies()) return drop("signature")
        if (ev.content.contains("?iv=")) return drop("nip04")
        val plain = try { Nip44.decrypt(ev.content, conversationKey) } catch (_: Exception) { return drop("decrypt") }
        val o = try { JSONObject(plain) } catch (_: Exception) { return drop("payload") }
        val id = o.optString("id", "")
        val waiter = pending[id] ?: return drop("unknown id")
        if (o.optString("result") == "auth_url") return drop("auth_url")
        waiter.complete(plain)
    }

    private fun drop(why: String) {
        dropped.merge(why, 1, Int::plus)
    }

    private fun fail(e: FipsSignerException) {
        if (closedWith == null) closedWith = e
        for (p in pending.values) p.completeExceptionally(e)
    }

    val isOpen: Boolean get() = closedWith == null

    fun close() {
        fail(FipsSignerException.Unreachable("closed"))
        wire.close()
        scope.cancel()
    }

    companion object {
        const val MAX_OUTBOUND_FRAME = 65536
        const val WAKING_HINT_MS = 4000L
    }
}
