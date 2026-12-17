package com.btcforplebs.fipssigner

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.async
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The NIP-46 client against an in-process fake door that answers like Amber
 * FIPS / Clave FIPS. Each negative test changes one thing about the answer and
 * must see the call fail (or time out) instead of using it.
 */
class SessionTest {
    private val signerSecret = Hex.decode("11".repeat(32))
    private val userSecret = Hex.decode("22".repeat(32))
    private val clientKey = Hex.decode("33".repeat(32))
    private val signerHex = Hex.encode(Keys.xOnly(signerSecret))
    private val userHex = Hex.encode(Keys.xOnly(userSecret))
    private val node = "npub1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkd"

    /** What the fake door does to its answer. */
    enum class Tamper { NONE, OTHER_SIGNER, BAD_SIG, OTHER_P, UNKNOWN_ID, NIP04, BAD_CONNECT, ALTER_CONTENT, OTHER_USER, SILENT, ERROR }

    inner class FakeDoor(private val tamper: (String) -> Tamper = { Tamper.NONE }, private val secret: String? = "s3cret") : Wire {
        override val incoming = Channel<String>(Channel.UNLIMITED)
        var sub = ""
        val requests = AtomicInteger()
        val methods = mutableListOf<String>()

        override fun send(text: String): Boolean {
            val a = JSONArray(text)
            when (a.getString(0)) {
                "REQ" -> sub = a.getString(1)
                "EVENT" -> answer(NostrEvent.parse(a.getJSONObject(1)))
            }
            return true
        }

        override fun close() {
            incoming.close()
        }

        private fun answer(req: NostrEvent) {
            requests.incrementAndGet()
            assertTrue(req.verifies())
            assertFalse("never NIP-04", req.content.contains("?iv="))
            val ck = Nip44.conversationKey(signerSecret, Hex.decode(req.pubkey))
            val body = JSONObject(Nip44.decrypt(req.content, ck))
            val method = body.getString("method")
            methods += method
            val params = body.getJSONArray("params")
            val t = tamper(method)
            if (t == Tamper.SILENT) return
            var result: String = when (method) {
                "connect" -> if (t == Tamper.BAD_CONNECT) "nope" else if (secret != null && params.getString(1) == secret) "ack" else "ack"
                "get_public_key" -> if (t == Tamper.OTHER_USER) Hex.encode(Keys.xOnly(Hex.decode("44".repeat(32)))) else userHex
                "sign_event" -> {
                    val u = JSONObject(params.getString(0))
                    val content = if (t == Tamper.ALTER_CONTENT) u.getString("content") + "!" else u.getString("content")
                    val key = if (t == Tamper.OTHER_USER) Hex.decode("44".repeat(32)) else userSecret
                    NostrEvent.sign(key, u.getLong("created_at"), u.getInt("kind"), NostrEvent.parseTags(u.getJSONArray("tags")), content).toJson()
                }
                "nip44_encrypt" -> Nip44.encrypt(params.getString(1), Nip44.conversationKey(userSecret, Hex.decode(params.getString(0))))
                "nip44_decrypt" -> Nip44.decrypt(params.getString(1), Nip44.conversationKey(userSecret, Hex.decode(params.getString(0))))
                else -> error(method)
            }
            val id = if (t == Tamper.UNKNOWN_ID) "ff".repeat(16) else body.getString("id")
            val reply = if (t == Tamper.ERROR) JSONObject().put("id", id).put("error", "user said no") else JSONObject().put("id", id).put("result", result)
            val content = if (t == Tamper.NIP04) "abc?iv=def" else Nip44.encrypt(reply.toString(), ck)
            val from = if (t == Tamper.OTHER_SIGNER) Hex.decode("55".repeat(32)) else signerSecret
            val pTarget = if (t == Tamper.OTHER_P) "66".repeat(32) else req.pubkey
            var ev = NostrEvent.sign(from, req.createdAt, 24133, listOf(listOf("p", pTarget)), content)
            if (t == Tamper.BAD_SIG) ev = ev.copy(sig = ev.sig.replaceRange(0, 2, if (ev.sig.startsWith("00")) "01" else "00"))
            incoming.trySend("[\"EOSE\",\"$sub\"]")
            incoming.trySend(JSONArray().put("EVENT").put(sub).put(JSONObject(ev.toJson())).toString())
        }
    }

    private val link get() = FipsSignerLink(signerHex, node, 80, emptyList(), "s3cret")

    private fun connect(door: FakeDoor, wait: kotlin.time.Duration = 5.seconds, onWaking: (() -> Unit)? = null): FipsSigner = runBlocking {
        FipsSigner.connectOver(link, clientKey, wait, onWaking, FipsTransport.BuiltIn, {}) { door }
    }

    @Test
    fun allFiveCallsWork(): Unit = runBlocking<Unit> {
        val door = FakeDoor()
        val s = connect(door)
        assertEquals(null, s.savedLink.secret)
        assertEquals(userHex, s.getPublicKey())
        val signed = JSONObject(s.signEvent("""{"kind":1,"content":"hello \"mesh\"\n</script>","tags":[["t","fips"]],"created_at":1700000000}"""))
        assertEquals(userHex, signed.getString("pubkey"))
        assertTrue(NostrEvent.parse(signed).verifies())
        val peer = Hex.encode(Keys.xOnly(Hex.decode("77".repeat(32))))
        val ct = s.nip44Encrypt(peer, "secret note")
        // The peer can read it with its own key.
        assertEquals("secret note", Nip44.decrypt(ct, Nip44.conversationKey(Hex.decode("77".repeat(32)), Hex.decode(userHex))))
        assertEquals("secret note", s.nip44Decrypt(peer, ct))
        assertEquals(listOf("connect", "get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"), door.methods)
        s.close()
    }

    @Test
    fun aReplyFromAnotherSignerIsNotUsed() = expectNoAnswer(Tamper.OTHER_SIGNER, "pubkey")

    @Test
    fun aBadSignatureIsNotUsed() = expectNoAnswer(Tamper.BAD_SIG, "signature")

    @Test
    fun aReplyForAnotherClientIsNotUsed() = expectNoAnswer(Tamper.OTHER_P, "p tag")

    @Test
    fun anUnknownIdIsNotUsed() = expectNoAnswer(Tamper.UNKNOWN_ID, "unknown id")

    @Test
    fun aNip04ReplyIsDroppedUnread() = expectNoAnswer(Tamper.NIP04, "nip04")

    private fun expectNoAnswer(t: Tamper, why: String): Unit = runBlocking<Unit> {
        val door = FakeDoor({ m -> if (m == "get_public_key") t else Tamper.NONE })
        val s = connect(door)
        try {
            FipsSignerTestHooks.withCallTimeout(s, 700.milliseconds) { s.getPublicKey() }
            fail("used a reply with $t")
        } catch (_: FipsSignerException.Timeout) {
        }
        assertEquals(1, FipsSignerTestHooks.dropped(s)[why])
        s.close()
    }

    @Test
    fun aBadConnectAnswerIsRefused() {
        try {
            connect(FakeDoor({ if (it == "connect") Tamper.BAD_CONNECT else Tamper.NONE }))
            fail()
        } catch (_: FipsSignerException.Refused) {
        }
    }

    @Test
    fun anAlteredEventIsABadReply(): Unit = runBlocking<Unit> {
        val s = connect(FakeDoor({ if (it == "sign_event") Tamper.ALTER_CONTENT else Tamper.NONE }))
        try {
            s.signEvent("""{"kind":1,"content":"x","tags":[],"created_at":1}""")
            fail()
        } catch (e: FipsSignerException.BadReply) {
            assertTrue(e.message!!.contains("not the one asked"))
        }
    }

    @Test
    fun anEventSignedByAnotherKeyIsABadReply(): Unit = runBlocking<Unit> {
        val s = connect(FakeDoor({ if (it == "sign_event") Tamper.OTHER_USER else Tamper.NONE }))
        try {
            s.signEvent("""{"kind":1,"content":"x","tags":[],"created_at":1}""")
            fail()
        } catch (e: FipsSignerException.BadReply) {
            assertTrue(e.message!!.contains("another key"))
        }
    }

    @Test
    fun aSignerErrorIsRefused(): Unit = runBlocking<Unit> {
        val s = connect(FakeDoor({ if (it == "sign_event") Tamper.ERROR else Tamper.NONE }))
        try {
            s.signEvent("""{"kind":1,"content":"x","tags":[]}""")
            fail()
        } catch (e: FipsSignerException.Refused) {
            assertTrue(e.message!!.contains("user said no"))
        }
    }

    @Test
    fun tooLargeIsAClearErrorAndNothingIsSent(): Unit = runBlocking<Unit> {
        val door = FakeDoor()
        val s = connect(door)
        s.getPublicKey()
        val before = door.requests.get()
        // 50 kB: under NIP-44 v2's 65,535 but over the door's 64 KiB frame once padded and encrypted (the ceiling is ~40 KB); 70 kB: over both.
        for (size in listOf(50_000, 70_000)) {
            try {
                s.signEvent("""{"kind":3,"content":"${"a".repeat(size)}","tags":[]}""")
                fail("sent $size")
            } catch (e: FipsSignerException.TooLarge) {
                assertTrue(e.message!!, e.message!!.contains("too large to send over FIPS") && e.message!!.contains("NIP-44 v3"))
            }
        }
        assertEquals(before, door.requests.get())
        // Just under the frame limit goes through.
        s.signEvent("""{"kind":3,"content":"${"a".repeat(30_000)}","tags":[]}""")
    }

    @Test
    fun aSleepingSignerGetsTheWakingHintOnce(): Unit = runBlocking<Unit> {
        val calls = AtomicInteger()
        val answered = AtomicInteger()
        val door = object : Wire {
            val inner = FakeDoor()
            override val incoming get() = inner.incoming
            override fun close() = inner.close()
            override fun send(text: String): Boolean {
                if (text.startsWith("[\"EVENT\"")) {
                    Thread {
                        Thread.sleep(4600)
                        answered.incrementAndGet()
                        inner.send(text)
                    }.start()
                    return true
                }
                return inner.send(text)
            }
        }
        val s = FipsSigner.connectOver(link, clientKey, 10.seconds, { calls.incrementAndGet() }, FipsTransport.BuiltIn, {}) { door }
        assertEquals(1, calls.get())
        assertEquals(1, answered.get())
        s.close()
    }

    @Test
    fun openIsRetriedUntilTheWait(): Unit = runBlocking<Unit> {
        val tries = AtomicInteger()
        val door = FakeDoor()
        val s = FipsSigner.connectOver(link, clientKey, 10.seconds, null, FipsTransport.BuiltIn, {}) {
            if (tries.incrementAndGet() < 3) throw FipsSignerException.Unreachable("not yet") else door
        }
        assertEquals(3, tries.get())
        s.close()
        try {
            FipsSigner.connectOver(link, clientKey, 1500.milliseconds, null, FipsTransport.BuiltIn, {}) { throw FipsSignerException.Unreachable("never") }
            fail()
        } catch (e: FipsSignerException.Unreachable) {
            assertTrue(e.reason == "never")
        }
    }

    @Test
    fun closeReleasesTheEngineOnce(): Unit = runBlocking<Unit> {
        val released = AtomicInteger()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, { released.incrementAndGet() }) { FakeDoor() }
        s.close()
        s.close()
        assertEquals(1, released.get())
        try {
            s.getPublicKey()
            fail()
        } catch (_: FipsSignerException.Unreachable) {
        }
    }

    @Test
    fun aClosedStreamIsReopenedAndTheCallGoesThrough(): Unit = runBlocking<Unit> {
        val first = FakeDoor()
        val second = FakeDoor()
        val opens = AtomicInteger()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
            if (opens.incrementAndGet() == 1) first else second
        }
        assertEquals(userHex, s.getPublicKey())
        // The door goes away (node restart, network switch): the stream ends.
        first.close()
        waitUntil { first.incoming.isClosedForReceive }
        delay(50)
        val signed = JSONObject(s.signEvent("""{"kind":1,"content":"after reopen","tags":[],"created_at":1700000001}"""))
        assertTrue(NostrEvent.parse(signed).verifies())
        assertEquals(2, opens.get())
        assertEquals(1, FipsSignerTestHooks.reopens(s))
        // The new stream sent its own REQ and only the call: no second connect, no secret.
        assertTrue(second.sub.isNotEmpty())
        assertEquals(listOf("sign_event"), second.methods)
        s.close()
    }

    @Test
    fun failedOpensBackOffTwoToSixtySeconds() {
        assertEquals(listOf(2, 4, 8, 16, 32, 60, 60, 60), (1..8).map { FipsSigner.backoffAfter(it).inWholeSeconds.toInt() })
    }

    @Test
    fun aReopenThatFailsWaitsBeforeTheNextTry(): Unit = runBlocking<Unit> {
        val first = FakeDoor()
        val second = FakeDoor()
        val opens = AtomicInteger()
        val failing = java.util.concurrent.atomic.AtomicBoolean(true)
        val at = java.util.Collections.synchronizedList(mutableListOf<Long>())
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
            if (opens.incrementAndGet() == 1) return@connectOver first
            at += System.currentTimeMillis()
            if (failing.get()) throw FipsSignerException.Unreachable("node restarting") else second
        }
        FipsSignerTestHooks.setBackoffUnit(s, 100.milliseconds) // 200, 400, 800 … 6000 ms
        s.getPublicKey()
        first.close()
        waitUntil { first.incoming.isClosedForReceive }
        delay(50)
        // A short call gives up when the next try is past its timeout, and says why.
        try {
            FipsSignerTestHooks.withCallTimeout(s, 300.milliseconds) { s.signEvent("""{"kind":1,"content":"x","tags":[]}""") }
            fail("signed with no stream")
        } catch (e: FipsSignerException.Unreachable) {
            assertEquals("node restarting", e.reason)
        }
        // Tries 1 and 2 (200 ms apart) fit in it; the third is 400 ms after the second.
        assertEquals(2, at.size)
        assertTrue("gap ${at[1] - at[0]}", at[1] - at[0] in 180L..380L)
        // A longer call rides the back-off until the door is back.
        failing.set(false)
        val signed = FipsSignerTestHooks.withCallTimeout(s, 3.seconds) {
            s.signEvent("""{"kind":1,"content":"back","tags":[],"created_at":1700000002}""")
        }
        assertTrue(NostrEvent.parse(JSONObject(signed)).verifies())
        assertEquals(3, at.size)
        assertTrue("gap ${at[2] - at[1]}", at[2] - at[1] >= 380L)
        assertEquals(listOf("sign_event"), second.methods)
        s.close()
    }

    @Test
    fun aSlowReopenEndsAtTheCallTimeoutAndSendsNothing(): Unit = runBlocking<Unit> {
        val first = FakeDoor()
        val late = FakeDoor()
        val opens = AtomicInteger()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
            if (opens.incrementAndGet() == 1) return@connectOver first
            delay(3000) // an open that hangs, like a 20 s OkHttp connect
            late
        }
        s.getPublicKey()
        first.close()
        waitUntil { first.incoming.isClosedForReceive }
        delay(50)
        val t0 = System.currentTimeMillis()
        try {
            FipsSignerTestHooks.withCallTimeout(s, 300.milliseconds) { s.signEvent("""{"kind":1,"content":"x","tags":[]}""") }
            fail("signed with no stream")
        } catch (_: FipsSignerException.Timeout) {
        }
        val took = System.currentTimeMillis() - t0
        assertTrue("took $took ms", took in 250L..900L)
        // The request never reached a door, and the late open counts toward the back-off.
        assertEquals(0, late.requests.get())
        assertEquals(0, first.requests.get() - 2) // connect + get_public_key only
        assertEquals(0, FipsSignerTestHooks.reopens(s))
        s.close()
    }

    /** A door whose socket died without the reader noticing: every send after [deadAfter] sends returns false. */
    inner class StaleDoor(private val deadAfter: Int) : Wire {
        val inner = FakeDoor()
        val sends = AtomicInteger()
        override val incoming get() = inner.incoming
        override fun close() = inner.close()
        override fun send(text: String): Boolean = if (sends.incrementAndGet() > deadAfter) false else inner.send(text)
    }

    @Test
    fun aRequestThatNeverLeftIsSentOnceMoreOnANewStream(): Unit = runBlocking<Unit> {
        val stale = StaleDoor(deadAfter = 3) // REQ, connect, get_public_key
        val second = FakeDoor()
        val opens = AtomicInteger()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
            if (opens.incrementAndGet() == 1) stale else second
        }
        s.getPublicKey()
        val signed = s.signEvent("""{"kind":1,"content":"retry","tags":[],"created_at":1700000003}""")
        assertTrue(NostrEvent.parse(JSONObject(signed)).verifies())
        assertEquals(2, opens.get())
        // The stale socket never carried the request; the new one carried it once.
        assertEquals(listOf("connect", "get_public_key"), stale.inner.methods)
        assertEquals(listOf("sign_event"), second.methods)
        s.close()
    }

    @Test
    fun anUnsentRequestIsRetriedOnlyOnce(): Unit = runBlocking<Unit> {
        val opens = AtomicInteger()
        val doors = mutableListOf<StaleDoor>()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
            opens.incrementAndGet()
            // The first door dies after connect + get_public_key; every later door dies after its REQ.
            StaleDoor(if (doors.isEmpty()) 3 else 1).also { doors += it }
        }
        s.getPublicKey()
        try {
            s.signEvent("""{"kind":1,"content":"x","tags":[]}""")
            fail("signed on dead sockets")
        } catch (_: FipsSignerException.Unreachable) {
        }
        assertEquals(2, opens.get())
        assertEquals(0, doors.sumOf { it.inner.methods.count { m -> m == "sign_event" } })
        s.close()
    }

    @Test
    fun aRequestThatLeftIsNotRetried(): Unit = runBlocking<Unit> {
        val door = FakeDoor({ if (it == "sign_event") Tamper.ERROR else Tamper.NONE })
        val opens = AtomicInteger()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) { opens.incrementAndGet(); door }
        try {
            s.signEvent("""{"kind":1,"content":"x","tags":[]}""")
            fail()
        } catch (_: FipsSignerException.Refused) {
        }
        assertEquals(1, opens.get())
        assertEquals(1, door.methods.count { it == "sign_event" })
        s.close()
    }

    /** Tron's case: on one thread, a request that left must never be resent because another call's send failed. */
    @Test
    fun aSentRequestIsNeverResentWhenAnotherCallsSendFails() {
        val one = java.util.concurrent.Executors.newSingleThreadExecutor()
        try {
            runBlocking(one.asCoroutineDispatcher()) {
                val inner = FakeDoor()
                var swallow = false
                var dead = false
                val door1 = object : Wire {
                    override val incoming get() = inner.incoming
                    override fun close() = inner.close()
                    override fun send(text: String): Boolean = when {
                        dead -> false
                        swallow -> true // it left; the signer just hasn't answered yet
                        else -> inner.send(text)
                    }
                }
                val door2 = FakeDoor()
                val opens = AtomicInteger()
                val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
                    if (opens.incrementAndGet() == 1) door1 else door2
                }
                s.getPublicKey()
                swallow = true
                val y = async { runCatching { s.signEvent("""{"kind":1,"content":"once","tags":[]}""") } }
                delay(100) // Y's sign_event is out on door1
                dead = true
                val peer = Hex.encode(Keys.xOnly(Hex.decode("77".repeat(32))))
                s.nip44Encrypt(peer, "hi") // X: send fails, never left, goes once more on door2
                val yr = y.await()
                assertTrue("Y: ${yr.exceptionOrNull()}", yr.exceptionOrNull() is FipsSignerException.Unreachable)
                assertEquals(listOf("nip44_encrypt"), door2.methods)
                s.close()
            }
        } finally {
            one.shutdown()
        }
    }

    @Test
    fun bothClientsPingSoASilentDropIsNoticed() {
        assertEquals(15_000, FipsSigner.httpClient().build().pingIntervalMillis)
    }

    @Test
    fun afterCloseNothingIsReopened(): Unit = runBlocking<Unit> {
        val opens = AtomicInteger()
        val door = FakeDoor()
        val s = FipsSigner.connectOver(link, clientKey, 5.seconds, null, FipsTransport.BuiltIn, {}) {
            opens.incrementAndGet()
            door
        }
        door.close()
        s.close()
        try {
            s.getPublicKey()
            fail()
        } catch (_: FipsSignerException.Unreachable) {
        }
        assertEquals(1, opens.get())
    }

    private suspend fun waitUntil(f: () -> Boolean) {
        val end = System.currentTimeMillis() + 2000
        while (!f()) {
            if (System.currentTimeMillis() > end) fail("timed out waiting")
            delay(10)
        }
    }
}
