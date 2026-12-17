package com.btcforplebs.fipssigner

import android.content.Context
import com.btcforplebs.fipssigner.engine.BuiltInEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.json.JSONObject
import java.io.Closeable
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A NIP-46 signer reached over FIPS: Clave FIPS on an iPhone, Amber FIPS on
 * an Android phone, or any door that speaks docs/CONTRACT.md.
 *
 * ```kotlin
 * val link = FipsSignerLink.parse(pasted)
 * val signer = FipsSigner.connect(context, link, clientKey = myAppKey) { showWakingHint() }
 * saveLink(signer.savedLink)                 // no secret in it
 * val pubkey = signer.getPublicKey()
 * val signed = signer.signEvent("""{"kind":1,"content":"hi","tags":[]}""")
 * signer.close()
 * ```
 *
 * If the stream to the door closes (the signer's node restarted, a network
 * switch, an idle drop), the next call opens a new one and sends its request
 * there: the door already knows this client key, so there is no new
 * `connect` and no secret. A failed open waits 2, 4, 8 … 60 s before the next
 * one (login spec §1.5); a call that can't get a stream before its own
 * timeout fails with [FipsSignerException.Unreachable] (or what the open
 * threw), and a later call tries again. An open counts against the call's
 * timeout: one that runs past it is cancelled, counts as a failed open, and
 * the request is never sent. A call already in flight when the stream closes
 * fails; it is not re-sent (a resend would prompt or sign twice).
 */
class FipsSigner private constructor(
    @Volatile private var session: Nip46Session,
    link: FipsSignerLink,
    /** Which way this signer was reached: [FipsTransport.Vpn] or [FipsTransport.BuiltIn]. */
    val path: FipsTransport,
    private val onClose: () -> Unit,
    private val clientKey: ByteArray,
    private val open: suspend () -> Wire,
) : Closeable {
    /** The link to store: no secret (audit N7). */
    val savedLink: FipsSignerLink = link.withoutSecret()

    @Volatile private var userPubkey: String? = null
    @Volatile internal var callTimeout: Duration = CALL_TIMEOUT
    internal val droppedReplies: Map<String, Int> get() = session.dropped
    @Volatile private var closed = false

    private val signerPubkey = link.signerPubkey
    private val reopenLock = Mutex()
    /** Failed opens in a row since the stream last closed; 0 when it is open. */
    @Volatile private var failures = 0
    /** Wall time (ms) before which no new open is tried. */
    @Volatile private var nextOpenAt = 0L
    @Volatile private var lastOpenError: FipsSignerException? = null
    /** Scales the back-off (1 s in use); tests shrink it. */
    @Volatile internal var backoffUnit: Duration = 1.seconds
    /** Streams opened after the first one. */
    @Volatile internal var reopens = 0

    /** The open session, reopening the stream if it closed. Waits no later than [deadline] (ms). */
    private suspend fun live(deadline: Long): Nip46Session {
        while (true) {
            if (closed) throw FipsSignerException.Unreachable("closed")
            val current = session
            if (current.isOpen) return current
            val now = System.currentTimeMillis()
            if (now < nextOpenAt) {
                // Backing off: wait for the next try if it comes before this call's timeout.
                if (nextOpenAt > deadline) throw lastOpenError ?: FipsSignerException.Unreachable("the signer closed the connection")
                delay(nextOpenAt - now)
                continue
            }
            // Neither waiting for another caller's open nor this open may run past the call's timeout.
            // Decide on a flag, not the block's result: the timeout can fire after lock() returned,
            // and a lock taken then must still reach the finally that releases it.
            var locked = false
            withTimeoutOrNull(deadline - System.currentTimeMillis()) { reopenLock.lock(); locked = true }
            if (!locked) throw FipsSignerException.Timeout()
            try {
                if (closed || session.isOpen || System.currentTimeMillis() < nextOpenAt) continue
                try {
                    // An open past the timeout is cancelled (OkHttp cancels the socket), so no stream is
                    // half-built, and it counts as a failed open for the back-off.
                    var opened: Wire? = null
                    withTimeoutOrNull(deadline - System.currentTimeMillis()) { opened = open() }
                    // An open that finished as the timeout fired is still used; call() then sees no time left.
                    val wire = SendTracked(opened ?: throw FipsSignerException.Timeout())
                    val fresh = Nip46Session(wire, clientKey, signerPubkey)
                    val old = session
                    session = fresh
                    old.close()
                    // close() may have run while this stream was opening.
                    if (closed) fresh.close()
                    failures = 0
                    nextOpenAt = 0
                    lastOpenError = null
                    reopens++
                } catch (e: FipsSignerException) {
                    failures++
                    lastOpenError = e
                    nextOpenAt = System.currentTimeMillis() + backoffAfter(failures, backoffUnit).inWholeMilliseconds
                    if (e is FipsSignerException.Timeout) throw e
                }
            } finally {
                reopenLock.unlock()
            }
        }
    }

    private suspend fun call(method: String, params: List<String>): String {
        val deadline = System.currentTimeMillis() + callTimeout.inWholeMilliseconds
        var retried = false
        while (true) {
            val s = live(deadline)
            val left = deadline - System.currentTimeMillis()
            // Never send a request the app has already given up on: the signer would prompt for it or sign it.
            if (left <= 0) throw FipsSignerException.Timeout()
            SendTracked.lastSendFailed.set(false)
            try {
                return s.call(method, params, left.milliseconds)
            } catch (e: FipsSignerException) {
                // The socket was already gone but the session's reader hadn't seen it yet: the
                // request never left, so a new stream and one more send can't sign it twice.
                if (retried || !SendTracked.lastSendFailed.get()) throw e
                retried = true
                if (session === s) s.close()
            }
        }
    }

    /** The user's pubkey, 64 lower-case hex (audit N5). */
    suspend fun getPublicKey(): String {
        userPubkey?.let { return it }
        val r = call("get_public_key", emptyList())
        if (!Hex.isLowerHex(r, 32)) throw FipsSignerException.BadReply("get_public_key did not answer a pubkey")
        userPubkey = r
        return r
    }

    /**
     * Signs [unsignedJson] (`kind`, `content`, `tags`, optional `created_at`)
     * and returns the signed event JSON. The answer is checked: id, signature,
     * pubkey, and that kind, content, tags and created_at are what was asked.
     */
    suspend fun signEvent(unsignedJson: String): String {
        val want = try { JSONObject(unsignedJson) } catch (_: Exception) { throw IllegalArgumentException("unsignedJson is not a JSON object") }
        val kind = want.getInt("kind")
        val content = want.optString("content", "")
        val tags = want.optJSONArray("tags")?.let { NostrEvent.parseTags(it) } ?: emptyList()
        val createdAt = if (want.has("created_at")) want.getLong("created_at") else System.currentTimeMillis() / 1000
        val pubkey = getPublicKey()
        val request = "{\"kind\":$kind,\"content\":${NostrEvent.q(content)},\"tags\":${NostrEvent.tagsJson(tags)},\"created_at\":$createdAt}"
        val raw = call("sign_event", listOf(request))
        val ev = try { NostrEvent.parse(JSONObject(raw)) } catch (_: Exception) { throw FipsSignerException.BadReply("sign_event did not answer an event") }
        if (!ev.verifies()) throw FipsSignerException.BadReply("the signed event's id or signature is wrong")
        if (ev.pubkey != pubkey) throw FipsSignerException.BadReply("the event was signed by another key")
        if (ev.kind != kind || ev.content != content || ev.tags != tags || ev.createdAt != createdAt) {
            throw FipsSignerException.BadReply("the signed event is not the one asked for")
        }
        return ev.toJson()
    }

    /** NIP-44 v2 encryption to [peerPubkey] (64 hex) by the user's key, done on the signer. */
    suspend fun nip44Encrypt(peerPubkey: String, plaintext: String): String {
        require(Hex.isLowerHex(peerPubkey, 32)) { "peerPubkey must be 64 lower-case hex" }
        return call("nip44_encrypt", listOf(peerPubkey, plaintext))
    }

    /** NIP-44 v2 decryption of [payload] from [peerPubkey], done on the signer. */
    suspend fun nip44Decrypt(peerPubkey: String, payload: String): String {
        require(Hex.isLowerHex(peerPubkey, 32)) { "peerPubkey must be 64 lower-case hex" }
        return call("nip44_decrypt", listOf(peerPubkey, payload))
    }

    /** Drops the session and the spent secret, and the built-in engine if this was its last user. */
    override fun close() {
        if (closed) return
        closed = true
        session.close()
        onClose()
    }

    companion object {
        /** Every call after connect waits this long. */
        val CALL_TIMEOUT: Duration = 60.seconds

        /**
         * Both paths' OkHttp setup. The ping makes a silent drop (a NAT or path change with no
         * FIN, common on cellular) fail the socket within ~15 s, so the next call reopens it
         * instead of waiting out its timeout on a dead stream.
         */
        internal fun httpClient(): OkHttpClient.Builder = OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .pingInterval(PING_INTERVAL_S, TimeUnit.SECONDS)

        internal const val PING_INTERVAL_S = 15L

        /** Wait after the [failures]-th failed open in a row: 2, 4, 8, 16, 32, then 60 units. */
        internal fun backoffAfter(failures: Int, unit: Duration = 1.seconds): Duration =
            unit * (if (failures >= 6) 60 else 1 shl failures.coerceAtLeast(1))

        /**
         * Reaches the signer in [link] and runs NIP-46 `connect`.
         *
         * @param clientKey this app's NIP-46 client secret key (32 bytes), not the user's key.
         * @param wait how long the first answer may take; a locked phone can take ~40 s to wake.
         * @param onWaking called once if the signer has not answered after 4 s.
         */
        suspend fun connect(
            context: Context,
            link: FipsSignerLink,
            clientKey: ByteArray,
            transport: FipsTransport = FipsTransport.Auto,
            wait: Duration = 120.seconds,
            onWaking: (() -> Unit)? = null,
        ): FipsSigner = withContext(Dispatchers.IO) {
            val path = when (transport) {
                FipsTransport.Auto -> when {
                    FipsVpn.usable(context) -> FipsTransport.Vpn
                    BuiltInEngine.isAvailable() -> FipsTransport.BuiltIn
                    else -> throw FipsSignerException.NoMesh("turn on \"Let other apps use this node\" in the FIPS app")
                }
                FipsTransport.Vpn -> {
                    if (!FipsVpn.usable(context)) throw FipsSignerException.NoMesh("the FIPS app's VPN is not on")
                    FipsTransport.Vpn
                }
                FipsTransport.BuiltIn -> FipsTransport.BuiltIn
            }
            when (path) {
                FipsTransport.Vpn -> {
                    val client = vpnClient(link)
                    connectOver(link, clientKey, wait, onWaking, path, {}) { OkHttpWire.open(client, "ws://${link.node}.fips:${link.port}/") }
                }
                else -> {
                    BuiltInEngine.acquire()
                    try {
                        val client = httpClient().build()
                        connectOver(link, clientKey, wait, onWaking, path, BuiltInEngine::release) {
                            OkHttpWire.open(client, BuiltInEngine.dial(link.node, link.port))
                        }
                    } catch (e: Throwable) {
                        BuiltInEngine.release()
                        throw e
                    }
                }
            }
        }

        /**
         * OkHttp for the VPN path: `<npub>.fips` must resolve to that npub's own
         * fd00::/8 address, or nothing is dialed (a resolver that is not the
         * FIPS app's could answer anything).
         */
        private fun vpnClient(link: FipsSignerLink): OkHttpClient {
            val want = Bech32.fipsAddress(link.node) ?: throw FipsSignerException.BrokenLink("fips node is not a valid npub")
            return httpClient()
                .dns(object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> {
                        val got = Dns.SYSTEM.lookup(hostname)
                        if (got.none { it == want }) throw java.net.UnknownHostException("not the node's mesh address")
                        return listOf(want)
                    }
                })
                .build()
        }

        /** The transport-free part: open (retrying until [wait]), then NIP-46 connect. Unit-tested on the JVM. */
        internal suspend fun connectOver(
            link: FipsSignerLink,
            clientKey: ByteArray,
            wait: Duration,
            onWaking: (() -> Unit)?,
            path: FipsTransport,
            onClose: () -> Unit,
            open: suspend () -> Wire,
        ): FipsSigner {
            require(clientKey.size == 32) { "clientKey must be 32 bytes" }
            val deadline = System.currentTimeMillis() + wait.inWholeMilliseconds
            var waking = onWaking
            val startedAt = System.currentTimeMillis()
            var wire: Wire? = null
            var last: FipsSignerException = FipsSignerException.Timeout()
            while (wire == null) {
                try {
                    wire = open()
                } catch (e: FipsSignerException) {
                    if (e is FipsSignerException.NoMesh || e is FipsSignerException.BrokenLink) throw e
                    last = e
                    // A sleeping phone or a mesh path still forming: try again.
                    if (waking != null && System.currentTimeMillis() - startedAt >= Nip46Session.WAKING_HINT_MS) {
                        waking()
                        waking = null
                    }
                    if (System.currentTimeMillis() + 1000 >= deadline) throw last
                    delay(1000)
                }
            }
            val session = Nip46Session(SendTracked(wire), clientKey, link.signerPubkey)
            try {
                val left = (deadline - System.currentTimeMillis()).coerceAtLeast(5000)
                val answer = session.call("connect", listOf(link.signerPubkey, link.secret ?: ""), left.milliseconds, waking)
                if (answer != "ack" && (link.secret == null || answer != link.secret)) {
                    throw FipsSignerException.Refused("connect answered something other than ack")
                }
            } catch (e: Throwable) {
                session.close()
                throw e
            }
            return FipsSigner(session, link, path, onClose, clientKey.copyOf(), open)
        }
    }
}

/**
 * Records on the calling thread whether this wire's last send left. Nip46Session.call
 * sends and then throws with no suspension in between, so the flag read right after
 * the throw belongs to that call.
 */
private class SendTracked(private val inner: Wire) : Wire {
    override val incoming get() = inner.incoming
    override fun send(text: String): Boolean = inner.send(text).also { lastSendFailed.set(!it) }
    override fun close() = inner.close()

    companion object {
        val lastSendFailed: ThreadLocal<Boolean> = ThreadLocal.withInitial { false }
    }
}
