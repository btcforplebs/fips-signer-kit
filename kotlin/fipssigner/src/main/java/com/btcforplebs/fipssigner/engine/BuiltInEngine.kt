package com.btcforplebs.fipssigner.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import com.btcforplebs.fipssigner.FipsSignerException
import com.btcforplebs.fipssigner.Hex
import com.btcforplebs.fipssigner.meet.Meet
import com.btcforplebs.fipssigner.meet.MeetDialer
import com.btcforplebs.fipssigner.meet.MeetNode
import com.btcforplebs.fipssigner.meet.MeetReader
import com.btcforplebs.fipssigner.meet.MeetSkipList
import com.btcforplebs.fipssigner.meet.MeshControl
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.OkHttpClient
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * The built-in engine: upstream fips-mesh 0.5.4 in this process, client only,
 * no VpnService. Started by the first signer that needs it and stopped when
 * the last one closes. The library never stops an engine it did not start,
 * and it only ever starts its own.
 */
object BuiltInEngine {
    const val ENGINE = "fips-mesh 0.5.4"

    /**
     * How the engine runs. Read when it starts.
     *
     * @param keepNodeKey keep the node key across restarts (same npub every
     *   run; a signer's door binds to it). Off: a new npub each start.
     * @param meet find a public meeting node with meet/1 (docs/MEET.md) and
     *   link to 2 of them, besides the public seeds. Re-run on start, on a
     *   network change, and when both meeting links are lost.
     */
    data class Setup(val keepNodeKey: Boolean = false, val meet: Boolean = false)

    /** One meet/1 run, for an app's timings screen. Times are wall-clock ms. */
    data class MeetReport(
        val why: String,
        val startedAtMs: Long,
        val readMs: Long,
        val relaysAnswered: Int,
        val fromCache: Boolean,
        val candidates: Int,
        val tries: List<MeetNode>,
        val up: List<String>,
        val doneAtMs: Long,
        val error: String? = null,
    )

    @Volatile private var setup = Setup()
    @Volatile private var appContext: Context? = null

    /** Sets how the engine runs; takes effect at the next start. */
    fun configure(context: Context, setup: Setup) {
        appContext = context.applicationContext
        this.setup = setup
    }

    /** Called (off the main thread) after every meet/1 run. */
    @Volatile var onMeet: ((MeetReport) -> Unit)? = null

    /** The last meet/1 run, or null. */
    @Volatile var lastMeet: MeetReport? = null
        private set

    /** npubs meet/1 leaves out. [MeetSkipList.pinned] is the debug toggle for a forced disagreement. */
    val meetSkip = MeetSkipList()

    /** Keeps the engine running (for example to time a cold link) until the handle is closed. */
    fun hold(): AutoCloseable {
        acquire()
        var open = true
        return AutoCloseable { if (open) { open = false; release() } }
    }

    /** Forgets the kept node key: the next start has a new npub. */
    fun resetNodeKey(context: Context) {
        keyStore(context.applicationContext).reset()
    }

    /** Test-only peers (an IP literal each), used instead of the public nodes. Read when the engine starts. */
    @Volatile internal var testPeers: List<Pair<String, String>> = emptyList()

    /**
     * Tests only: dial these peers (`npub` to `ip:port`) instead of the public
     * nodes. Refused in an app that is not debuggable, so a release build
     * always uses the public nodes.
     */
    fun useTestPeers(context: android.content.Context, peers: List<Pair<String, String>>) {
        check(context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) { "test peers are for debuggable builds only" }
        testPeers = peers
    }

    private val lock = Any()
    private var users = 0
    @Volatile private var loaded: Boolean? = null
    @Volatile internal var startedAtMs = 0L
        private set

    /** Whether the native library is in this app (it ships in the AAR for arm64-v8a and x86_64). */
    fun isAvailable(): Boolean = loaded ?: synchronized(lock) {
        loaded ?: runCatching { System.loadLibrary("fips_signer_engine") }.isSuccess.also { loaded = it }
    }

    /** The engine's status JSON: running, engine, npub, uptime_s, dials. */
    fun statusJson(): String = if (isAvailable()) EngineNative.nativeStatusJson() else "{\"running\":false}"

    /**
     * The node's peers with a link up (control `show_peers`: npub,
     * transport_addr, connectivity, is_parent, last_seen_ms, …), or null
     * when the engine runs without meet (no control socket) or is stopped.
     */
    fun peers(): JSONArray? {
        if (!isAvailable()) return null
        val r = EngineNative.nativeControl("show_peers", "")
        if (r.startsWith("error:")) return null
        val o = runCatching { JSONObject(r) }.getOrNull() ?: return null
        if (o.optString("status") != "ok") return null
        return o.optJSONObject("data")?.optJSONArray("peers")
    }

    internal fun acquire() {
        if (!isAvailable()) throw FipsSignerException.NoMesh("the built-in engine is not in this app")
        synchronized(lock) {
            if (users == 0) {
                val code = EngineNative.nativeStart(options())
                if (code != 0) throw FipsSignerException.NoMesh("the built-in engine did not start ($code)")
                startedAtMs = System.currentTimeMillis()
                if (setup.meet && appContext != null) startMeet(appContext!!)
            }
            users++
        }
    }

    internal fun release() {
        synchronized(lock) {
            if (users == 0) return
            users--
            if (users == 0) {
                stopMeet()
                EngineNative.nativeStop()
            }
        }
    }

    /** The loopback URL for the signer's door. A secret: never log it. */
    internal fun dial(npub: String, port: Int): String {
        val r = EngineNative.nativeDial(npub, port)
        if (r.startsWith("ws://127.0.0.1:")) return r
        val code = r.removePrefix("error:")
        throw when (code) {
            "-2" -> FipsSignerException.NoMesh("the built-in engine is not running")
            "-4" -> FipsSignerException.Unreachable("the engine could not look up the signer's node")
            else -> FipsSignerException.Unreachable("the engine could not dial ($code)")
        }
    }

    internal fun options(): String {
        val peers = testPeers
        val o = JSONObject().put("public_seeds", peers.isEmpty())
        if (peers.isNotEmpty()) o.put("test_peers", JSONArray(peers.map { (n, a) -> JSONObject().put("npub", n).put("addr", a) }))
        val ctx = appContext
        if (ctx != null && setup.keepNodeKey) {
            val k = keyStore(ctx).loadOrCreate()
            o.put("node_key", Hex.encode(k))
            k.fill(0)
        }
        if (ctx != null && setup.meet) controlSocket(ctx)?.let { o.put("control_socket", it.path) }
        return o.toString()
    }

    private fun keyStore(ctx: Context) = NodeKeyStore(File(ctx.noBackupFilesDir, "fipssigner/node_key.bin"), KeystoreSeal())

    /** In the app's private no-backup dir; null when the path is too long for a Unix socket. */
    private fun controlSocket(ctx: Context): File? =
        File(ctx.noBackupFilesDir, "fipssigner/ctl.sock").takeIf { it.path.toByteArray().size < 100 }

    // ── meet/1 ──────────────────────────────────────────────────────────

    private var meetScope: CoroutineScope? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private val meetLock = Mutex()

    private val control = object : MeshControl {
        override fun connect(node: MeetNode): Boolean {
            val p = JSONObject().put("npub", node.npub).put("address", node.addr).put("transport", "udp").toString()
            val r = EngineNative.nativeControl("connect", p)
            return !r.startsWith("error:") && runCatching { JSONObject(r).optString("status") == "ok" }.getOrDefault(false)
        }

        override fun disconnect(npub: String) {
            EngineNative.nativeControl("disconnect", JSONObject().put("npub", npub).toString())
        }

        override fun linked(): Set<String> {
            val a = peers() ?: return emptySet()
            return (0 until a.length()).mapNotNull { a.optJSONObject(it)?.optString("npub")?.takeIf(String::isNotEmpty) }.toSet()
        }
    }

    private fun startMeet(ctx: Context) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        meetScope = scope
        val http = OkHttpClient.Builder().connectTimeout(5, TimeUnit.SECONDS).build()
        val reader = MeetReader(http, File(ctx.noBackupFilesDir, "fipssigner/meet_adverts.json"))
        val run: (String) -> Job = { why -> scope.launch { meetLock.withLock { runMeet(why, reader) } } }
        run("start")
        // Both meeting links lost: run again. Checked every 10 s.
        scope.launch {
            while (isActive) {
                delay(10_000)
                val up = lastMeet?.up.orEmpty()
                if (up.isNotEmpty() && control.linked().none { it in up }) run("both links lost").join()
            }
        }
        // A network change (Wi-Fi to cellular and back): run again; links still up are kept.
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        if (cm != null) {
            var first = true
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (first) { first = false; return }
                    run("network change")
                }
            }
            runCatching { cm.registerDefaultNetworkCallback(cb) }.onSuccess { netCallback = cb }
        }
    }

    private fun stopMeet() {
        meetScope?.let { it.coroutineContext[Job]?.cancel() }
        meetScope = null
        val ctx = appContext
        val cb = netCallback
        netCallback = null
        if (ctx != null && cb != null) runCatching { ctx.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
    }

    private suspend fun runMeet(why: String, reader: MeetReader) {
        val t0 = System.currentTimeMillis()
        val report = try {
            val read = reader.read()
            if (read == null) {
                MeetReport(why, t0, System.currentTimeMillis() - t0, 0, false, 0, emptyList(), emptyList(), System.currentTimeMillis(), "Can't find a meeting node")
            } else {
                val self = runCatching { JSONObject(statusJson()).optString("npub") }.getOrNull()
                val ranked = Meet.rank(read.adverts, System.currentTimeMillis() / 1000, self, meetSkip.current(System.currentTimeMillis()))
                val up = MeetDialer(control, meetSkip).dial(ranked.tries)
                MeetReport(why, t0, read.ms, read.relaysAnswered, read.fromCache, ranked.order.size, ranked.tries, up, System.currentTimeMillis())
            }
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            MeetReport(why, t0, 0, 0, false, 0, emptyList(), emptyList(), System.currentTimeMillis(), e.javaClass.simpleName)
        }
        lastMeet = report
        runCatching { onMeet?.invoke(report) }
    }
}
