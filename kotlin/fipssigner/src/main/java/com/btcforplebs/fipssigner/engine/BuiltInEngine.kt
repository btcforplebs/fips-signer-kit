package com.btcforplebs.fipssigner.engine

import com.btcforplebs.fipssigner.FipsSignerException
import org.json.JSONArray
import org.json.JSONObject

/**
 * The built-in engine: upstream fips-mesh 0.5.4 in this process, client only,
 * no VpnService. Started by the first signer that needs it and stopped when
 * the last one closes. The library never stops an engine it did not start,
 * and it only ever starts its own.
 */
object BuiltInEngine {
    const val ENGINE = "fips-mesh 0.5.4"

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

    internal fun acquire() {
        if (!isAvailable()) throw FipsSignerException.NoMesh("the built-in engine is not in this app")
        synchronized(lock) {
            if (users == 0) {
                val code = EngineNative.nativeStart(options())
                if (code != 0) throw FipsSignerException.NoMesh("the built-in engine did not start ($code)")
                startedAtMs = System.currentTimeMillis()
            }
            users++
        }
    }

    internal fun release() {
        synchronized(lock) {
            if (users == 0) return
            users--
            if (users == 0) EngineNative.nativeStop()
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
        return o.toString()
    }
}
