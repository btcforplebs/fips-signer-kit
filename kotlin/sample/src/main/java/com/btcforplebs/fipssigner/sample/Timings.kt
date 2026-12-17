package com.btcforplebs.fipssigner.sample

import android.content.Context
import android.util.Log
import com.btcforplebs.fipssigner.engine.BuiltInEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * The 5G test's numbers (PLANS 5G §4c): every measured step as a row in
 * `timings-<run>.csv`, and the link list every 10 s in `links-<run>.csv`
 * (L8). Both files are in the app's external files dir, so
 * `adb pull /sdcard/Android/data/<app>/files/` gets them without root;
 * Export shares them as text.
 */
object Timings {
    data class Row(val atMs: Long, val step: String, val ms: Long?, val ok: Boolean, val detail: String)

    const val LINK_LOG_MS = 10_000L
    private const val TAG = "FipsTimings"

    private lateinit var dir: File
    private lateinit var run: String
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var linkLog: Job? = null
    private val rows = ArrayList<Row>()
    @Volatile var listener: (() -> Unit)? = null

    /** When the cold-link hold started, for T_link. */
    @Volatile var holdStartMs = 0L

    val timingsFile get() = File(dir, "timings-$run.csv")
    val linksFile get() = File(dir, "links-$run.csv")

    fun init(ctx: Context) {
        dir = ctx.getExternalFilesDir(null) ?: ctx.filesDir
        run = stamp(System.currentTimeMillis()).replace(":", "").replace("-", "").take(15)
        if (!timingsFile.exists()) timingsFile.writeText("time_utc,unix_ms,step,ms,ok,detail\n")
        if (!linksFile.exists()) linksFile.writeText("time_utc,unix_ms,node_npub,peer_npub,transport_addr,connectivity,is_parent,last_seen_ms,meet_link\n")
        startLinkLog()
    }

    @Synchronized fun rows(): List<Row> = rows.toList()

    fun record(step: String, ms: Long?, ok: Boolean, detail: String = "") {
        val r = Row(System.currentTimeMillis(), step, ms, ok, detail)
        synchronized(this) { rows += r }
        timingsFile.appendText(listOf(stamp(r.atMs), r.atMs.toString(), step, ms?.toString() ?: "", if (ok) "1" else "0", detail).joinToString(",") { csv(it) } + "\n")
        Log.i(TAG, "RESULT step=$step ms=${ms ?: "-"} ok=$ok $detail")
        listener?.invoke()
    }

    /** A meet/1 run: its read, and T_link when it brought 2 links up. */
    fun meet(r: BuiltInEngine.MeetReport) {
        val total = r.doneAtMs - r.startedAtMs
        val detail = "why=${r.why} relays=${r.relaysAnswered} cache=${r.fromCache} candidates=${r.candidates} tries=${r.tries.size} up=${r.up.joinToString(" ") { it.take(16) }}" +
            (r.error?.let { " error=$it" } ?: "")
        record("meet", total, r.up.size >= 2, detail)
        if (r.up.size >= 2 && holdStartMs > 0) {
            record("T_link", r.doneAtMs - holdStartMs, true, "M1=${r.up[0]} M2=${r.up[1]}")
            holdStartMs = 0
        }
    }

    /** p50 and p95 (nearest rank) of [ms]. */
    fun percentiles(ms: List<Long>): Pair<Long, Long>? {
        if (ms.isEmpty()) return null
        val s = ms.sorted()
        fun p(q: Double) = s[(Math.ceil(q * s.size).toInt() - 1).coerceIn(0, s.size - 1)]
        return p(0.50) to p(0.95)
    }

    private fun startLinkLog() {
        linkLog?.cancel()
        linkLog = scope.launch {
            while (isActive) {
                logLinks()
                delay(LINK_LOG_MS)
            }
        }
    }

    /** One snapshot of the link list; a row per peer, or one empty row when the engine is down. */
    private fun logLinks() {
        val now = System.currentTimeMillis()
        val node = runCatching { JSONObject(BuiltInEngine.statusJson()).optString("npub") }.getOrDefault("")
        val peers = BuiltInEngine.peers()
        val meetUp = BuiltInEngine.lastMeet?.up.orEmpty().toSet()
        val b = StringBuilder()
        if (peers == null || peers.length() == 0) {
            b.append(listOf(stamp(now), now.toString(), node, "", "", if (peers == null) "engine off" else "no links", "", "", "").joinToString(",") { csv(it) }).append('\n')
        } else {
            for (i in 0 until peers.length()) {
                val p = peers.getJSONObject(i)
                val npub = p.optString("npub")
                b.append(
                    listOf(
                        stamp(now), now.toString(), node, npub, p.optString("transport_addr"), p.optString("connectivity"),
                        p.optBoolean("is_parent").toString(), p.opt("last_seen_ms")?.toString() ?: "", (npub in meetUp).toString(),
                    ).joinToString(",") { csv(it) },
                ).append('\n')
            }
        }
        runCatching { linksFile.appendText(b.toString()) }
    }

    private fun stamp(ms: Long): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date(ms))

    internal fun csv(s: String): String = if (s.any { it == ',' || it == '"' || it == '\n' }) "\"" + s.replace("\"", "\"\"") + "\"" else s
}
