package com.btcforplebs.fipssigner.sample

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.btcforplebs.fipssigner.FipsSignerException
import com.btcforplebs.fipssigner.engine.BuiltInEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * The engine hold lives in [SampleApp], so turning the screen does not stop
 * a cold-link run.
 *
 * Timings for the 5G test (PLANS 5G §4c): cold link (T_link), 20 warm signs
 * (p50/p95, OK count), one sign (T_idle / locked), sign every 2 s until 3 OK
 * (T_switch), the meeting nodes, and Export. Pairing (T_pair) is timed on
 * the first screen's Connect. Every row also goes to timings-<run>.csv; the
 * link list goes to links-<run>.csv every 10 s.
 */
class TimingsActivity : Activity() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var job: Job? = null
    private lateinit var status: TextView
    private lateinit var table: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "Timings"
        val pad = (16 * resources.displayMetrics.density).toInt()
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        status = TextView(this).apply { setTextIsSelectable(true) }
        val cold = Button(this).apply { text = "Cold link: start engine" }
        val stop = Button(this).apply { text = "Stop engine" }
        val warm = Button(this).apply { text = "20 warm signs, 2 s apart" }
        val one = Button(this).apply { text = "One sign (idle or locked)" }
        val switch = Button(this).apply { text = "Sign every 2 s until 3 OK (network switch)" }
        val cancel = Button(this).apply { text = "Stop the running test" }
        val export = Button(this).apply { text = "Export CSV" }
        table = TextView(this).apply { setTextIsSelectable(true); typeface = android.graphics.Typeface.MONOSPACE; textSize = 12f }
        listOf(status, cold, stop, warm, one, switch, cancel, export).forEach { col.addView(it, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)) }

        // Debug builds: pin npubs on the meet/1 skip list (the forced-disagreement step).
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            val skipBox = EditText(this).apply { hint = "Skip meeting nodes (npubs, comma separated)"; setText(BuiltInEngine.meetSkip.pinned.joinToString(",")) }
            val pin = Button(this).apply { text = "Set skip list (debug)" }
            pin.setOnClickListener {
                val set = skipBox.text.split(',', ' ', '\n').map(String::trim).filter { it.startsWith("npub1") }.toSet()
                BuiltInEngine.meetSkip.pinned = set
                Timings.record("skip_list", null, true, set.joinToString(" "))
            }
            col.addView(skipBox, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
            col.addView(pin, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        }
        col.addView(table, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        setContentFitted(ScrollView(this).apply { addView(col) })

        cold.setOnClickListener { coldLink() }
        stop.setOnClickListener {
            SampleApp.hold?.close()
            SampleApp.hold = null
            Timings.record("engine_stop", null, true)
        }
        warm.setOnClickListener { launchTest { warmSigns() } }
        one.setOnClickListener { launchTest { signOnce("sign_one") } }
        switch.setOnClickListener { launchTest { untilThreeOk() } }
        cancel.setOnClickListener { job?.cancel(); job = null }
        export.setOnClickListener { exportCsv() }

        Timings.listener = { runOnUiThread { redraw() } }
        scope.launch {
            while (true) {
                redraw()
                delay(2000)
            }
        }
    }

    private fun launchTest(f: suspend () -> Unit) {
        if (job?.isActive == true) return
        job = scope.launch { f() }
    }

    /** Engine on, stopwatch from now; Timings writes T_link when meet/1 has 2 links up. */
    private fun coldLink() {
        if (SampleApp.hold != null) return
        Timings.holdStartMs = System.currentTimeMillis()
        try {
            SampleApp.hold = BuiltInEngine.hold()
            Timings.record("engine_start", System.currentTimeMillis() - Timings.holdStartMs, true, "meet=${SampleApp.meetOn(application)}")
        } catch (e: FipsSignerException) {
            Timings.holdStartMs = 0
            Timings.record("engine_start", null, false, e.message ?: e.javaClass.simpleName)
        }
    }

    /** One kind 1 sign; the answer is checked by the library (id, signature, fields). */
    private suspend fun signOnce(step: String): Boolean {
        val s = SampleApp.signer
        if (s == null) {
            Timings.record(step, null, false, "connect first")
            return false
        }
        val t0 = System.currentTimeMillis()
        return try {
            val ev = JSONObject(s.signEvent("""{"kind":1,"content":"5G test ${System.currentTimeMillis()}","tags":[]}"""))
            Timings.record(step, System.currentTimeMillis() - t0, true, "id=${ev.getString("id").take(12)}")
            true
        } catch (e: FipsSignerException) {
            Timings.record(step, System.currentTimeMillis() - t0, false, e.javaClass.simpleName)
            false
        }
    }

    private suspend fun warmSigns() {
        val ms = ArrayList<Long>()
        var ok = 0
        repeat(20) { i ->
            val t0 = System.currentTimeMillis()
            if (signOnce("warm_sign")) { ok++; ms += System.currentTimeMillis() - t0 }
            if (i < 19) delay(2000)
        }
        val p = Timings.percentiles(ms)
        Timings.record("warm_20", p?.first, ok >= 19, "ok=$ok/20 p50=${p?.first ?: "-"} p95=${p?.second ?: "-"}")
    }

    /** T_switch: from the first try until the third OK sign, signing every 2 s (max 2 min). */
    private suspend fun untilThreeOk() {
        val t0 = System.currentTimeMillis()
        var ok = 0
        var tries = 0
        while (ok < 3 && System.currentTimeMillis() - t0 < 120_000) {
            tries++
            if (signOnce("switch_sign")) ok++
            if (ok < 3) delay(2000)
        }
        Timings.record("T_switch", System.currentTimeMillis() - t0, ok >= 3, "ok=$ok tries=$tries")
    }

    private fun redraw() {
        val st = runCatching { JSONObject(BuiltInEngine.statusJson()) }.getOrNull()
        val m = BuiltInEngine.lastMeet
        val peers = BuiltInEngine.peers()
        status.text = buildString {
            append("Node ").append(st?.optString("npub")?.ifEmpty { null } ?: "(engine off)").append('\n')
            append("Running ").append(st?.optBoolean("running") == true).append(", uptime ").append(st?.optLong("uptime_s") ?: 0).append(" s\n")
            append("Signer ").append(if (SampleApp.signer != null) "connected" else "not connected (Connect on the first screen)").append('\n')
            if (m != null) {
                append("Meet (").append(m.why).append("): ").append(m.relaysAnswered).append(" relays, ").append(m.candidates).append(" candidates")
                if (m.fromCache) append(", from cache")
                m.error?.let { append(", ").append(it) }
                append('\n')
                m.up.forEachIndexed { i, n -> append("  M").append(i + 1).append(' ').append(n).append('\n') }
            }
            append("Links ").append(peers?.length() ?: 0).append(" — logged every 10 s to ").append(Timings.linksFile.name)
        }
        table.text = Timings.rows().takeLast(60).reversed().joinToString("\n") { r ->
            "%-12s %7s %s %s".format(r.step, r.ms?.let { "$it ms" } ?: "", if (r.ok) "OK " else "NO ", r.detail)
        }
    }

    private fun exportCsv() {
        val text = "# ${Timings.timingsFile.name}\n" + Timings.timingsFile.readText() + "\n# ${Timings.linksFile.name}\n" + Timings.linksFile.readText()
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "FIPS signer sample timings")
            putExtra(Intent.EXTRA_TEXT, text)
        }
        startActivity(Intent.createChooser(send, "Export CSV"))
    }

    override fun onDestroy() {
        Timings.listener = null
        scope.cancel()
        super.onDestroy()
    }
}
