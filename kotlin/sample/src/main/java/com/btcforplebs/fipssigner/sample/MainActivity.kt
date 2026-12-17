package com.btcforplebs.fipssigner.sample

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.util.Log
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import com.btcforplebs.fipssigner.FipsSigner
import com.btcforplebs.fipssigner.FipsSignerException
import com.btcforplebs.fipssigner.FipsSignerLink
import com.btcforplebs.fipssigner.FipsTransport
import com.btcforplebs.fipssigner.engine.BuiltInEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Paste a FIPS signer link, pick Auto / Built-in / FIPS app, Connect, then
 * Sign a kind 1. Shows the waking hint and every error. Connect is timed
 * (T_pair, Connect tap to get_public_key answered); Timings has the rest.
 *
 * Debug only, for the emulator check: `--es link <bunker://…>` and
 * `--es test_peer <npub>@<ip:port>` (a peer instead of the public nodes)
 * fill the screen and run Connect + Sign. The log line `FipsSample: RESULT`
 * says what happened; it never holds the link's secret or the token URL.
 */
class MainActivity : Activity() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var signer: FipsSigner?
        get() = SampleApp.signer
        set(v) { SampleApp.signer = v }
    private lateinit var out: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        val linkBox = EditText(this).apply { hint = "bunker://…?fips=npub1…&fips_port=…"; minLines = 3 }
        val modes = RadioGroup(this).apply { orientation = RadioGroup.HORIZONTAL }
        val auto = RadioButton(this).apply { text = "Auto"; id = 1 }
        val builtIn = RadioButton(this).apply { text = "Built-in"; id = 2 }
        val vpn = RadioButton(this).apply { text = "FIPS app"; id = 3 }
        listOf(auto, builtIn, vpn).forEach(modes::addView)
        modes.check(1)
        val connect = Button(this).apply { text = "Connect" }
        val sign = Button(this).apply { text = "Sign a kind 1" }
        val crypt = Button(this).apply { text = "Encrypt and decrypt a note" }
        val meet = Switch(this).apply {
            text = "Meeting node (meet/1), at the next engine start"
            isChecked = SampleApp.meetOn(application)
            setOnCheckedChangeListener { _, on ->
                getSharedPreferences("sample", MODE_PRIVATE).edit().putBoolean("meet", on).apply()
                (application as SampleApp).applySetup(on)
            }
        }
        val timings = Button(this).apply { text = "Timings" }
        timings.setOnClickListener { startActivity(Intent(this@MainActivity, TimingsActivity::class.java)) }
        out = TextView(this).apply { setTextIsSelectable(true) }
        listOf(linkBox, modes, meet, connect, sign, crypt, timings, out).forEach { col.addView(it, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)) }
        setContentFitted(ScrollView(this).apply { addView(col) })

        val transport = { when (modes.checkedRadioButtonId) { 2 -> FipsTransport.BuiltIn; 3 -> FipsTransport.Vpn; else -> FipsTransport.Auto } }
        connect.setOnClickListener { scope.launch { doConnect(linkBox.text.toString(), transport()) } }
        sign.setOnClickListener { scope.launch { doSign() } }
        crypt.setOnClickListener { scope.launch { doCrypt() } }

        val debuggable = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        val auto0 = intent.getStringExtra("link")
        if (debuggable && auto0 != null) {
            intent.getStringExtra("test_peer")?.let { p ->
                // A loopback run stays off the internet: no meet/1 read.
                (application as SampleApp).applySetup(false)
                val (npub, addr) = p.split("@", limit = 2)
                BuiltInEngine.useTestPeers(this, listOf(npub to addr))
            }
            linkBox.setText(auto0)
            if (intent.getStringExtra("mode") == "builtin") modes.check(2)
            scope.launch {
                if (doConnect(auto0, transport())) {
                    doSign()
                    doCrypt()
                }
            }
        }
    }

    private fun show(s: String) {
        out.append(s + "\n")
    }

    private suspend fun doConnect(text: String, transport: FipsTransport): Boolean {
        signer?.close()
        signer = null
        val t0 = System.currentTimeMillis()
        return try {
            val link = FipsSignerLink.parse(text)
            show("Connecting to ${link.node.take(14)}… port ${link.port}")
            val s = FipsSigner.connect(this, link, clientKey(), transport) { runOnUiThread { show("Waking your signer…") } }
            signer = s
            val pk = s.getPublicKey()
            val ms = System.currentTimeMillis() - t0
            show("Connected over ${s.path} in $ms ms. User ${pk.take(8)}…")
            Timings.record("T_pair", ms, true, "path=${s.path}")
            Log.i(TAG, "RESULT connected path=${s.path} ms=$ms user=${pk.take(8)} saved_has_secret=${s.savedLink.secret != null}")
            true
        } catch (e: FipsSignerException) {
            show(e.message ?: e.toString())
            Log.i(TAG, "RESULT error ${e.javaClass.simpleName}: ${e.message}")
            Timings.record("T_pair", System.currentTimeMillis() - t0, false, e.javaClass.simpleName)
            false
        }
    }

    private suspend fun doSign() {
        val s = signer ?: return show("Connect first.")
        try {
            val t0 = System.currentTimeMillis()
            val ev = JSONObject(s.signEvent("""{"kind":1,"content":"Signed over FIPS by fips-signer-kit","tags":[]}"""))
            val ms = System.currentTimeMillis() - t0
            show("Signed ${ev.getString("id").take(12)}… in $ms ms")
            Log.i(TAG, "RESULT signed id=${ev.getString("id")} pubkey=${ev.getString("pubkey").take(8)} ms=$ms engine=${BuiltInEngine.statusJson()}")
        } catch (e: FipsSignerException) {
            show(e.message ?: e.toString())
            Log.i(TAG, "RESULT sign error ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    /** NIP-44 to the user's own key and back, both done on the signer. */
    private suspend fun doCrypt() {
        val s = signer ?: return show("Connect first.")
        try {
            val me = s.getPublicKey()
            val ct = s.nip44Encrypt(me, "a note only the user can read")
            val pt = s.nip44Decrypt(me, ct)
            val ok = pt == "a note only the user can read"
            show(if (ok) "NIP-44 round trip OK" else "NIP-44 round trip gave something else")
            Log.i(TAG, "RESULT nip44 roundtrip=$ok ctlen=${ct.length}")
        } catch (e: FipsSignerException) {
            show(e.message ?: e.toString())
            Log.i(TAG, "RESULT nip44 error ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    /** This app's own NIP-46 client key, made once. A real app keeps it in the Keystore. */
    private fun clientKey(): ByteArray {
        val prefs = getSharedPreferences("sample", MODE_PRIVATE)
        prefs.getString("client_key", null)?.let { h -> return ByteArray(32) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }
        val k = ByteArray(32).also { SecureRandom().nextBytes(it) }
        prefs.edit().putString("client_key", k.joinToString("") { "%02x".format(it) }).apply()
        return k
    }

    override fun onDestroy() {
        // The signer stays open for the Timings screen; closed when the process ends.
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val TAG = "FipsSample"
    }
}
