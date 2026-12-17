package com.btcforplebs.fipssigner.sample

import android.app.Application
import com.btcforplebs.fipssigner.FipsSigner
import com.btcforplebs.fipssigner.engine.BuiltInEngine

/**
 * Sets the engine up once per process: a kept node key (same npub every
 * run, so a signer that bound to it still knows this phone) and meet/1 when
 * the "Meeting node" switch is on. Holds the connected signer so both
 * screens use the same one, and the timings recorder.
 */
class SampleApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Timings.init(this)
        applySetup(meetOn(this))
    }

    fun applySetup(meet: Boolean) {
        BuiltInEngine.configure(this, BuiltInEngine.Setup(keepNodeKey = true, meet = meet))
        BuiltInEngine.onMeet = { Timings.meet(it) }
    }

    companion object {
        @Volatile var signer: FipsSigner? = null

        /** The Timings screen's engine hold (cold link), kept across screen turns. */
        @Volatile var hold: AutoCloseable? = null

        fun meetOn(app: Application) = app.getSharedPreferences("sample", MODE_PRIVATE).getBoolean("meet", true)
    }
}

/** Keeps [view]'s content clear of the status bar and nav bar (targetSdk 36 draws edge to edge from API 35). */
internal fun android.app.Activity.setContentFitted(view: android.view.View) {
    if (android.os.Build.VERSION.SDK_INT >= 30) {
        view.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars() or android.view.WindowInsets.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
    }
    setContentView(view)
}
