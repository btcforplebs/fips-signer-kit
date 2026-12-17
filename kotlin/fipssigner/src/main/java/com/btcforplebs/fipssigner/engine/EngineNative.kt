package com.btcforplebs.fipssigner.engine

/** JNI surface of libfips_signer_engine.so (engine/src/lib.rs). */
internal object EngineNative {
    /** Options JSON (`public_seeds`, `test_peers`). 0 or a negative code. */
    @JvmStatic external fun nativeStart(options: String): Int

    /** `ws://127.0.0.1:<p>/<token>` or `error:<code>`. Never log the URL. */
    @JvmStatic external fun nativeDial(npub: String, port: Int): String

    @JvmStatic external fun nativeStatusJson(): String

    @JvmStatic external fun nativeStop()
}
