package com.btcforplebs.fipssigner

import kotlin.time.Duration

object FipsSignerTestHooks {
    suspend fun <T> withCallTimeout(s: FipsSigner, t: Duration, f: suspend () -> T): T {
        val before = s.callTimeout
        s.callTimeout = t
        try {
            return f()
        } finally {
            s.callTimeout = before
        }
    }

    fun dropped(s: FipsSigner): Map<String, Int> = s.droppedReplies
}
