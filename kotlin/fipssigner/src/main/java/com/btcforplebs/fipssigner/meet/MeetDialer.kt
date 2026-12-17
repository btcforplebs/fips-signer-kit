package com.btcforplebs.fipssigner.meet

import kotlinx.coroutines.delay

/** The node calls meet/1 needs. The built-in engine answers them over its control socket. */
interface MeshControl {
    /** Adds [node] as a peer (UDP to its advert address). False when the node refused. */
    fun connect(node: MeetNode): Boolean

    /** Drops a peer that did not link, so the node stops retrying it. */
    fun disconnect(npub: String)

    /** npubs of peers with a link up now. */
    fun linked(): Set<String>
}

/**
 * Failed tries, left out for [ttlMs] (10 min in docs/MEET.md section 5),
 * plus [pinned] npubs a debug toggle leaves out until cleared (the 5G
 * test's forced disagreement).
 */
class MeetSkipList(private val ttlMs: Long = 10 * 60 * 1000L) {
    private val until = HashMap<String, Long>()

    @Volatile var pinned: Set<String> = emptySet()

    @Synchronized fun add(npub: String, nowMs: Long) {
        until[npub] = nowMs + ttlMs
    }

    @Synchronized fun current(nowMs: Long): Set<String> {
        until.entries.removeAll { it.value <= nowMs }
        return until.keys + pinned
    }
}

/**
 * Step 5 of meet/1: dial [tries] in order, [perTryMs] each, until [want]
 * links are up. Links already up count and are kept (never reshuffled); a
 * try that does not link goes on [skip].
 *
 * @return the npubs of the meeting-node links up at the end, in try order.
 */
class MeetDialer(
    private val control: MeshControl,
    private val skip: MeetSkipList,
    private val perTryMs: Long = 5000,
    private val pollMs: Long = 250,
    private val want: Int = Meet.PICKS,
    private val now: () -> Long = System::currentTimeMillis,
) {
    suspend fun dial(tries: List<MeetNode>, onTry: (MeetNode, Boolean) -> Unit = { _, _ -> }): List<String> {
        val up = ArrayList<String>()
        val linked = control.linked()
        for (t in tries) if (t.npub in linked && up.size < want) up.add(t.npub)
        for (t in tries) {
            if (up.size >= want) break
            if (t.npub in up) continue
            val ok = control.connect(t) && waitLinked(t.npub)
            if (ok) {
                up.add(t.npub)
            } else {
                skip.add(t.npub, now())
                control.disconnect(t.npub)
            }
            onTry(t, ok)
        }
        return tries.map { it.npub }.filter { it in up }
    }

    private suspend fun waitLinked(npub: String): Boolean {
        val deadline = now() + perTryMs
        while (true) {
            if (npub in control.linked()) return true
            if (now() >= deadline) return false
            delay(pollMs)
        }
    }
}
