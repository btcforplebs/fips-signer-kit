package com.btcforplebs.fipssigner.meet

import com.btcforplebs.fipssigner.Bech32
import com.btcforplebs.fipssigner.Hex
import com.btcforplebs.fipssigner.Keys
import org.json.JSONArray
import org.json.JSONObject

/** A meeting node to dial: its npub and the public `ip:port` its advert names. */
data class MeetNode(val npub: String, val addr: String)

/**
 * What [Meet.rank] found. Every field is what vectors/meet.json calls it:
 * [order] every kept author best first, [scores] their hex scores, [tries]
 * the order without the skip list (at most [Meet.MAX_TRIES]), [picks] the
 * first [Meet.PICKS] tries, [rejected] dropped author npub to reason.
 */
data class MeetResult(
    val order: List<String>,
    val scores: List<String>,
    val tries: List<MeetNode>,
    val rejected: Map<String, String>,
) {
    val picks: List<MeetNode> get() = tries.take(Meet.PICKS)
}

/**
 * meet/1 (docs/MEET.md): rank public FIPS adverts so every phone picks the
 * same meeting nodes. Pure: no network, no clock. Twin of the Swift FIPS
 * Node's `MeetRank`; both pass vectors/meet.json.
 */
object Meet {
    const val KIND = 37195
    const val D_TAG = "fips-overlay-v1"
    const val SALT = "fips-meet/1"
    const val PICKS = 2
    const val MAX_TRIES = 6

    /** The read filter, sent as a REQ. Never an EVENT. */
    val FILTER: JSONObject get() = JSONObject().put("kinds", JSONArray().put(KIND)).put("#d", JSONArray().put(D_TAG))

    /** Where adverts are read from (read only). */
    val RELAYS = listOf("wss://relay.damus.io", "wss://nos.lol", "wss://temp.iris.to", "wss://relay.btcforplebs.com")

    /**
     * Ranks [adverts] (events whose id and signature were already checked).
     *
     * @param selfNpub this phone's own node npub: its own advert is never a pick.
     * @param now unix seconds.
     * @param skip npubs to leave out of [MeetResult.tries] (failed recently, or a debug toggle).
     */
    fun rank(adverts: List<JSONObject>, now: Long, selfNpub: String?, skip: Set<String> = emptySet()): MeetResult {
        val selfHex = selfNpub?.let { Bech32.npubKey(it) }?.let(Hex::encode)
        val newest = HashMap<String, JSONObject>()
        for (ev in adverts) {
            val pk = ev.opt("pubkey") as? String ?: continue
            if (!Hex.isLowerHex(pk, 32)) continue
            if (ev.opt("created_at") !is Number || ev.opt("id") !is String) continue
            val cur = newest[pk]
            if (cur == null || newer(ev, cur)) newest[pk] = ev
        }
        val rejected = sortedMapOf<String, String>()
        val kept = ArrayList<Triple<String, String, String>>() // score, npub, addr
        for ((pk, ev) in newest) {
            val npub = Bech32.npub(Hex.decode(pk))
            when (val r = check(ev, now, selfHex)) {
                is Check.Out -> rejected[npub] = r.reason
                is Check.In -> kept.add(Triple(score(pk), npub, r.addr))
            }
        }
        kept.sortBy { it.first }
        val tries = kept.filter { it.second !in skip }.take(MAX_TRIES).map { MeetNode(it.second, it.third) }
        return MeetResult(kept.map { it.second }, kept.map { it.first }, tries, rejected)
    }

    /** sha256(UTF-8 SALT || 32-byte key), hex. Lowest ranks first. */
    fun score(pubkeyHex: String): String = Hex.encode(Keys.sha256(SALT.toByteArray(Charsets.UTF_8) + Hex.decode(pubkeyHex)))

    /** NIP-01 replaceable rule: newest created_at, on a tie the lowest id. */
    private fun newer(a: JSONObject, b: JSONObject): Boolean {
        val ca = (a.get("created_at") as Number).toLong()
        val cb = (b.get("created_at") as Number).toLong()
        if (ca != cb) return ca > cb
        return a.getString("id") < b.getString("id")
    }

    private sealed class Check {
        data class Out(val reason: String) : Check()
        data class In(val addr: String) : Check()
    }

    private fun tag(ev: JSONObject, name: String): String? {
        val tags = ev.optJSONArray("tags") ?: return null
        for (i in 0 until tags.length()) {
            val t = tags.opt(i) as? JSONArray ?: continue
            if (t.length() >= 2 && t.opt(0) == name) return t.opt(1) as? String
        }
        return null
    }

    /** docs/MEET.md section 3, in its order: the first failure is the reason. */
    private fun check(ev: JSONObject, now: Long, selfHex: String?): Check {
        if ((ev.opt("kind") as? Number)?.let { it.toDouble() == KIND.toDouble() } != true) return Check.Out("kind")
        if (tag(ev, "d") != D_TAG) return Check.Out("d")
        if (ev.getString("pubkey") == selfHex) return Check.Out("self")
        val exp = tag(ev, "expiration")
        if (exp == null || !laterThan(exp, now)) return Check.Out("expiration")
        if (tag(ev, "protocol") != D_TAG) return Check.Out("protocol")
        val content = ev.opt("content") as? String ?: return Check.Out("content")
        if (!StrictJson.isValid(content)) return Check.Out("content")
        val body = try { JSONObject(content) } catch (_: Exception) { return Check.Out("content") }
        if (body.opt("identifier") != D_TAG) return Check.Out("content")
        val v = body.opt("version")
        if (v !is Number || v.toDouble() != 1.0) return Check.Out("content")
        val eps = body.opt("endpoints") as? JSONArray ?: return Check.Out("content")
        for (i in 0 until eps.length()) {
            val ep = eps.opt(i) as? JSONObject ?: continue
            if (ep.opt("transport") != "udp") continue
            val addr = ep.opt("addr") as? String ?: continue
            if (publicUdp(addr)) return Check.In(addr)
        }
        return Check.Out("no_public_udp")
    }

    /** ASCII digits of any length (leading zeros allowed) whose value is > [now]. */
    internal fun laterThan(digits: String, now: Long): Boolean {
        if (digits.isEmpty() || !digits.all { it in '0'..'9' }) return false
        val v = digits.trimStart('0')
        val n = now.toString()
        return if (v.length != n.length) v.length > n.length else v > n
    }

    private val BLOCKED = listOf(
        "0.0.0.0" to 8, "10.0.0.0" to 8, "100.64.0.0" to 10, "127.0.0.0" to 8,
        "169.254.0.0" to 16, "172.16.0.0" to 12, "192.0.2.0" to 24,
        "192.168.0.0" to 16, "198.51.100.0" to 24, "203.0.113.0" to 24,
        "224.0.0.0" to 4, "240.0.0.0" to 4,
    ).map { (a, len) -> ipv4(a)!! to len }

    private fun ipv4(text: String): Long? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        var out = 0L
        for (p in parts) {
            if (p.length !in 1..3 || !p.all { it in '0'..'9' }) return null
            if (p.length > 1 && p[0] == '0') return null
            val n = p.toInt()
            if (n > 255) return null
            out = (out shl 8) or n.toLong()
        }
        return out
    }

    /** Exactly `a.b.c.d:port`: public IPv4, port 1-65535, no leading zeros. */
    internal fun publicUdp(addr: String): Boolean {
        val sep = addr.lastIndexOf(':')
        if (sep < 0) return false
        val port = addr.substring(sep + 1)
        if (port.isEmpty() || port.length > 5 || !port.all { it in '0'..'9' }) return false
        if (port.length > 1 && port[0] == '0') return false
        if (port.toInt() !in 1..65535) return false
        val ip = ipv4(addr.substring(0, sep)) ?: return false
        return BLOCKED.none { (first, len) -> (ip and ((0xFFFFFFFFL shl (32 - len)) and 0xFFFFFFFFL)) == first }
    }
}

/**
 * RFC 8259 syntax check. org.json alone accepts unquoted keys, single quotes
 * and comments; another implementation would refuse those adverts, and the
 * phones would rank different sets.
 */
internal object StrictJson {
    fun isValid(s: String): Boolean {
        val p = P(s)
        return try {
            p.ws(); p.value(0); p.ws(); p.i == s.length
        } catch (_: IllegalStateException) {
            false
        }
    }

    private class P(val s: String) {
        var i = 0
        fun fail(): Nothing = throw IllegalStateException()
        fun peek(): Char = if (i < s.length) s[i] else fail()
        fun ws() { while (i < s.length && s[i] in " \t\n\r") i++ }
        fun eat(c: Char) { if (peek() != c) fail(); i++ }
        fun lit(w: String) { if (!s.startsWith(w, i)) fail(); i += w.length }

        fun value(depth: Int) {
            if (depth > 64) fail()
            when (peek()) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> str()
                't' -> lit("true")
                'f' -> lit("false")
                'n' -> lit("null")
                else -> num()
            }
        }

        fun obj(depth: Int) {
            eat('{'); ws()
            if (peek() == '}') { i++; return }
            while (true) {
                ws(); str(); ws(); eat(':'); ws(); value(depth + 1); ws()
                if (peek() == ',') { i++; continue }
                eat('}'); return
            }
        }

        fun arr(depth: Int) {
            eat('['); ws()
            if (peek() == ']') { i++; return }
            while (true) {
                ws(); value(depth + 1); ws()
                if (peek() == ',') { i++; continue }
                eat(']'); return
            }
        }

        fun str() {
            eat('"')
            while (true) {
                val c = peek(); i++
                when {
                    c == '"' -> return
                    c < ' ' -> fail()
                    c == '\\' -> {
                        when (peek()) {
                            '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> i++
                            'u' -> { i++; repeat(4) { if (peek() !in "0123456789abcdefABCDEF") fail(); i++ } }
                            else -> fail()
                        }
                    }
                }
            }
        }

        fun digits() { if (peek() !in '0'..'9') fail(); while (i < s.length && s[i] in '0'..'9') i++ }

        fun num() {
            if (peek() == '-') i++
            if (peek() == '0') i++ else digits()
            if (i < s.length && s[i] == '.') { i++; digits() }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                i++
                if (peek() == '+' || peek() == '-') i++
                digits()
            }
        }
    }
}
