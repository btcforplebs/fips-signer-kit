package com.btcforplebs.fipssigner

import org.json.JSONArray
import org.json.JSONObject

/** A Nostr event (NIP-01): id, serialization, signing and the checks. */
internal data class NostrEvent(
    val id: String,
    val pubkey: String,
    val createdAt: Long,
    val kind: Int,
    val tags: List<List<String>>,
    val content: String,
    val sig: String,
) {
    fun toJson(): String = buildString {
        append("{\"id\":").append(q(id)).append(",\"pubkey\":").append(q(pubkey))
        append(",\"created_at\":").append(createdAt).append(",\"kind\":").append(kind)
        append(",\"tags\":").append(tagsJson(tags)).append(",\"content\":").append(q(content))
        append(",\"sig\":").append(q(sig)).append('}')
    }

    /** id is the NIP-01 hash, and sig verifies against pubkey. */
    fun verifies(): Boolean =
        Hex.isLowerHex(id, 32) && Hex.isLowerHex(pubkey, 32) && Hex.isLowerHex(sig, 64) &&
            id == computeId(pubkey, createdAt, kind, tags, content) &&
            Keys.verify(Hex.decode(sig), Hex.decode(id), Hex.decode(pubkey))

    companion object {
        fun computeId(pubkey: String, createdAt: Long, kind: Int, tags: List<List<String>>, content: String): String {
            val ser = "[0,${q(pubkey)},$createdAt,$kind,${tagsJson(tags)},${q(content)}]"
            return Hex.encode(Keys.sha256(ser.toByteArray(Charsets.UTF_8)))
        }

        fun sign(secret: ByteArray, createdAt: Long, kind: Int, tags: List<List<String>>, content: String): NostrEvent {
            val pubkey = Hex.encode(Keys.xOnly(secret))
            val id = computeId(pubkey, createdAt, kind, tags, content)
            return NostrEvent(id, pubkey, createdAt, kind, tags, content, Hex.encode(Keys.sign(Hex.decode(id), secret)))
        }

        /** Parses a full event; throws on a missing or mistyped field. */
        fun parse(o: JSONObject): NostrEvent = NostrEvent(
            id = o.getString("id"),
            pubkey = o.getString("pubkey"),
            createdAt = o.getLong("created_at"),
            kind = o.getInt("kind"),
            tags = parseTags(o.getJSONArray("tags")),
            content = o.getString("content"),
            sig = o.getString("sig"),
        )

        fun parseTags(a: JSONArray): List<List<String>> = (0 until a.length()).map { i ->
            val t = a.getJSONArray(i)
            (0 until t.length()).map { t.getString(it) }
        }

        fun tagsJson(tags: List<List<String>>): String =
            tags.joinToString(",", "[", "]") { t -> t.joinToString(",", "[", "]") { q(it) } }

        /** NIP-01 string escaping: \" \\ \n \r \t \b \f, other controls as \u00XX, everything else as is. */
        fun q(s: String): String {
            val b = StringBuilder(s.length + 2).append('"')
            for (c in s) {
                when (c) {
                    '"' -> b.append("\\\"")
                    '\\' -> b.append("\\\\")
                    '\n' -> b.append("\\n")
                    '\r' -> b.append("\\r")
                    '\t' -> b.append("\\t")
                    '\b' -> b.append("\\b")
                    '\u000c' -> b.append("\\f")
                    else -> if (c < ' ') b.append("\\u%04x".format(c.code)) else b.append(c)
                }
            }
            return b.append('"').toString()
        }
    }
}
