package com.btcforplebs.fipssigner

import java.net.Inet6Address
import java.net.InetAddress
import java.net.URLDecoder

/**
 * A FIPS signer link: a NIP-46 bunker link that names a FIPS node instead of
 * a relay (docs/CONTRACT.md section 1). Twin of Swift `FipsSignerLink`; both
 * run vectors/links.json.
 *
 * ```
 * bunker://<signer-hex>?fips=<node-npub>&fips_port=<port>&secret=<secret>
 * ```
 *
 * [addrs] is parsed and checked (only private or mesh IPs, at most 4) but not
 * dialed in v1: the signer is reached by its npub.
 */
data class FipsSignerLink(
    /** The signer's NIP-46 pubkey, 64 lower-case hex. */
    val signerPubkey: String,
    /** The npub of the FIPS node the signer's door is on. */
    val node: String,
    /** The door's mesh port: 4846 for Clave FIPS, 80 for Amber FIPS. */
    val port: Int,
    val addrs: List<String> = emptyList(),
    /** The one-time connect secret, if the link carries one. */
    val secret: String? = null,
) {
    /** The link without its secret: what an app stores after connecting (audit N7). */
    fun withoutSecret(): FipsSignerLink = copy(secret = null)

    /** This link written back out. */
    fun toUri(): String = buildString {
        append("bunker://").append(signerPubkey).append("?fips=").append(node)
        for (a in addrs) append("&fips_addr=").append(java.net.URLEncoder.encode(a, "UTF-8"))
        append("&fips_port=").append(port)
        secret?.let { append("&secret=").append(java.net.URLEncoder.encode(it, "UTF-8")) }
    }

    override fun toString(): String =
        "FipsSignerLink(signer=${signerPubkey.take(8)}…, node=${node.take(12)}…, port=$port, addrs=${addrs.size}, secret=${if (secret != null) "set" else "none"})"

    companion object {
        /** The most `fips_addr` entries a link may carry. */
        const val MAX_FIPS_ADDRS = 4

        /**
         * The link in [uri]. Throws [FipsSignerException.NotFips] when it is not
         * a FIPS bunker link, and [FipsSignerException.BrokenLink] when it names
         * FIPS but breaks a rule; a broken link is refused whole, its `relay=`
         * never used (audit N6).
         */
        @JvmStatic
        fun parse(uri: String): FipsSignerLink {
            val text = uri.trim().let { if (it.startsWith("bunker:") && !it.startsWith("bunker://")) "bunker://" + it.removePrefix("bunker:") else it }
            if (!text.startsWith("bunker://")) throw FipsSignerException.NotFips()
            val names = namesFips(text)
            fun broken(why: String): Nothing = if (names) throw FipsSignerException.BrokenLink(why) else throw FipsSignerException.NotFips()
            val body = text.removePrefix("bunker://")
            val params = try {
                query(body.substringAfter("?", ""))
            } catch (_: IllegalArgumentException) {
                broken("bad escape")
            }
            if (!names) throw FipsSignerException.NotFips()
            val pubkey = body.substringBefore("?").trimEnd('/').lowercase()
            if (pubkey.length != 64 || !pubkey.all { it in '0'..'9' || it in 'a'..'f' }) broken("signer pubkey is not 64 hex")
            val nodes = params.filter { it.first == "fips" }.map { it.second.trim() }
            if (nodes.size != 1) broken(if (nodes.isEmpty()) "no fips node" else "more than one fips node")
            val node = nodes.single()
            if (!isNpub(node)) broken("fips node is not an npub")
            val addrs = params.filter { it.first == "fips_addr" }.map { it.second.trim() }
            if (addrs.size > MAX_FIPS_ADDRS) broken("more than $MAX_FIPS_ADDRS addresses")
            addrs.firstOrNull { !isMeshHostPort(it) }?.let { broken("address is not a private or mesh IP") }
            val ports = params.filter { it.first == "fips_port" }.map { it.second }
            if (ports.size > 1) broken("more than one port")
            val port = ports.firstOrNull()?.let { r ->
                r.trim().takeIf { t -> t.isNotEmpty() && t.all { it in '0'..'9' } }?.toIntOrNull()?.takeIf { it in 1..65535 }
                    ?: broken("bad port")
            }
            if (addrs.isEmpty() && port == null) broken("no address and no port")
            val secret = params.firstOrNull { it.first == "secret" }?.second
            return FipsSignerLink(pubkey, node, port ?: 80, addrs, secret)
        }

        /** [parse], or null for anything that is not a good FIPS link. */
        @JvmStatic
        fun parseOrNull(uri: String): FipsSignerLink? = try {
            parse(uri)
        } catch (_: FipsSignerException) {
            null
        }

        /** Whether [uri] names a FIPS key at all (`fips`, `fips_addr`, `fips_port`), decoded and case-folded. */
        @JvmStatic
        fun namesFips(uri: String): Boolean =
            uri.trim().substringAfter("?", "").split("&").any { part ->
                val raw = part.substringBefore("=")
                val key = runCatching { URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw).trim().lowercase()
                key == "fips" || key == "fips_addr" || key == "fips_port"
            }

        /**
         * `ip:port` (IPv6 as `[ip]:port`), port 1-65535, and an IP that stays
         * off the internet: 10/8, 172.16/12, 192.168/16, 100.64/10, or IPv6
         * fc00::/7 (which holds the mesh's fd00::/8). No names, no public,
         * loopback or link-local addresses, no zone, no leading zeros (audit N1).
         */
        @JvmStatic
        fun isMeshHostPort(s: String): Boolean {
            val colon = s.lastIndexOf(':')
            if (colon <= 0) return false
            val portText = s.substring(colon + 1)
            if (portText.isEmpty() || !portText.all { it in '0'..'9' }) return false
            val port = portText.toIntOrNull() ?: return false
            if (port !in 1..65535) return false
            val host = s.substring(0, colon)
            if (host.startsWith("[") && host.endsWith("]")) {
                val v6 = host.substring(1, host.length - 1)
                // Literal only: hex and colons. InetAddress never looks up a
                // string with ':' in it, and one is required.
                if (':' !in v6 || !v6.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) return false
                val a = runCatching { InetAddress.getByName(v6) }.getOrNull() as? Inet6Address ?: return false
                return a.address[0].toInt() and 0xfe == 0xfc
            }
            val parts = host.split('.')
            if (parts.size != 4) return false
            val b = parts.map { p -> p.toIntOrNull()?.takeIf { it in 0..255 && it.toString() == p } ?: return false }
            return b[0] == 10 ||
                (b[0] == 172 && b[1] and 0xf0 == 16) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 100 && b[1] and 0xc0 == 64)
        }

        private fun isNpub(s: String): Boolean =
            s.length == 63 && s.startsWith("npub1") && s.drop(5).all { it in "023456789acdefghjklmnpqrstuvwxyz" }

        private fun query(q: String): List<Pair<String, String>> =
            q.split("&").filter { it.isNotEmpty() }.map {
                val k = URLDecoder.decode(it.substringBefore("="), "UTF-8").trim().lowercase()
                val v = URLDecoder.decode(it.substringAfter("=", ""), "UTF-8")
                k to v
            }
    }
}
