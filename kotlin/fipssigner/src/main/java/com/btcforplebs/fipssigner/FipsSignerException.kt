package com.btcforplebs.fipssigner

/** Every way a call can fail (docs/CONTRACT.md section 6). Twin of Swift `FipsSignerError`. */
sealed class FipsSignerException(message: String) : Exception(message) {
    /** Not a FIPS bunker link. */
    class NotFips : FipsSignerException("This is not a FIPS signer link.")

    /** The link names FIPS but breaks a rule; refused whole. */
    class BrokenLink(val reason: String) : FipsSignerException("This FIPS signer link is broken: $reason.")

    /** No way onto the mesh: no FIPS VPN app routing it and no built-in engine. */
    class NoMesh(val reason: String) : FipsSignerException("Could not join the FIPS mesh: $reason.")

    /** Built-in engine: the signer was not reachable in the first 20 s after the engine started (no path through the public nodes yet). */
    class NoTree : FipsSignerException("Could not join the FIPS mesh: no public node answered. Check the internet connection.")

    /**
     * The socket could not open, or it closed. [sent] is false when the request never
     * left (the socket was already gone), so sending it again can't make the signer act twice.
     */
    class Unreachable(val reason: String, val sent: Boolean = true) : FipsSignerException("Could not reach the signer over FIPS: $reason.")

    /** No answer in time. */
    class Timeout : FipsSignerException("The signer did not answer in time. Is the signer's phone on?")

    /** The signer said no, or answered connect wrongly. */
    class Refused(val reason: String) : FipsSignerException("The signer refused: $reason")

    /** An answer that fails a check (wrong signer, bad signature, altered event). */
    class BadReply(val reason: String) : FipsSignerException("The signer's answer failed a check: $reason.")

    /** Over the NIP-44 v2 or door frame limit. */
    class TooLarge(val bytes: Int, val limit: Int) : FipsSignerException(
        "This request is too large to send over FIPS ($bytes bytes; the limit is $limit). " +
            "Long follow lists and articles need NIP-44 v3, which is not supported yet.",
    )
}
