package com.btcforplebs.fipssigner

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** One WebSocket to a signer's door. [incoming] closes when the socket does. */
internal interface Wire {
    fun send(text: String): Boolean
    val incoming: ReceiveChannel<String>
    fun close()
}

/** Largest frame accepted from a door (docs/CONTRACT.md section 4). */
internal const val MAX_INBOUND_FRAME = 131072

internal class OkHttpWire private constructor(private val ws: WebSocket, override val incoming: Channel<String>) : Wire {
    override fun send(text: String) = ws.send(text)
    override fun close() {
        ws.close(1000, null)
        incoming.close()
    }

    companion object {
        /** Opens [url]. Never logs it: an engine URL's path is a token. */
        suspend fun open(client: OkHttpClient, url: String): Wire = suspendCancellableCoroutine { cont ->
            val inbox = Channel<String>(Channel.UNLIMITED)
            var opened = false
            val ws = client.newWebSocket(
                Request.Builder().url(url).build(),
                object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        opened = true
                        if (cont.isActive) cont.resume(OkHttpWire(webSocket, inbox))
                    }

                    override fun onMessage(webSocket: WebSocket, text: String) {
                        if (text.length > MAX_INBOUND_FRAME) {
                            webSocket.cancel()
                            inbox.close(FipsSignerException.Unreachable("the signer sent a frame over ${MAX_INBOUND_FRAME} bytes"))
                            return
                        }
                        inbox.trySend(text)
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(1000, null)
                        inbox.close(FipsSignerException.Unreachable("the signer closed the connection"))
                    }

                    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                        val e = mapFailure(t)
                        inbox.close(e)
                        if (!opened && cont.isActive) cont.resumeWithException(e)
                    }
                },
            )
            cont.invokeOnCancellation { ws.cancel() }
        }

        fun mapFailure(t: Throwable): FipsSignerException = when (t) {
            is FipsSignerException -> t
            is java.net.UnknownHostException -> FipsSignerException.NoMesh("the .fips name did not resolve")
            // Android blocks ws:// unless the app's network security config
            // allows cleartext to 127.0.0.1 and the fips domain (README).
            is java.net.UnknownServiceException -> FipsSignerException.NoMesh(
                "this app's network security config blocks ws:// to 127.0.0.1 and .fips; allow cleartext for those two (see the README)",
            )
            else -> FipsSignerException.Unreachable(t.javaClass.simpleName)
        }
    }
}
