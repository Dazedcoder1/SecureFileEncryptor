package io.github.dazedcoder1.sfe.core.rooms

import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.WebSocket
import java.nio.ByteBuffer
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** A RelayConnector on the JDK's WebSocket client, for tests against a real relay. */
class JdkConnector : RelayConnector {
    private val client = HttpClient.newHttpClient()

    override fun open(url: String, events: RelayEvents): RelaySocket {
        val closed = AtomicBoolean(false)
        fun closedOnce() {
            if (closed.compareAndSet(false, true)) events.onClosed()
        }
        val ws = client.newWebSocketBuilder().buildAsync(URI(url), object : WebSocket.Listener {
            val bin = ByteArrayOutputStream()
            val text = StringBuilder()
            override fun onBinary(webSocket: WebSocket, data: ByteBuffer, last: Boolean): CompletionStage<*>? {
                val b = ByteArray(data.remaining()).also { data.get(it) }
                bin.write(b)
                if (last) {
                    events.onBinary(bin.toByteArray())
                    bin.reset()
                }
                webSocket.request(1)
                return null
            }
            override fun onText(webSocket: WebSocket, data: CharSequence, last: Boolean): CompletionStage<*>? {
                text.append(data)
                if (last) {
                    events.onText(text.toString())
                    text.setLength(0)
                }
                webSocket.request(1)
                return null
            }
            override fun onClose(webSocket: WebSocket, statusCode: Int, reason: String): CompletionStage<*>? {
                closedOnce()
                return null
            }
            override fun onError(webSocket: WebSocket, error: Throwable) = closedOnce()
        }).join()
        return object : RelaySocket {
            private var tail: CompletableFuture<*> = CompletableFuture.completedFuture(null)
            private val pending = AtomicLong()

            @Synchronized
            private fun enqueue(size: Int, op: () -> CompletableFuture<*>): Boolean {
                if (closed.get()) return false
                pending.addAndGet(size.toLong())
                tail = tail.thenCompose { op() }.whenComplete { _, e ->
                    pending.addAndGet(-size.toLong())
                    if (e != null) closedOnce()
                }
                return true
            }
            override fun send(bytes: ByteArray) = enqueue(bytes.size) { ws.sendBinary(ByteBuffer.wrap(bytes), true) }
            override fun sendText(text: String) = enqueue(text.length) { ws.sendText(text, true) }
            override fun queued() = pending.get()
            override fun close() {
                enqueue(0) { ws.sendClose(1000, "bye") }
            }
            override fun drop() {
                ws.abort()
                closedOnce()
            }
        }
    }
}
