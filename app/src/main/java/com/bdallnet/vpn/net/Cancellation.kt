package com.bdallnet.vpn.net

import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/** Thrown when a connection attempt is cancelled by an explicit disconnect. */
class ConnectionCancelledException(message: String = "Connection cancelled") : Exception(message)

/**
 * Cooperative cancellation for a single VPN connection attempt. Network
 * operations register a close callback so DISCONNECT can tear them down
 * immediately instead of waiting for their socket timeouts.
 */
class CancellationSignal {
    private val cancelled = AtomicBoolean(false)
    private val callbacks = ConcurrentLinkedQueue<() -> Unit>()

    val isCancelled: Boolean get() = cancelled.get()

    fun throwIfCancelled() {
        if (cancelled.get()) throw ConnectionCancelledException()
    }

    fun onCancel(action: () -> Unit) {
        if (cancelled.get()) {
            runCatching(action)
            return
        }
        callbacks.add(action)
        if (cancelled.get() && callbacks.remove(action)) {
            runCatching(action)
        }
    }

    fun cancel() {
        if (!cancelled.compareAndSet(false, true)) return
        while (true) {
            val action = callbacks.poll() ?: break
            runCatching { action() }
        }
    }
}
