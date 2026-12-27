package com.bdallnet.vpn.core

import android.content.Context
import com.bdallnet.vpn.data.LogStore
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.Collections

/**
 * The VPN cores (Xray-core and the dnstt client) ship inside the APK as
 * armeabi-v7a and arm64-v8a native libraries so Android extracts the matching
 * ABI into nativeLibraryDir, where they are allowed to be executed.
 */
object NativeCores {

    fun xrayPath(context: Context): String? = resolve(context, "libxray.so")

    fun dnsttPath(context: Context): String? = resolve(context, "libdnstt.so")

    /**
     * Separate HTTP Custom SlowDNS HC client. It implements the
     * proprietary HC release authentication and HC record-type encodings
     * without redistributing or replacing the standard dnstt binary.
     */
    fun hcSlowDnsPath(context: Context): String? = resolve(context, "libhcslowdns.so")

    private fun resolve(context: Context, name: String): String? {
        val dir = context.applicationInfo.nativeLibraryDir ?: return null
        val file = File(dir, name)
        if (!file.exists()) return null
        if (!file.canExecute()) {
            runCatching { file.setExecutable(true, false) }
        }
        return file.absolutePath
    }
}

internal class ProcessTail(
    private val process: Process,
    private val tag: String,
    private val onLine: (String) -> Unit
) {
    private val lines = Collections.synchronizedList(ArrayList<String>())
    @Volatile private var thread: Thread? = null
    @Volatile private var stopped = false

    fun start() {
        if (stopped) return
        val t = Thread {
            runCatching {
                BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                    var line = reader.readLine()
                    while (line != null && !stopped) {
                        synchronized(lines) {
                            lines.add(line)
                            while (lines.size > 120) lines.removeAt(0)
                        }
                        onLine(line)
                        line = reader.readLine()
                    }
                }
            }
        }
        t.isDaemon = true
        t.name = "proc-$tag"
        thread = t
        if (!stopped) t.start()
    }

    fun stop() {
        stopped = true
        runCatching { process.inputStream.close() }
        runCatching { thread?.interrupt() }
        thread = null
    }

    fun tail(count: Int = 6): String = synchronized(lines) {
        lines.takeLast(count).joinToString("\n")
    }
}

internal fun waitForTcpPort(port: Int, timeoutMs: Long, alive: () -> Boolean): Boolean {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (System.currentTimeMillis() < deadline) {
        // A cancelled connect interrupts its worker; stop polling at once
        // instead of waiting out the full startup budget.
        if (Thread.currentThread().isInterrupted) return false
        if (!alive()) return false
        try {
            java.net.Socket().use { s ->
                s.connect(java.net.InetSocketAddress("127.0.0.1", port), 200)
                return true
            }
        } catch (_: Throwable) {
            // Poll a ready loopback listener promptly instead of waiting 150 ms
            // between checks; this shaves setup time without changing cores.
            try {
                Thread.sleep(60)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
    }
    return false
}

internal fun drainQuietly(process: Process) {
    runCatching { process.errorStream?.close() }
}
