package com.bdallnet.vpn.data

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.bdallnet.vpn.BdApp
import java.io.File
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Diagnostic build only. Never persists profiles, configuration or raw core output. */
object DiagnosticLog {
    private val lock = Any()
    private val stamp = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    private val uuid = Regex("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    private val token = Regex("[A-Za-z0-9_+/=-]{32,}")
    private val destination = Regex("(?:tcp|udp):(?:\\[[0-9a-fA-F:]+]|[a-zA-Z0-9._-]+):[0-9]{1,5}")
    private val websocketTarget = Regex("wss?://([a-zA-Z0-9._-]+):([0-9]{1,5})")
    private val file: File get() = File(BdApp.context.filesDir, "diagnostic-events.txt")
    private val previous: File get() = File(BdApp.context.filesDir, "diagnostic-events.previous.txt")

    fun safe(text: String): String = token.replace(uuid.replace(text, "[redacted-id]"), "[redacted-token]")
        .replace(Regex("(?i)(password|passwd|uuid|private.?key|authorization|credential|token)\\s*[:=]\\s*[^ ,;]+"), "$1=[redacted]")
        .replace(Regex("[a-zA-Z][a-zA-Z0-9+.-]*://[^\\s]+"), "[redacted-uri]")
        .replace(Regex("[\\r\\n\\u0000-\\u001f]"), " ").take(1600)

    fun event(text: String) {
        synchronized(lock) {
            runCatching { file.appendText("${stamp.format(Date())} ${safe(text)}\n") }
        }
    }

    /** A fixed, redacted connection-stage marker for device diagnostics. */
    fun stage(name: String, detail: String = "") {
        event("STAGE $name" + if (detail.isNotBlank()) " $detail" else "")
    }

    fun startup() {
        synchronized(lock) {
            runCatching {
                // Keep the preceding process, including a crash, until the next startup.
                if (file.exists() && file.length() > 0) file.copyTo(previous, overwrite = true)
                file.writeText("")
            }
            event("PROCESS START diagnostic capture; Android API=${Build.VERSION.SDK_INT}")
        }
    }

    fun applicationEvent(message: String) {
        // Only DNS diagnostics with controlled formatting; never arbitrary UI/profile messages.
        if (message.startsWith("DNS ") || message.startsWith("Tunnel read loop stopped") ||
            message.startsWith("STAGE ")
        ) event(message)
        if (message.startsWith("Connection failed:") || message.startsWith("Tunnel started but internet verification failed:")) {
            event("SESSION verification/connection failed; see preceding transport events")
        }
    }

    fun xray(line: String) {
        // Parse metadata only. Raw core text may contain credentials or imported configuration.
        val destinations = destination.findAll(line).map { it.value }.take(4).joinToString(" ")
        val result = listOf("accepted", "connected", "connection refused", "connection reset", "EOF", "timeout", "failed", "closing", "started")
            .filter { line.contains(it, ignoreCase = true) }.joinToString(",")
        if (destinations.isNotBlank() || result.isNotBlank()) event("XRAY destinations=[$destinations] result=[$result]")

        val lower = line.lowercase()
        val wsTarget = websocketTarget.find(line)?.let { "${it.groupValues[1]}:${it.groupValues[2]}" }
            ?.takeIf { it.isNotBlank() }
        val targetDetail = "target=${wsTarget ?: destinations.ifBlank { "unknown" }} result=[$result]"
        val rawDetail = safe(line).take(700)
        val interesting = listOf(
            "failed", "error", "timeout", "timed out", "refused", "reset", "eof", "unexpected",
            "broken pipe", "handshake", "websocket", "dial", "outbound"
        ).any { lower.contains(it) }
        if (interesting) event("XRAY_LOG $rawDetail")
        when {
            lower.contains("failed to dial websocket") ->
                stage("WS_DIAL_FAILED", "$targetDetail detail=$rawDetail")
            lower.contains("websocket") &&
                listOf("connected", "established", "upgraded", "handshake").any { lower.contains(it) } &&
                !lower.contains("failed") && !lower.contains("deprecated") ->
                stage("WS_HANDSHAKE_OK", targetDetail)
            lower.contains("tunneling request") || lower.contains("proxy/vless/outbound") ->
                stage("VLESS_REQUEST", "$targetDetail detail=$rawDetail")
            lower.contains("failed to dial") || (lower.contains("dial tcp") && lower.contains("failed")) ->
                stage("OUTBOUND_DIAL_FAILED", "$targetDetail detail=$rawDetail")
            lower.contains("accepted tcp:") ->
                stage("XRAY_ACCEPTED", targetDetail)
        }
    }

    fun export(context: Context): String {
        val name = "BD-ALL-NET-diagnostic-${System.currentTimeMillis()}.txt"
        if (Build.VERSION.SDK_INT >= 29) {
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: error("Downloads could not be opened")
            try {
                val stream = resolver.openOutputStream(uri) ?: error("Downloads file could not be opened")
                stream.use { writeSnapshot(it, headings = true) }
                check(resolver.update(uri, ContentValues().apply {
                    put(MediaStore.MediaColumns.IS_PENDING, 0)
                }, null, null) > 0) { "Downloads could not publish the log" }
            } catch (t: Throwable) {
                resolver.delete(uri, null, null)
                throw t
            }
            return name
        }
        error("On Android 9, use the system Save document dialog")
    }

    fun writeSnapshot(output: OutputStream, headings: Boolean = false) {
        // Capture append-only file boundaries under the writer lock. A slow
        // document provider must never block tunnel diagnostics or service startup.
        val snapshot = synchronized(lock) { DiagnosticSnapshot(previous, file) }
        snapshot.writeTo(output, headings)
    }
}
