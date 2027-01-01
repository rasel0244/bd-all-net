package com.bdallnet.vpn.data

import java.io.EOFException
import java.io.File
import java.io.OutputStream

/** Export even long-running sessions with one fixed-size buffer on low-memory devices. */
internal class DiagnosticSnapshot(private val previous: File, private val current: File) {
    private val previousSize = previous.takeIf { it.isFile }?.length()
    private val currentSize = current.takeIf { it.isFile }?.length()

    fun writeTo(output: OutputStream, headings: Boolean) {
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        fun heading(text: String) {
            if (headings) output.write(text.toByteArray(Charsets.UTF_8))
        }
        fun copy(file: File, size: Long) {
            file.inputStream().use { input ->
                var remaining = size
                while (remaining > 0) {
                    val count = input.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
                    if (count <= 0) throw EOFException("Diagnostic log changed during export")
                    output.write(buffer, 0, count)
                    remaining -= count
                }
            }
        }
        heading("BD ALL NET diagnostic events (UTC)\n")
        if (previousSize != null) {
            heading("--- preceding process ---\n")
            copy(previous, previousSize)
        }
        heading("--- current process ---\n")
        if (currentSize != null) copy(current, currentSize) else heading("No events\n")
    }
}
