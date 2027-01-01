package com.bdallnet.vpn.data

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.OutputStream
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DiagnosticSnapshotTest {
    @get:Rule val folder = TemporaryFolder()
    private val previous get() = File(folder.root, "previous")
    private val current get() = File(folder.root, "current")

    private fun DiagnosticSnapshot.render(headings: Boolean) = ByteArrayOutputStream().also {
        writeTo(it, headings)
    }.toString("UTF-8")

    @Test fun documentPickerPreservesUtf8AndExcludesConcurrentAppends() {
        previous.writeText("previous\n")
        val text = "a".repeat(DEFAULT_BUFFER_SIZE - 1) + "বাংলা\n"
        current.writeText(text)
        val snapshot = DiagnosticSnapshot(previous, current)
        current.appendText("later\n")
        assertEquals("previous\n$text", snapshot.render(false))
    }

    @Test fun downloadsRetainsProcessHeadings() {
        previous.writeText("old\n")
        current.writeText("new\n")
        assertEquals("BD ALL NET diagnostic events (UTC)\n--- preceding process ---\nold\n" +
            "--- current process ---\nnew\n", DiagnosticSnapshot(previous, current).render(true))
    }

    @Test fun absentFilesHaveTheOriginalEmptyFormats() {
        val snapshot = DiagnosticSnapshot(previous, current)
        assertEquals("", snapshot.render(false))
        assertEquals("BD ALL NET diagnostic events (UTC)\n--- current process ---\nNo events\n",
            snapshot.render(true))
    }

    @Test fun longLogUsesBoundedWrites() {
        val block = ByteArray(65536)
        current.outputStream().use { out -> repeat(64) { out.write(block) } }
        var total = 0L
        DiagnosticSnapshot(previous, current).writeTo(object : OutputStream() {
            override fun write(b: Int) = error("Unexpected byte write")
            override fun write(b: ByteArray, off: Int, len: Int) {
                assertTrue(len <= DEFAULT_BUFFER_SIZE)
                total += len
            }
        }, false)
        assertEquals(current.length(), total)
    }

    @Test(expected = EOFException::class) fun truncatedLogCannotReportSuccess() {
        current.writeText("before\n")
        val snapshot = DiagnosticSnapshot(previous, current)
        current.writeText("")
        snapshot.render(false)
    }
}
