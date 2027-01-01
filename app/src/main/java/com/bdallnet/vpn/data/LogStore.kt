package com.bdallnet.vpn.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.Collections

data class LogLine(
    val time: Long,
    val level: Level,
    val message: String
) {
    enum class Level { INFO, WARN, ERROR }
}

/**
 * In-memory, bounded log used by the Logs tab. Everything written here comes
 * from the real service/cores; nothing is simulated.
 */
object LogStore {

    internal const val MAX_LINES = 600

    private val buffer = Collections.synchronizedList(ArrayList<LogLine>(MAX_LINES))
    private val _lines = MutableStateFlow<List<LogLine>>(emptyList())
    val lines: StateFlow<List<LogLine>> = _lines

    fun add(message: String, level: LogLine.Level = LogLine.Level.INFO) {
        com.bdallnet.vpn.data.DiagnosticLog.applicationEvent(message)
        synchronized(buffer) {
            buffer.add(LogLine(System.currentTimeMillis(), level, message))
            while (buffer.size > MAX_LINES) buffer.removeAt(0)
            _lines.value = ArrayList(buffer)
        }
    }

    fun info(message: String) = add(message, LogLine.Level.INFO)
    fun warn(message: String) = add(message, LogLine.Level.WARN)
    fun error(message: String) = add(message, LogLine.Level.ERROR)

    fun clear() {
        synchronized(buffer) {
            buffer.clear()
            _lines.value = emptyList()
        }
    }
}
