package com.bdallnet.vpn.data

import android.content.Context
import android.content.SharedPreferences
import com.bdallnet.vpn.BdApp
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

/**
 * Persistent monthly VPN usage, measured from the real TUN device counters.
 *
 * Only actual bytes read from / written to the TUN interface are added here.
 * The month is stored as a local-time "yyyy-MM" key; when a new month starts
 * the stored totals are reset to zero and persisted immediately, so usage
 * survives disconnects, reconnects, app restarts and device reboots without
 * carrying old-month data into the new month.
 */
object UsageRepository {

    private const val PREFS = "bd_usage"
    private const val KEY_MONTH = "month_key"
    private const val KEY_DOWN = "month_down"
    private const val KEY_UP = "month_up"

    private val lock = Any()

    private val prefs: SharedPreferences by lazy {
        BdApp.context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    private var loaded = false
    private var dirty = false
    private var currentDown = 0L
    private var currentUp = 0L
    // TUN traffic callbacks run per packet from several threads. They only
    // bump these lock-free counters; totals are folded in under [lock] when
    // the ticker publishes/flushes or the UI reads usage, so packet handling
    // never contends on the usage lock or reads the clock per packet.
    private val pendingDown = java.util.concurrent.atomic.AtomicLong(0L)
    private val pendingUp = java.util.concurrent.atomic.AtomicLong(0L)

    private val _monthlyDown = MutableStateFlow(0L)
    val monthlyDown: StateFlow<Long> = _monthlyDown

    private val _monthlyUp = MutableStateFlow(0L)
    val monthlyUp: StateFlow<Long> = _monthlyUp

    private val _monthKey = MutableStateFlow(currentMonthKey(System.currentTimeMillis()))
    val monthKey: StateFlow<String> = _monthKey

    /** Load persisted usage (and reset it if the stored month is not the current month). */
    fun load() {
        synchronized(lock) {
            ensureLoadedLocked()
            rolloverIfNeededLocked(System.currentTimeMillis())
            drainPendingLocked()
        }
    }

    /** Check the month boundary; safe to call frequently (e.g. from the UI or ticker). */
    fun ensureCurrentMonth(now: Long = System.currentTimeMillis()) {
        synchronized(lock) {
            ensureLoadedLocked()
            rolloverIfNeededLocked(now)
            drainPendingLocked()
        }
    }

    /**
     * Add real TUN traffic to the current month's totals. The byte counts are
     * accumulated lock-free on the packet path and folded into the in-memory
     * totals by the ticker ([publish]/[flush]) or the next usage read.
     */
    fun addTraffic(downloadBytes: Long, uploadBytes: Long) {
        if (downloadBytes > 0L) pendingDown.addAndGet(downloadBytes)
        if (uploadBytes > 0L) pendingUp.addAndGet(uploadBytes)
    }

    private fun drainPendingLocked() {
        val down = pendingDown.getAndSet(0L)
        val up = pendingUp.getAndSet(0L)
        if (down > 0L) {
            currentDown += down
            dirty = true
        }
        if (up > 0L) {
            currentUp += up
            dirty = true
        }
    }

    /**
     * Publish the latest live totals to the UI without a synchronous disk
     * write. Called every second by the speed ticker; persistence stays on
     * the slower [flush] cadence and at teardown.
     */
    fun publish() {
        synchronized(lock) {
            ensureLoadedLocked()
            // addTraffic no longer checks the month per packet, so enforce the
            // boundary here as well: callers that publish/flush across midnight
            // must not fold new-month bytes into the old month's totals.
            rolloverIfNeededLocked(System.currentTimeMillis())
            drainPendingLocked()
            _monthlyDown.value = currentDown
            _monthlyUp.value = currentUp
        }
    }

    /** Publish the latest live totals and persist any accumulated usage synchronously (commit). */
    fun flush() {
        synchronized(lock) {
            ensureLoadedLocked()
            rolloverIfNeededLocked(System.currentTimeMillis())
            drainPendingLocked()
            if (dirty) {
                persistLocked()
                dirty = false
            }
            _monthlyDown.value = currentDown
            _monthlyUp.value = currentUp
        }
    }

    /** Label for the next monthly reset date, e.g. "01 January 2027". */
    fun resetLabel(now: Long = System.currentTimeMillis()): String {
        val calendar = Calendar.getInstance()
        calendar.timeInMillis = now
        calendar.add(Calendar.MONTH, 1)
        calendar.set(Calendar.DAY_OF_MONTH, 1)
        return SimpleDateFormat("dd MMMM yyyy", Locale.US).format(Date(calendar.timeInMillis))
    }

    private fun ensureLoadedLocked() {
        if (loaded) return
        val now = System.currentTimeMillis()
        val currentKey = currentMonthKey(now)
        val storedKey = prefs.getString(KEY_MONTH, null)
        val storedDown = prefs.getLong(KEY_DOWN, 0L).coerceAtLeast(0L)
        val storedUp = prefs.getLong(KEY_UP, 0L).coerceAtLeast(0L)
        if (storedKey == currentKey) {
            currentDown = storedDown
            currentUp = storedUp
        } else {
            currentDown = 0L
            currentUp = 0L
            prefs.edit()
                .putString(KEY_MONTH, currentKey)
                .putLong(KEY_DOWN, 0L)
                .putLong(KEY_UP, 0L)
                .commit()
        }
        _monthlyDown.value = currentDown
        _monthlyUp.value = currentUp
        _monthKey.value = currentKey
        loaded = true
    }

    private fun rolloverIfNeededLocked(now: Long) {
        val key = currentMonthKey(now)
        if (key == _monthKey.value) return
        currentDown = 0L
        currentUp = 0L
        _monthlyDown.value = 0L
        _monthlyUp.value = 0L
        _monthKey.value = key
        dirty = true
        persistLocked()
        dirty = false
    }

    private fun persistLocked() {
        prefs.edit()
            .putString(KEY_MONTH, _monthKey.value)
            .putLong(KEY_DOWN, currentDown)
            .putLong(KEY_UP, currentUp)
            .commit()
    }

    private fun currentMonthKey(now: Long): String {
        val calendar = Calendar.getInstance()
        calendar.timeInMillis = now
        return String.format(
            Locale.US,
            "%04d-%02d",
            calendar.get(Calendar.YEAR),
            calendar.get(Calendar.MONTH) + 1
        )
    }
}
