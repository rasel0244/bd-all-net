package com.bdallnet.vpn.data

import android.content.Context
import java.time.LocalDate

/**
 * Device-local daily gate for the Telegram join popup.
 *
 * The last shown local calendar date is persisted as an ISO `yyyy-MM-dd`
 * string. The popup is claimed exactly once per local day; app restarts on
 * the same day keep seeing the stored date, and the next local calendar day
 * automatically becomes eligible again.
 */
object DailyTelegramPopupStore {

    internal const val PREFS = "bd_daily_telegram_popup"
    internal const val KEY_LAST_SHOWN_DATE = "last_shown_date"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** ISO local date used for persistence. */
    fun todayIso(date: LocalDate = LocalDate.now()): String = date.toString()

    /** Last persisted local date the popup was shown, or null when never shown. */
    fun lastShownDate(context: Context): String? =
        prefs(context).getString(KEY_LAST_SHOWN_DATE, null)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

    /**
     * Returns true only when the popup has not yet been shown for [today]'s
     * local calendar date, and persists that date before returning. A missing,
     * blank or malformed stored value is treated as "not shown today".
     */
    @Synchronized
    fun shouldShowAndMarkShown(
        context: Context,
        today: LocalDate = LocalDate.now()
    ): Boolean {
        val todayIso = todayIso(today)
        val sharedPrefs = prefs(context)
        val last = sharedPrefs.getString(KEY_LAST_SHOWN_DATE, null)?.trim()
        if (last == todayIso) return false
        sharedPrefs.edit().putString(KEY_LAST_SHOWN_DATE, todayIso).apply()
        return true
    }
}
