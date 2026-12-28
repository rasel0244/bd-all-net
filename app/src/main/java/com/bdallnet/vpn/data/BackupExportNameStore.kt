package com.bdallnet.vpn.data

import android.content.Context

/**
 * Device-local fingerprint -> original backup filename map.
 *
 * This lets the Import Config dialog recover the exact original filename even
 * when a document provider (for example Telegram's cache provider) exposes a
 * generated name for the selected file. Only app-private SharedPreferences are
 * used; the exported `.bd` file itself and its encryption format are unchanged.
 */
object BackupExportNameStore {

    private const val PREFS = "bd_backup_export_names"
    private const val KEY_PREFIX = "name_"
    private const val KEY_ORDER = "order"
    private const val MAX_ENTRIES = 64
    private val FINGERPRINT = Regex("^[0-9a-f]{64}$")

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun remember(context: Context, fingerprint: String, fileName: String?) {
        val fp = fingerprint.takeIf { FINGERPRINT.matches(it) } ?: return
        val safeName = BackupFileNames.safeOriginalFileName(fileName) ?: return
        val p = prefs(context)
        val order = p.getString(KEY_ORDER, "")
            .orEmpty()
            .split(',')
            .filter { FINGERPRINT.matches(it) }
            .toMutableList()
        order.remove(fp)
        order.add(0, fp)
        val editor = p.edit().putString(KEY_PREFIX + fp, safeName)
        while (order.size > MAX_ENTRIES) {
            val dropped = order.removeAt(order.lastIndex)
            editor.remove(KEY_PREFIX + dropped)
        }
        editor.putString(KEY_ORDER, order.joinToString(",")).apply()
    }

    fun lookup(context: Context, fingerprint: String): String? {
        val fp = fingerprint.takeIf { FINGERPRINT.matches(it) } ?: return null
        val stored = prefs(context).getString(KEY_PREFIX + fp, null) ?: return null
        return BackupFileNames.safeOriginalFileName(stored)
    }
}
