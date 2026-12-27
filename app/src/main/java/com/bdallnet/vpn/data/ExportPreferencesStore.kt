package com.bdallnet.vpn.data

import android.content.Context
import java.util.Locale

/**
 * Device-local preferences for the Export Config dialog.
 *
 * Stores the remembered backup file name and the last successfully exported
 * security mode. Unrelated to backup encryption, password storage or Hardware
 * ID binding.
 */
object ExportPreferencesStore {

    private const val PREFS = "bd_export_config_prefs"
    private const val KEY_FILE_NAME = "backup_file_name"
    private const val KEY_SECURITY_MODE = "security_mode"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun loadFileName(context: Context): String? =
        prefs(context).getString(KEY_FILE_NAME, null)?.trim()?.takeIf { it.isNotEmpty() }

    fun saveFileName(context: Context, fileName: String) {
        val trimmed = fileName.trim()
        val base = if (trimmed.lowercase(Locale.ROOT).endsWith(BackupManager.EXTENSION)) {
            trimmed.dropLast(BackupManager.EXTENSION.length).trim()
        } else {
            trimmed
        }
        if (base.isEmpty()) return
        prefs(context).edit().putString(KEY_FILE_NAME, base).apply()
    }

    fun loadMode(context: Context): BackupSecurityMode? {
        val raw = prefs(context).getString(KEY_SECURITY_MODE, null) ?: return null
        return BackupSecurityMode.values().firstOrNull { it.name == raw }
    }

    fun saveMode(context: Context, mode: BackupSecurityMode) {
        prefs(context).edit().putString(KEY_SECURITY_MODE, mode.name).apply()
    }
}
