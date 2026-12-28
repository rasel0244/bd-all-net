package com.bdallnet.vpn.data

import java.util.Locale

/**
 * Pure filename rules for encrypted `.bd` backups.
 *
 * User-selected filenames (spaces, Bangla text, emoji, brackets, etc.) are
 * preserved exactly. Only path components, control characters and generated
 * cache/provider names are rejected so internal IDs are never shown as a
 * backup filename.
 */
object BackupFileNames {

    const val EXTENSION = ".bd"
    const val FALLBACK_BACKUP_NAME = "backup.bd"
    const val FALLBACK_LOCKED_NAME = "locked-config.bd"
    private const val MAX_FILE_NAME_CHARS = 255

    // Telegram stores document attachments as "<dc_id>_<document_id>.<ext>",
    // e.g. 5_6165870889976997178.bd. Other providers use long numeric/hex IDs,
    // UUIDs or tmp/cache names.
    private val TELEGRAM_CACHE_NAME = Regex("^\\d{1,3}_\\d{6,}\\.bd$", RegexOption.IGNORE_CASE)
    private val NUMERIC_OR_HEX_ID_NAME = Regex("^(?:\\d{10,}|[0-9a-f]{16,})\\.bd$", RegexOption.IGNORE_CASE)
    private val UUID_NAME = Regex(
        "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.bd$",
        RegexOption.IGNORE_CASE
    )
    private val TEMP_CACHE_NAME = Regex(
        "^(?:\\.?tmp|temp|cache)[-_][0-9a-f_-]{6,}\\.bd$",
        RegexOption.IGNORE_CASE
    )

    fun baseName(raw: String): String =
        raw.substringAfterLast('/').substringAfterLast('\\')

    /**
     * Keep spaces, capitalization, dots, brackets and other special characters
     * exactly as selected/exported, while rejecting path components, control
     * characters and blank names.
     */
    fun sanitizeStandalone(raw: String?): String? {
        val value = raw?.takeIf { it.isNotBlank() } ?: return null
        if (value.length > MAX_FILE_NAME_CHARS) return null
        if (value == "." || value == "..") return null
        if (value.any { it.code < 0x20 || it.code == 0x7F || it == '/' || it == '\\' }) {
            return null
        }
        return value
    }

    fun isBackupFileName(name: String): Boolean =
        name.lowercase(Locale.ROOT).endsWith(EXTENSION)

    /** True for generated provider/cache names such as Telegram's 5_6165…bd. */
    fun isGeneratedCacheFileName(raw: String?): Boolean {
        val base = raw?.takeIf { it.isNotBlank() }?.let(::baseName) ?: return false
        return TELEGRAM_CACHE_NAME.matches(base) ||
            NUMERIC_OR_HEX_ID_NAME.matches(base) ||
            UUID_NAME.matches(base) ||
            TEMP_CACHE_NAME.matches(base)
    }

    /** Exact original filename from export metadata or a real document name. */
    fun safeOriginalFileName(raw: String?): String? {
        val value = sanitizeStandalone(raw) ?: return null
        if (isGeneratedCacheFileName(value)) return null
        return value
    }

    /** Exact provider filename after removing any path prefix, or null if unusable. */
    fun safeSelectedFileName(raw: String?): String? {
        val base = raw?.takeIf { it.isNotBlank() }?.let(::baseName) ?: return null
        return safeOriginalFileName(base)
    }

    fun friendlySelectedName(raw: String?): String =
        safeSelectedFileName(raw) ?: FALLBACK_BACKUP_NAME

    fun resolveImportedFileName(originalFileName: String?, selectedDisplayName: String): String =
        safeOriginalFileName(originalFileName)
            ?: safeSelectedFileName(selectedDisplayName)
            ?: FALLBACK_BACKUP_NAME

    fun lockedFileLabel(lockFileName: String?): String =
        safeSelectedFileName(lockFileName) ?: FALLBACK_LOCKED_NAME
}
