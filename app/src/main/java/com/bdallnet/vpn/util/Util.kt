package com.bdallnet.vpn.util

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Public (non-secret) hardware identifier derived from ANDROID_ID. */
object HardwareId {

    @SuppressLint("HardwareIds")
    fun raw(context: Context): String {
        val androidId = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
                ?: ""
        } catch (_: Throwable) {
            ""
        }
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(("bdallnet:" + androidId + ":" + context.packageName).toByteArray())
        return digest.digest().take(8).joinToString("") { "%02X".format(it) }
            .chunked(4).joinToString("-")
    }
}

object Fmt {
    fun speed(bytesPerSecond: Long): String = when {
        bytesPerSecond < 1024 -> "$bytesPerSecond B/s"
        bytesPerSecond < 1024 * 1024 ->
            String.format(Locale.US, "%.1f KB/s", bytesPerSecond / 1024.0)
        bytesPerSecond < 1024L * 1024 * 1024 ->
            String.format(Locale.US, "%.2f MB/s", bytesPerSecond / (1024.0 * 1024))
        else -> String.format(Locale.US, "%.2f GB/s", bytesPerSecond / (1024.0 * 1024 * 1024))
    }

    fun bytes(total: Long): String = when {
        total < 1024 -> "$total B"
        total < 1024L * 1024 -> String.format(Locale.US, "%.1f KB", total / 1024.0)
        total < 1024L * 1024 * 1024 ->
            String.format(Locale.US, "%.1f MB", total / (1024.0 * 1024))
        else -> String.format(Locale.US, "%.2f GB", total / (1024.0 * 1024 * 1024))
    }

    fun time(millis: Long): String =
        SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(millis))

    fun dateTime(millis: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(millis))

    /** Days left until [expiresAt]; 0 when unknown. */
    fun daysLeft(expiresAt: Long): Long {
        if (expiresAt <= 0L) return 0L
        val diff = expiresAt - System.currentTimeMillis()
        return if (diff <= 0L) 0L else diff / (24L * 60 * 60 * 1000)
    }
}
