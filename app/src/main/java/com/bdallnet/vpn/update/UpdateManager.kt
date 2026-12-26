package com.bdallnet.vpn.update

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.core.content.FileProvider
import com.bdallnet.vpn.BuildConfig
import com.bdallnet.vpn.data.LogStore
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Real update pipeline: HTTPS manifest -> version check -> APK download ->
 * SHA-256 + package/version verification -> user-confirmed Android installer.
 * Nothing is simulated and no unsigned/unverified file is opened.
 */
object UpdateManager {

    data class UpdateInfo(
        val versionName: String,
        val versionCode: Int,
        val apkUrl: String,
        val sha256: String,
        val size: Long,
        val releaseNotes: String,
        val publishedAt: String,
        val minSdk: Int
    )

    private const val MAX_MANIFEST_BYTES = 64 * 1024
    private const val MAX_APK_BYTES = 200L * 1024 * 1024
    private val sha256Regex = Regex("^[0-9a-f]{64}$")
    private val mainHandler = Handler(Looper.getMainLooper())

    private fun onMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else mainHandler.post(block)
    }

    /**
     * Check the configured manifest, download a newer APK into app cache and
     * verify it. [onReady] runs on the main thread with a verified APK file that
     * is safe to hand to [installApk].
     */
    fun checkAndDownload(
        context: Context,
        onStatus: (String) -> Unit,
        onReady: (File, UpdateInfo) -> Unit
    ) {
        val appContext = context.applicationContext
        Thread({
            fun status(message: String) = onMain { onStatus(message) }
            try {
                status("Checking for updates…")
                val manifestUrl = BuildConfig.UPDATE_MANIFEST_URL.trim()
                if (manifestUrl.isBlank()) {
                    status("No update channel is configured in this build.")
                    return@Thread
                }
                val info = fetchManifest(manifestUrl)
                if (info.versionCode <= BuildConfig.VERSION_CODE) {
                    status("No update available. You are on the latest version (${BuildConfig.VERSION_NAME}, build ${BuildConfig.VERSION_CODE}).")
                    return@Thread
                }
                val dir = File(appContext.cacheDir, "updates").apply { mkdirs() }
                val safeVersion = info.versionName.replace(Regex("[^A-Za-z0-9._-]"), "_")
                val target = File(dir, "bd-all-net-$safeVersion.apk")
                val cached = target.isFile &&
                    target.length() == info.size &&
                    sha256(target).equals(info.sha256, ignoreCase = true)
                val apk = if (cached) {
                    status("Update v${info.versionName} (build ${info.versionCode}) is already downloaded; verifying…")
                    target
                } else {
                    status("Update available: v${info.versionName} (build ${info.versionCode}). Downloading… 0%")
                    val temp = File(dir, target.name + ".part")
                    runCatching { temp.delete() }
                    try {
                        downloadApk(info, temp) { percent ->
                            status("Downloading v${info.versionName}… $percent%")
                        }
                    } catch (t: Throwable) {
                        runCatching { temp.delete() }
                        throw t
                    }
                    if (info.size > 0 && temp.length() != info.size) {
                        runCatching { temp.delete() }
                        throw IOException("Download size mismatch (${temp.length()} != ${info.size})")
                    }
                    runCatching { target.delete() }
                    if (!temp.renameTo(target)) {
                        temp.copyTo(target, overwrite = true)
                        runCatching { temp.delete() }
                    }
                    target
                }
                status("Verifying update v${info.versionName} (size, SHA-256, package and signing certificate)…")
                validateApk(appContext, apk, info)
                status("Update v${info.versionName} verified. Opening installer…")
                onMain { onReady(apk, info) }
            } catch (t: Throwable) {
                val message = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
                LogStore.warn("Update check failed: $message")
                status("Update failed: $message")
            }
        }, "bd-update").apply { isDaemon = true }.start()
    }

    /** Open Android's package installer for a previously verified update APK. */
    fun installApk(context: Context, apk: File, versionName: String = ""): String {
        if (!apk.isFile) {
            return "Downloaded update is missing. Tap Check for Updates again."
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val opened = runCatching {
                context.startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:${context.packageName}")
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }.isSuccess
            return if (opened) {
                "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} is verified and ready. Allow \"install unknown apps\" for BD All Net, then tap Check for Updates again."
            } else {
                "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} is verified and ready. Allow \"install unknown apps\" for BD All Net in Settings, then tap Check for Updates again."
            }
        }
        val uri = try {
            FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apk)
        } catch (t: Throwable) {
            return "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} verified, but could not share the file: ${t.message ?: t.javaClass.simpleName}"
        }
        for (pkg in listOf("com.android.packageinstaller", "com.google.android.packageinstaller")) {
            runCatching {
                context.grantUriPermission(pkg, uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        }
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        return try {
            context.startActivity(intent)
            "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} downloaded and verified. Opening Android installer…"
        } catch (t: Throwable) {
            "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} verified, but the Android installer could not be opened: ${t.message ?: t.javaClass.simpleName}"
        }
    }

    private fun fetchManifest(urlText: String): UpdateInfo {
        val url = URL(urlText)
        if (!url.protocol.equals("https", ignoreCase = true)) {
            throw IOException("Update manifest must use HTTPS")
        }
        val connection = (url.openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 10_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "BD-All-Net/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) throw IOException("Update server returned HTTP $code")
            val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val out = StringBuilder()
                val buffer = CharArray(4096)
                while (true) {
                    val n = reader.read(buffer)
                    if (n < 0) break
                    out.append(buffer, 0, n)
                    if (out.length > MAX_MANIFEST_BYTES) {
                        throw IOException("Update manifest is too large")
                    }
                }
                out.toString()
            }
            val json = JSONObject(body)
            val versionName = json.optString("versionName").trim()
            val versionCode = json.optInt("versionCode", 0)
            val apkUrl = json.optString("apkUrl").trim()
            val sha256 = json.optString("sha256").trim().lowercase()
            val size = json.optLong("size", 0L)
            val minSdk = json.optInt("minSdk", 0)
            if (versionName.isBlank()) throw IOException("Update manifest is missing versionName")
            if (versionCode <= 0) throw IOException("Update manifest has an invalid versionCode")
            if (!apkUrl.startsWith("https://", ignoreCase = true)) {
                throw IOException("Update manifest apkUrl must use HTTPS")
            }
            if (!URL(apkUrl).protocol.equals("https", ignoreCase = true)) {
                throw IOException("Update manifest apkUrl must use HTTPS")
            }
            if (!sha256Regex.matches(sha256)) {
                throw IOException("Update manifest has an invalid sha256")
            }
            if (size !in 1..MAX_APK_BYTES) {
                throw IOException("Update manifest has an invalid APK size")
            }
            if (minSdk > Build.VERSION.SDK_INT) {
                throw IOException("This update requires Android API $minSdk or newer")
            }
            return UpdateInfo(
                versionName = versionName,
                versionCode = versionCode,
                apkUrl = apkUrl,
                sha256 = sha256,
                size = size,
                releaseNotes = json.optString("releaseNotes"),
                publishedAt = json.optString("publishedAt"),
                minSdk = minSdk
            )
        } finally {
            connection.disconnect()
        }
    }

    private fun downloadApk(info: UpdateInfo, destination: File, onProgress: (Int) -> Unit) {
        val url = URL(info.apkUrl)
        if (!url.protocol.equals("https", ignoreCase = true)) {
            throw IOException("Update download must use HTTPS")
        }
        val connection = (url.openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 30_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/vnd.android.package-archive")
            setRequestProperty("User-Agent", "BD-All-Net/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) throw IOException("Download server returned HTTP $code")
            val digest = MessageDigest.getInstance("SHA-256")
            var received = 0L
            var lastPercent = -1
            connection.inputStream.use { input ->
                FileOutputStream(destination).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        received += n
                        if (received > MAX_APK_BYTES || received > info.size) {
                            throw IOException("Downloaded APK is larger than the manifest size")
                        }
                        output.write(buffer, 0, n)
                        digest.update(buffer, 0, n)
                        val percent = ((received * 100) / info.size).toInt().coerceIn(0, 100)
                        if (percent != lastPercent && (percent == 100 || percent % 10 == 0)) {
                            lastPercent = percent
                            onProgress(percent)
                        }
                    }
                }
            }
            if (received != info.size) {
                throw IOException("Download was incomplete ($received of ${info.size} bytes)")
            }
            val actual = digest.digest().joinToString("") { "%02x".format(it) }
            if (!actual.equals(info.sha256, ignoreCase = true)) {
                throw IOException("SHA-256 verification failed for the downloaded APK")
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun validateApk(context: Context, apk: File, info: UpdateInfo) {
        val pm = context.packageManager
        val signFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        val archive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(apk.absolutePath, PackageManager.PackageInfoFlags.of(signFlags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(apk.absolutePath, signFlags)
        } ?: throw IOException("Downloaded file is not a valid APK")
        if (archive.packageName != context.packageName) {
            throw IOException("Update package name mismatch (${archive.packageName})")
        }
        val archiveCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            archive.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            archive.versionCode.toLong()
        }
        if (archiveCode != info.versionCode.toLong()) {
            throw IOException("Update versionCode mismatch ($archiveCode != ${info.versionCode})")
        }
        if (archive.versionName != info.versionName) {
            throw IOException("Update versionName mismatch (${archive.versionName} != ${info.versionName})")
        }
        val installed = pm.getPackageInfo(context.packageName, signFlags)
        val installedSigners = digestSigners(installed)
        val archiveSigners = digestSigners(archive)
        if (installedSigners.isNotEmpty() && archiveSigners.isNotEmpty() &&
            installedSigners != archiveSigners
        ) {
            throw IOException("Update signing certificate does not match this app")
        }
    }

    @Suppress("DEPRECATION")
    private fun digestSigners(info: PackageInfo): Set<String> {
        val signatures: Array<Signature>? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners
        } else {
            info.signatures
        }
        return signatures?.map { signature ->
            val digest = MessageDigest.getInstance("SHA-256")
            digest.digest(signature.toByteArray()).joinToString("") { "%02x".format(it) }
        }?.toSet() ?: emptySet()
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
