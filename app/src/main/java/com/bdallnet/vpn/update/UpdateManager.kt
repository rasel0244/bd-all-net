package com.bdallnet.vpn.update

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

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
    private const val POPUP_PREFS = "bdallnet_update_popup"
    private const val KEY_HANDLED_VERSIONS = "handled_version_codes"
    private val sha256Regex = Regex("^[0-9a-f]{64}$")
    private val mainHandler = Handler(Looper.getMainLooper())

    private fun onMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else mainHandler.post(block)
    }

    /** True when [latestVersionCode] is strictly newer than the installed code. */
    fun isNewerVersion(installedVersionCode: Int, latestVersionCode: Int): Boolean =
        latestVersionCode > installedVersionCode

    /**
     * Fetch the manifest of the latest successfully published GitHub Release.
     * The manifest URL is `releases/latest/download/latest.json`, which GitHub
     * only serves from a published, non-draft, non-prerelease release whose
     * assets finished uploading. Draft, failed or unpublished releases are
     * therefore never returned here. Runs on Dispatchers.IO and returns to the
     * caller's dispatcher (Compose LaunchedEffect = main thread).
     */
    suspend fun fetchLatestPublishedUpdate(): Result<UpdateInfo> = withContext(Dispatchers.IO) {
        val result = runCatching {
            val manifestUrl = BuildConfig.UPDATE_MANIFEST_URL.trim()
            if (manifestUrl.isBlank()) {
                throw IOException("No update channel is configured in this build.")
            }
            fetchManifest(manifestUrl)
        }
        if (result.isFailure) {
            val message = result.exceptionOrNull()?.message?.takeIf { it.isNotBlank() }
                ?: result.exceptionOrNull()?.javaClass?.simpleName
                ?: "Update check failed"
            LogStore.warn("Published update check failed: $message")
        }
        result
    }

    /** Serialize an announcement so it survives activity recreation/rotation. */
    fun encodeUpdateInfo(info: UpdateInfo): String = JSONObject().apply {
        put("versionName", info.versionName)
        put("versionCode", info.versionCode)
        put("apkUrl", info.apkUrl)
        put("sha256", info.sha256)
        put("size", info.size)
        put("releaseNotes", info.releaseNotes)
        put("publishedAt", info.publishedAt)
        put("minSdk", info.minSdk)
    }.toString()

    /** Restore a saved announcement; returns null when absent or invalid. */
    fun decodeUpdateInfo(raw: String): UpdateInfo? {
        if (raw.isBlank()) return null
        return runCatching {
            val json = JSONObject(raw)
            UpdateInfo(
                versionName = json.optString("versionName").trim(),
                versionCode = json.optInt("versionCode", 0),
                apkUrl = json.optString("apkUrl").trim(),
                sha256 = json.optString("sha256").trim().lowercase(),
                size = json.optLong("size", 0L),
                releaseNotes = json.optString("releaseNotes"),
                publishedAt = json.optString("publishedAt"),
                minSdk = json.optInt("minSdk", 0)
            )
        }.getOrNull()?.takeIf { info ->
            info.versionName.isNotBlank() &&
                info.versionCode > 0 &&
                info.apkUrl.startsWith("https://", ignoreCase = true) &&
                sha256Regex.matches(info.sha256) &&
                info.size in 1..MAX_APK_BYTES
        }
    }

    /** True once the update announcement for [versionCode] was shown. */
    fun isUpdateVersionHandled(context: Context, versionCode: Int): Boolean {
        val handled = context.applicationContext
            .getSharedPreferences(POPUP_PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_HANDLED_VERSIONS, emptySet())
            ?: emptySet()
        return handled.contains(versionCode.toString())
    }

    /**
     * Remember that this version's announcement was shown/dismissed so it is
     * displayed only once; a later published version has a new code and can
     * still be announced.
     */
    fun markUpdateVersionHandled(context: Context, versionCode: Int) {
        val prefs = context.applicationContext
            .getSharedPreferences(POPUP_PREFS, Context.MODE_PRIVATE)
        val handled = (prefs.getStringSet(KEY_HANDLED_VERSIONS, emptySet()) ?: emptySet())
            .toMutableSet()
        if (handled.add(versionCode.toString())) {
            prefs.edit().putStringSet(KEY_HANDLED_VERSIONS, handled).apply()
        }
    }

    /**
     * Resolve the newest published release manifest again and return its APK
     * download URL. If the manifest refresh fails, [fallbackUrl] (already
     * validated from the same manifest) is used. Network work runs on IO.
     */
    suspend fun resolveLatestPublishedApkUrl(fallbackUrl: String): String =
        withContext(Dispatchers.IO) {
            val manifestUrl = BuildConfig.UPDATE_MANIFEST_URL.trim()
            val latestUrl = if (manifestUrl.isNotBlank()) {
                runCatching { fetchManifest(manifestUrl).apkUrl }.getOrNull()
            } else {
                null
            }
            latestUrl?.takeIf { it.startsWith("https://", ignoreCase = true) } ?: fallbackUrl
        }

    /** Open an already validated HTTPS download URL in the browser/download handler. */
    fun openApkDownloadUrl(context: Context, url: String): Boolean = runCatching {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.applicationContext.startActivity(intent)
        true
    }.getOrElse { t ->
        LogStore.warn("Could not open update download link: ${t.message}")
        false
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
        if (!context.packageManager.canRequestPackageInstalls()) {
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
            .apply { clipData = ClipData.newRawUri("apk", uri) }
        return try {
            context.startActivity(intent)
            "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} downloaded and verified. Opening Android installer…"
        } catch (t: Throwable) {
            "Update v${versionName.ifBlank { BuildConfig.VERSION_NAME }} verified, but the Android installer could not be opened: ${t.message ?: t.javaClass.simpleName}"
        }
    }

    private fun fetchManifest(urlText: String): UpdateInfo {
        var currentUrl = URL(urlText)
        var redirects = 0
        while (true) {
            if (!currentUrl.protocol.equals("https", ignoreCase = true)) {
                throw IOException("Update manifest must use HTTPS")
            }
            val connection = (currentUrl.openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "application/json")
                setRequestProperty("Cache-Control", "no-cache")
                setRequestProperty("User-Agent", "BD-All-Net/${BuildConfig.VERSION_NAME}")
            }
            val code = connection.responseCode
            if (code in 300..399) {
                val location = connection.getHeaderField("Location")
                connection.disconnect()
                if (location.isNullOrBlank()) {
                    throw IOException("Update redirect is missing Location")
                }
                redirects += 1
                if (redirects > 5) throw IOException("Too many update redirects")
                currentUrl = URL(currentUrl, location)
                continue
            }
            try {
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
        val signFlags = PackageManager.GET_SIGNING_CERTIFICATES
        val archive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(apk.absolutePath, PackageManager.PackageInfoFlags.of(signFlags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(apk.absolutePath, signFlags)
        } ?: throw IOException("Downloaded file is not a valid APK")
        if (archive.packageName != context.packageName) {
            throw IOException("Update package name mismatch (${archive.packageName})")
        }
        val archiveCode = archive.longVersionCode
        if (archiveCode != info.versionCode.toLong()) {
            throw IOException("Update versionCode mismatch ($archiveCode != ${info.versionCode})")
        }
        if (archive.versionName != info.versionName) {
            throw IOException("Update versionName mismatch (${archive.versionName} != ${info.versionName})")
        }
        val installed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(
                context.packageName,
                PackageManager.PackageInfoFlags.of(signFlags.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(context.packageName, signFlags)
        }
        val installedSigners = digestSigners(installed)
        val archiveSigners = digestSigners(archive)
        if (installedSigners.isNotEmpty() && archiveSigners.isNotEmpty() &&
            installedSigners != archiveSigners
        ) {
            throw IOException("Update signing certificate does not match this app")
        }
    }

    private fun digestSigners(info: PackageInfo): Set<String> {
        val signatures = info.signingInfo?.apkContentsSigners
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
