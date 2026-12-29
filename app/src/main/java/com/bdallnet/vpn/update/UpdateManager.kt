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
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Real update pipeline: published latest.json manifest (primary, CDN/static
 * asset, no GitHub API rate limit) -> GitHub latest-release API only as a
 * fallback -> version check -> APK download (with explicit HTTPS redirect
 * handling) -> size + SHA-256 + package/version/signing verification ->
 * Android installer. Nothing is simulated and no unsigned/unverified file is
 * opened.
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

    private data class ReleaseAsset(
        val name: String,
        val size: Long,
        val sha256: String?,
        val downloadUrl: String
    )

    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/rasel0244/bd-all-net/releases/latest"
    private const val RELEASE_DOWNLOAD_PREFIX =
        "https://github.com/rasel0244/bd-all-net/releases/download/"
    private const val CACHE_PREFS = "bdallnet_update_cache"
    private const val KEY_CACHE_INFO = "latest_info_json"
    private const val KEY_CACHE_AT = "fetched_at_ms"
    private const val KEY_CACHE_INSTALLED_CODE = "installed_version_code"
    private const val BACKGROUND_CACHE_TTL_MS = 10 * 60 * 1000L
    private const val MANUAL_CACHE_TTL_MS = 30 * 1000L
    private const val MAX_RELEASE_JSON_BYTES = 512 * 1024
    private const val MAX_MANIFEST_BYTES = 64 * 1024
    private const val MAX_APK_BYTES = 200L * 1024 * 1024
    private const val MAX_REDIRECTS = 8
    private const val POPUP_PREFS = "bdallnet_update_popup"
    private const val KEY_HANDLED_VERSIONS = "handled_version_codes"
    private val sha256Regex = Regex("^[0-9a-f]{64}$")
    private val mainHandler = Handler(Looper.getMainLooper())

    private fun onMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else mainHandler.post(block)
    }

    /**
     * True when the latest release is strictly newer than the installed build.
     * versionCode is authoritative; versionName is compared numerically as a
     * tie-breaker when codes match.
     */
    fun isNewerVersion(
        installedVersionCode: Int,
        latestVersionCode: Int,
        installedVersionName: String = "",
        latestVersionName: String = ""
    ): Boolean = UpdateVersion.isNewer(
        installedVersionCode = installedVersionCode,
        installedVersionName = installedVersionName,
        latestVersionCode = latestVersionCode,
        latestVersionName = latestVersionName
    )

    /**
     * Check the latest published update metadata. The repository's attached
     * latest.json manifest is tried first (no GitHub API call, so it is not
     * subject to the unauthenticated 60 req/hour API limit); the GitHub
     * latest-release API is used only if the manifest is unavailable/invalid.
     * Successful metadata is cached briefly to avoid repeated requests.
     */
    suspend fun fetchLatestPublishedUpdate(
        context: Context? = null,
        maxCacheAgeMs: Long = BACKGROUND_CACHE_TTL_MS
    ): Result<UpdateInfo> = withContext(Dispatchers.IO) {
        val result = runCatching {
            fetchLatestPublishedUpdateBlocking(context?.applicationContext, maxCacheAgeMs)
        }
        if (result.isFailure) {
            val message = result.exceptionOrNull()?.message?.takeIf { it.isNotBlank() }
                ?: result.exceptionOrNull()?.javaClass?.simpleName
                ?: "Update check failed"
            LogStore.warn("Published update check failed: $message")
        }
        result
    }

    /**
     * Blocking update metadata fetch with a small cache. Tries the published
     * latest.json first, then the GitHub API fallback. Never returns a stale
     * cache entry as "up to date" unless it is within the requested TTL.
     */
    private fun fetchLatestPublishedUpdateBlocking(
        context: Context?,
        maxCacheAgeMs: Long
    ): UpdateInfo {
        if (context != null && maxCacheAgeMs > 0) {
            readCachedInfo(context, maxCacheAgeMs)?.let { return it }
        }
        val primary = runCatching { fetchLatestFromManifest() }
        val primaryError = primary.exceptionOrNull()
        if (primary.isSuccess) {
            val info = primary.getOrThrow()
            if (context != null) writeCachedInfo(context, info)
            return info
        }
        val fallback = runCatching { fetchLatestFromApi() }
        val fallbackError = fallback.exceptionOrNull()
        if (fallback.isSuccess) {
            val info = fallback.getOrThrow()
            if (context != null) writeCachedInfo(context, info)
            return info
        }
        val primaryMessage = friendlyErrorMessage(primaryError)
        val fallbackMessage = friendlyErrorMessage(fallbackError)
        val combined = if (primaryMessage == fallbackMessage) {
            primaryMessage
        } else {
            "$primaryMessage Fallback: $fallbackMessage"
        }
        throw IOException(combined)
    }

    private fun friendlyErrorMessage(t: Throwable?): String {
        if (t == null) return "Update check failed."
        return when (t) {
            is SocketTimeoutException -> "Update check timed out. Check your internet connection and try again."
            is UnknownHostException, is ConnectException, is NoRouteToHostException ->
                "Network unavailable. Check your internet connection and try again."
            else -> {
                val message = t.message?.trim().orEmpty()
                when {
                    message.contains("timed out", ignoreCase = true) ->
                        "Update check timed out. Check your internet connection and try again."
                    message.isNotBlank() -> message
                    else -> t.javaClass.simpleName
                }
            }
        }
    }

    private fun readCachedInfo(context: Context, maxAgeMs: Long): UpdateInfo? {
        val prefs = context.getSharedPreferences(CACHE_PREFS, Context.MODE_PRIVATE)
        if (prefs.getInt(KEY_CACHE_INSTALLED_CODE, 0) != BuildConfig.VERSION_CODE) return null
        val fetchedAt = prefs.getLong(KEY_CACHE_AT, 0L)
        val age = System.currentTimeMillis() - fetchedAt
        if (fetchedAt <= 0L || age < 0L || age > maxAgeMs) return null
        return decodeUpdateInfo(prefs.getString(KEY_CACHE_INFO, "").orEmpty())
    }

    private fun writeCachedInfo(context: Context, info: UpdateInfo) {
        context.getSharedPreferences(CACHE_PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_CACHE_INFO, encodeUpdateInfo(info))
            .putLong(KEY_CACHE_AT, System.currentTimeMillis())
            .putInt(KEY_CACHE_INSTALLED_CODE, BuildConfig.VERSION_CODE)
            .apply()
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
     * Resolve the newest published release's APK URL from the same verified
     * metadata pipeline (manifest primary, API fallback) with a brief cache.
     * If refresh fails, [fallbackUrl] (already resolved from verified release
     * metadata) is used. Network work runs on IO.
     */
    suspend fun resolveLatestPublishedApkUrl(context: Context, fallbackUrl: String): String =
        withContext(Dispatchers.IO) {
            val latestUrl = runCatching {
                fetchLatestPublishedUpdateBlocking(
                    context.applicationContext,
                    BACKGROUND_CACHE_TTL_MS
                ).apkUrl
            }.getOrNull()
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
     * Check the latest published GitHub Release, download its actual APK asset
     * into app cache and verify it. [onReady] runs on the main thread with a
     * verified APK file that is safe to hand to [installApk].
     */
    fun checkAndDownload(
        context: Context,
        onStatus: (String) -> Unit,
        onReady: (File, UpdateInfo) -> Unit,
        onLatestAvailable: (UpdateInfo?) -> Unit = {}
    ) {
        val appContext = context.applicationContext
        Thread({
            fun status(message: String) = onMain { onStatus(message) }
            try {
                status("Checking for updates…")
                val info = fetchLatestPublishedUpdateBlocking(appContext, MANUAL_CACHE_TTL_MS)
                onMain { onLatestAvailable(info) }
                if (!isNewerVersion(
                        BuildConfig.VERSION_CODE,
                        info.versionCode,
                        BuildConfig.VERSION_NAME,
                        info.versionName
                    )
                ) {
                    status(
                        "You are on the latest version. Installed: v${BuildConfig.VERSION_NAME} " +
                            "(build ${BuildConfig.VERSION_CODE}); latest available: " +
                            "v${info.versionName} (build ${info.versionCode})."
                    )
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
                    status(
                        "Update available: v${info.versionName} (build ${info.versionCode}). " +
                            "Installed: v${BuildConfig.VERSION_NAME} (build ${BuildConfig.VERSION_CODE}). " +
                            "Downloading… 0%"
                    )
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
                val message = friendlyErrorMessage(t)
                LogStore.warn("Update check failed: $message")
                onMain { onLatestAvailable(null) }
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

    private fun jsonHeaders(accept: String): Map<String, String> = mapOf(
        "Accept" to accept,
        "Cache-Control" to "no-cache",
        "User-Agent" to "BD-All-Net/${BuildConfig.VERSION_NAME}"
    )

    /** Primary source: repository's published latest.json (no GitHub API). */
    private fun fetchLatestFromManifest(): UpdateInfo {
        val body = fetchHttpsText(
            urlText = BuildConfig.UPDATE_MANIFEST_URL,
            headers = jsonHeaders("application/json"),
            connectTimeoutMs = 10_000,
            readTimeoutMs = 10_000,
            maxBytes = MAX_MANIFEST_BYTES,
            what = "Update manifest",
            notFoundMessage = "Update metadata is unavailable (HTTP 404). Please try again later."
        )
        return parseUpdateManifest(
            body = body,
            expectedTagVersion = null,
            releaseBody = "",
            releasePublishedAt = ""
        )
    }

    /** Fallback source: GitHub latest published Release API + attached manifest. */
    private fun fetchLatestFromApi(): UpdateInfo {
        val releaseHeaders = jsonHeaders("application/vnd.github+json") + mapOf(
            "X-GitHub-Api-Version" to "2022-11-28"
        )
        val releaseBody = fetchHttpsText(
            urlText = LATEST_RELEASE_API,
            headers = releaseHeaders,
            connectTimeoutMs = 10_000,
            readTimeoutMs = 10_000,
            maxBytes = MAX_RELEASE_JSON_BYTES,
            what = "Latest GitHub release",
            notFoundMessage = "Latest GitHub release is unavailable (HTTP 404)."
        )
        val releaseJson = try {
            JSONObject(releaseBody)
        } catch (_: Throwable) {
            throw IOException("Latest GitHub release response is not valid JSON")
        }
        if (releaseJson.optBoolean("draft", false) || releaseJson.optBoolean("prerelease", false)) {
            throw IOException("Latest GitHub release is not a published stable release")
        }
        val tagName = releaseJson.optString("tag_name").trim()
        if (tagName.isBlank()) {
            throw IOException("Latest GitHub release is missing tag_name")
        }
        val tagVersion = tagName.removePrefix("v")
        val assets = parseReleaseAssets(releaseJson.optJSONArray("assets"))
        val apkAssets = assets.filter { it.name.endsWith(".apk", ignoreCase = true) }
        if (apkAssets.isEmpty()) {
            throw IOException("Latest release $tagName does not include an APK asset")
        }
        val expectedApkName = "bd-all-net-$tagVersion-release.apk"
        val apkAsset = apkAssets.firstOrNull { it.name == expectedApkName }
            ?: apkAssets.singleOrNull()
            ?: throw IOException("Latest release $tagName has multiple APK assets; refusing to guess")
        val manifestAsset = assets.firstOrNull { it.name == "latest.json" }
            ?: throw IOException("Latest release $tagName is missing its latest.json manifest")
        val manifestBody = fetchHttpsText(
            urlText = manifestAsset.downloadUrl,
            headers = jsonHeaders("application/json"),
            connectTimeoutMs = 10_000,
            readTimeoutMs = 10_000,
            maxBytes = MAX_MANIFEST_BYTES,
            what = "Update manifest",
            notFoundMessage = "Update manifest is unavailable on GitHub (HTTP 404)."
        )
        val info = parseUpdateManifest(
            body = manifestBody,
            expectedTagVersion = tagVersion,
            releaseBody = releaseJson.optString("body").trim(),
            releasePublishedAt = releaseJson.optString("published_at").trim()
        )
        if (apkAsset.size > 0 && apkAsset.size != info.size) {
            throw IOException(
                "Release APK size (${apkAsset.size}) does not match latest.json (${info.size})"
            )
        }
        val assetSha = apkAsset.sha256
        if (assetSha != null && !assetSha.equals(info.sha256, ignoreCase = true)) {
            throw IOException("Release APK SHA-256 does not match latest.json")
        }
        if (apkAsset.downloadUrl != info.apkUrl) {
            throw IOException("Release APK download URL does not match latest.json")
        }
        return info
    }

    private fun parseUpdateManifest(
        body: String,
        expectedTagVersion: String?,
        releaseBody: String,
        releasePublishedAt: String
    ): UpdateInfo {
        val manifest = try {
            JSONObject(body)
        } catch (_: Throwable) {
            throw IOException("Update manifest is not valid JSON")
        }
        if (manifest.has("schema") && manifest.optInt("schema", 0) != 1) {
            throw IOException("Unsupported update manifest schema")
        }
        val versionName = manifest.optString("versionName").trim()
        if (versionName.isBlank()) {
            throw IOException("Update manifest is missing versionName")
        }
        if (!expectedTagVersion.isNullOrBlank() && versionName != expectedTagVersion) {
            throw IOException(
                "Update manifest version $versionName does not match latest release v$expectedTagVersion"
            )
        }
        val versionCode = manifest.optInt("versionCode", 0)
        if (versionCode <= 0) {
            throw IOException("Update manifest has an invalid versionCode")
        }
        val manifestSha = manifest.optString("sha256").trim().lowercase()
        if (!sha256Regex.matches(manifestSha)) {
            throw IOException("Update manifest has an invalid sha256")
        }
        val manifestSize = manifest.optLong("size", 0L)
        if (manifestSize !in 1..MAX_APK_BYTES) {
            throw IOException("Update manifest has an invalid APK size")
        }
        val apkUrl = manifest.optString("apkUrl").trim()
        if (!apkUrl.startsWith(RELEASE_DOWNLOAD_PREFIX, ignoreCase = true) ||
            !apkUrl.endsWith(".apk", ignoreCase = true)
        ) {
            throw IOException("Update manifest has an invalid APK download URL")
        }
        val parsedUrl = runCatching { URL(apkUrl) }.getOrNull()
            ?: throw IOException("Update manifest has an invalid APK download URL")
        if (!parsedUrl.protocol.equals("https", ignoreCase = true) ||
            !parsedUrl.host.equals("github.com", ignoreCase = true)
        ) {
            throw IOException("Update manifest APK download URL must use HTTPS on GitHub")
        }
        val minSdk = manifest.optInt("minSdk", 0)
        if (minSdk > Build.VERSION.SDK_INT) {
            throw IOException("This update requires Android API $minSdk or newer")
        }
        val notes = manifest.optString("releaseNotes").trim().ifBlank { releaseBody }
        val publishedAt = manifest.optString("publishedAt").trim().ifBlank { releasePublishedAt }
        return UpdateInfo(
            versionName = versionName,
            versionCode = versionCode,
            apkUrl = apkUrl,
            sha256 = manifestSha,
            size = manifestSize,
            releaseNotes = notes,
            publishedAt = publishedAt,
            minSdk = minSdk
        )
    }

    private fun parseReleaseAssets(array: JSONArray?): List<ReleaseAsset> {
        if (array == null) return emptyList()
        val result = ArrayList<ReleaseAsset>(array.length())
        for (i in 0 until array.length()) {
            val item = array.optJSONObject(i) ?: continue
            val name = item.optString("name").trim()
            if (name.isBlank()) continue
            val url = item.optString("browser_download_url").trim()
            if (url.isBlank() || !url.startsWith("https://", ignoreCase = true)) continue
            val digest = item.optString("digest").trim()
            val sha256 = if (digest.startsWith("sha256:", ignoreCase = true)) {
                digest.substringAfter(':').trim().lowercase().takeIf { sha256Regex.matches(it) }
            } else {
                null
            }
            result += ReleaseAsset(
                name = name,
                size = item.optLong("size", 0L),
                sha256 = sha256,
                downloadUrl = url
            )
        }
        return result
    }

    private fun downloadApk(info: UpdateInfo, destination: File, onProgress: (Int) -> Unit) {
        val url = URL(info.apkUrl)
        if (!url.protocol.equals("https", ignoreCase = true)) {
            throw IOException("Update download must use HTTPS")
        }
        val connection = openFollowingRedirects(
            startUrl = url,
            headers = mapOf(
                "Accept" to "application/vnd.android.package-archive",
                "Accept-Encoding" to "identity",
                "Cache-Control" to "no-cache",
                "User-Agent" to "BD-All-Net/${BuildConfig.VERSION_NAME}"
            ),
            connectTimeoutMs = 15_000,
            readTimeoutMs = 30_000
        )
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                throw IOException(
                    httpErrorMessage(
                        connection = connection,
                        code = code,
                        what = "APK download",
                        notFoundMessage = "Update APK asset is unavailable on GitHub (HTTP 404). Please try again later."
                    )
                )
            }
            val contentLength = connection.contentLengthLong
            if (contentLength >= 0 && contentLength != info.size) {
                throw IOException(
                    "Download server reported size $contentLength, expected ${info.size}"
                )
            }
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
                            throw IOException("Downloaded APK is larger than the release asset size")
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

    private fun openFollowingRedirects(
        startUrl: URL,
        headers: Map<String, String>,
        connectTimeoutMs: Int,
        readTimeoutMs: Int
    ): HttpURLConnection {
        var currentUrl = startUrl
        var redirects = 0
        while (true) {
            if (!currentUrl.protocol.equals("https", ignoreCase = true)) {
                throw IOException("Update request must use HTTPS")
            }
            val connection = (currentUrl.openConnection() as HttpURLConnection).apply {
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                useCaches = false
                for ((key, value) in headers) setRequestProperty(key, value)
            }
            val code = connection.responseCode
            if (code in 300..399 && code != 304) {
                val location = connection.getHeaderField("Location")
                connection.disconnect()
                if (location.isNullOrBlank()) {
                    throw IOException("GitHub redirect (HTTP $code) is missing its Location header")
                }
                redirects += 1
                if (redirects > MAX_REDIRECTS) {
                    throw IOException("Too many GitHub redirects")
                }
                val next = URL(currentUrl, location)
                if (!next.protocol.equals("https", ignoreCase = true)) {
                    throw IOException("GitHub redirect attempted to leave HTTPS")
                }
                currentUrl = next
                continue
            }
            return connection
        }
    }

    private fun fetchHttpsText(
        urlText: String,
        headers: Map<String, String>,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        maxBytes: Int,
        what: String,
        notFoundMessage: String
    ): String {
        val connection = openFollowingRedirects(
            startUrl = URL(urlText),
            headers = headers,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs
        )
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                throw IOException(
                    httpErrorMessage(connection, code, what, notFoundMessage)
                )
            }
            val contentLength = connection.contentLengthLong
            if (contentLength > maxBytes) {
                throw IOException("$what response is too large")
            }
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(8 * 1024)
            connection.inputStream.use { input ->
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    out.write(buffer, 0, n)
                    if (out.size() > maxBytes) {
                        throw IOException("$what response is too large")
                    }
                }
            }
            return out.toByteArray().toString(Charsets.UTF_8)
        } finally {
            connection.disconnect()
        }
    }

    private fun httpErrorMessage(
        connection: HttpURLConnection,
        code: Int,
        what: String,
        notFoundMessage: String
    ): String {
        val detail = readErrorDetail(connection)
        val lower = detail.lowercase()
        return when {
            code == 404 -> notFoundMessage
            code == 403 && (
                lower.contains("rate limit") ||
                    connection.getHeaderField("X-RateLimit-Remaining") == "0"
                ) -> "GitHub API rate limit exceeded (HTTP 403). Please try again later."
            code == 403 -> "Access denied by update server (HTTP 403). Please try again later."
            code == 429 -> "Update server is busy (HTTP 429). Please try again later."
            code >= 500 -> "$what failed on the server (HTTP $code). Please try again later."
            detail.isNotBlank() -> "$what failed (HTTP $code): $detail"
            else -> "$what failed (HTTP $code)."
        }
    }

    private fun readErrorDetail(connection: HttpURLConnection): String {
        return runCatching {
            connection.errorStream?.use { input ->
                val buffer = ByteArray(4096)
                val out = ByteArrayOutputStream()
                while (out.size() < 2048) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    out.write(buffer, 0, n)
                }
                val raw = out.toByteArray().toString(Charsets.UTF_8).trim()
                if (raw.startsWith("{")) {
                    runCatching { JSONObject(raw).optString("message").trim() }.getOrNull()
                        ?.takeIf { it.isNotBlank() }
                        ?: raw.take(160)
                } else {
                    raw.lineSequence().firstOrNull()?.trim().orEmpty().take(160)
                }
            }.orEmpty()
        }.getOrDefault("")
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
