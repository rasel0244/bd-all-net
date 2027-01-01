package com.bdallnet.vpn.ui

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.bdallnet.vpn.BuildConfig
import com.bdallnet.vpn.data.BackupException
import com.bdallnet.vpn.data.BackupExportNameStore
import com.bdallnet.vpn.data.BackupFileNames
import com.bdallnet.vpn.data.BackupManager
import com.bdallnet.vpn.data.BackupSecurityMode
import com.bdallnet.vpn.data.DailyTelegramPopupStore
import com.bdallnet.vpn.data.ExportPreferencesStore
import com.bdallnet.vpn.data.LinkImporter
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.data.UsageRepository
import com.bdallnet.vpn.data.VdnsImportOutcome
import com.bdallnet.vpn.data.VdnsImporter
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.update.UpdateManager
import com.bdallnet.vpn.util.HardwareId
import com.bdallnet.vpn.vpn.BdVpnService
import com.bdallnet.vpn.vpn.VpnPhase
import com.bdallnet.vpn.vpn.VpnStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

@Composable
fun AppRoot(
    incomingImportUri: Uri? = null,
    onIncomingImportHandled: () -> Unit = {}
) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var settingsOpen by rememberSaveable { mutableStateOf(false) }
    var updateAnnouncementJson by rememberSaveable { mutableStateOf("") }
    val updateAnnouncement = remember(updateAnnouncementJson) {
        UpdateManager.decodeUpdateInfo(updateAnnouncementJson)
    }
    val profiles by ProfileRepository.profiles.collectAsState()
    val activeId by ProfileRepository.activeId.collectAsState()
    val phase by VpnStatus.phase.collectAsState()
    var previousPhase by remember { mutableStateOf(phase) }
    var showConnectedPopup by remember { mutableStateOf(false) }
    var connectedPopupMounted by remember { mutableStateOf(false) }
    LaunchedEffect(phase) {
        if (phase == VpnPhase.CONNECTED && previousPhase != VpnPhase.CONNECTED) {
            showConnectedPopup = true
        } else if (phase != VpnPhase.CONNECTED) {
            showConnectedPopup = false
        }
        previousPhase = phase
    }
    LaunchedEffect(showConnectedPopup) {
        if (showConnectedPopup) {
            connectedPopupMounted = true
            // Hold fully visible for exactly 2 seconds, then let the slide-out finish.
            delay(CONNECTED_POPUP_VISIBLE_MS + CONNECTED_POPUP_ANIM_MS.toLong())
            showConnectedPopup = false
        } else if (connectedPopupMounted) {
            delay(CONNECTED_POPUP_ANIM_MS.toLong())
            connectedPopupMounted = false
        }
    }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    // Announce a newly published GitHub Release APK once per version code.
    // Published latest.json is the primary metadata source (API fallback and
    // short caching live in UpdateManager), so drafts/failed/unpublished
    // releases are never announced and API rate limits do not block checks.
    // Runs while the Activity is STARTED (app startup, after onboarding, and
    // on return from background) on a lifecycle coroutine; network work is on
    // Dispatchers.IO and state is set on main.
    val lifecycleOwner = LocalLifecycleOwner.current
    LaunchedEffect(lifecycleOwner, context) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            if (updateAnnouncementJson.isBlank()) {
                val result = UpdateManager.fetchLatestPublishedUpdate(context)
                val info = result.getOrNull()
                if (info != null &&
                    UpdateManager.isNewerVersion(
                        BuildConfig.VERSION_CODE,
                        info.versionCode,
                        BuildConfig.VERSION_NAME,
                        info.versionName
                    ) &&
                    !UpdateManager.isUpdateVersionHandled(context, info.versionCode)
                ) {
                    updateAnnouncementJson = UpdateManager.encodeUpdateInfo(info)
                }
            }
        }
    }
    var showDailyTelegramPopup by remember { mutableStateOf(false) }
    LaunchedEffect(lifecycleOwner, context) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            if (DailyTelegramPopupStore.shouldShowAndMarkShown(context)) {
                showDailyTelegramPopup = true
            }
        }
    }
    var importing by remember { mutableStateOf(false) }
    var exporting by remember { mutableStateOf(false) }
    var importNotice by remember { mutableStateOf<ImportNotice?>(null) }
    var pendingBackupImportUri by remember { mutableStateOf<Uri?>(null) }
    var pendingBackupImportName by remember { mutableStateOf("backup.bd") }
    val importMutex = remember { Mutex() }
    // Same backup + password callback already running: ignore repeated taps
    // or duplicate activity-result callbacks without blocking distinct imports.
    val backupImportsInFlight = remember { ConcurrentHashMap.newKeySet<String>() }

    fun importVdns(uri: Uri) {
        importNotice = null
        importing = true
        scope.launch {
            val result = importMutex.withLock {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val parsed = VdnsImporter.importFromUri(context, uri)
                        ProfileRepository.importProfiles(parsed)
                    }
                }
            }
            importing = false
            importNotice = importResultNotice(result)
        }
    }

    fun routeImportUri(uri: Uri) {
        importNotice = null
        val name = BackupManager.displayName(context, uri)
        if (BackupManager.isBackupFileName(name)) {
            // Never show a generated provider/cache ID even briefly.
            pendingBackupImportName = BackupFileNames.friendlySelectedName(name)
            pendingBackupImportUri = uri
            scope.launch {
                val resolved = withContext(Dispatchers.IO) {
                    BackupManager.resolveBackupNameForDialog(context, uri, name)
                }
                if (pendingBackupImportUri == uri) {
                    pendingBackupImportName = resolved
                }
            }
        } else {
            importVdns(uri)
        }
    }

    fun importBackup(uri: Uri, password: String) {
        // One user import action (including repeated confirm callbacks or
        // double taps) must never launch overlapping backup imports. Keyed by
        // the selected backup + password so distinct backups are never dropped.
        val importKey = "${uri}\u0000$password"
        if (!backupImportsInFlight.add(importKey)) return
        importNotice = null
        importing = true
        scope.launch {
            try {
                val result = importMutex.withLock {
                    withContext(Dispatchers.IO) {
                        runCatching {
                            val selectedDisplayName = BackupFileNames.friendlySelectedName(
                                BackupManager.displayName(context, uri)
                            )
                            val bytes = BackupManager.readBytes(context, uri)
                            val backupFingerprint = BackupManager.fingerprint(bytes)
                            val backup = BackupManager.decrypt(bytes, password, HardwareId.raw(context))
                            if (backup.profiles.isEmpty()) {
                                throw BackupException("This backup does not contain any server profiles.")
                            }
                            // Prefer the exact export display name stored inside the
                            // encrypted metadata; old backups without it keep using
                            // the selected file name for backward compatibility.
                            val restoredFileName = BackupManager.resolveImportedFileName(
                                backup.originalFileName,
                                selectedDisplayName
                            )
                            // Remember the recovered original name for this exact file
                            // so future imports never fall back to a provider cache ID.
                            BackupExportNameStore.remember(
                                context,
                                backupFingerprint,
                                restoredFileName
                            )
                            val prepared = backup.profiles.map { profile ->
                                profile.copy(
                                    locked = true,
                                    lockMode = backup.mode.name,
                                    lockFileName = restoredFileName
                                )
                            }
                            val outcome = ProfileRepository.importLockedProfiles(
                                prepared,
                                backupFingerprint
                            )
                            val backupActive = backup.activeId
                            if (ProfileRepository.activeId.value == null &&
                                backupActive != null &&
                                ProfileRepository.profiles.value.any { it.id == backupActive }
                            ) {
                                ProfileRepository.setActive(backupActive)
                            }
                            backup.profiles.size to outcome
                        }
                    }
                }
                importing = false
                importNotice = backupImportNotice(result)
            } finally {
                importing = false
                backupImportsInFlight.remove(importKey)
            }
        }
    }

    fun exportBackup(
        uri: Uri,
        password: String,
        mode: BackupSecurityMode,
        hardwareId: String?,
        originalFileName: String
    ) {
        importNotice = null
        exporting = true
        scope.launch {
            val result = importMutex.withLock {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val all = ProfileRepository.profiles.value
                        val exportable = ProfileRepository.exportableCount()
                        if (exportable == 0) {
                            throw BackupException(
                                "No unlocked server profiles to export. Locked configs cannot be exported."
                            )
                        }
                        val lockedExcluded = all.count { it.locked }
                        val plain = ProfileRepository.exportJson()
                        val encrypted = BackupManager.encrypt(
                            plain,
                            password,
                            mode,
                            hardwareId,
                            originalFileName
                        )
                        BackupManager.writeBytes(context, uri, encrypted)
                        BackupExportNameStore.remember(
                            context,
                            BackupManager.fingerprint(encrypted),
                            originalFileName
                        )
                        BackupExportOutcome(
                            bytes = encrypted.size,
                            mode = mode,
                            exported = exportable,
                            lockedExcluded = lockedExcluded
                        )
                    }
                }
            }
            exporting = false
            importNotice = result.fold(
                onSuccess = { outcome ->
                    ExportPreferencesStore.saveMode(context, outcome.mode)
                    ExportPreferencesStore.saveFileName(context, originalFileName)
                    val kb = (outcome.bytes + 1023) / 1024
                    val modeNote = if (outcome.mode == BackupSecurityMode.HARDWARE_ID_LOCK) {
                        "Hardware ID Lock (only this device can import it)"
                    } else {
                        "Password Only Lock (importable on any Android phone)"
                    }
                    val skippedLocked = if (outcome.lockedExcluded > 0) {
                        " ${outcome.lockedExcluded} locked config${if (outcome.lockedExcluded == 1) "" else "s"} excluded."
                    } else {
                        ""
                    }
                    ImportNotice(
                        "Encrypted backup saved ($kb KB) with $modeNote for ${outcome.exported} unlocked server${if (outcome.exported == 1) "" else "s"}.$skippedLocked Keep your password safe — it is not stored in the file and cannot be recovered.",
                        false
                    )
                },
                onFailure = { error ->
                    ImportNotice(error.message ?: "Could not export backup.", true)
                }
            )
        }
    }

    fun importText(text: String) {
        importNotice = null
        importing = true
        scope.launch {
            val outcome = importMutex.withLock {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val parsed = LinkImporter.parse(text)
                        val merged = ProfileRepository.importProfiles(parsed.profiles)
                        merged to parsed.skipped
                    }
                }
            }
            importing = false
            importNotice = outcome.fold(
                onSuccess = { (merged, skipped) ->
                    buildImportTextNotice(merged, skipped)
                },
                onFailure = { error ->
                    ImportNotice(error.message ?: "Could not import this link/account text.", true)
                }
            )
        }
    }

    // Keep the monthly usage reset date accurate even when the app stays open
    // across midnight on the first day of a new month.
    LaunchedEffect(Unit) {
        while (true) {
            UsageRepository.ensureCurrentMonth()
            delay(1000)
        }
    }

    // A .vdns opened from File Manager, Telegram or another app: jump to the
    // Servers tab so the import result is shown under the existing button.
    LaunchedEffect(incomingImportUri) {
        val uri = incomingImportUri ?: return@LaunchedEffect
        tab = 1
        onIncomingImportHandled()
        routeImportUri(uri)
    }

    val active = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()

    // The system can recreate this activity while VPN consent is on screen.
    // Save only the requested ID. Never put the profile into a saved-state Bundle.
    var pendingProfileId by rememberSaveable { mutableStateOf<String?>(null) }
    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val requested = pendingProfileId
        pendingProfileId = null
        when {
            result.resultCode != Activity.RESULT_OK -> LogStore.warn("VPN permission was not granted")
            requested == null || ProfileRepository.active()?.id != requested ->
                LogStore.warn("VPN profile changed while waiting for permission. Connect again.")
            else -> BdVpnService.connect(context, requested)
        }
    }

    fun startProfile(profile: Profile) {
        ProfileRepository.setActive(profile.id)
        try {
            val prepare = VpnService.prepare(context)
            if (prepare != null) {
                pendingProfileId = profile.id
                consentLauncher.launch(prepare)
            } else {
                BdVpnService.connect(context, profile.id)
            }
        } catch (_: ActivityNotFoundException) {
            pendingProfileId = null
            LogStore.error("This device cannot open the VPN permission dialog")
        } catch (_: SecurityException) {
            pendingProfileId = null
            LogStore.error("Android blocked the VPN permission request")
        }
    }

    fun toggle() {
        when (phase) {
            VpnPhase.CONNECTED, VpnPhase.CONNECTING, VpnPhase.RECONNECTING ->
                BdVpnService.disconnect(context)
            else -> {
                val profile = active
                if (profile == null) {
                    tab = 1
                } else {
                    startProfile(profile)
                }
            }
        }
    }

    Box(Modifier.fillMaxSize()) {
        Scaffold(
            containerColor = BdColors.Page,
            bottomBar = {
                BdBottomBar(selected = tab) { selected ->
                    if (selected == 3) {
                        openTelegramChannel(context)
                    } else {
                        tab = selected
                    }
                }
            }
        ) { padding ->
            Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)) {
                when (tab) {
                    0 -> HomeScreen(
                        active = active,
                        phase = phase,
                        onToggle = { toggle() },
                        onOpenSettings = { settingsOpen = true },
                        onOpenServers = { tab = 1 }
                    )
                    1 -> ServersScreen(
                        profiles = profiles,
                        activeId = active?.id,
                        onSelect = { profile -> ProfileRepository.setActive(profile.id) },
                        importing = importing,
                        exporting = exporting,
                        importNotice = importNotice,
                        onDismissImportNotice = { importNotice = null },
                        onImportUri = { uri -> routeImportUri(uri) },
                        onImportText = { text -> importText(text) },
                        onExportUri = { uri, password, mode, hardwareId, originalFileName ->
                            exportBackup(uri, password, mode, hardwareId, originalFileName)
                        }
                    )
                    else -> LogsScreen()
                }
            }
        }

        if (connectedPopupMounted) {
            ConnectedSuccessPopup(visible = showConnectedPopup)
        }
    }

    if (settingsOpen) {
        SettingsDialog(onClose = { settingsOpen = false })
    }

    val announcement = updateAnnouncement
    if (announcement != null) {
        UpdateAvailablePopup(
            info = announcement,
            onDismiss = { updateAnnouncementJson = "" },
            onDisplayed = {
                UpdateManager.markUpdateVersionHandled(context, announcement.versionCode)
            }
        )
    }

    val backupImport = pendingBackupImportUri
    if (backupImport != null) {
        BackupImportDialog(
            fileName = pendingBackupImportName,
            onDismiss = { pendingBackupImportUri = null },
            onConfirm = { password ->
                pendingBackupImportUri = null
                importBackup(backupImport, password)
            }
        )
    }

    if (showDailyTelegramPopup) {
        DailyTelegramJoinPopup(onDismiss = { showDailyTelegramPopup = false })
    }
}

private const val CONNECTED_POPUP_VISIBLE_MS = 2000L
private const val CONNECTED_POPUP_ANIM_MS = 280

@Composable
private fun ConnectedSuccessPopup(visible: Boolean) {
    val pillShape = RoundedCornerShape(50)
    Box(Modifier.fillMaxSize()) {
        AnimatedVisibility(
            visible = visible,
            enter = slideInVertically(
                animationSpec = tween(
                    durationMillis = CONNECTED_POPUP_ANIM_MS,
                    easing = FastOutSlowInEasing
                ),
                initialOffsetY = { fullHeight -> fullHeight }
            ) + fadeIn(animationSpec = tween(durationMillis = 180)),
            exit = slideOutVertically(
                animationSpec = tween(
                    durationMillis = CONNECTED_POPUP_ANIM_MS,
                    easing = FastOutLinearInEasing
                ),
                targetOffsetY = { fullHeight -> fullHeight }
            ) + fadeOut(animationSpec = tween(durationMillis = 180)),
            modifier = Modifier.fillMaxSize()
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .navigationBarsPadding()
                    .padding(bottom = 96.dp),
                contentAlignment = Alignment.BottomCenter
            ) {
                Box(
                    modifier = Modifier
                        .background(
                            brush = Brush.radialGradient(
                                colors = listOf(
                                    Color(0xFF16B889).copy(alpha = 0.26f),
                                    Color(0xFF16B889).copy(alpha = 0f)
                                )
                            ),
                            shape = pillShape
                        )
                        .padding(14.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .shadow(
                                elevation = 12.dp,
                                shape = pillShape,
                                ambientColor = Color(0xFF0A8F69),
                                spotColor = Color(0xFF16B889)
                            )
                            .clip(pillShape)
                            .background(
                                brush = Brush.linearGradient(
                                    colors = listOf(
                                        Color(0xFF3AD9AC),
                                        Color(0xFF16B889),
                                        Color(0xFF0A8F69)
                                    )
                                )
                            )
                            .padding(horizontal = 24.dp, vertical = 15.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Check,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Successfully Connected",
                            color = Color.White,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }
    }
}

const val TELEGRAM_URL = "https://t.me/TrickbuzzRaselBD/254"
private const val TELEGRAM_PACKAGE = "org.telegram.messenger"

/**
 * Validates a Telegram channel URL before launching any external activity.
 * Missing, malformed or non-web URLs are rejected safely.
 */
internal fun safeTelegramUri(url: String = TELEGRAM_URL): Uri? {
    val trimmed = url.trim()
    if (trimmed.isEmpty()) return null
    val uri = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return null
    val scheme = uri.scheme?.lowercase(Locale.ROOT)
    if (scheme != "https" && scheme != "http") return null
    val host = uri.host?.trim()?.lowercase(Locale.ROOT)
    if (host.isNullOrEmpty()) return null
    return uri
}

/**
 * Opens the official BD All Net Telegram channel directly in the Android
 * Telegram app when installed, otherwise falls back to the default browser.
 * Returns false without throwing when the URL is invalid or no handler exists.
 */
internal fun openTelegramChannel(context: Context): Boolean {
    val uri = safeTelegramUri()
    if (uri == null) {
        LogStore.warn("Telegram channel URL is missing or invalid")
        return false
    }
    val telegramIntent = Intent(Intent.ACTION_VIEW, uri).apply {
        setPackage(TELEGRAM_PACKAGE)
    }
    try {
        context.startActivity(telegramIntent)
        return true
    } catch (_: ActivityNotFoundException) {
        // Telegram is not installed: fall through to the browser.
    } catch (t: Throwable) {
        LogStore.warn("Could not open Telegram app: ${t.message}")
    }
    return runCatching {
        context.startActivity(Intent(Intent.ACTION_VIEW, uri))
    }.fold(
        onSuccess = { true },
        onFailure = { t ->
            LogStore.warn("Could not open Telegram link: ${t.message}")
            false
        }
    )
}

private fun backupImportNotice(
    result: Result<Pair<Int, VdnsImportOutcome>>
): ImportNotice = result.fold(
    onSuccess = { (_, outcome) ->
        val added = outcome.added.size
        val duplicates = outcome.duplicates.size
        when {
            added > 0 && duplicates > 0 -> ImportNotice(
                "Imported $added locked server${if (added == 1) "" else "s"} from encrypted .bd backup. " +
                    "Skipped $duplicates duplicate profile${if (duplicates == 1) "" else "s"}.",
                false
            )
            added > 0 -> ImportNotice(
                "Imported $added locked server${if (added == 1) "" else "s"} from encrypted .bd backup.",
                false
            )
            duplicates > 0 -> ImportNotice(
                "Already Imported: no new server was added. " +
                    "Skipped $duplicates duplicate profile${if (duplicates == 1) "" else "s"}.",
                false
            )
            else -> ImportNotice(
                "No new server was added from the encrypted .bd backup.",
                false
            )
        }
    },
    onFailure = { error ->
        ImportNotice(error.message ?: "Could not import the selected backup.", true)
    }
)

private data class BackupExportOutcome(
    val bytes: Int,
    val mode: BackupSecurityMode,
    val exported: Int,
    val lockedExcluded: Int
)

private fun buildImportTextNotice(
    outcome: VdnsImportOutcome,
    skipped: List<String>
): ImportNotice {
    val added = outcome.added.size
    val duplicates = outcome.duplicates.size
    val parts = mutableListOf<String>()
    parts += when {
        added > 0 -> "Imported $added server${if (added == 1) "" else "s"}."
        else -> "No new server was added."
    }
    if (duplicates > 0) {
        parts += "Skipped $duplicates duplicate${if (duplicates == 1) "" else "s"}."
    }
    if (skipped.isNotEmpty()) {
        parts += "${skipped.size} unsupported link${if (skipped.size == 1) "" else "s"} skipped: " +
            skipped.take(3).joinToString("; ")
    }
    return ImportNotice(parts.joinToString(" "), isError = added == 0 && skipped.isEmpty())
}

private fun importResultNotice(result: Result<VdnsImportOutcome>): ImportNotice =
    result.fold(
        onSuccess = { outcome ->
            val added = outcome.added.size
            val skipped = outcome.duplicates.size
            when {
                added > 0 && skipped > 0 -> ImportNotice(
                    "Imported $added server${if (added == 1) "" else "s"} from .vdns. " +
                        "Skipped $skipped duplicate${if (skipped == 1) "" else "s"}.",
                    false
                )
                added > 0 -> ImportNotice(
                    "Imported $added server${if (added == 1) "" else "s"} from .vdns.",
                    false
                )
                else -> ImportNotice(
                    "Already imported — $skipped duplicate server${if (skipped == 1) "" else "s"} skipped.",
                    false
                )
            }
        },
        onFailure = { error ->
            ImportNotice(
                error.message ?: "Could not import this .vdns file.",
                true
            )
        }
    )
