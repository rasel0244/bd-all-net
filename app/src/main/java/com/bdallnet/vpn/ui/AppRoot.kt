package com.bdallnet.vpn.ui

import android.app.Activity
import android.net.Uri
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.data.VdnsImportOutcome
import com.bdallnet.vpn.data.VdnsImporter
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.vpn.BdVpnService
import com.bdallnet.vpn.vpn.VpnPhase
import com.bdallnet.vpn.vpn.VpnStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

@Composable
fun AppRoot(
    incomingImportUri: Uri? = null,
    onIncomingImportHandled: () -> Unit = {}
) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var settingsOpen by rememberSaveable { mutableStateOf(false) }
    val profiles by ProfileRepository.profiles.collectAsState()
    val activeId by ProfileRepository.activeId.collectAsState()
    val phase by VpnStatus.phase.collectAsState()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var importing by remember { mutableStateOf(false) }
    var importNotice by remember { mutableStateOf<ImportNotice?>(null) }
    val importMutex = remember { Mutex() }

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

    // A .vdns opened from File Manager, Telegram or another app: jump to the
    // Servers tab so the import result is shown under the existing button.
    LaunchedEffect(incomingImportUri) {
        val uri = incomingImportUri ?: return@LaunchedEffect
        tab = 1
        onIncomingImportHandled()
        importVdns(uri)
    }

    val active = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()

    var pendingProfile by remember { mutableStateOf<Profile?>(null) }
    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val profile = pendingProfile
        pendingProfile = null
        if (result.resultCode == Activity.RESULT_OK && profile != null) {
            BdVpnService.connect(context, profile.id)
        } else {
            LogStore.warn("VPN permission was not granted")
        }
    }

    fun startProfile(profile: Profile) {
        ProfileRepository.setActive(profile.id)
        val prepare = VpnService.prepare(context)
        if (prepare != null) {
            pendingProfile = profile
            consentLauncher.launch(prepare)
        } else {
            BdVpnService.connect(context, profile.id)
        }
    }

    fun toggle() {
        when (phase) {
            VpnPhase.CONNECTED, VpnPhase.CONNECTING, VpnPhase.ERROR -> BdVpnService.disconnect(context)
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

    Scaffold(
        containerColor = BdColors.Page,
        bottomBar = { BdBottomBar(selected = tab) { tab = it } }
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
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
                    importNotice = importNotice,
                    onDismissImportNotice = { importNotice = null },
                    onImportUri = { uri -> importVdns(uri) }
                )
                2 -> LogsScreen()
                else -> TelegramScreen()
            }
        }
    }

    if (settingsOpen) {
        SettingsDialog(onClose = { settingsOpen = false })
    }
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
