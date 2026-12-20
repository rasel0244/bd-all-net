package com.bdallnet.vpn.ui

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.bdallnet.vpn.data.LogStore
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.vpn.BdVpnService
import com.bdallnet.vpn.vpn.VpnPhase
import com.bdallnet.vpn.vpn.VpnStatus

@Composable
fun AppRoot() {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var settingsOpen by rememberSaveable { mutableStateOf(false) }
    val profiles by ProfileRepository.profiles.collectAsState()
    val activeId by ProfileRepository.activeId.collectAsState()
    val phase by VpnStatus.phase.collectAsState()
    val context = LocalContext.current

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
                    onSelect = { profile -> ProfileRepository.setActive(profile.id) }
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
