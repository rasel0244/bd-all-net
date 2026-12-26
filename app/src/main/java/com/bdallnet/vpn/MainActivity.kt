package com.bdallnet.vpn

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.ui.AppRoot
import com.bdallnet.vpn.ui.TelegramJoinScreen
import com.bdallnet.vpn.ui.theme.BdTheme
import java.util.Locale

class MainActivity : ComponentActivity() {

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* optional */ }

    /** A .vdns URI received through ACTION_VIEW, consumed by AppRoot. */
    private var pendingImportUri by mutableStateOf<Uri?>(null)
    private var telegramJoinCompleted by mutableStateOf(false)

    private val joinPrefs by lazy {
        getSharedPreferences(JOIN_PREFS, MODE_PRIVATE)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProfileRepository.load()
        if (savedInstanceState == null) handleImportIntent(intent)

        telegramJoinCompleted = joinPrefs.getBoolean(KEY_JOIN_COMPLETED, false)
        if (telegramJoinCompleted) maybeRequestNotificationPermission()

        setContent {
            BdTheme {
                if (telegramJoinCompleted) {
                    AppRoot(
                        incomingImportUri = pendingImportUri,
                        onIncomingImportHandled = { pendingImportUri = null }
                    )
                } else {
                    TelegramJoinScreen(
                        onContinue = {
                            joinPrefs.edit().putBoolean(KEY_JOIN_COMPLETED, true).apply()
                            telegramJoinCompleted = true
                            maybeRequestNotificationPermission()
                        }
                    )
                }
            }
        }
    }

    private fun maybeRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleImportIntent(intent)
    }

    /**
     * Only accept ACTION_VIEW content:// or file:// URIs. The stream itself
     * is read through ContentResolver in VdnsImporter; no filesystem paths
     * are trusted or constructed from the incoming URI.
     */
    private fun handleImportIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val uri = intent.data ?: return
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme != "content" && scheme != "file") return
        pendingImportUri = uri
    }

    companion object {
        private const val JOIN_PREFS = "bdallnet_onboarding"
        private const val KEY_JOIN_COMPLETED = "telegram_join_completed"
    }
}
