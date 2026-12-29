package com.bdallnet.vpn.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BatteryChargingFull
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.bdallnet.vpn.BuildConfig
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.update.UpdateManager
import com.bdallnet.vpn.util.HardwareId

@Composable
fun SettingsDialog(onClose: () -> Unit) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val hardwareId = remember { HardwareId.raw(context) }
    var copied by remember { mutableStateOf(false) }
    var updateState by remember { mutableStateOf<String?>(null) }
    var checking by remember { mutableStateOf(false) }
    var latestInfo by remember { mutableStateOf<UpdateManager.UpdateInfo?>(null) }
    var updateCheckFailed by remember { mutableStateOf(false) }
    var unrestricted by remember { mutableStateOf(isIgnoringBattery(context)) }

    fun copyId() {
        clipboard.setText(AnnotatedString(hardwareId))
        copied = true
    }

    Dialog(onDismissRequest = onClose) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = Color(0xFFF2F1F7)
        ) {
            Column(
                Modifier
                    .heightIn(max = 660.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 24.dp, vertical = 24.dp)
            ) {
                Text("Settings", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = BdColors.Ink)
                Spacer(Modifier.height(20.dp))

                Text("Hardware ID", fontSize = 15.sp, color = BdColors.InkSoft)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(56.dp)
                        .background(Color(0xFFF7F6FB), RoundedCornerShape(14.dp))
                        .clickable { copyId() },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = Color.Transparent,
                        border = BorderStroke(1.4.dp, BdColors.Stroke)
                    ) {
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 16.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                hardwareId,
                                fontSize = 17.sp,
                                color = BdColors.Ink,
                                modifier = Modifier.weight(1f),
                                letterSpacing = 0.6.sp
                            )
                            Icon(
                                Icons.Outlined.ContentCopy,
                                contentDescription = "Copy",
                                tint = BdColors.Teal,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }

                Spacer(Modifier.height(14.dp))
                Surface(
                    shape = RoundedCornerShape(50),
                    color = BdColors.Teal,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { copyId() }
                ) {
                    Row(
                        Modifier.padding(vertical = 15.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.ContentCopy,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(19.dp)
                        )
                        Spacer(Modifier.width(9.dp))
                        Text(
                            if (copied) "Hardware ID copied" else "Copy Hardware ID",
                            color = Color.White,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                Spacer(Modifier.height(18.dp))
                Surface(
                    shape = RoundedCornerShape(50),
                    color = Color.Transparent,
                    border = BorderStroke(1.2.dp, BdColors.Stroke),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            unrestricted = requestUnrestricted(context)
                        }
                ) {
                    Row(
                        Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.BatteryChargingFull,
                            contentDescription = null,
                            tint = BdColors.Muted,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                "Background Running:",
                                fontSize = 15.sp,
                                color = BdColors.InkSoft,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                if (unrestricted) "Unrestricted" else "Tap to allow",
                                fontSize = 15.sp,
                                color = BdColors.InkSoft,
                                fontWeight = FontWeight.Medium
                            )
                        }
                    }
                }

                Spacer(Modifier.height(14.dp))
                Surface(
                    shape = RoundedCornerShape(50),
                    color = BdColors.TealSoft,
                    border = BorderStroke(1.2.dp, BdColors.Stroke),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !checking) {
                            if (!checking) {
                                checking = true
                                updateCheckFailed = false
                                updateState = "Checking for updates…"
                                UpdateManager.checkAndDownload(
                                    context,
                                    onStatus = { result ->
                                        updateState = result
                                        if (result.startsWith("Update failed")) {
                                            updateCheckFailed = true
                                        }
                                        val busy = result.startsWith("Checking") ||
                                            result.startsWith("Update available") ||
                                            result.startsWith("Downloading") ||
                                            result.startsWith("Verifying") ||
                                            result.startsWith("Update v") &&
                                                (result.contains("already downloaded") || result.contains("verified. Opening"))
                                        if (!busy) {
                                            checking = false
                                        }
                                    },
                                    onReady = { file, info ->
                                        checking = false
                                        updateState = UpdateManager.installApk(context, file, info.versionName)
                                    },
                                    onLatestAvailable = { info ->
                                        latestInfo = info
                                        updateCheckFailed = info == null
                                    }
                                )
                            }
                        }
                ) {
                    Row(
                        Modifier.padding(vertical = 15.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.Download,
                            contentDescription = null,
                            tint = BdColors.Teal,
                            modifier = Modifier.size(19.dp)
                        )
                        Spacer(Modifier.width(9.dp))
                        Text(
                            if (checking) "Please wait…" else "Check for Updates",
                            color = BdColors.Teal,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                val state = updateState
                if (state != null) {
                    Spacer(Modifier.height(10.dp))
                    Text(state, fontSize = 12.5.sp, color = BdColors.InkSoft)
                }

                Spacer(Modifier.height(20.dp))
                val checkedLatest = latestInfo
                Text(
                    "Installed: Version ${BuildConfig.VERSION_NAME} (Build ${BuildConfig.VERSION_CODE}) • Release",
                    fontSize = 13.sp,
                    color = BdColors.InkSoft
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    when {
                        checkedLatest != null ->
                            "Latest available: Version ${checkedLatest.versionName} (Build ${checkedLatest.versionCode})"
                        updateCheckFailed ->
                            "Latest available: unavailable (update check failed)"
                        else ->
                            "Latest available: tap Check for Updates"
                    },
                    fontSize = 13.sp,
                    color = BdColors.InkSoft
                )

                Spacer(Modifier.height(18.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    Text(
                        "Close",
                        color = BdColors.Teal,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .clickable(onClick = onClose)
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    )
                }
            }
        }
    }
}

private fun isIgnoringBattery(context: Context): Boolean {
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
    return pm.isIgnoringBatteryOptimizations(context.packageName)
}

private fun requestUnrestricted(context: Context): Boolean {
    if (isIgnoringBattery(context)) {
        openBatterySettings(context)
        return true
    }
    val direct = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
        .setData(Uri.parse("package:${context.packageName}"))
    return try {
        context.startActivity(direct)
        false
    } catch (_: Throwable) {
        openBatterySettings(context)
        false
    }
}

private fun openBatterySettings(context: Context) {
    runCatching {
        context.startActivity(
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(Uri.parse("package:${context.packageName}"))
        )
    }
}
