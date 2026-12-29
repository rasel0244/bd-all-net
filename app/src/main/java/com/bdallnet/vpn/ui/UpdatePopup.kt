package com.bdallnet.vpn.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.RocketLaunch
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.bdallnet.vpn.BuildConfig
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.update.UpdateManager
import kotlinx.coroutines.launch

/**
 * One-time announcement for a newly published APK on GitHub Releases.
 * Only shown for a manifest from the published `releases/latest` release;
 * every version is remembered once shown/dismissed.
 */
@Composable
fun UpdateAvailablePopup(
    info: UpdateManager.UpdateInfo,
    onDismiss: () -> Unit,
    onDisplayed: () -> Unit = {}
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var opening by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // Mark the version handled only after the popup has actually composed/been
    // displayed, never during detection before it is shown.
    LaunchedEffect(info.versionCode) { onDisplayed() }
    val notes = remember(info.releaseNotes) {
        info.releaseNotes.trim().ifBlank {
            "Bug fixes, stability improvements and performance updates."
        }
    }

    fun openUpdate() {
        if (opening) return
        opening = true
        error = null
        scope.launch {
            val url = UpdateManager.resolveLatestPublishedApkUrl(context, info.apkUrl)
            val opened = UpdateManager.openApkDownloadUrl(context, url)
            opening = false
            if (opened) {
                onDismiss()
            } else {
                error = "Couldn't open the download link. Please try again."
            }
        }
    }

    Dialog(onDismissRequest = { if (!opening) onDismiss() }) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = BdColors.Card,
            border = BorderStroke(1.dp, BdColors.Stroke),
            shadowElevation = 18.dp,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 22.dp, vertical = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Box(
                        modifier = Modifier
                            .size(62.dp)
                            .clip(CircleShape)
                            .background(
                                Brush.linearGradient(
                                    listOf(BdColors.TealSoft, BdColors.TealChip)
                                )
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.RocketLaunch,
                            contentDescription = null,
                            tint = BdColors.Teal,
                            modifier = Modifier.size(32.dp)
                        )
                    }

                    Spacer(Modifier.height(16.dp))
                    Text(
                        text = "🚀 New Update Available!",
                        fontSize = 21.sp,
                        lineHeight = 26.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = BdColors.TealSoft
                    ) {
                        Text(
                            text = "Version ${info.versionName}  •  Build ${info.versionCode}",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BdColors.TealDeep,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp)
                        )
                    }

                    Spacer(Modifier.height(18.dp))
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = BdColors.SoftPanel,
                        border = BorderStroke(1.dp, BdColors.Stroke),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(horizontal = 15.dp, vertical = 13.dp)) {
                            Text(
                                text = "WHAT'S NEW",
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 1.0.sp,
                                color = BdColors.Teal
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = notes,
                                fontSize = 13.5.sp,
                                lineHeight = 19.sp,
                                color = BdColors.Ink,
                                maxLines = 5,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = "You are on v${BuildConfig.VERSION_NAME} (Build ${BuildConfig.VERSION_CODE}). " +
                                    "Download the latest published release to update.",
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp,
                                color = BdColors.InkSoft
                            )
                        }
                    }

                    val message = error
                    if (message != null) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = message,
                            fontSize = 12.5.sp,
                            color = BdColors.Danger,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    Spacer(Modifier.height(20.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = BdColors.TealSoft,
                            border = BorderStroke(1.2.dp, BdColors.Teal.copy(alpha = 0.35f)),
                            modifier = Modifier
                                .weight(1f)
                                .height(50.dp)
                                .clickable(enabled = !opening) {
                                    openTelegramChannel(context)
                                }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Outlined.Send,
                                    contentDescription = null,
                                    tint = BdColors.TealDeep,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(7.dp))
                                Text(
                                    text = "Join Channel",
                                    fontSize = 13.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = BdColors.TealDeep,
                                    maxLines = 1
                                )
                            }
                        }

                        Surface(
                            shape = RoundedCornerShape(50),
                            color = Color.Transparent,
                            modifier = Modifier
                                .weight(1f)
                                .height(50.dp)
                                .clip(RoundedCornerShape(50))
                                .background(
                                    Brush.linearGradient(
                                        listOf(BdColors.TealBright, BdColors.Teal, BdColors.TealDeep)
                                    )
                                )
                                .clickable(enabled = !opening) { openUpdate() }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                if (opening) {
                                    CircularProgressIndicator(
                                        color = Color.White,
                                        strokeWidth = 2.dp,
                                        modifier = Modifier.size(17.dp)
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Outlined.Download,
                                        contentDescription = null,
                                        tint = Color.White,
                                        modifier = Modifier.size(19.dp)
                                    )
                                }
                                Spacer(Modifier.width(7.dp))
                                Text(
                                    text = if (opening) "Opening…" else "Update App",
                                    fontSize = 13.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = Color.White,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Update App opens the latest GitHub Release APK download.",
                        fontSize = 10.5.sp,
                        color = BdColors.Muted,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                IconButton(
                    onClick = { if (!opening) onDismiss() },
                    enabled = !opening,
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = "Close update announcement",
                        tint = BdColors.Muted,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }
    }
}
