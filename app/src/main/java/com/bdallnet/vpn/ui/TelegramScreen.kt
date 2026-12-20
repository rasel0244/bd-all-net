package com.bdallnet.vpn.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.BuildConfig
import com.bdallnet.vpn.ui.theme.BdColors

const val TELEGRAM_URL = "https://t.me/TrickbuzzRaselBD/254"

@Composable
fun TelegramScreen() {
    val context = LocalContext.current
    Column(Modifier.fillMaxSize()) {
        AppHeader(title = "Telegram")
        Box(Modifier.fillMaxSize().padding(horizontal = 18.dp), contentAlignment = Alignment.TopCenter) {
            BdCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(24.dp)) {
                Column(
                    Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    IconBubble(Icons.AutoMirrored.Outlined.Send, size = 62)
                    Spacer(Modifier.height(16.dp))
                    Text(
                        "Join the community",
                        fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Server updates, new configs and support are posted on the Telegram channel.",
                        fontSize = 13.5.sp,
                        color = BdColors.InkSoft,
                        textAlign = TextAlign.Center
                    )
                    Spacer(Modifier.height(18.dp))
                    Button(
                        onClick = {
                            runCatching {
                                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(TELEGRAM_URL)))
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(50),
                        colors = ButtonDefaults.buttonColors(containerColor = BdColors.Teal),
                        contentPadding = PaddingValues(vertical = 13.dp)
                    ) {
                        Icon(
                            Icons.AutoMirrored.Outlined.Send,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(17.dp)
                        )
                        Spacer(Modifier.size(8.dp))
                        Text("Open Telegram channel", fontSize = 14.5.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Spacer(Modifier.height(14.dp))
                    Text(
                        "Cores: ${BuildConfig.CORE_VERSION}",
                        fontSize = 11.5.sp,
                        color = BdColors.Muted
                    )
                }
            }
        }
    }
}
