package com.bdallnet.vpn.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bdallnet.vpn.R
import com.bdallnet.vpn.ui.theme.BdColors

/**
 * One-time welcome screen shown before the app on first launch. It offers the
 * official Telegram channel link and remembers completion locally. It does
 * not verify Telegram membership.
 */
@Composable
fun TelegramJoinScreen(onContinue: () -> Unit) {
    val context = LocalContext.current
    var channelOpened by rememberSaveable { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BdColors.Page)
            .statusBarsPadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(34.dp))

        // Trickbuzz RASEL channel logo inside a soft teal halo.
        Box(
            modifier = Modifier
                .size(132.dp)
                .clip(CircleShape)
                .background(BdColors.TealSoft.copy(alpha = 0.55f)),
            contentAlignment = Alignment.Center
        ) {
            Box(
                modifier = Modifier
                    .size(116.dp)
                    .clip(CircleShape)
                    .background(Color.White),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(R.drawable.ic_trickbuzz_rasel_logo),
                    contentDescription = "Trickbuzz RASEL",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .size(102.dp)
                        .clip(CircleShape)
                )
            }
        }

        Spacer(Modifier.height(24.dp))
        Text(
            text = "BD All Net",
            fontSize = 28.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.3.sp,
            color = BdColors.Teal
        )
        Spacer(Modifier.height(14.dp))

        // Short teal accent bar + dot from the approved reference.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Box(
                modifier = Modifier
                    .width(34.dp)
                    .height(4.dp)
                    .clip(RoundedCornerShape(50))
                    .background(BdColors.TealBright)
            )
            Spacer(Modifier.width(5.dp))
            Box(
                modifier = Modifier
                    .size(5.dp)
                    .clip(CircleShape)
                    .background(BdColors.TealBright)
            )
        }

        Spacer(Modifier.height(34.dp))

        Surface(
            shape = RoundedCornerShape(50),
            color = Color.Transparent,
            shadowElevation = 5.dp,
            modifier = Modifier
                .fillMaxWidth()
                .height(64.dp)
                .clickable {
                    channelOpened = true
                    runCatching {
                        context.startActivity(
                            Intent(Intent.ACTION_VIEW, Uri.parse(TELEGRAM_URL))
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        )
                    }
                }
        ) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.linearGradient(
                            listOf(BdColors.Teal, BdColors.TealDeep)
                        )
                    )
                    .padding(horizontal = 14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(42.dp)
                        .clip(CircleShape)
                        .background(Color(0xFF149A9A)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.Send,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(20.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .padding(start = 13.dp, end = 8.dp)
                        .width(1.dp)
                        .height(28.dp)
                        .background(Color.White.copy(alpha = 0.28f))
                )
                Text(
                    text = "JOIN TELEGRAM CHANNEL",
                    color = Color.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.5.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.weight(1f)
                )
                Icon(
                    imageVector = Icons.Outlined.ChevronRight,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(28.dp)
                )
            }
        }

        Spacer(Modifier.height(18.dp))

        val continueEnabled = channelOpened
        Surface(
            shape = RoundedCornerShape(50),
            color = Color.White,
            border = BorderStroke(
                1.5.dp,
                if (continueEnabled) BdColors.Teal else BdColors.Stroke
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp)
                .clickable(enabled = continueEnabled, onClick = onContinue)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(
                            if (continueEnabled) BdColors.TealSoft else BdColors.SoftPanel
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.ChevronRight,
                        contentDescription = null,
                        tint = if (continueEnabled) BdColors.Teal else BdColors.Muted,
                        modifier = Modifier.size(22.dp)
                    )
                }
                Text(
                    text = "CONTINUE TO APP",
                    color = if (continueEnabled) BdColors.Teal else BdColors.Muted,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.5.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.weight(1f)
                )
                // Balance the leading icon so the label stays optically centered.
                Spacer(Modifier.size(38.dp))
            }
        }

        Spacer(Modifier.height(28.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.AutoMirrored.Outlined.Send,
                contentDescription = null,
                tint = BdColors.TealBright,
                modifier = Modifier.size(15.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "After joining, tap Continue to open BD All Net.",
                fontSize = 12.5.sp,
                color = BdColors.InkSoft,
                textAlign = TextAlign.Center
            )
        }
        Spacer(Modifier.height(18.dp))
    }
}
