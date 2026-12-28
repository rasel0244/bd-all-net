package com.bdallnet.vpn.ui

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

// Approved premium clean palette for the daily Telegram popup.
private val PopupSoftWhite = Color(0xFFF5FAF9)
private val PopupNavy = Color(0xFF123B3B)
private val PopupTeal = Color(0xFF008C83)
private val PopupTealDeep = Color(0xFF006F69)
private val PopupTealSoft = Color(0xFFE3F4F2)
private val PopupSlate = Color(0xFF71858A)
private val PopupCard = Color(0xFFFFFFFF)
private val PopupStroke = Color(0xFFE2EEEC)

private val BanglaFont = FontFamily.SansSerif

/**
 * Daily Telegram join popup shown once per local calendar day on top of the
 * normal app. Dismissing ("পরে করব", close icon, back or outside tap) never
 * blocks any VPN/server/backup functionality.
 */
@Composable
fun DailyTelegramJoinPopup(
    onDismiss: () -> Unit
) {
    val context = LocalContext.current

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = true
        )
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 22.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                shape = RoundedCornerShape(28.dp),
                color = PopupCard,
                border = BorderStroke(1.dp, PopupStroke),
                shadowElevation = 10.dp,
                modifier = Modifier
                    .widthIn(max = 380.dp)
                    .fillMaxWidth()
            ) {
                Box(Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(PopupSoftWhite.copy(alpha = 0.35f))
                            .padding(horizontal = 24.dp, vertical = 26.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Box(
                            modifier = Modifier
                                .size(76.dp)
                                .clip(CircleShape)
                                .background(PopupTealSoft),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.Send,
                                contentDescription = "Telegram",
                                tint = PopupTeal,
                                modifier = Modifier.size(34.dp)
                            )
                        }

                        Spacer(Modifier.height(20.dp))
                        Text(
                            text = "ফ্রি নেট আপডেট পেতে\nআমাদের টেলিগ্রাম চ্যানেল\nজয়েন করুন",
                            color = PopupNavy,
                            fontFamily = BanglaFont,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            lineHeight = 28.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth()
                        )

                        Spacer(Modifier.height(14.dp))
                        Text(
                            text = "নতুন নতুন ফ্রি নেট, সার্ভার আপডেট, গুরুত্বপূর্ণ নোটিশ ও টিপস সবার আগে পেতে এখনই আমাদের টেলিগ্রাম চ্যানেলে জয়েন করুন।",
                            color = PopupSlate,
                            fontFamily = BanglaFont,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Normal,
                            lineHeight = 21.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth()
                        )

                        Spacer(Modifier.height(22.dp))
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = PopupTealDeep,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(52.dp)
                                .clickable {
                                    openTelegramChannel(context)
                                    onDismiss()
                                }
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Outlined.Send,
                                    contentDescription = null,
                                    tint = Color.White,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "টেলিগ্রামে জয়েন করুন",
                                    color = Color.White,
                                    fontFamily = BanglaFont,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    textAlign = TextAlign.Center
                                )
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = PopupCard,
                            border = BorderStroke(1.5.dp, PopupTeal),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp)
                                .clickable(onClick = onDismiss)
                        ) {
                            Box(
                                modifier = Modifier.fillMaxSize(),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = "পরে করব",
                                    color = PopupTeal,
                                    fontFamily = BanglaFont,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    textAlign = TextAlign.Center
                                )
                            }
                        }

                        Spacer(Modifier.height(18.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.Center,
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Lock,
                                contentDescription = null,
                                tint = PopupSlate,
                                modifier = Modifier
                                    .padding(top = 1.dp)
                                    .size(14.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "আমরা আপনার কোনো ব্যক্তিগত তথ্য সংরক্ষণ করি না।",
                                color = PopupSlate,
                                fontFamily = BanglaFont,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp,
                                textAlign = TextAlign.Center
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .padding(10.dp)
                            .size(34.dp)
                            .clip(CircleShape)
                            .clickable(onClick = onDismiss),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = "বন্ধ করুন",
                            tint = PopupSlate,
                            modifier = Modifier.size(21.dp)
                        )
                    }
                }
            }
        }
    }
}
