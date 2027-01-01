package com.bdallnet.vpn.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.DropdownMenu
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.TextSelectionColors
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.FileUpload
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.bdallnet.vpn.core.SlowDnsProbe
import com.bdallnet.vpn.data.BackupManager
import com.bdallnet.vpn.data.LinkImporter
import com.bdallnet.vpn.data.BackupSecurityMode
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.model.ProtocolDrafts
import com.bdallnet.vpn.model.ResolverMode
import com.bdallnet.vpn.ui.theme.BdColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ImportNotice(val text: String, val isError: Boolean)

@Composable
fun ServersScreen(
    profiles: List<Profile>,
    activeId: String?,
    onSelect: (Profile) -> Unit,
    importing: Boolean = false,
    exporting: Boolean = false,
    importNotice: ImportNotice? = null,
    onDismissImportNotice: () -> Unit = {},
    onImportUri: (Uri) -> Unit = {},
    onImportText: (String) -> Unit = {},
    onExportUri: (Uri, String, BackupSecurityMode, String?, String) -> Unit = { _, _, _, _, _ -> }
) {
    val context = LocalContext.current
    var editing by remember { mutableStateOf<Profile?>(null) }
    var creating by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var pasteOpen by remember { mutableStateOf(false) }
    var exportPasswordOpen by remember { mutableStateOf(false) }
    var pendingExportPassword by remember { mutableStateOf<String?>(null) }
    var pendingExportFileName by remember { mutableStateOf("") }
    var lockedInfo by remember { mutableStateOf<Profile?>(null) }
    var blockedEdit by remember { mutableStateOf<Profile?>(null) }
    var pendingExportMode by remember { mutableStateOf(BackupSecurityMode.PASSWORD_ONLY) }
    var pendingExportHardwareId by remember { mutableStateOf<String?>(null) }

    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onImportUri(uri)
    }

    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(BackupManager.MIME_TYPE)
    ) { uri ->
        val password = pendingExportPassword
        val mode = pendingExportMode
        val hardwareId = pendingExportHardwareId
        val originalFileName = pendingExportFileName
        pendingExportPassword = null
        pendingExportHardwareId = null
        if (uri != null && password != null) {
            onExportUri(uri, password, mode, hardwareId, originalFileName)
        }
    }

    if (creating || editing != null) {
        ProfileEditorDialog(
            initial = editing,
            onDismiss = { creating = false; editing = null },
            onSave = { profile ->
                ProfileRepository.upsert(profile)
                creating = false
                editing = null
            }
        )
        return
    }

    Column(Modifier.fillMaxSize()) {
        AppHeader(
            title = "Servers",
            trailing = {
                IconButton(onClick = { creating = true }) {
                    Icon(
                        Icons.Outlined.Add,
                        contentDescription = "Add server",
                        tint = BdColors.Teal,
                        modifier = Modifier.size(28.dp)
                    )
                }
            }
        )
        Text(
            text = "Real profiles only — every connection uses the protocol core you configure here.",
            color = BdColors.InkSoft,
            fontSize = 13.sp,
            modifier = Modifier.padding(horizontal = 22.dp)
        )
        Spacer(Modifier.height(14.dp))

        ServersActionCard(
            icon = Icons.Outlined.FolderOpen,
            title = if (importing) "Importing…" else "Import Config (.bd)",
            subtitle = "Import servers from a .bd backup file",
            enabled = !importing && !exporting,
            backgroundColor = if (importing) BdColors.TealDeep else BdColors.Teal,
            onClick = {
                onDismissImportNotice()
                launchDocumentPicker(context) { importLauncher.launch(arrayOf("*/*")) }
            }
        )

        Spacer(Modifier.height(10.dp))
        ServersActionCard(
            icon = Icons.Outlined.FileUpload,
            title = if (exporting) "Exporting…" else "Export Backup",
            subtitle = "Save an encrypted backup of your servers",
            enabled = !importing && !exporting,
            backgroundColor = BdColors.Teal,
            onClick = {
                onDismissImportNotice()
                exportPasswordOpen = true
            }
        )

        Spacer(Modifier.height(10.dp))
        ServersActionCard(
            icon = Icons.Outlined.ContentPaste,
            title = "Paste Link / Account Text",
            subtitle = "Add servers from a link or account text",
            enabled = !importing,
            backgroundColor = BdColors.Teal,
            onClick = {
                onDismissImportNotice()
                pasteOpen = true
            }
        )

        val notice = importNotice
        if (notice != null) {
            Spacer(Modifier.height(10.dp))
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (notice.isError) Color(0xFFFDECEA) else BdColors.TealSoft,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp)
            ) {
                Row(
                    modifier = Modifier.padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = notice.text,
                        color = if (notice.isError) BdColors.Danger else BdColors.TealDeep,
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onDismissImportNotice) {
                        Text(
                            "Dismiss",
                            color = if (notice.isError) BdColors.Danger else BdColors.TealDeep,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))

        if (profiles.isEmpty()) {
            Box(Modifier.fillMaxWidth().weight(1f), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    IconBubble(Icons.Outlined.Dns, size = 64)
                    Spacer(Modifier.height(14.dp))
                    Text("No servers yet", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = BdColors.Ink)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Tap + to add VLESS, VMess or SlowDNS",
                        fontSize = 13.sp,
                        color = BdColors.InkSoft
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f),
                contentPadding = PaddingValues(horizontal = 18.dp, vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(profiles, key = { it.id }) { profile ->
                    ServerRow(
                        profile = profile,
                        selected = profile.id == activeId,
                        onSelect = {
                            onSelect(profile)
                            if (profile.locked) lockedInfo = profile
                        },
                        onEdit = {
                            if (profile.locked) blockedEdit = profile else editing = profile
                        },
                        onDelete = { deleting = profile }
                    )
                }
                item { Spacer(Modifier.height(16.dp)) }
            }
        }
    }

    if (pasteOpen) {
        PasteLinkDialog(
            onDismiss = { pasteOpen = false },
            onImport = { text ->
                pasteOpen = false
                onImportText(text)
            }
        )
    }
    if (exportPasswordOpen) {
        ExportConfigDialog(
            profileCount = ProfileRepository.exportableCount(),
            onDismiss = { exportPasswordOpen = false },
            onConfirm = { mode, password, hardwareId, fileName ->
                exportPasswordOpen = false
                pendingExportPassword = password
                pendingExportMode = mode
                pendingExportHardwareId = hardwareId
                pendingExportFileName = fileName
                if (!launchDocumentPicker(context) { exportLauncher.launch(fileName) }) {
                    pendingExportPassword = null
                    pendingExportHardwareId = null
                }
            }
        )
    }
    val del = deleting
    if (del != null) {
        val locked = del.locked
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(if (locked) "Delete locked file?" else "Delete server?") },
            text = {
                Text(
                    if (locked) {
                        "“${del.lockedFileLabel}” will be removed from this device. " +
                            "The original .bd file will not be changed."
                    } else {
                        "“${del.name.ifBlank { del.server }}” will be removed from this device."
                    }
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    ProfileRepository.delete(del.id)
                    deleting = null
                }) { Text("Delete", color = BdColors.Danger) }
            },
            dismissButton = {
                TextButton(onClick = { deleting = null }) { Text("Cancel") }
            }
        )
    }
    val info = lockedInfo
    if (info != null) {
        LockedServerDetailsDialog(profile = info, onDismiss = { lockedInfo = null })
    }
    val editBlocked = blockedEdit
    if (editBlocked != null) {
        LockedActionBlockedDialog(
            title = "Edit Server (Blocked)",
            badge = "EDIT DISABLED",
            message = "This server is locked. Editing is not allowed.",
            onDismiss = { blockedEdit = null }
        )
    }
}

@Composable
private fun ServersActionCard(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    enabled: Boolean,
    backgroundColor: Color,
    onClick: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = backgroundColor,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .clickable(enabled = enabled, onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(CircleShape)
                    .background(Color.White.copy(alpha = 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(22.dp)
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = Color.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    color = Color.White.copy(alpha = 0.85f),
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            Icon(
                imageVector = Icons.Outlined.ChevronRight,
                contentDescription = null,
                tint = Color.White,
                modifier = Modifier.size(22.dp)
            )
        }
    }
}

@Composable
private fun PasteLinkDialog(
    onDismiss: () -> Unit,
    onImport: (String) -> Unit
) {
    var text by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = Color(0xFFF3F2F7),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(22.dp)) {
                Text(
                    "Paste link or account",
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "Paste a vless://, vmess:// or trojan:// link, the full account card " +
                        "(including SlowDNS / Nameserver / Public Key for SlowDNS profiles), " +
                        "or a V2Ray/Xray JSON config.",
                    fontSize = 12.5.sp,
                    color = BdColors.InkSoft
                )
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = text,
                    onValueChange = {
                        text = it
                        error = null
                    },
                    label = { Text("Link or account text") },
                    minLines = 5,
                    maxLines = 10,
                    modifier = Modifier.fillMaxWidth(),
                    colors = fieldColors()
                )
                val msg = error
                if (msg != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(msg, color = BdColors.Danger, fontSize = 13.sp)
                }
                Spacer(Modifier.height(14.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel", color = BdColors.InkSoft)
                    }
                    Spacer(Modifier.width(6.dp))
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = BdColors.Teal,
                        modifier = Modifier.clickable {
                            if (text.isBlank()) {
                                error = "Paste a link, account card or JSON config first"
                            } else {
                                onImport(text)
                            }
                        }
                    ) {
                        Text(
                            "Import",
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp,
                            modifier = Modifier.padding(horizontal = 26.dp, vertical = 11.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ServerRow(
    profile: Profile,
    selected: Boolean,
    onSelect: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val locked = profile.locked
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onSelect),
        shape = RoundedCornerShape(20.dp),
        color = BdColors.Card,
        border = BorderStroke(if (selected) 1.6.dp else 1.dp, if (selected) BdColors.Teal else BdColors.Stroke)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 13.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconBubble(
                icon = if (locked || profile.protocol.usesSsh) Icons.Outlined.Lock else Icons.Outlined.Dns,
                size = 44,
                background = if (selected) BdColors.TealChip else BdColors.TealSoft
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                if (locked) {
                    val expired = profile.isExpired
                    val days = profile.daysRemaining()
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = BdColors.TealSoft
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    Icons.Outlined.Lock,
                                    contentDescription = null,
                                    tint = BdColors.TealDeep,
                                    modifier = Modifier.size(11.dp)
                                )
                                Spacer(Modifier.width(3.dp))
                                Text(
                                    "LOCKED",
                                    fontSize = 9.5.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = BdColors.TealDeep,
                                    letterSpacing = 0.4.sp
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = profile.lockedDisplayTitle,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(5.dp))
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        LockedStatusChip(
                            text = if (expired) "EXPIRED" else "ACTIVE",
                            background = if (expired) Color(0xFFFFE9D6) else BdColors.TealSoft,
                            foreground = if (expired) Color(0xFFC75B00) else BdColors.TealDeep
                        )
                        LockedStatusChip(
                            text = when {
                                !profile.hasExpiry -> "Unlimited"
                                expired -> "0 days left"
                                days == 1L -> "1 day left"
                                else -> "$days days left"
                            },
                            background = if (expired) Color(0xFFFFE9D6) else BdColors.TealChip,
                            foreground = if (expired) Color(0xFFC75B00) else BdColors.TealDeep
                        )
                    }
                } else {
                    Text(
                        text = profile.name.ifBlank { profile.server },
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "${profile.protocol.label} · ${profile.server}:${profile.port}",
                        fontSize = 12.5.sp,
                        color = BdColors.InkSoft,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (selected) {
                Box(
                    Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(BdColors.Teal)
                )
                Spacer(Modifier.width(10.dp))
            }
            if (!locked) {
                IconButton(onClick = onEdit) {
                    Icon(Icons.Outlined.Edit, "Edit", tint = BdColors.InkSoft, modifier = Modifier.size(20.dp))
                }
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Outlined.DeleteOutline, "Delete", tint = BdColors.InkSoft, modifier = Modifier.size(21.dp))
            }
        }
    }
}

@Composable
private fun LockedStatusChip(text: String, background: Color, foreground: Color) {
    Surface(shape = RoundedCornerShape(50), color = background) {
        Text(
            text = text,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.Bold,
            color = foreground,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
private fun LockedServerDetailsDialog(profile: Profile, onDismiss: () -> Unit) {
    val expired = profile.isExpired
    val days = profile.daysRemaining()
    val daysAgo = profile.daysExpired()
    val modeLabel = when (profile.lockMode) {
        "HARDWARE_ID_LOCK" -> "Hardware ID Lock"
        "PASSWORD_ONLY" -> "Password Lock"
        else -> null
    }
    val expiryText = when {
        !profile.hasExpiry -> "ACTIVE · Unlimited"
        expired -> "EXPIRED · 0 days left" +
            if (daysAgo > 0L) " (expired ${if (daysAgo == 1L) "1 day" else "$daysAgo days"} ago)" else ""
        days == 1L -> "ACTIVE · 1 day left"
        else -> "ACTIVE · $days days left"
    }
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = BdColors.Card,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .heightIn(max = 660.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(22.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    modifier = Modifier
                        .size(72.dp)
                        .clip(CircleShape)
                        .background(BdColors.TealSoft),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Outlined.Lock,
                        contentDescription = null,
                        tint = BdColors.TealDeep,
                        modifier = Modifier.size(32.dp)
                    )
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    "Locked File",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink
                )
                Spacer(Modifier.height(7.dp))
                Surface(shape = RoundedCornerShape(50), color = BdColors.Teal) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(12.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                        Text(
                            "LOCKED FILE",
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color.White,
                            letterSpacing = 0.5.sp
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    profile.lockedDisplayTitle,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(12.dp))
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = BdColors.TealSoft,
                    border = BorderStroke(1.dp, BdColors.Stroke),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(14.dp)) {
                        LockedInfoRow("File Name", profile.lockedFileLabel)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                "Status",
                                fontSize = 13.sp,
                                color = BdColors.InkSoft,
                                modifier = Modifier.weight(1f)
                            )
                            LockedStatusChip(
                                text = "LOCKED",
                                background = Color.White,
                                foreground = BdColors.Teal
                            )
                        }
                        LockedInfoRow("Expiry", expiryText)
                        if (modeLabel != null) {
                            LockedInfoRow("Lock Type", modeLabel)
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = Color(0xFFEAF4FB),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = BdColors.TealDeep,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(
                                "Why can't I view this file?",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = BdColors.Ink
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                "This file is encrypted and locked. Server details are hidden for your security. " +
                                    "You can't preview, edit, or extract this file. Use the correct password to import and use it.",
                                fontSize = 12.sp,
                                color = BdColors.InkSoft,
                                lineHeight = 17.sp
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = Color(0xFFFDECEA),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = BdColors.Danger,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(
                                "ACCESS DENIED",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = BdColors.Danger
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                "Incorrect password or unauthorized access. Server details cannot be viewed.",
                                fontSize = 12.sp,
                                color = BdColors.InkSoft,
                                lineHeight = 17.sp
                            )
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
                Surface(
                    shape = RoundedCornerShape(50),
                    color = BdColors.Teal,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onDismiss)
                ) {
                    Text(
                        "Close",
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(vertical = 13.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun LockedInfoRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            fontSize = 13.sp,
            color = BdColors.InkSoft,
            modifier = Modifier.weight(1f)
        )
        Text(
            value,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            color = BdColors.TealDeep,
            textAlign = TextAlign.End
        )
    }
}

@Composable
private fun LockedActionBlockedDialog(
    title: String,
    badge: String,
    message: String,
    onDismiss: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = BdColors.Card,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(22.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    modifier = Modifier
                        .size(68.dp)
                        .clip(CircleShape)
                        .background(BdColors.TealSoft),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Outlined.Lock,
                        contentDescription = null,
                        tint = BdColors.TealDeep,
                        modifier = Modifier.size(30.dp)
                    )
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    title,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(8.dp))
                Surface(shape = RoundedCornerShape(50), color = Color(0xFFFDECEA)) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = BdColors.Danger,
                            modifier = Modifier.size(12.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                        Text(
                            badge,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = BdColors.Danger,
                            letterSpacing = 0.4.sp
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    message,
                    fontSize = 13.sp,
                    color = BdColors.InkSoft,
                    textAlign = TextAlign.Center,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(14.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = Color(0xFF1F1F1F),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(
                                "Action blocked.",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = Color.White
                            )
                            Text(
                                "This profile is protected.",
                                fontSize = 11.5.sp,
                                color = Color.White.copy(alpha = 0.8f)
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
                        .clickable(onClick = onDismiss)
                ) {
                    Text(
                        "Close",
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileEditorDialog(
    initial: Profile?,
    onDismiss: () -> Unit,
    onSave: (Profile) -> Unit
) {
    val context = LocalContext.current
    val initialProfile = remember { initial ?: Profile() }
    var draft by remember { mutableStateOf(initialProfile) }
    val drafts = remember { ProtocolDrafts() }
    var error by remember { mutableStateOf<String?>(null) }
    // Raw editable text for derived numeric fields so the exact user-entered
    // value is displayed and committed without snap-back or rounding.
    var portText by remember { mutableStateOf(initialProfile.port.toString()) }
    var alterIdText by remember { mutableStateOf(initialProfile.alterId.toString()) }
    var expiryDaysText by remember { mutableStateOf(initialExpiryDays(initial)) }
    var expiryEdited by remember { mutableStateOf(false) }
    val isNew = initial == null
    val protocolOptions = listOf(Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN, Protocol.SSH)

    fun update(block: Profile.() -> Profile) {
        draft = draft.block()
        error = null
    }

    var imported by remember { mutableStateOf(false) }
    var dnsExpanded by remember { mutableStateOf(false) }
    BackHandler(onBack = onDismiss)
    Surface(Modifier.fillMaxSize().imePadding(), color = Color.White, shape = RoundedCornerShape(16.dp)) {
        Column(Modifier.padding(horizontal = 16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (isNew) "Add server" else "Edit server", fontSize = 22.sp,
                    fontWeight = FontWeight.Bold, color = BdColors.Ink, modifier = Modifier.weight(1f))
                IconButton(onClick = onDismiss) { Icon(Icons.Outlined.Close, "Close") }
            }
            Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
                if (!draft.protocol.usesSsh) {
                    Surface(shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, BdColors.Stroke), color = Color.White) {
                        Row(Modifier.fillMaxWidth().padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.ContentPaste, null, Modifier.background(BdColors.TealSoft,
                                RoundedCornerShape(8.dp)).padding(7.dp), tint = BdColors.TealDeep)
                            Column(Modifier.weight(1f).padding(horizontal = 9.dp)) {
                                Caption("Clipboard Paste")
                                Text("Paste VLESS / VMess / Trojan / SSH link from clipboard to add server",
                                    fontSize = 11.sp, lineHeight = 15.sp, color = BdColors.Ink)
                            }
                            Surface(onClick = {
                                imported = false
                                try {
                                    val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
                                    val text = clipboard?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                                    val link = LinkImporter.parseForEditor(text).profiles.first {
                                        it.protocol.usesXray || it.protocol == Protocol.SSH
                                    }
                                    draft = drafts.paste(draft, link)
                                    dnsExpanded = !draft.protocol.usesSsh
                                    portText = draft.port.toString()
                                    alterIdText = draft.alterId.toString()
                                    error = null
                                    imported = true
                                } catch (_: Exception) {
                                    error = "Copy a supported VLESS, VMess, Trojan or SSH link first."
                                }
                            }, shape = RoundedCornerShape(7.dp), color = BdColors.TealDeep) {
                                Text("PASTE", Modifier.padding(11.dp), color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    if (imported) {
                        Spacer(Modifier.height(10.dp))
                        Surface(color = BdColors.TealSoft, shape = RoundedCornerShape(8.dp), border = BorderStroke(1.dp, BdColors.TealBright)) {
                            Row(Modifier.padding(start = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Outlined.CheckCircle, null, tint = BdColors.Teal)
                                Column(Modifier.weight(1f).padding(8.dp)) {
                                    Caption("Link detected and imported")
                                    Text("Server information imported successfully", fontSize = 11.sp, color = BdColors.TealDeep)
                                }
                                IconButton(onClick = { imported = false }) { Icon(Icons.Outlined.Close, "Dismiss") }
                            }
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                }
                SectionHeader("SlowDNS")
                val on = draft.slowDnsOn
                Surface(shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, BdColors.Teal),
                    color = if (on) Color(0xFFF3FAF8) else Color.White) {
                    Row(Modifier.fillMaxWidth().padding(9.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.VerifiedUser, null, tint = if (on) BdColors.TealDeep else BdColors.Ink)
                        Column(Modifier.weight(1f).clickable(enabled = on && draft.protocol.usesSsh) {
                            dnsExpanded = !dnsExpanded
                        }.padding(horizontal = 10.dp)) {
                            Caption(if (on) "SlowDNS is ON" else "SlowDNS is OFF")
                            Text(if (on) "Resolver, DNS Type, Nameserver and Public Key will be used as you set."
                                else "Use SlowDNS transport for this server", fontSize = 11.sp, lineHeight = 15.sp, color = BdColors.Ink)
                        }
                        if (on && draft.protocol.usesSsh) IconButton(onClick = { dnsExpanded = !dnsExpanded }) {
                            Icon(if (dnsExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, "DNS settings")
                        }
                        Switch(checked = on, onCheckedChange = { dnsExpanded = true; update { toggleSlowDns(it) } },
                            colors = androidx.compose.material3.SwitchDefaults.colors(checkedTrackColor = BdColors.TealDeep))
                    }
                }
                Spacer(Modifier.height(12.dp))
                if (draft.showDnsFields(dnsExpanded)) SlowDnsSettingsFields(draft, ::update)
                if (!draft.protocol.usesSsh) Caption("Protocol")
                Row(Modifier.fillMaxWidth()) {
                    protocolOptions.forEach { protocol ->
                        val selected = draft.protocol == protocol || (protocol == Protocol.SSH && draft.protocol.usesSsh)
                        Surface(onClick = {
                            if (!selected) {
                                draft = drafts.select(draft, protocol)
                                portText = draft.port.takeIf { it != 0 }?.toString().orEmpty()
                                alterIdText = draft.alterId.toString()
                                dnsExpanded = !protocol.usesSsh
                                imported = false
                                error = null
                            }
                        }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(6.dp),
                            border = BorderStroke(1.dp, if (selected) BdColors.TealDeep else BdColors.Stroke),
                            color = if (selected) BdColors.TealDeep else Color.White) {
                            Text(protocol.label, Modifier.padding(vertical = 12.dp), textAlign = TextAlign.Center,
                                color = if (selected) Color.White else BdColors.Ink, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                androidx.compose.runtime.key(if (draft.protocol.usesSsh) Protocol.SSH else draft.protocol) {
                    if (draft.protocol.usesSsh) {
                        SshSettings(draft, portText, { portText = it }, ::update)
                    }
                    Field("Profile name", draft.name) { update { copy(name = it) } }
                    if (draft.protocol.usesXray) {
                        SectionHeader("${draft.protocol.label} Settings")
                        Field(
                            "Server address",
                            draft.server,
                            KeyboardType.Uri
                        ) { update { copy(server = it) } }
                        Field("Port", portText, KeyboardType.Number, digitsOnly = true) { value ->
                            portText = value
                            update { copy(port = value.toIntOrNull() ?: 0) }
                        }

                        when (draft.protocol) {
                            Protocol.VLESS, Protocol.VMESS -> {
                                Field("${draft.protocol.label} UUID", draft.uuid) { update { copy(uuid = it) } }
                                if (draft.protocol == Protocol.VLESS) {
                                    Field("VLESS encryption (none or mlkem…)", draft.vlessEncryption) {
                                        update { copy(vlessEncryption = it) }
                                    }
                                }
                                if (draft.protocol == Protocol.VMESS) {
                                    Field(
                                        "Alter ID",
                                        alterIdText,
                                        KeyboardType.Number,
                                        digitsOnly = true
                                    ) { value ->
                                        alterIdText = value
                                        update { copy(alterId = value.ifEmpty { "0" }.toIntOrNull() ?: -1) }
                                    }
                                    VmessSecurityField(draft, ::update)
                                }
                            }
                            Protocol.TROJAN -> {
                                Field("Trojan Password", draft.password) { update { copy(password = it) } }
                            }
                            else -> Unit
                        }
                        TransportFields(draft, ::update)
                        AdvancedTlsFields(draft, ::update)
                        Field(
                            "Valid for (days, optional)",
                            expiryDaysText,
                            KeyboardType.Number,
                            digitsOnly = true
                        ) { value ->
                            expiryDaysText = value
                            expiryEdited = true
                            val days = value.toLongOrNull() ?: 0L
                            update {
                                copy(
                                    expiresAt = if (days > 0L) {
                                        System.currentTimeMillis() + days * DAY_MS
                                    } else 0L
                                )
                            }
                        }
                    }
                }
            }
            error?.let { Text(it, color = BdColors.Danger, fontSize = 13.sp) }
            Surface(shape = RoundedCornerShape(8.dp), color = BdColors.TealDeep,
                modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp).clickable {
                    // Normalize saved values here (not while typing) so
                    // editing, clearing and selection stay intact.
                    val normalized = draft.copy(
                        port = portText.toIntOrNull() ?: 0,
                        expiresAt = if (expiryEdited) {
                            val days = expiryDaysText.toLongOrNull() ?: 0L
                            if (days > 0L) {
                                System.currentTimeMillis() + days * DAY_MS
                            } else 0L
                        } else draft.expiresAt,
                        server = draft.server.trim(),
                        uuid = draft.uuid.trim(),
                        username = draft.username.trim(),
                        sni = draft.sni.trim(),
                        wsPath = draft.wsPath.trim(),
                        wsHost = draft.wsHost.trim(),
                        tlsFingerprint = Profile.normalizeTlsFingerprint(draft.tlsFingerprint),
                        alpn = Profile.normalizeAlpn(draft.alpn),
                        resolver = if (draft.resolver == initialProfile.resolver) draft.resolver else
                            draft.resolver.split(',').map { it.trim() }.filter { it.isNotBlank() }.distinct().joinToString(","),
                        dnsDomain = if (draft.dnsDomain == initialProfile.dnsDomain) draft.dnsDomain else draft.dnsDomain.trim(),
                        publicKey = if (draft.publicKey == initialProfile.publicKey) draft.publicKey else normalizePublicKey(draft.publicKey)
                    )
                    val prepared = normalized.copy(
                        name = normalized.name.ifBlank { normalized.server },
                        sni = if (normalized.protocol.usesXray) normalized.sni.ifBlank { normalized.server } else normalized.sni,
                        wsHost = if (normalized.protocol.usesXray) normalized.wsHost.ifBlank { normalized.server } else normalized.wsHost,
                        vlessEncryption = if (normalized.protocol == Protocol.VLESS)
                            normalized.vlessEncryption.trim().ifBlank { "none" } else normalized.vlessEncryption
                    )
                    val problem = validate(prepared)
                    if (problem != null) {
                        dnsExpanded = true
                        error = problem
                    } else {
                        onSave(prepared)
                    }
                }
            ) {
                Row(Modifier.padding(13.dp), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Save, null, tint = Color.White)
                    Spacer(Modifier.width(10.dp))
                    Text("SAVE SERVER", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                }
            }
        }
    }
}

internal fun Profile.showDnsFields(expanded: Boolean): Boolean = slowDnsOn && (expanded || !protocol.usesSsh)

@Composable
private fun Caption(text: String) {
    Text(text, Modifier.padding(bottom = 4.dp), color = BdColors.Ink, fontWeight = FontWeight.Bold,
        fontSize = 12.sp, lineHeight = 15.sp)
}

@Composable
private fun HttpChoice(label: String, enabled: Boolean, change: (Boolean) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Caption(label)
    Box {
        Surface(onClick = { expanded = true }, color = Color.White, shape = RoundedCornerShape(7.dp),
            border = BorderStroke(1.dp, BdColors.Stroke)) {
            Row(Modifier.fillMaxWidth().height(56.dp).padding(horizontal = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(if (enabled) "HTTP" else "None", Modifier.weight(1f), fontSize = 14.sp)
                Icon(Icons.Outlined.ArrowDropDown, null)
            }
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            listOf(false, true).forEach { http ->
                DropdownMenuItem(text = { Text(if (http) "HTTP" else "None") }, onClick = {
                    change(http)
                    expanded = false
                })
            }
        }
    }
}

@Composable
private fun SshSettings(draft: Profile, port: String, setPort: (String) -> Unit,
                        update: (Profile.() -> Profile) -> Unit) {
    val options = draft.sshOptions
    val host = draft.sshProxy.substringBeforeLast(':')
    val proxyPort = draft.sshProxy.substringAfterLast(':', "8080")
    SectionHeader("SSH Settings")
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(Modifier.weight(1.3f)) { Field("SSH Host", draft.server, KeyboardType.Uri) { update { copy(server = it) } } }
        Column(Modifier.weight(1f)) { Field("SSH Port", port, KeyboardType.Number, true) { value ->
            setPort(value)
            update { copy(port = value.toIntOrNull() ?: 0) }
        } }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(Modifier.weight(1f)) { Field("Username", draft.username) { update { copy(username = it) } } }
        Column(Modifier.weight(1f)) { Field("Password", draft.password) { update { copy(password = it) } } }
    }
    if (draft.slowDnsOn) Text("Payload and proxy apply to direct SSH only.",
        color = BdColors.InkSoft, fontSize = 12.sp, modifier = Modifier.padding(bottom = 8.dp))
    SectionHeader("Payload Settings")
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(Modifier.weight(1.5f)) {
            Caption("Payload")
            OutlinedTextField(value = draft.sshPayload, onValueChange = { update { copy(sshPayload = it) } },
                maxLines = 5, shape = RoundedCornerShape(7.dp), colors = editorFieldColors())
        }
        Column(Modifier.weight(1f)) { HttpChoice("Type", options.payloadEnabled) { enabled ->
            update { copy(sshOptions = options.copy(payloadEnabled = enabled)) }
        } }
    }
    Spacer(Modifier.height(10.dp))
    SectionHeader("Proxy Settings")
    HttpChoice("Proxy Type", draft.proxyOn) { enabled -> update { copy(sshOptions = options.copy(enabled = enabled)) } }
    Spacer(Modifier.height(10.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(Modifier.weight(1.5f)) { Field("Proxy Host", host, KeyboardType.Uri) { value ->
            update { copy(sshProxy = "$value:$proxyPort", sshOptions = options.copy(enabled = proxyOn)) }
        } }
        Column(Modifier.weight(1f)) { Field("Proxy Port", proxyPort, KeyboardType.Number, true) { value ->
            update { copy(sshProxy = "$host:$value", sshOptions = options.copy(enabled = proxyOn)) }
        } }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(Modifier.weight(1f)) { Field("Proxy Username (optional)", options.username) { value ->
            update { copy(sshOptions = options.copy(username = value)) }
        } }
        Column(Modifier.weight(1f)) { Field("Proxy Password (optional)", options.password) { value ->
            update { copy(sshOptions = options.copy(password = value)) }
        } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TransportFields(draft: Profile, update: (Profile.() -> Profile) -> Unit) {
    val webSocket = draft.wsPath.isNotBlank()
    var lastPath by remember { mutableStateOf("/") }
    var networkMenu by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = networkMenu, onExpandedChange = { networkMenu = it }) {
        OutlinedTextField(
            value = if (webSocket) "WebSocket" else "TCP", onValueChange = {}, readOnly = true,
            label = { Text("Transport") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = networkMenu) },
            modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(expanded = networkMenu, onDismissRequest = { networkMenu = false }) {
            listOf("TCP", "WebSocket").forEach { label ->
                DropdownMenuItem(text = { Text(label) }, onClick = {
                    if (webSocket) lastPath = draft.wsPath
                    update { copy(wsPath = if (label == "TCP") "" else lastPath) }
                    networkMenu = false
                })
            }
        }
    }
    Spacer(Modifier.height(10.dp))
    var securityMenu by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = securityMenu, onExpandedChange = { securityMenu = it }) {
        OutlinedTextField(
            value = if (draft.security == "tls") "TLS" else "None",
            onValueChange = {},
            readOnly = true,
            label = { Text("Transport security") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = securityMenu) },
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                .fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(expanded = securityMenu, onDismissRequest = { securityMenu = false }) {
            listOf("tls" to "TLS", "none" to "None").forEach { (value, label) ->
                DropdownMenuItem(
                    text = { Text(label) },
                    onClick = {
                        update { copy(security = value) }
                        securityMenu = false
                    }
                )
            }
        }
    }
    Spacer(Modifier.height(10.dp))
    Field("TLS SNI / server name (optional)", draft.sni) { update { copy(sni = it.trim()) } }
    Field("WebSocket path (blank for TCP)", draft.wsPath) { update { copy(wsPath = it.trim()) } }
    Field("WebSocket Host (optional)", draft.wsHost) { update { copy(wsHost = it.trim()) } }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AdvancedTlsFields(
    draft: Profile,
    update: (Profile.() -> Profile) -> Unit
) {
    var fingerprintMenu by remember { mutableStateOf(false) }
    val fingerprint = Profile.normalizeTlsFingerprint(draft.tlsFingerprint).ifBlank { "none" }
    ExposedDropdownMenuBox(
        expanded = fingerprintMenu,
        onExpandedChange = { fingerprintMenu = it }
    ) {
        OutlinedTextField(
            value = fingerprint,
            onValueChange = {},
            readOnly = true,
            label = { Text("TLS Fingerprint (uTLS)") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = fingerprintMenu) },
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                .fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(
            expanded = fingerprintMenu,
            onDismissRequest = { fingerprintMenu = false }
        ) {
            Profile.TLS_FINGERPRINT_CHOICES.forEach { option ->
                DropdownMenuItem(
                    text = { Text(option) },
                    onClick = {
                        update { copy(tlsFingerprint = option) }
                        fingerprintMenu = false
                    }
                )
            }
        }
    }
    Spacer(Modifier.height(10.dp))

    var alpnMenu by remember { mutableStateOf(false) }
    val alpnLabel = if (draft.alpn.isBlank()) "Default (legacy)" else draft.alpn
    ExposedDropdownMenuBox(expanded = alpnMenu, onExpandedChange = { alpnMenu = it }) {
        OutlinedTextField(
            value = alpnLabel,
            onValueChange = {},
            readOnly = true,
            label = { Text("ALPN") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = alpnMenu) },
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                .fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(expanded = alpnMenu, onDismissRequest = { alpnMenu = false }) {
            Profile.ALPN_CHOICES.forEach { option ->
                DropdownMenuItem(
                    text = { Text(option) },
                    onClick = {
                        update { copy(alpn = option) }
                        alpnMenu = false
                    }
                )
            }
        }
    }
    Spacer(Modifier.height(10.dp))

    Row(
        Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text("Self-signed certificate", fontSize = 14.sp, color = BdColors.Ink)
            Text(
                "For a server whose certificate is not publicly trusted. " +
                    "Certificate verification is never skipped: the app pins this " +
                    "server's certificate instead. OFF by default.",
                fontSize = 12.sp,
                color = BdColors.InkSoft
            )
        }
        Spacer(Modifier.width(10.dp))
        Switch(
            checked = draft.allowInsecure,
            onCheckedChange = { checked -> update { copy(allowInsecure = checked) } }
        )
    }

    if (draft.protocol == Protocol.TROJAN) return
    Row(
        Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text("Multiplexing", fontSize = 14.sp, color = BdColors.Ink)
            Text(
                if (draft.usesDnstt) {
                    "Recommended for the DNS bridge."
                } else {
                    "OFF by default. ON pools multiple logical streams over one connection."
                },
                fontSize = 12.sp,
                color = BdColors.InkSoft
            )
        }
        Spacer(Modifier.width(10.dp))
        Switch(
            // Multiplex stays OFF unless this profile explicitly enables it;
            // legacy profiles without the field also resolve to OFF. A SlowDNS
            // profile is the exception: its bridge multiplexes by default
            // (XrayConfigBuilder.shouldUseMultiplex) whatever the stored value.
            checked = draft.multiplex ?: draft.usesDnstt,
            onCheckedChange = { checked -> update { copy(multiplex = checked) } }
        )
    }
    Spacer(Modifier.height(4.dp))
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VmessSecurityField(
    draft: Profile,
    update: (Profile.() -> Profile) -> Unit
) {
    var menu by remember { mutableStateOf(false) }
    val options = listOf(
        "auto" to "Auto",
        "aes-128-gcm" to "AES-128-GCM",
        "chacha20-poly1305" to "ChaCha20-Poly1305",
        "none" to "None",
        "zero" to "Zero"
    )
    val current = options.firstOrNull { it.first == draft.vmessSecurity.trim().lowercase() }?.second ?: "Auto"
    ExposedDropdownMenuBox(expanded = menu, onExpandedChange = { menu = it }) {
        OutlinedTextField(
            value = current,
            onValueChange = {},
            readOnly = true,
            label = { Text("VMess security") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = menu) },
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                .fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            options.forEach { (value, label) ->
                DropdownMenuItem(
                    text = { Text(label) },
                    onClick = {
                        update { copy(vmessSecurity = value) }
                        menu = false
                    }
                )
            }
        }
    }
    Spacer(Modifier.height(10.dp))
}

@Composable
private fun SectionHeader(title: String) {
    Text(
        text = title.uppercase(),
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        color = BdColors.Teal,
        letterSpacing = 1.2.sp
    )
    Spacer(Modifier.height(8.dp))
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SlowDnsSettingsFields(
    draft: Profile,
    update: (Profile.() -> Profile) -> Unit
) {
    var resolverMenu by remember { mutableStateOf(false) }
    Caption("Resolver")
    ExposedDropdownMenuBox(expanded = resolverMenu, onExpandedChange = { resolverMenu = it }) {
        OutlinedTextField(
            value = draft.resolverMode.label,
            onValueChange = {},
            readOnly = true,
            leadingIcon = { Icon(Icons.Outlined.Hub, null, tint = BdColors.TealDeep) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = resolverMenu) },
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                .fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(expanded = resolverMenu, onDismissRequest = { resolverMenu = false }) {
            ResolverMode.entries.forEach { mode ->
                DropdownMenuItem(
                    text = { Text(mode.label) },
                    onClick = {
                        update { copy(resolverMode = mode) }
                        resolverMenu = false
                    }
                )
            }
        }
    }
    Spacer(Modifier.height(10.dp))
    if (draft.resolverMode == ResolverMode.MANUAL) {
        val addresses = draft.resolver.split(',')
        addresses.forEachIndexed { index, address ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    Field("DNS ${index + 1} (host or host:port)", address, KeyboardType.Uri) { value ->
                        update { copy(resolver = addresses.toMutableList().apply { set(index, value) }.joinToString(",")) }
                    }
                }
                TextButton(onClick = {
                    update { copy(resolver = addresses.filterIndexed { i, _ -> i != index }.joinToString(",")) }
                }) { Text("Delete", color = BdColors.Danger) }
            }
        }
        TextButton(enabled = addresses.none { it.isBlank() }, onClick = { update { copy(resolver = "$resolver,") } }) {
            Text("+ Add DNS", color = BdColors.TealDeep)
        }
    }

    var advanced by remember { mutableStateOf(false) }
    DnsTypeField(draft, advanced, update)
    Spacer(Modifier.height(12.dp))
    Field("Nameserver (SlowDNS tunnel domain)", draft.dnsDomain, KeyboardType.Uri) { update { copy(dnsDomain = it) } }
    Field("Public Key (64 hex characters)", draft.publicKey) { update { copy(publicKey = it) } }
    TextButton(onClick = { advanced = !advanced }) {
        Text(if (advanced) "Hide advanced settings" else "Advanced · ${if (draft.hcMode) "HC" else "Standard"}", color = BdColors.TealDeep)
    }
    if (!advanced) return
    var mtuText by remember { mutableStateOf(draft.mtu.toString()) }
    Row(
        Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text("HTTP Custom HC mode", fontSize = 14.sp, color = BdColors.Ink)
            Text(
                "Use the separate HC client with proprietary HC release authentication " +
                    "and HC record encodings (TXT/NULL/FT/RX/VX). Leave off for standard SlowDNS.",
                fontSize = 12.sp,
                color = BdColors.InkSoft
            )
        }
        Spacer(Modifier.width(10.dp))
        Switch(
            checked = draft.hcMode,
            onCheckedChange = { checked ->
                update {
                    copy(
                        hcMode = checked,
                        dnsType = if (if (checked) dnsType.hcSupported else dnsType.supported) dnsType else DnsType.AUTO
                    )
                }
            }
        )
    }
    Spacer(Modifier.height(8.dp))
    if (draft.hcMode) {
        Field(
            "MTU (DNS/EDNS, default 1232)",
            mtuText,
            KeyboardType.Number,
            digitsOnly = true
        ) { value ->
            mtuText = value
            val parsed = value.toIntOrNull()
            update { copy(mtu = parsed?.coerceIn(512, 4096) ?: mtu) }
        }
    }
    TestResolverButton(draft)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DnsTypeField(draft: Profile, advanced: Boolean, update: (Profile.() -> Profile) -> Unit) {
    var typeMenu by remember { mutableStateOf(false) }
    val currentTypeSupported = if (draft.hcMode) draft.dnsType.hcSupported else draft.dnsType.supported
    Caption("DNS Type")
    ExposedDropdownMenuBox(expanded = typeMenu, onExpandedChange = { typeMenu = it }) {
        OutlinedTextField(
            value = if (currentTypeSupported) draft.dnsType.label
                else "${draft.dnsType.label} (unsupported)",
            onValueChange = {},
            readOnly = true,
            leadingIcon = { Icon(Icons.Outlined.VerifiedUser, null, tint = BdColors.TealDeep) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = typeMenu) },
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                .fillMaxWidth(),
            colors = editorFieldColors()
        )
        ExposedDropdownMenu(expanded = typeMenu, onDismissRequest = { typeMenu = false }) {
            val types = listOf(DnsType.AUTO, DnsType.RX, DnsType.VX, DnsType.FT, DnsType.TXT, DnsType.NULL)
            (if (advanced) (types + DnsType.menuEntries).distinct() else types).forEach { type ->
                val enabled = type == DnsType.FT || if (draft.hcMode) type.hcSupported else type.supported
                DropdownMenuItem(
                    enabled = enabled,
                    text = {
                        Column {
                            Text(
                                if (enabled) type.label else "${type.label} — disabled",
                                color = if (enabled) BdColors.Ink else BdColors.InkSoft
                            )
                            Text(
                                when {
                                    type == DnsType.AUTO ->
                                        "Probe supported types with real HC/standard tunnels and use the first that works"
                                    type == DnsType.FT ->
                                        "HTTP Custom FT: DNSKEY wire layout, QTYPE 48 (HC client only)"
                                    type == DnsType.SVCB ->
                                        "1FTunnel '1F' / SVCB record type (QTYPE 64)"
                                    type == DnsType.VX ->
                                        "HTTP Custom VX: SVCB wire layout, QTYPE 64 (HC client)"
                                    type == DnsType.RX ->
                                        "HTTP Custom RX: HTTPS wire layout, QTYPE 65"
                                    enabled && draft.hcMode ->
                                        "Supported by the separate HTTP Custom HC client"
                                    enabled ->
                                        "Supported by the bundled standard dnstt-client"
                                    else ->
                                        "Not supported for this mode"
                                },
                                fontSize = 12.sp,
                                color = if (enabled) BdColors.InkSoft else BdColors.Danger
                            )
                        }
                    },
                    onClick = {
                        update { copy(dnsType = type, hcMode = hcMode || type == DnsType.FT) }
                        typeMenu = false
                    }
                )
            }
        }
    }
    if (!currentTypeSupported) {
        Text(
            if (draft.hcMode) {
                "This saved DNS type is not supported by the HTTP Custom HC client. " +
                    "Choose ${DnsType.HC_CHOICES}."
            } else {
                "This saved DNS type is not supported by the bundled dnstt-client. " +
                    "Choose ${DnsType.SUPPORTED_CHOICES}."
            },
            fontSize = 12.sp,
            color = BdColors.Danger,
            modifier = Modifier.padding(start = 4.dp, top = 6.dp)
        )
    }
}

@Composable
private fun TestResolverButton(draft: Profile) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var testing by remember { mutableStateOf(false) }
    var probeStatus by remember { mutableStateOf<String?>(null) }
    Surface(
        shape = RoundedCornerShape(50),
        color = BdColors.TealSoft,
        border = BorderStroke(1.2.dp, BdColors.Stroke),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = !testing) {
                val problem = validate(draft)
                if (problem != null) {
                    probeStatus = problem
                } else {
                    testing = true
                    probeStatus = "Checking resolver and DNS type…"
                    val snapshot = draft
                    scope.launch {
                        val result = withContext(Dispatchers.IO) {
                            runCatching { SlowDnsProbe.resolveForConnect(context, snapshot) }
                        }
                        testing = false
                        probeStatus = result.fold(
                            onSuccess = { r ->
                                buildString {
                                    append("Resolver: ${r.resolver} · ${r.resolverSource.label} · DNS probe ${r.latencyMs} ms (${r.detail})")
                                    append("\nDNS type: ${r.dnsType.label} · tunnel ${r.typeLatencyMs} ms")
                                    if (r.typeDetail.isNotBlank()) append(" (${r.typeDetail})")
                                    if (r.failures.isNotEmpty()) {
                                        append("\nFailures: ")
                                        append(r.failures.take(6).joinToString("; "))
                                        if (r.failures.size > 6) append("; … +${r.failures.size - 6} more")
                                    }
                                }
                            },
                            onFailure = { it.message ?: it.javaClass.simpleName }
                        )
                    }
                }
            }
    ) {
        Row(
            Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                if (testing) "Checking…" else "Test resolver & DNS type",
                color = BdColors.Teal,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
    val status = probeStatus
    if (status != null) {
        Spacer(Modifier.height(6.dp))
        Text(
            status,
            fontSize = 12.sp,
            color = if (status.startsWith("Resolver:") || status.startsWith("Checking resolver")) {
                BdColors.TealDeep
            } else {
                BdColors.Danger
            },
            modifier = Modifier.padding(horizontal = 4.dp)
        )
    }
    Spacer(Modifier.height(10.dp))
}

@Composable
private fun Field(
    label: String,
    value: String,
    keyboardType: KeyboardType = KeyboardType.Text,
    digitsOnly: Boolean = false,
    wrap: Boolean = !digitsOnly,
    onChange: (String) -> Unit
) {
    val focusManager = LocalFocusManager.current
    var state by remember { mutableStateOf(TextFieldValue(value)) }
    var lastReported by remember { mutableStateOf(value) }

    // Adopt genuine external changes (e.g. protocol switch) without ever
    // overwriting the exact text/cursor the user just typed.
    if (value != lastReported) {
        state = if (value == state.text) {
            state
        } else {
            TextFieldValue(value, TextRange(value.length))
        }
        lastReported = value
    }

    Caption(label)
    var reveal by remember { mutableStateOf(false) }
    val secret = label.contains("Password")
    OutlinedTextField(
        value = state,
        onValueChange = { incoming ->
            val old = incoming.text
            val clean = if (digitsOnly) {
                old.filter { it.isDigit() }
            } else {
                old.replace("\n", "").replace("\r", "")
            }
            val sanitized = if (clean == old) {
                incoming
            } else {
                fun kept(ch: Char): Boolean =
                    if (digitsOnly) ch.isDigit() else ch != '\n' && ch != '\r'
                fun mapOffset(offset: Int): Int {
                    var count = 0
                    val limit = offset.coerceIn(0, old.length)
                    for (i in 0 until limit) {
                        if (kept(old[i])) count++
                    }
                    return count
                }
                val start = mapOffset(incoming.selection.start)
                val end = mapOffset(incoming.selection.end)
                TextFieldValue(text = clean, selection = TextRange(start, end))
            }
            state = sanitized
            lastReported = clean
            onChange(clean)
        },
        shape = RoundedCornerShape(7.dp),
        visualTransformation = if (secret && !reveal) PasswordVisualTransformation() else VisualTransformation.None,
        trailingIcon = if (secret) {{ IconButton(onClick = { reveal = !reveal }) {
            Icon(if (reveal) Icons.Outlined.Visibility else Icons.Outlined.VisibilityOff, "Toggle password visibility")
        } }} else null,
        singleLine = secret || !wrap,
        maxLines = if (wrap && !secret) 6 else 1,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (secret) KeyboardType.Password else keyboardType,
            imeAction = ImeAction.Done
        ),
        keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
        modifier = Modifier
            .fillMaxWidth()
            .padding(bottom = 10.dp),
        colors = editorFieldColors()
    )
}

@Composable
private fun editorFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = BdColors.Ink,
    unfocusedTextColor = BdColors.Ink,
    disabledTextColor = BdColors.Muted,
    errorTextColor = BdColors.Ink,
    focusedContainerColor = Color.White,
    unfocusedContainerColor = Color.White,
    disabledContainerColor = Color.White,
    errorContainerColor = Color.White,
    cursorColor = BdColors.Teal,
    errorCursorColor = BdColors.Danger,
    selectionColors = TextSelectionColors(
        handleColor = BdColors.Teal,
        backgroundColor = BdColors.Teal.copy(alpha = 0.24f)
    ),
    focusedBorderColor = BdColors.Teal,
    unfocusedBorderColor = BdColors.Stroke,
    disabledBorderColor = BdColors.Stroke,
    errorBorderColor = BdColors.Danger,
    focusedLabelColor = BdColors.Teal,
    unfocusedLabelColor = BdColors.InkSoft,
    disabledLabelColor = BdColors.Muted,
    errorLabelColor = BdColors.Danger,
    focusedPlaceholderColor = BdColors.Muted,
    unfocusedPlaceholderColor = BdColors.Muted,
    disabledPlaceholderColor = BdColors.Muted,
    errorPlaceholderColor = BdColors.Danger,
    focusedLeadingIconColor = BdColors.Teal,
    unfocusedLeadingIconColor = BdColors.InkSoft,
    disabledLeadingIconColor = BdColors.Muted,
    errorLeadingIconColor = BdColors.Danger,
    focusedTrailingIconColor = BdColors.Teal,
    unfocusedTrailingIconColor = BdColors.InkSoft,
    disabledTrailingIconColor = BdColors.Muted,
    errorTrailingIconColor = BdColors.Danger,
    focusedPrefixColor = BdColors.Ink,
    unfocusedPrefixColor = BdColors.Ink,
    disabledPrefixColor = BdColors.Muted,
    errorPrefixColor = BdColors.Ink,
    focusedSuffixColor = BdColors.Ink,
    unfocusedSuffixColor = BdColors.Ink,
    disabledSuffixColor = BdColors.Muted,
    errorSuffixColor = BdColors.Ink
)

@Composable
private fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = BdColors.Teal,
    unfocusedBorderColor = BdColors.Stroke,
    focusedLabelColor = BdColors.Teal,
    unfocusedLabelColor = BdColors.InkSoft,
    cursorColor = BdColors.Teal,
    focusedTextColor = BdColors.Ink,
    unfocusedTextColor = BdColors.Ink,
    focusedContainerColor = Color.White,
    unfocusedContainerColor = Color.White
)

private val HEX64 = Regex("^[0-9a-fA-F]{64}$")
private const val DAY_MS = 86_400_000L

private fun normalizePublicKey(raw: String): String =
    raw.trim().replace(":", "").replace(" ", "")

private fun initialExpiryDays(profile: Profile?): String {
    if (profile == null || profile.expiresAt <= 0L) return ""
    val remaining = profile.expiresAt - System.currentTimeMillis()
    if (remaining <= 0L) return "0"
    return ((remaining + DAY_MS - 1L) / DAY_MS).toString()
}

/**
 * Validates an optional VLESS encryption value. Standard VLESS uses "none"
 * (with TLS or without); ML-KEM values are validated but kept verbatim.
 */
private fun vlessEncryptionReason(raw: String): String? {
    val value = raw.trim()
    if (value.equals("none", ignoreCase = true)) return null
    val parts = value.split('.')
    if (parts.size < 4 || parts[0] != "mlkem768x25519plus") {
        return "Unsupported VLESS encryption value (expected none or mlkem768x25519plus.<mode>.<rtt>.<key>)"
    }
    if (parts[1] !in setOf("native", "xorpub", "random")) {
        return "Unsupported VLESS encryption mode '${parts[1]}'"
    }
    if (parts[2] !in setOf("0rtt", "1rtt")) {
        return "Unsupported VLESS encryption rtt '${parts[2]}'"
    }
    for (segment in parts.drop(3)) {
        if (segment.length < 20) continue // padding/seed segment
        val bytes = try {
            android.util.Base64.decode(segment, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        } catch (_: Throwable) {
            return "Invalid VLESS encryption key segment (not base64url)"
        }
        if (bytes.size != 32 && bytes.size != 1184) {
            return "Invalid VLESS encryption key segment (decoded ${bytes.size} bytes; expected 32)"
        }
    }
    return null
}

internal fun validate(profile: Profile): String? {
    if (profile.server.isBlank()) return "Server address is required"
    if (profile.server.trim().any { it.isWhitespace() || it in "/?#@" }) return "Enter a host without a URL or path"
    if (profile.port !in 1..65535) return "Port must be 1-65535"
    if (profile.protocol.usesXray) {
        if (profile.security !in listOf("tls", "none")) return "Choose TLS or None"
        if (profile.wsPath.isNotBlank() && !profile.wsPath.startsWith('/')) return "WebSocket path must start with /"
        if (!Profile.tlsFingerprintSupported(profile.tlsFingerprint)) return "Unsupported TLS fingerprint"
        if (!Profile.alpnSupported(profile.alpn)) return "ALPN must be http/1.1, h2 or h2,http/1.1"
    }

    val hasNameserver = profile.dnsDomain.isNotBlank()
    val normalizedPublicKey = normalizePublicKey(profile.publicKey)
    val hasPublicKey = normalizedPublicKey.isNotBlank()
    if (profile.protocol == Protocol.SSH && profile.proxyOn && ':' in profile.sshOptions.username) {
        return "Proxy username cannot contain a colon"
    }
    if (profile.protocol == Protocol.SSH && profile.proxyOn &&
        com.bdallnet.vpn.net.SshHttp.proxyAddress(profile.sshProxy) == null) {
        return "Enter the HTTP proxy as host:port"
    }
    if (profile.slowDnsOn) {
        if (!hasNameserver || !hasPublicKey) return "SlowDNS requires both Nameserver and Public Key"
        if (!HEX64.matches(com.bdallnet.vpn.core.SlowDnsSupport.normalizePubkey(normalizedPublicKey))) {
            return "Public Key must contain 32 bytes in hexadecimal or base64"
        }
        val typeSupported = if (profile.hcMode) profile.dnsType.hcSupported else profile.dnsType.supported
        if (profile.dnsType != DnsType.AUTO && !typeSupported) {
            val choices = if (profile.hcMode) DnsType.HC_CHOICES else DnsType.SUPPORTED_CHOICES
            return "DNS type ${profile.dnsType.label} is unsupported. Choose $choices."
        }
        if (profile.resolverMode == ResolverMode.MANUAL) {
            val entries = profile.resolver.split(',').map { it.trim() }
            if (entries.any { !com.bdallnet.vpn.core.SlowDnsSupport.validResolver(it) }) {
                return "Enter a valid address for each manual DNS server"
            }
        }
    }

    return when (profile.protocol) {
        Protocol.VLESS -> when {
            !LinkImporter.UUID_REGEX.matches(profile.uuid.trim()) -> "Enter a valid VLESS UUID"
            else -> vlessEncryptionReason(profile.vlessEncryption)
        }
        Protocol.VMESS -> when {
            !LinkImporter.UUID_REGEX.matches(profile.uuid.trim()) -> "Enter a valid VMess UUID"
            profile.alterId !in 0..65535 -> "VMess Alter ID must be 0–65535"
            profile.vmessSecurity !in LinkImporter.VMESS_SECURITY -> "Select a supported VMess security option"
            else -> null
        }
        Protocol.TROJAN ->
            if (profile.password.isBlank()) "Password is required for Trojan" else null
        Protocol.SSH ->
            if (profile.username.isBlank() || profile.password.isBlank()) "SSH username and password are required" else null
        Protocol.SLOWDNS -> when {
            !hasNameserver -> "Nameserver is required for the SlowDNS tunnel"
            !hasPublicKey -> "Server public key is required for the SlowDNS tunnel"
            profile.username.isBlank() || profile.password.isBlank() ->
                "SSH username and password are required for SlowDNS"
            else -> null
        }
    }
}
