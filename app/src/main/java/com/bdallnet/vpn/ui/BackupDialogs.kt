package com.bdallnet.vpn.ui

import android.widget.Toast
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.bdallnet.vpn.data.BackupManager
import com.bdallnet.vpn.data.BackupSecurityMode
import com.bdallnet.vpn.data.ExportPasswordStore
import com.bdallnet.vpn.data.ExportPreferencesStore
import com.bdallnet.vpn.ui.theme.BdColors
import com.bdallnet.vpn.util.HardwareId
import java.util.Locale

/**
 * Separate Copy Hardware ID option for the `.bd` backup system. It copies the
 * same app-scoped hardware identifier used by Hardware ID Lock exports.
 */
@Composable
fun CopyHardwareIdOption(enabled: Boolean = true) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val hardwareId = remember { HardwareId.raw(context) }
    var copied by remember { mutableStateOf(false) }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = BdColors.TealSoft,
        border = BorderStroke(1.dp, BdColors.Stroke),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .clickable(enabled = enabled) {
                clipboard.setText(AnnotatedString(hardwareId))
                copied = true
                Toast.makeText(context, "Hardware ID copied", Toast.LENGTH_SHORT).show()
            }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 13.dp, horizontal = 16.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Outlined.ContentCopy,
                contentDescription = null,
                tint = BdColors.TealDeep,
                modifier = Modifier.size(19.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (copied) "Hardware ID Copied" else "Copy Hardware ID",
                color = BdColors.TealDeep,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

private fun hasInvalidBackupFileNameChars(value: String): Boolean =
    value.any { it in "\\/:*?\"<>|" || it.code < 0x20 }

/** Trim and strip a user-typed trailing `.bd` so the extension is added once. */
fun normalizeBackupFileName(input: String): String {
    val trimmed = input.trim()
    return if (trimmed.lowercase(Locale.ROOT).endsWith(BackupManager.EXTENSION)) {
        trimmed.dropLast(BackupManager.EXTENSION.length)
    } else {
        trimmed
    }
}

/** Returns a user-facing problem for an invalid backup file name, or null. */
fun validateBackupFileName(input: String): String? {
    val base = normalizeBackupFileName(input)
    if (base.isBlank()) return "Enter a backup file name"
    if (hasInvalidBackupFileNameChars(base)) {
        return "File name can't contain / \\ : * ? \" < > |"
    }
    if (base == "." || base == ".." || base.endsWith(".")) {
        return "File name can't end with a dot"
    }
    if (base.length > 120) return "File name is too long (max 120 characters)"
    return null
}

/**
 * Final filename passed to Android's folder picker. Keeps the user's exact
 * spaces, capitalization, special characters and `.bd` extension casing; only
 * appends `.bd` when no extension suffix is present, never duplicating it.
 */
fun backupFileNameWithExtension(input: String): String {
    val trimmed = input.trim()
    return if (trimmed.lowercase(Locale.ROOT).endsWith(BackupManager.EXTENSION)) {
        trimmed
    } else {
        trimmed + BackupManager.EXTENSION
    }
}

/**
 * Export dialog for `.bd` configuration backups.
 *
 * Step 1 selects the security mode and asks for the password once (no confirm
 * field, with Show/Hide). Step 2 shows the full export summary with the
 * selected security mode before the file is actually exported.
 */
@Composable
fun ExportConfigDialog(
    profileCount: Int,
    onDismiss: () -> Unit,
    onConfirm: (BackupSecurityMode, String, String?, String) -> Unit
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val hardwareId = remember { HardwareId.raw(context) }

    var mode by remember {
        mutableStateOf(
            ExportPreferencesStore.loadMode(context) ?: BackupSecurityMode.HARDWARE_ID_LOCK
        )
    }
    var fileName by remember { mutableStateOf(ExportPreferencesStore.loadFileName(context).orEmpty()) }
    var fileNameError by remember { mutableStateOf<String?>(null) }
    var password by remember { mutableStateOf(ExportPasswordStore.load(context).orEmpty()) }
    var showPassword by remember { mutableStateOf(false) }
    var summaryStage by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var copied by remember { mutableStateOf(false) }

    fun copyHardwareId() {
        clipboard.setText(AnnotatedString(hardwareId))
        copied = true
        Toast.makeText(context, "Hardware ID copied", Toast.LENGTH_SHORT).show()
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = BdColors.Card,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                Modifier
                    .heightIn(max = 700.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp)
            ) {
                if (!summaryStage) {
                    Text(
                        "Export Config",
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Choose how this encrypted .bd backup should be protected.",
                        fontSize = 12.5.sp,
                        color = BdColors.InkSoft,
                        lineHeight = 18.sp
                    )
                    Spacer(Modifier.height(14.dp))
                    Text(
                        "Backup File Name",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = fileName,
                        onValueChange = {
                            fileName = it
                            fileNameError = null
                            error = null
                        },
                        leadingIcon = {
                            Icon(
                                Icons.Outlined.Description,
                                contentDescription = null,
                                tint = BdColors.InkSoft,
                                modifier = Modifier.size(20.dp)
                            )
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = backupFieldColors()
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        if (fileName.isBlank()) {
                            ".bd is added automatically"
                        } else {
                            "Saved as: ${backupFileNameWithExtension(fileName)}"
                        },
                        fontSize = 11.5.sp,
                        color = BdColors.InkSoft
                    )
                    val nameMsg = fileNameError
                    if (nameMsg != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(nameMsg, color = BdColors.Danger, fontSize = 13.sp)
                    }
                    Spacer(Modifier.height(14.dp))
                    Text(
                        "Choose Security Mode",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink
                    )
                    Spacer(Modifier.height(8.dp))

                    SecurityModeCard(
                        selected = mode == BackupSecurityMode.PASSWORD_ONLY,
                        title = "Password Only Lock",
                        description = "Only password is required. Anyone can import it on any device.",
                        iconIsHardware = false,
                        onClick = {
                            mode = BackupSecurityMode.PASSWORD_ONLY
                            error = null
                        }
                    )
                    Spacer(Modifier.height(8.dp))
                    SecurityModeCard(
                        selected = mode == BackupSecurityMode.HARDWARE_ID_LOCK,
                        title = "Hardware ID Lock",
                        description = "Lock this config to this device using Hardware ID. " +
                            "Only this device can import it.",
                        iconIsHardware = true,
                        onClick = {
                            mode = BackupSecurityMode.HARDWARE_ID_LOCK
                            error = null
                        }
                    )

                    Spacer(Modifier.height(14.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = BdColors.TealSoft,
                        border = BorderStroke(1.dp, BdColors.Stroke),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(12.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    Icons.Outlined.Security,
                                    contentDescription = null,
                                    tint = BdColors.TealDeep,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    "YOUR HARDWARE ID",
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = BdColors.TealDeep,
                                    letterSpacing = 0.6.sp
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(
                                hardwareId,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = BdColors.Ink,
                                letterSpacing = 0.6.sp
                            )
                            Spacer(Modifier.height(10.dp))
                            Surface(
                                shape = RoundedCornerShape(50),
                                color = BdColors.Teal,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { copyHardwareId() }
                            ) {
                                Row(
                                    modifier = Modifier.padding(vertical = 10.dp),
                                    horizontalArrangement = Arrangement.Center,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        Icons.Outlined.ContentCopy,
                                        contentDescription = null,
                                        tint = Color.White,
                                        modifier = Modifier.size(17.dp)
                                    )
                                    Spacer(Modifier.width(7.dp))
                                    Text(
                                        if (copied) "Hardware ID copied" else "Copy Hardware ID",
                                        color = Color.White,
                                        fontSize = 13.5.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(14.dp))
                    Text(
                        "Backup password",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = {
                            password = it
                            error = null
                        },
                        placeholder = { Text("Enter password") },
                        leadingIcon = {
                            Icon(
                                Icons.Outlined.Lock,
                                contentDescription = null,
                                tint = BdColors.InkSoft,
                                modifier = Modifier.size(20.dp)
                            )
                        },
                        trailingIcon = {
                            IconButton(onClick = { showPassword = !showPassword }) {
                                Icon(
                                    imageVector = if (showPassword) {
                                        Icons.Outlined.VisibilityOff
                                    } else {
                                        Icons.Outlined.Visibility
                                    },
                                    contentDescription = if (showPassword) {
                                        "Hide password"
                                    } else {
                                        "Show password"
                                    },
                                    tint = BdColors.InkSoft,
                                    modifier = Modifier.size(21.dp)
                                )
                            }
                        },
                        singleLine = true,
                        visualTransformation = if (showPassword) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(),
                        colors = backupFieldColors()
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Outlined.CheckCircle,
                            contentDescription = null,
                            tint = BdColors.Teal,
                            modifier = Modifier.size(15.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            "Minimum ${BackupManager.MIN_PASSWORD_LENGTH} characters",
                            fontSize = 11.5.sp,
                            color = BdColors.InkSoft
                        )
                    }
                    val msg = error
                    if (msg != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(msg, color = BdColors.Danger, fontSize = 13.sp)
                    }
                    Spacer(Modifier.height(14.dp))
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = BdColors.Teal,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val nameProblem = validateBackupFileName(fileName)
                                val passwordProblem = BackupManager.validatePassword(password)
                                if (nameProblem != null) {
                                    fileNameError = nameProblem
                                } else if (passwordProblem != null) {
                                    error = passwordProblem
                                } else {
                                    fileName = normalizeBackupFileName(fileName)
                                    ExportPreferencesStore.saveFileName(context, fileName)
                                    ExportPasswordStore.save(context, password)
                                    summaryStage = true
                                }
                            }
                    ) {
                        Text(
                            "Review & Export",
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(vertical = 13.dp)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "AES-256-GCM · PBKDF2-HMAC-SHA256 · unique salt & nonce per backup · " +
                            "password is never stored in the file",
                        fontSize = 10.5.sp,
                        color = BdColors.Muted,
                        lineHeight = 14.sp
                    )
                } else {
                    Text(
                        "Export Config",
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.Ink
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Export Summary",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = BdColors.TealDeep
                    )
                    Spacer(Modifier.height(10.dp))

                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = BdColors.TealSoft,
                        border = BorderStroke(1.dp, BdColors.Stroke),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(14.dp)) {
                            SummaryRow("File Name", backupFileNameWithExtension(fileName))
                            SummaryRow("Mode", mode.label)
                            if (mode == BackupSecurityMode.HARDWARE_ID_LOCK) {
                                SummaryRow("Hardware ID", hardwareId)
                            } else {
                                SummaryRow("Device", "Any Android phone")
                            }
                            SummaryRow("Security", "AES-256-GCM")
                            SummaryRow(
                                "Password",
                                "•".repeat(password.length.coerceIn(8, 16))
                            )
                            SummaryRow("Profiles", profileCount.toString())
                            SummaryRow("File Type", BackupManager.EXTENSION)
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    val locked = mode == BackupSecurityMode.HARDWARE_ID_LOCK
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (locked) Color(0xFFFFF6E5) else BdColors.TealSoft,
                        border = BorderStroke(
                            1.dp,
                            if (locked) Color(0xFFF0D9A8) else BdColors.Stroke
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                imageVector = if (locked) {
                                    Icons.Outlined.WarningAmber
                                } else {
                                    Icons.Outlined.Security
                                },
                                contentDescription = null,
                                tint = if (locked) Color(0xFFD98200) else BdColors.TealDeep,
                                modifier = Modifier.size(19.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = if (locked) {
                                    "This file will be locked to this device only. " +
                                        "Other devices won't be able to import it."
                                } else {
                                    "This file can be imported on any Android phone " +
                                        "using the correct password. No device restriction."
                                },
                                fontSize = 12.sp,
                                color = if (locked) Color(0xFF8A5A00) else BdColors.InkSoft,
                                lineHeight = 17.sp
                            )
                        }
                    }

                    Spacer(Modifier.height(16.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        TextButton(onClick = onDismiss) {
                            Text("Cancel", color = BdColors.InkSoft)
                        }
                        Spacer(Modifier.width(6.dp))
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = BdColors.Teal,
                            modifier = Modifier.clickable {
                                onConfirm(
                                    mode,
                                    password,
                                    if (locked) hardwareId else null,
                                    backupFileNameWithExtension(fileName)
                                )
                            }
                        ) {
                            Text(
                                "Export Now",
                                color = Color.White,
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.5.sp,
                                modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Password is not stored in the file and cannot be recovered.",
                        fontSize = 10.5.sp,
                        color = BdColors.Muted
                    )
                }
            }
        }
    }
}

@Composable
private fun SecurityModeCard(
    selected: Boolean,
    title: String,
    description: String,
    iconIsHardware: Boolean,
    onClick: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = if (selected) BdColors.TealSoft else Color(0xFFF5F5F5),
        border = BorderStroke(
            if (selected) 1.6.dp else 1.dp,
            if (selected) BdColors.Teal else BdColors.Stroke
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .background(
                        if (selected) BdColors.Teal else Color(0xFF5B5B5B),
                        CircleShape
                    ),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (iconIsHardware) {
                        Icons.Outlined.Security
                    } else {
                        Icons.Outlined.Lock
                    },
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(22.dp)
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    description,
                    fontSize = 11.5.sp,
                    color = BdColors.InkSoft,
                    lineHeight = 16.sp
                )
            }
            if (selected) {
                Spacer(Modifier.width(8.dp))
                Icon(
                    Icons.Outlined.CheckCircle,
                    contentDescription = "Selected",
                    tint = BdColors.Teal,
                    modifier = Modifier.size(22.dp)
                )
            }
        }
    }
}

@Composable
private fun SummaryRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            fontSize = 12.5.sp,
            color = BdColors.InkSoft,
            modifier = Modifier.weight(1f)
        )
        Text(
            value,
            fontSize = 12.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = BdColors.Ink,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1.4f)
        )
    }
}

/**
 * Import dialog for `.bd` backups. Asks for the password once and includes a
 * Show/Hide toggle. The selected security mode (Hardware ID Lock / Password
 * Only Lock) and all validation are handled when the backup is decrypted.
 */
@Composable
fun BackupImportDialog(
    fileName: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = BdColors.Card,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                Modifier
                    .heightIn(max = 680.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(22.dp)
            ) {
                Text(
                    "Import Config",
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "Select the encrypted .bd backup password. Existing server profiles " +
                        "on this device are preserved.",
                    fontSize = 12.5.sp,
                    color = BdColors.InkSoft,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(14.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = BdColors.TealSoft,
                    border = BorderStroke(1.dp, BdColors.Stroke),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Outlined.Description,
                            contentDescription = null,
                            tint = BdColors.TealDeep,
                            modifier = Modifier.size(24.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                fileName,
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = BdColors.Ink
                            )
                            Text(
                                "Encrypted .bd backup",
                                fontSize = 11.sp,
                                color = BdColors.InkSoft
                            )
                        }
                    }
                }
                Spacer(Modifier.height(14.dp))
                Text(
                    "Backup password",
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink
                )
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        error = null
                    },
                    placeholder = { Text("Enter password") },
                    leadingIcon = {
                        Icon(
                            Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = BdColors.InkSoft,
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    trailingIcon = {
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                imageVector = if (showPassword) {
                                    Icons.Outlined.VisibilityOff
                                } else {
                                    Icons.Outlined.Visibility
                                },
                                contentDescription = if (showPassword) {
                                    "Hide password"
                                } else {
                                    "Show password"
                                },
                                tint = BdColors.InkSoft,
                                modifier = Modifier.size(21.dp)
                            )
                        }
                    },
                    singleLine = true,
                    visualTransformation = if (showPassword) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                    colors = backupFieldColors()
                )
                val msg = error
                if (msg != null) {
                    Spacer(Modifier.height(8.dp))
                    Text(msg, color = BdColors.Danger, fontSize = 13.sp)
                }
                Spacer(Modifier.height(16.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel", color = BdColors.InkSoft)
                    }
                    Spacer(Modifier.width(6.dp))
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = BdColors.Teal,
                        modifier = Modifier.clickable {
                            if (password.isEmpty()) {
                                error = "Enter the backup password"
                            } else {
                                onConfirm(password)
                            }
                        }
                    ) {
                        Text(
                            "Import Config",
                            color = Color.White,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.5.sp,
                            modifier = Modifier.padding(horizontal = 22.dp, vertical = 11.dp)
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "AES-256-GCM · Wrong passwords, mismatched Hardware IDs and damaged " +
                        "files are rejected.",
                    fontSize = 10.5.sp,
                    color = BdColors.Muted,
                    lineHeight = 14.sp
                )
            }
        }
    }
}

@Composable
private fun backupFieldColors() = OutlinedTextFieldDefaults.colors(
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
