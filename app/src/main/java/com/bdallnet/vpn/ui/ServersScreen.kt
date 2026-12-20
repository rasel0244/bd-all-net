package com.bdallnet.vpn.ui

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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Edit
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.bdallnet.vpn.core.SlowDnsProbe
import com.bdallnet.vpn.data.ProfileRepository
import com.bdallnet.vpn.data.VdnsImporter
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import com.bdallnet.vpn.model.ResolverMode
import com.bdallnet.vpn.ui.theme.BdColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class ImportNotice(val text: String, val isError: Boolean)

@Composable
fun ServersScreen(
    profiles: List<Profile>,
    activeId: String?,
    onSelect: (Profile) -> Unit
) {
    var editing by remember { mutableStateOf<Profile?>(null) }
    var creating by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<Profile?>(null) }
    var importing by remember { mutableStateOf(false) }
    var importNotice by remember { mutableStateOf<ImportNotice?>(null) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            importing = true
            importNotice = null
            scope.launch {
                val result = withContext(Dispatchers.IO) {
                    runCatching {
                        val parsed = VdnsImporter.importFromUri(context, uri)
                        ProfileRepository.importProfiles(parsed)
                    }
                }
                importing = false
                importNotice = result.fold(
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
            }
        }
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

        Surface(
            shape = RoundedCornerShape(14.dp),
            color = if (importing) BdColors.TealDeep else BdColors.Teal,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .clickable(enabled = !importing) {
                    importNotice = null
                    importLauncher.launch(arrayOf("*/*"))
                }
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 15.dp, horizontal = 16.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Outlined.FolderOpen,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.width(9.dp))
                Text(
                    text = if (importing) "Importing…" else "Import Config (.vdns)",
                    color = Color.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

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
                    TextButton(onClick = { importNotice = null }) {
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
                        "Tap + to add VLESS, VMess, Trojan, SSH or SlowDNS",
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
                        onSelect = { onSelect(profile) },
                        onEdit = { editing = profile },
                        onDelete = { deleting = profile }
                    )
                }
                item { Spacer(Modifier.height(16.dp)) }
            }
        }
    }

    if (creating) {
        ProfileEditorDialog(
            initial = null,
            onDismiss = { creating = false },
            onSave = { profile ->
                ProfileRepository.upsert(profile)
                creating = false
            }
        )
    }
    val edit = editing
    if (edit != null) {
        ProfileEditorDialog(
            initial = edit,
            onDismiss = { editing = null },
            onSave = { profile ->
                ProfileRepository.upsert(profile)
                editing = null
            }
        )
    }
    val del = deleting
    if (del != null) {
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete server?") },
            text = { Text("“${del.name.ifBlank { del.server }}” will be removed from this device.") },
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
}

@Composable
private fun ServerRow(
    profile: Profile,
    selected: Boolean,
    onSelect: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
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
                icon = if (profile.protocol.usesSsh) Icons.Outlined.Lock else Icons.Outlined.Dns,
                size = 44,
                background = if (selected) BdColors.TealChip else BdColors.TealSoft
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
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
            if (selected) {
                Box(
                    Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(BdColors.Teal)
                )
                Spacer(Modifier.width(10.dp))
            }
            IconButton(onClick = onEdit) {
                Icon(Icons.Outlined.Edit, "Edit", tint = BdColors.InkSoft, modifier = Modifier.size(20.dp))
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Outlined.DeleteOutline, "Delete", tint = BdColors.InkSoft, modifier = Modifier.size(21.dp))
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
    var draft by remember { mutableStateOf(initial ?: Profile()) }
    var error by remember { mutableStateOf<String?>(null) }
    val isNew = initial == null

    fun update(block: Profile.() -> Profile) {
        draft = draft.block()
        error = null
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(26.dp),
            color = Color(0xFFF3F2F7),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                Modifier
                    .heightIn(max = 640.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(22.dp)
            ) {
                Text(
                    if (isNew) "Add server" else "Edit server",
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    color = BdColors.Ink
                )
                Spacer(Modifier.height(16.dp))

                var protocolMenu by remember { mutableStateOf(false) }
                ExposedDropdownMenuBox(expanded = protocolMenu, onExpandedChange = { protocolMenu = it }) {
                    OutlinedTextField(
                        value = draft.protocol.label,
                        onValueChange = {},
                        readOnly = true,
                        label = { Text("Protocol") },
                        trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = protocolMenu) },
                        modifier = Modifier
                            .menuAnchor()
                            .fillMaxWidth(),
                        colors = fieldColors()
                    )
                    ExposedDropdownMenu(
                        expanded = protocolMenu,
                        onDismissRequest = { protocolMenu = false }
                    ) {
                        Protocol.entries.forEach { protocol ->
                            DropdownMenuItem(
                                text = { Text(protocol.label) },
                                onClick = {
                                    draft = draft.copy(
                                        protocol = protocol,
                                        port = protocol.defaultPort,
                                        security = if (protocol.usesSsh) "none" else draft.security
                                    )
                                    protocolMenu = false
                                }
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))

                Field("Profile name", draft.name) { update { copy(name = it) } }
                Field("Server address", draft.server, KeyboardType.Uri) { update { copy(server = it.trim()) } }
                Field("Port", draft.port.toString(), KeyboardType.Number) {
                    update { copy(port = it.filter { c -> c.isDigit() }.toIntOrNull() ?: port) }
                }

                when (draft.protocol) {
                    Protocol.VLESS, Protocol.VMESS -> {
                        Field("UUID", draft.uuid) { update { copy(uuid = it.trim()) } }
                        if (draft.protocol == Protocol.VMESS) {
                            Field("Alter ID", draft.alterId.toString(), KeyboardType.Number) {
                                update { copy(alterId = it.toIntOrNull() ?: 0) }
                            }
                        }
                        TransportFields(draft) { block -> update(block) }
                    }
                    Protocol.TROJAN -> {
                        Field("Password", draft.password) { update { copy(password = it) } }
                        TransportFields(draft) { block -> update(block) }
                    }
                    Protocol.SSH -> {
                        Field("Username", draft.username) { update { copy(username = it.trim()) } }
                        Field("Password", draft.password) { update { copy(password = it) } }
                    }
                    Protocol.SLOWDNS -> {
                        Field("SSH username", draft.username) { update { copy(username = it.trim()) } }
                        Field("SSH password", draft.password) { update { copy(password = it) } }
                        Field("Tunnel domain (dnstt)", draft.dnsDomain) { update { copy(dnsDomain = it.trim()) } }
                        Field("Server public key (64 hex)", draft.publicKey) { update { copy(publicKey = it.trim()) } }
                        SlowDnsSettingsFields(draft, ::update)
                    }
                }

                Field("Valid for (days, optional)", if (draft.expiresAt > 0) {
                    ((draft.expiresAt - System.currentTimeMillis()) / 86_400_000L).toString()
                } else "") { value ->
                    val days = value.filter { it.isDigit() }.toLongOrNull() ?: 0L
                    update {
                        copy(expiresAt = if (days > 0) System.currentTimeMillis() + days * 86_400_000L else 0L)
                    }
                }

                val message = error
                if (message != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(message, color = BdColors.Danger, fontSize = 13.sp)
                }

                Spacer(Modifier.height(18.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel", color = BdColors.InkSoft)
                    }
                    Spacer(Modifier.width(6.dp))
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = BdColors.Teal,
                        modifier = Modifier.clickable {
                            val problem = validate(draft)
                            if (problem != null) {
                                error = problem
                            } else {
                                onSave(
                                    draft.copy(
                                        name = draft.name.ifBlank { draft.server },
                                        sni = draft.sni.ifBlank { draft.server },
                                        wsHost = draft.wsHost.ifBlank { draft.server }
                                    )
                                )
                            }
                        }
                    ) {
                        Text(
                            "Save",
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TransportFields(draft: Profile, update: (Profile.() -> Profile) -> Unit) {
    var securityMenu by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = securityMenu, onExpandedChange = { securityMenu = it }) {
        OutlinedTextField(
            value = if (draft.security == "tls") "TLS" else "None",
            onValueChange = {},
            readOnly = true,
            label = { Text("Transport security") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = securityMenu) },
            modifier = Modifier
                .menuAnchor()
                .fillMaxWidth(),
            colors = fieldColors()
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
    Field("SNI / server name (optional)", draft.sni) { update { copy(sni = it.trim()) } }
    Field("WebSocket path (optional)", draft.wsPath) { update { copy(wsPath = it.trim()) } }
    Field("WebSocket Host (optional)", draft.wsHost) { update { copy(wsHost = it.trim()) } }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SlowDnsSettingsFields(
    draft: Profile,
    update: (Profile.() -> Profile) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var resolverMenu by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = resolverMenu, onExpandedChange = { resolverMenu = it }) {
        OutlinedTextField(
            value = draft.resolverMode.label,
            onValueChange = {},
            readOnly = true,
            label = { Text("DNS Resolver") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = resolverMenu) },
            modifier = Modifier
                .menuAnchor()
                .fillMaxWidth(),
            colors = fieldColors()
        )
        ExposedDropdownMenu(expanded = resolverMenu, onDismissRequest = { resolverMenu = false }) {
            ResolverMode.entries.forEach { mode ->
                DropdownMenuItem(
                    text = {
                        Column {
                            Text(mode.label)
                            Text(
                                if (mode == ResolverMode.AUTO) "Detect a working resolver with real probes"
                                else "Enter a resolver address yourself",
                                fontSize = 12.sp,
                                color = BdColors.InkSoft
                            )
                        }
                    },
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
        Field("Resolver address (host or host:port)", draft.resolver, KeyboardType.Uri) {
            update { copy(resolver = it.trim()) }
        }
    } else {
        Text(
            "Detected on connect using real DNS and tunnel connectivity checks.",
            fontSize = 12.sp,
            color = BdColors.InkSoft,
            modifier = Modifier.padding(start = 4.dp, bottom = 12.dp)
        )
    }

    var typeMenu by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = typeMenu, onExpandedChange = { typeMenu = it }) {
        OutlinedTextField(
            value = draft.dnsType.label,
            onValueChange = {},
            readOnly = true,
            label = { Text("DNS Type") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = typeMenu) },
            modifier = Modifier
                .menuAnchor()
                .fillMaxWidth(),
            colors = fieldColors()
        )
        ExposedDropdownMenu(expanded = typeMenu, onDismissRequest = { typeMenu = false }) {
            DnsType.entries.forEach { type ->
                DropdownMenuItem(
                    text = {
                        Column {
                            Text(type.label)
                            Text(
                                when {
                                    type == DnsType.AUTO -> "Detect from the real tunnel probe"
                                    type.supported -> "Supported by the bundled dnstt core"
                                    else -> "Real DNS probe; not tunneled by bundled dnstt"
                                },
                                fontSize = 12.sp,
                                color = BdColors.InkSoft
                            )
                        }
                    },
                    onClick = {
                        update { copy(dnsType = type) }
                        typeMenu = false
                    }
                )
            }
        }
    }
    Spacer(Modifier.height(12.dp))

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
                            onSuccess = {
                                "Resolver: ${it.resolver} · Type: ${it.dnsType.label} · ${it.latencyMs} ms"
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
            color = if (status.startsWith("Resolver:") || status == "Checking resolver and DNS type…") {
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
    onChange: (String) -> Unit
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        modifier = Modifier
            .fillMaxWidth()
            .padding(bottom = 10.dp),
        colors = fieldColors()
    )
}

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

private fun validate(profile: Profile): String? {
    if (profile.server.isBlank()) return "Server address is required"
    if (profile.port !in 1..65535) return "Port must be 1-65535"
    return when (profile.protocol) {
        Protocol.VLESS, Protocol.VMESS ->
            if (profile.uuid.isBlank()) "UUID is required for ${profile.protocol.label}" else null
        Protocol.TROJAN ->
            if (profile.password.isBlank()) "Password is required for Trojan" else null
        Protocol.SSH ->
            if (profile.username.isBlank() || profile.password.isBlank()) "SSH username and password are required" else null
        Protocol.SLOWDNS -> when {
            profile.username.isBlank() || profile.password.isBlank() -> "SSH credentials are required"
            profile.dnsDomain.isBlank() -> "Tunnel domain is required"
            profile.publicKey.isBlank() -> "Server public key is required"
            profile.resolverMode == ResolverMode.MANUAL && profile.resolver.isBlank() ->
                "Manual DNS resolver address is required"
            else -> null
        }
    }
}
