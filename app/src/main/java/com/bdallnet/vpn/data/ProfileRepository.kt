package com.bdallnet.vpn.data

import android.content.Context
import com.bdallnet.vpn.BdApp
import com.bdallnet.vpn.core.SlowDnsSupport
import com.bdallnet.vpn.model.Profile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.UUID

/**
 * Persisted profile list + the active profile selection.
 * Nothing here is hard-coded: an empty installation shows an empty state.
 */
object ProfileRepository {

    private const val PREFS = "bd_profiles"
    private const val KEY_LIST = "profiles"
    private const val KEY_ACTIVE = "active_id"

    private val prefs by lazy {
        BdApp.context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    private val _profiles = MutableStateFlow<List<Profile>>(emptyList())
    val profiles: StateFlow<List<Profile>> = _profiles

    private val _activeId = MutableStateFlow<String?>(null)
    val activeId: StateFlow<String?> = _activeId

    private var loaded = false

    fun load() {
        if (loaded) return
        loaded = true
        val list = mutableListOf<Profile>()
        val raw = prefs.getString(KEY_LIST, null)
        if (!raw.isNullOrBlank()) {
            runCatching {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) {
                    list += Profile.fromJson(arr.getJSONObject(i))
                }
            }
        }
        _profiles.value = list
        _activeId.value = prefs.getString(KEY_ACTIVE, null)?.takeIf { id ->
            list.any { it.id == id }
        } ?: list.firstOrNull()?.id
    }

    fun find(id: String?): Profile? {
        load()
        if (id == null) return null
        return _profiles.value.firstOrNull { it.id == id }
    }

    fun active(): Profile? {
        load()
        val id = _activeId.value ?: return null
        return _profiles.value.firstOrNull { it.id == id }
    }

    fun setActive(id: String?) {
        load()
        _activeId.value = id
        prefs.edit().putString(KEY_ACTIVE, id).apply()
    }

    /**
     * Insert or update a profile. Existing locked profiles are immutable and
     * are never overwritten; returns false when the write was blocked.
     */
    fun upsert(profile: Profile): Boolean {
        load()
        val list = _profiles.value.toMutableList()
        val idx = list.indexOfFirst { it.id == profile.id }
        if (idx >= 0) {
            if (list[idx].locked) return false
            list[idx] = profile
        } else {
            list.add(profile)
        }
        _profiles.value = list
        if (_activeId.value == null) setActive(profile.id)
        persist(list)
        return true
    }

    /**
     * Delete the selected profile by id, whether unlocked or locked. Deleting
     * a locked entry only removes that stored entry; it never unlocks,
     * decrypts or modifies the original `.bd` file.
     */
    fun delete(id: String): Boolean {
        load()
        val target = _profiles.value.firstOrNull { it.id == id } ?: return false
        val list = _profiles.value.filterNot { it.id == id }
        _profiles.value = list
        if (_activeId.value == id) setActive(list.firstOrNull()?.id)
        persist(list)
        return true
    }

    /**
     * Append parsed .vdns profiles, skipping any configuration that is already
     * stored (same protocol, endpoint, credentials, transport and tunnel).
     * Existing profiles and the active selection are left untouched.
     */
    fun importProfiles(parsed: List<Profile>): VdnsImportOutcome {
        load()
        val outcome = VdnsImporter.merge(parsed, _profiles.value)
        if (outcome.added.isNotEmpty()) {
            var list = _profiles.value + outcome.added
            // Refresh a stale active card when an updated account for the same
            // server endpoint is imported. Without this, re-importing a fresh
            // account card with a new UUID/password leaves the old stale card
            // active and the UI keeps showing its old name/expiry metadata.
            val active = _profiles.value.firstOrNull { it.id == _activeId.value }
            if (active != null && !active.locked) {
                val replacement = outcome.added.firstOrNull { candidate ->
                    candidate.protocol == active.protocol &&
                        candidate.server.trim().equals(active.server.trim(), true) &&
                        candidate.port == active.port &&
                        candidate.wsPath.trim() == active.wsPath.trim() &&
                        candidate.wsHost.trim().equals(active.wsHost.trim(), true) &&
                        candidate.dnsDomain.trim().equals(active.dnsDomain.trim(), true) &&
                        (candidate.uuid.trim() != active.uuid.trim() ||
                            candidate.password != active.password ||
                            candidate.publicKey.trim() != active.publicKey.trim())
                }
                if (replacement != null) {
                    list = list.map { existing ->
                        if (existing.id != active.id) existing
                        else replacement.copy(id = active.id,
                            dnsDomain = active.dnsDomain, publicKey = active.publicKey,
                            resolver = active.resolver, resolverMode = active.resolverMode,
                            slowDnsEnabled = active.slowDnsEnabled, dnsType = active.dnsType,
                            multiplex = active.multiplex,
                            hcMode = active.hcMode, mtu = active.mtu,
                            sshPayload = active.sshPayload, sshProxy = active.sshProxy, sshOptions = active.sshOptions)
                    }
                    _profiles.value = list
                    setActive(active.id)
                    persist(list)
                    return outcome
                }
            }
            _profiles.value = list
            if (_activeId.value == null) setActive(outcome.added.first().id)
            persist(list)
        }
        return outcome
    }

    /**
     * Append locked profiles imported from an encrypted `.bd` backup.
     *
     * New profiles get fresh unique IDs and full locked protection (lock flag,
     * lock mode, restored original `.bd` display name and expiry). When the
     * backup fingerprint is already present on a stored locked profile the
     * whole import is skipped as already imported, before any profile is added
     * or persisted.
     *
     * Duplicate detection uses the stable server-configuration identity of
     * each profile, not the whole serialized JSON. Display/bookkeeping fields
     * (id, name, remark, expiry, lock metadata, backup filename and fingerprint)
     * therefore cannot turn the same server into extra cards, whether it is
     * repeated inside one backup or appears in a separately exported backup.
     * Genuinely different server configurations are still imported. Existing
     * entries, including old duplicates, are never deleted or modified, and
     * existing unlocked profiles never block a locked import.
     */
    @Synchronized
    fun importLockedProfiles(
        parsed: List<Profile>,
        backupFingerprint: String = ""
    ): VdnsImportOutcome {
        load()
        if (parsed.isEmpty()) return VdnsImportOutcome(added = emptyList(), duplicates = emptyList())
        val fingerprint = backupFingerprint.trim()
        val existingLocked = _profiles.value.filter { it.locked }
        if (fingerprint.isNotEmpty() &&
            existingLocked.any { it.lockBackupFingerprint == fingerprint }
        ) {
            return VdnsImportOutcome(
                added = emptyList(),
                duplicates = parsed.map { it.lockedFileLabel }
            )
        }
        val knownIds = _profiles.value.mapTo(mutableSetOf()) { it.id }
        val knownServerKeys = existingLocked
            .mapTo(mutableSetOf()) { lockedServerIdentityKey(it) }
        val added = mutableListOf<Profile>()
        val duplicates = mutableListOf<String>()
        parsed.forEach { profile ->
            val key = lockedServerIdentityKey(profile)
            if (!knownServerKeys.add(key)) {
                duplicates += profile.lockedFileLabel
                return@forEach
            }
            var newId = UUID.randomUUID().toString()
            while (!knownIds.add(newId)) {
                newId = UUID.randomUUID().toString()
            }
            added += profile.copy(
                id = newId,
                locked = true,
                lockBackupFingerprint = fingerprint.ifBlank { profile.lockBackupFingerprint }
            )
        }
        if (added.isNotEmpty()) {
            val list = _profiles.value + added
            _profiles.value = list
            if (_activeId.value == null) setActive(added.first().id)
            persist(list)
        }
        return VdnsImportOutcome(added = added, duplicates = duplicates)
    }

    /**
     * Stable identity of a locked profile's actual server configuration.
     * Display and bookkeeping fields are excluded so the same server repeated
     * with a different name, expiry or remark is still one profile. Connection
     * fields that change how a client connects remain part of the identity.
     */
    private fun lockedServerIdentityKey(profile: Profile): String = serverConfigurationKey(profile)

    /**
     * Stable identity shared by export and locked import. It covers only the
     * fields that define the actual server connection; display/bookkeeping
     * metadata (id, name, remark, expiry, lock fields, filename, fingerprint)
     * is deliberately excluded.
     */
    private fun serverConfigurationKey(profile: Profile): String = listOf(
        profile.protocol.name,
        profile.slowDnsOn.toString(), profile.sshPayload, profile.sshProxy,
        profile.proxyOn.toString(), profile.sshOptions.username, profile.sshOptions.password, profile.sshOptions.payloadEnabled.toString(),
        profile.server.trim().lowercase(Locale.ROOT),
        profile.port.toString(),
        profile.uuid.trim().lowercase(Locale.ROOT),
        profile.username.trim(),
        profile.password,
        profile.vlessEncryption.trim(),
        profile.security.trim().lowercase(Locale.ROOT),
        profile.sni.trim().lowercase(Locale.ROOT),
        profile.wsPath.trim(),
        profile.wsHost.trim().lowercase(Locale.ROOT),
        Profile.normalizeTlsFingerprint(profile.tlsFingerprint),
        Profile.normalizeAlpn(profile.alpn),
        profile.allowInsecure.toString(),
        profile.resolvedMultiplex().toString(),
        profile.alterId.toString(),
        profile.vmessSecurity.trim().lowercase(Locale.ROOT),
        profile.dnsDomain.trim().trimEnd('.').lowercase(Locale.ROOT),
        SlowDnsSupport.normalizePubkey(profile.publicKey).lowercase(Locale.ROOT),
        profile.resolverMode.name,
        profile.resolver.trim().lowercase(Locale.ROOT),
        profile.dnsType.name,
        profile.hcMode.toString(),
        profile.mtu.toString()
    ).joinToString("\u0000")

    private fun persist(list: List<Profile>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        prefs.edit().putString(KEY_LIST, arr.toString()).apply()
    }

    /**
     * Export unlocked profiles as a JSON document (used by encrypted .bd
     * backup). Locked profiles are never included and cannot be exported.
     * Profiles sharing the same stable server configuration are written once:
     * the first occurrence (with its own name, remark and exact expiry) is kept
     * unchanged, so export never creates duplicate server cards on import and
     * never merges or extends expiry.
     */
    fun exportJson(): String {
        load()
        val unlocked = _profiles.value.filterNot { it.locked }
        val unique = uniqueByServerConfiguration(unlocked)
        val root = JSONObject()
        root.put("app", "BD All Net")
        root.put("version", 1)
        val arr = JSONArray()
        unique.forEach { arr.put(it.toJson()) }
        root.put("profiles", arr)
        val exportedActiveId = _activeId.value?.let { activeId ->
            val active = unlocked.firstOrNull { it.id == activeId } ?: return@let null
            val key = serverConfigurationKey(active)
            unique.firstOrNull { serverConfigurationKey(it) == key }?.id
        }
        root.put("activeId", exportedActiveId ?: "")
        return root.toString(2)
    }

    /** Number of unique profiles that are allowed to be exported. */
    fun exportableCount(): Int {
        load()
        return uniqueByServerConfiguration(_profiles.value.filterNot { it.locked }).size
    }

    private fun uniqueByServerConfiguration(profiles: List<Profile>): List<Profile> {
        val seen = mutableSetOf<String>()
        return profiles.filter { seen.add(serverConfigurationKey(it)) }
    }
}
