package com.bdallnet.vpn.data

import android.content.Context
import com.bdallnet.vpn.BdApp
import com.bdallnet.vpn.model.Profile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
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
            val list = _profiles.value + outcome.added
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
     * or persisted. Legacy locked entries without a fingerprint fall back to
     * their server-configuration identity. Existing entries, including old
     * duplicates, are never deleted or modified, and existing unlocked
     * profiles never block a locked import.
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
        val knownContentKeys = existingLocked.asSequence()
            .filter { fingerprint.isEmpty() || it.lockBackupFingerprint.isBlank() }
            .map { lockedContentKey(it) }
            .toMutableSet()
        val seenIncomingKeys = mutableSetOf<String>()
        val added = mutableListOf<Profile>()
        val duplicates = mutableListOf<String>()
        parsed.forEach { profile ->
            val key = lockedContentKey(profile)
            val duplicate = if (fingerprint.isEmpty()) {
                !knownContentKeys.add(key)
            } else {
                knownContentKeys.contains(key) || !seenIncomingKeys.add(key)
            }
            if (duplicate) {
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
     * Identity of a locked backup profile independent of storage-only fields:
     * the id is regenerated on import, and the file label may differ if the
     * selected file was renamed outside the app. The restored original display
     * name is therefore never allowed to defeat duplicate detection.
     */
    private fun lockedContentKey(profile: Profile): String {
        val obj = profile.toJson()
        obj.remove("id")
        obj.remove("locked")
        obj.remove("lockMode")
        obj.remove("lockFileName")
        obj.remove("lockBackupFingerprint")
        return obj.toString()
    }

    private fun persist(list: List<Profile>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        prefs.edit().putString(KEY_LIST, arr.toString()).apply()
    }

    /**
     * Export unlocked profiles as a JSON document (used by encrypted .bd
     * backup). Locked profiles are never included and cannot be exported.
     */
    fun exportJson(): String {
        load()
        val unlocked = _profiles.value.filterNot { it.locked }
        val root = JSONObject()
        root.put("app", "BD All Net")
        root.put("version", 1)
        val arr = JSONArray()
        unlocked.forEach { arr.put(it.toJson()) }
        root.put("profiles", arr)
        val exportedActiveId = _activeId.value?.takeIf { id -> unlocked.any { it.id == id } }
        root.put("activeId", exportedActiveId ?: "")
        return root.toString(2)
    }

    /** Number of profiles that are allowed to be exported. */
    fun exportableCount(): Int {
        load()
        return _profiles.value.count { !it.locked }
    }
}
