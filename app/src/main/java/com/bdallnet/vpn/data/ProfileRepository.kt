package com.bdallnet.vpn.data

import android.content.Context
import com.bdallnet.vpn.BdApp
import com.bdallnet.vpn.model.Profile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject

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

    fun upsert(profile: Profile) {
        load()
        val list = _profiles.value.toMutableList()
        val idx = list.indexOfFirst { it.id == profile.id }
        if (idx >= 0) list[idx] = profile else list.add(profile)
        _profiles.value = list
        if (_activeId.value == null) setActive(profile.id)
        persist(list)
    }

    fun delete(id: String) {
        load()
        val list = _profiles.value.filterNot { it.id == id }
        _profiles.value = list
        if (_activeId.value == id) setActive(list.firstOrNull()?.id)
        persist(list)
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

    private fun persist(list: List<Profile>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        prefs.edit().putString(KEY_LIST, arr.toString()).apply()
    }

    /** Export the list as a JSON document (used by backup / sharing). */
    fun exportJson(): String {
        load()
        val root = JSONObject()
        root.put("app", "BD All Net")
        root.put("version", 1)
        val arr = JSONArray()
        _profiles.value.forEach { arr.put(it.toJson()) }
        root.put("profiles", arr)
        root.put("activeId", _activeId.value ?: "")
        return root.toString(2)
    }
}
