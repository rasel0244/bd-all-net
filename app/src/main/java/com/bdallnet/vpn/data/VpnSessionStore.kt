package com.bdallnet.vpn.data

import android.annotation.SuppressLint
import android.content.Context

/**
 * Persisted user intent for the VPN session.
 *
 * `desiredConnected` survives process death so a system-restarted foreground
 * service can recover the last tunnel only when the user still wants it on.
 * A manual disconnect clears it synchronously (commit) and records the
 * manual flag, so automatic reconnect and sticky-service restart can never
 * override an explicit user stop.
 */
@SuppressLint("ApplySharedPref")
object VpnSessionStore {
    private const val PREFS = "bd_vpn_state"
    private const val KEY_DESIRED = "desired_connected"
    private const val KEY_MANUAL_DISCONNECT = "manual_disconnect"
    private const val KEY_PROFILE_ID = "last_profile_id"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Record an explicit user connect request and the profile to restore. */
    fun markUserConnected(context: Context, profileId: String) {
        prefs(context).edit()
            .putBoolean(KEY_DESIRED, true)
            .putBoolean(KEY_MANUAL_DISCONNECT, false)
            .putString(KEY_PROFILE_ID, profileId)
            .commit()
    }

    /** Record an explicit manual/system disconnect; disables all auto recovery. */
    fun markManualDisconnect(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_DESIRED, false)
            .putBoolean(KEY_MANUAL_DISCONNECT, true)
            .remove(KEY_PROFILE_ID)
            .commit()
    }

    /** Record that the bounded automatic retry budget was exhausted. */
    fun markAutoReconnectStopped(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_DESIRED, false)
            .putBoolean(KEY_MANUAL_DISCONNECT, true)
            .remove(KEY_PROFILE_ID)
            .commit()
    }

    fun isDesiredConnected(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DESIRED, false)

    fun isManualDisconnect(context: Context): Boolean =
        prefs(context).getBoolean(KEY_MANUAL_DISCONNECT, false)

    fun lastProfileId(context: Context): String? =
        prefs(context).getString(KEY_PROFILE_ID, null)?.takeIf { it.isNotBlank() }
}
