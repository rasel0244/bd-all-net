package com.bdallnet.vpn.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class VpnPhase { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, ERROR }

/**
 * Single source of truth for the connection UI. Only [BdVpnService] writes to
 * it, and every value is measured from the real tunnel.
 */
object VpnStatus {
    val phase = MutableStateFlow(VpnPhase.DISCONNECTED)
    val downloadBps = MutableStateFlow(0L)
    val uploadBps = MutableStateFlow(0L)
    val totalDown = MutableStateFlow(0L)
    val totalUp = MutableStateFlow(0L)
    val sessionStart = MutableStateFlow(0L)
    val serverName = MutableStateFlow("")
    val protocolLabel = MutableStateFlow("")
    val lastError = MutableStateFlow<String?>(null)

    fun reset() {
        phase.value = VpnPhase.DISCONNECTED
        downloadBps.value = 0
        uploadBps.value = 0
        totalDown.value = 0
        totalUp.value = 0
        sessionStart.value = 0
        serverName.value = ""
        protocolLabel.value = ""
        lastError.value = null
    }
}
