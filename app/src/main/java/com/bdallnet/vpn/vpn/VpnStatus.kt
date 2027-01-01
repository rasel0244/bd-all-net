package com.bdallnet.vpn.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class VpnPhase { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, RECONNECTING, ERROR }

/** Result of the real HTTP connectivity probe carried through the tunnel. */
enum class ConnectivityState { UNKNOWN, CHECKING, ONLINE, OFFLINE }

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
    /** Monotonic (SystemClock.elapsedRealtime) timestamp of the current CONNECTED session; 0 when not connected. */
    val connectedAtElapsedMs = MutableStateFlow(0L)
    val serverName = MutableStateFlow("")
    val protocolLabel = MutableStateFlow("")
    val resolver = MutableStateFlow("")
    val resolverSource = MutableStateFlow("")
    val lastError = MutableStateFlow<String?>(null)
    val connectivity = MutableStateFlow(ConnectivityState.UNKNOWN)
    val connectivityDetail = MutableStateFlow("")
    val connectivityLatencyMs = MutableStateFlow(0L)
    /** Real probe RTT variation (mean absolute difference), 0 when unknown. */
    val connectivityJitterMs = MutableStateFlow(0L)
    /** Failed real connectivity probes as a percentage of attempted probes. */
    val connectivityProbeLossPct = MutableStateFlow(0)
    /** Number of real probes behind the latency/jitter/loss values. */
    val connectivityProbes = MutableStateFlow(0)
    /** True while an automatic reconnect is scheduled/connecting/waiting. */
    val reconnecting = MutableStateFlow(false)
    /** Current automatic reconnect attempt (1-based), 0 when not reconnecting. */
    val reconnectAttempt = MutableStateFlow(0)
    /** Maximum automatic attempts in the current failure streak. */
    val reconnectMaxAttempts = MutableStateFlow(ReconnectPolicy.MAX_AUTO_RECONNECT)
    /** Accurate user-facing status for the reconnect/wait-for-network state. */
    val reconnectMessage = MutableStateFlow("")
    /** Real measured ping (HTTP RTT through the active tunnel), 0 until measured. */
    val tunnelPingMs = MutableStateFlow(0L)
    /** True while the tunnel is waiting for an underlying network to return. */
    val waitingForNetwork = MutableStateFlow(false)

    fun reset() {
        phase.value = VpnPhase.DISCONNECTED
        downloadBps.value = 0
        uploadBps.value = 0
        totalDown.value = 0
        totalUp.value = 0
        sessionStart.value = 0
        connectedAtElapsedMs.value = 0
        serverName.value = ""
        protocolLabel.value = ""
        resolver.value = ""
        resolverSource.value = ""
        lastError.value = null
        connectivity.value = ConnectivityState.UNKNOWN
        connectivityDetail.value = ""
        connectivityLatencyMs.value = 0
        connectivityJitterMs.value = 0
        connectivityProbeLossPct.value = 0
        connectivityProbes.value = 0
        tunnelPingMs.value = 0L
        resetReconnectState()
    }

    fun resetReconnectState() {
        reconnecting.value = false
        reconnectAttempt.value = 0
        reconnectMaxAttempts.value = ReconnectPolicy.MAX_AUTO_RECONNECT
        reconnectMessage.value = ""
        waitingForNetwork.value = false
    }
}
