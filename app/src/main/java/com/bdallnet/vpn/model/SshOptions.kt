package com.bdallnet.vpn.model

data class SshOptions(
    val enabled: Boolean? = null,
    val username: String = "",
    val password: String = "",
    val payloadEnabled: Boolean = true
)
