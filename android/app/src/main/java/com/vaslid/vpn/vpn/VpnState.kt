package com.vaslid.vpn.vpn

import com.vaslid.vpn.data.Endpoint

/** What the connection is doing (one source of truth for UI, tile, notification). */
sealed class VpnState {
    data class Disconnected(val error: VpnError? = null) : VpnState()
    data class Connecting(val endpoint: Endpoint) : VpnState()
    data class Connected(val endpoint: Endpoint, val since: Long) : VpnState()
    /** connection lost while the user wants it on; traffic stays blocked (TUN kept) */
    data class Reconnecting(val endpoint: Endpoint, val attempt: Int, val reason: String) : VpnState()
    data object Disconnecting : VpnState()

    val active get() = this is Connecting || this is Connected || this is Reconnecting
}

/** Errors shown to the user (texts in resources, by code). */
data class VpnError(val code: String, val detail: String = "")
