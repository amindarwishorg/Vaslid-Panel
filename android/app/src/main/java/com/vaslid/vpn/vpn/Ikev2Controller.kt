package com.vaslid.vpn.vpn

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Ikev2VpnProfile
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnManager
import android.os.Build
import android.os.Process
import androidx.annotation.RequiresApi
import com.vaslid.vpn.data.Ikev2Params
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * IKEv2 with Android's built-in client (Android 11+): EAP-MSCHAPv2 with
 * server certificate authentication, as the panel's cert-mode IKEv2 cores
 * offer it. A self-signed server certificate is pinned as the profile's
 * root CA; a publicly trusted one uses the system trust store.
 */
@RequiresApi(30)
class Ikev2Controller(private val ctx: Context) {
    private val vm = ctx.getSystemService(VpnManager::class.java)
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private var cb: ConnectivityManager.NetworkCallback? = null

    /** Installs the profile; non-null = the user must consent (launch it). */
    fun provision(p: Ikev2Params): Intent? {
        val ca: X509Certificate? = p.caCert.takeIf { it.isNotBlank() }?.let {
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(it.toByteArray())) as X509Certificate
        }
        val b = Ikev2VpnProfile.Builder(p.server, p.remoteId)
            .setAuthUsernamePassword(p.username, p.password, ca)
            .setBypassable(false)
            .setMetered(false)
            .setMaxMtu(1350)
        if (Build.VERSION.SDK_INT >= 33) b.setRequiresInternetValidation(false)
        return vm.provisionVpnProfile(b.build())
    }

    fun start() {
        if (Build.VERSION.SDK_INT >= 33) vm.startProvisionedVpnProfileSession() else @Suppress("DEPRECATION") vm.startProvisionedVpnProfile()
    }

    fun stop() {
        unwatch()
        vm.stopProvisionedVpnProfile()
    }

    /** Follows our VPN network: up/down callbacks. */
    fun watch(onUp: () -> Unit, onDown: () -> Unit) {
        unwatch()
        val req = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        val c = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.ownerUid == Process.myUid()) onUp()
            }

            override fun onLost(network: Network) = onDown()
        }
        cm.registerNetworkCallback(req, c)
        cb = c
    }

    fun unwatch() {
        cb?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        cb = null
    }
}
