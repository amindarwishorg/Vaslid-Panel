package com.vaslid.vpn.vpn

import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.ServiceCompat
import com.vaslid.engine.Engine
import com.vaslid.vpn.util.BootstrapDns
import com.vaslid.engine.Platform
import com.vaslid.vpn.BuildConfig
import com.vaslid.vpn.VaslidApp
import com.vaslid.vpn.data.Endpoint
import com.vaslid.vpn.ui.MainActivity
import org.json.JSONArray
import org.json.JSONObject

/**
 * The Xray engine behind Android's VPN interface.
 *
 * Leak protection: all IPv4 and IPv6 routes enter the TUN; the engine
 * blocks IPv6 inside the tunnel and answers DNS through the proxy. During a
 * reconnect the TUN stays established, so apps get no route around the VPN
 * (with Always-on + "Block connections without VPN" Android also blocks
 * traffic while the service is down). The engine's own sockets are
 * protected (VpnService.protect) so they leave through the real network.
 */
class VaslidVpnService : VpnService(), Platform {
    private var tun: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var underlying: Network? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = VaslidApp.get(this)
        foreground(app.connection.state.value)
        when (intent?.action) {
            ACTION_STOP -> { app.connection.disconnect(userInitiated = true); return START_NOT_STICKY }
            ACTION_CONNECT -> app.connection.onServiceStarted(this)
            // started by the system: Always-on VPN (boot, user switch) or
            // after the process was killed
            else -> app.connection.onSystemStart(this)
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // another VPN took over or the user revoked the permission
        VaslidApp.get(this).connection.onRevoked()
    }

    override fun onDestroy() {
        teardown()
        runCatching { Engine.detach() }
        instance = null
        super.onDestroy()
    }

    fun foreground(state: VpnState) {
        val n = Notifications.build(this, state)
        ServiceCompat.startForeground(this, Notifications.ID, n,
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0)
    }

    val alwaysOn: Boolean get() = Build.VERSION.SDK_INT >= 29 && isAlwaysOn
    val lockdown: Boolean get() = Build.VERSION.SDK_INT >= 29 && isLockdownEnabled

    /** Establishes the TUN once (kept across engine restarts). */
    private fun ensureTun(ep: Endpoint): ParcelFileDescriptor {
        tun?.let { return it }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val b = Builder()
            .setSession(ep.remark.ifEmpty { "Vaslid" })
            .setMtu(MTU)
            .addAddress("172.19.0.1", 30)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer(TUN_DNS)
            .setConfigureIntent(open)
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        underlying?.let { b.setUnderlyingNetworks(arrayOf(it)) }
        val pfd = b.establish() ?: throw IllegalStateException("vpn_permission")
        tun = pfd
        watchNetworks()
        return pfd
    }

    /** Starts (or restarts) the engine on the TUN. Blocking: call off the main thread. */
    fun startEngine(ep: Endpoint, dns: List<String>) {
        val pfd = ensureTun(ep)
        Engine.stop()
        BootstrapDns.apply(this, underlying)
        val opts = JSONObject()
            .put("tun", true)
            .put("mtu", MTU)
            .put("dns", JSONArray(dns))
            .put("log_level", if (BuildConfig.DEBUG) "info" else "warning")
        val cfg = Engine.buildConfig(ep.raw, opts.toString())
        Engine.start(cfg, pfd.fd.toLong(), this)
    }

    fun stopEngine() {
        try { Engine.stop() } catch (_: Exception) {}
    }

    fun teardown() {
        stopEngine()
        netCallback?.let { runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } }
        netCallback = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
    }

    /** Follows the real (non-VPN) networks: a change restarts the engine. */
    private fun watchNetworks() {
        if (netCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prev = underlying
                underlying = network
                setUnderlyingNetworks(arrayOf(network))
                if (prev != null && prev != network) VaslidApp.get(this@VaslidVpnService).connection.onNetworkChanged("network changed")
            }

            override fun onLost(network: Network) {
                if (network == underlying) {
                    underlying = null
                    VaslidApp.get(this@VaslidVpnService).connection.onNetworkChanged("network lost")
                }
            }
        }
        cm.registerNetworkCallback(req, cb)
        netCallback = cb
    }

    // engine.Platform
    override fun protect(fd: Long): Boolean = protect(fd.toInt())

    override fun log(level: Long, msg: String) {
        if (BuildConfig.DEBUG || level >= 2) Log.println(if (level >= 3) Log.ERROR else if (level == 2L) Log.WARN else Log.INFO, "VaslidEngine", msg)
    }

    companion object {
        const val ACTION_CONNECT = "com.vaslid.vpn.CONNECT"
        const val ACTION_STOP = "com.vaslid.vpn.STOP"
        const val MTU = 1500
        const val TUN_DNS = "172.19.0.2"

        @Volatile var instance: VaslidVpnService? = null
            private set
    }
}
