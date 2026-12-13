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
        // protected sockets for probes whatever the tunnel (Xray or the
        // strongSwan helper): before v1.4.0 only Engine.start attached the
        // platform, so pings after a switch to IPsec went through the tunnel
        runCatching { Engine.attach(this) }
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
        if (instance === this) {
            runCatching { Engine.detach() }
            instance = null
        }
        super.onDestroy()
    }

    fun foreground(state: VpnState, rates: org.json.JSONObject? = null) {
        val n = Notifications.build(this, state, rates)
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

    private var charon: CharonHelper? = null

    /** Starts (or restarts) the engine on the TUN. Blocking: call off the main thread. */
    fun startEngine(ep: Endpoint, dns: List<String>) {
        if (ep.engine == "charon") return startCharon(ep, dns)
        charon?.stop()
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
        charon?.stop()
    }

    private var charonDns: List<String> = emptyList()

    /**
     * IKEv2 PSK + EAP / IKEv1 XAuth through the strongSwan helper. The
     * server name is resolved here on the real network (the helper cannot
     * use DNS outside the tunnel). Returns when the tunnel is up; throws
     * with the helper's failure otherwise.
     */
    private fun startCharon(ep: Endpoint, dns: List<String>) {
        Engine.stop()
        val o = JSONObject(ep.raw).optJSONObject("charon") ?: throw IllegalStateException("charon_config")
        val host = o.optString("server")
        val net = underlying
        val addr = (if (net != null) net.getAllByName(host) else java.net.InetAddress.getAllByName(host))
            .firstOrNull { it is java.net.Inet4Address }?.hostAddress ?: throw java.io.IOException("lookup")
        charonDns = dns
        val h = charon ?: CharonHelper(this).also { charon = it }
        h.start(CharonHelper.Config(o.optString("mode"), addr, o.optInt("port", 500), o.optString("remote_id"),
            o.optString("username"), o.optString("password"), o.optString("psk"), o.optString("ca_cert"), o.optInt("mtu", 0)))
        val deadline = System.currentTimeMillis() + 30_000
        while (true) {
            when (val st = h.status.value) {
                "up" -> { watchNetworks(); return }
                "", "down" -> {}
                else -> { h.stop(); throw java.io.IOException(if (st == "auth" || st == "peer_auth") "ike_$st" else "ike_failed") }
            }
            if (System.currentTimeMillis() > deadline) { h.stop(); throw java.io.IOException("ike_timeout") }
            Thread.sleep(100)
        }
    }

    /** The helper's state while connected ("" when not on the helper). */
    val charonStatus get() = charon?.status
    val charonStats get() = charon?.stats

    /**
     * The TUN device the helper asked for: its virtual IP, DNS servers and
     * routes. IPv6 is routed into the TUN as well (the tunnel carries IPv4
     * only: IPv6 is dropped there, not leaked). Replaces the previous TUN
     * (the new interface is up before the old one is closed).
     */
    fun establishCharonTun(m: CharonHelper.Frame): ParcelFileDescriptor {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val b = Builder().setSession("Vaslid").setConfigureIntent(open)
            .setMtu(m.first("mtu")?.toIntOrNull()?.coerceIn(1280, 1500) ?: 1360)
        val addrs = m.all("addr")
        if (addrs.isEmpty()) throw IllegalStateException("no address")
        for (a in addrs) { val (ip, len) = a.split('/'); b.addAddress(ip, len.toInt()) }
        b.addAddress("fdfe:dcba:9876::1", 126)
        var routes = 0
        for (r in m.all("route")) {
            val (ip, len) = r.split('/')
            if (len.toInt() == 0) { b.addRoute("0.0.0.0", 0) } else b.addRoute(ip, len.toInt())
            routes++
        }
        if (routes == 0) b.addRoute("0.0.0.0", 0)
        b.addRoute("::", 0)
        val dns = m.all("dns").ifEmpty { charonDns }
        for (d in dns) runCatching { b.addDnsServer(d) }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        underlying?.let { b.setUnderlyingNetworks(arrayOf(it)) }
        val pfd = b.establish() ?: throw IllegalStateException("vpn_permission")
        val old = tun
        tun = pfd
        if (old != null && old !== pfd) runCatching { old.close() }
        return pfd
    }

    fun teardown() {
        stopEngine()
        charon = null
        netCallback?.let { runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } }
        netCallback = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
    }

    /**
     * Follows the real (non-VPN) network the system would use: a change
     * restarts the engine. A phone often has Wi-Fi and mobile data up at the
     * same time; only the best one counts (a plain network callback reports
     * every matching network, and switching between them restarted the
     * engine for nothing). Android 12+: the system's best match; older
     * versions: keep the current network until it is lost, Wi-Fi/Ethernet
     * before mobile data.
     */
    private fun watchNetworks() {
        if (netCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val candidates = LinkedHashMap<Network, Boolean>() // network -> unmetered transport (Wi-Fi/Ethernet)
        fun switchTo(network: Network?, reason: String) {
            val prev = underlying
            if (network == prev) return
            underlying = network
            setUnderlyingNetworks(network?.let { arrayOf(it) })
            if (prev != null || network == null) VaslidApp.get(this@VaslidVpnService).connection.onNetworkChanged(reason)
        }
        val cb = if (Build.VERSION.SDK_INT >= 31) {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = switchTo(network, "network changed")
                override fun onLost(network: Network) { if (network == underlying) switchTo(null, "network lost") }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    val fixed = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                    candidates[network] = fixed
                    val cur = underlying
                    when {
                        cur == null -> switchTo(network, "network changed")
                        cur != network && fixed && candidates[cur] != true -> switchTo(network, "network changed")
                    }
                }
                override fun onLost(network: Network) {
                    candidates.remove(network)
                    if (network != underlying) return
                    val next = candidates.entries.sortedByDescending { it.value }.firstOrNull()?.key
                    switchTo(next, if (next == null) "network lost" else "network changed")
                }
            }
        }
        val main = android.os.Handler(mainLooper)
        if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(req, cb, main)
        else cm.registerNetworkCallback(req, cb, main)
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
