package com.vaslid.vpn.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.vaslid.engine.Engine

/**
 * Gives the engine the DNS servers of the real (non-VPN) network: the engine
 * resolves the server's domain with them over protected sockets (inside the
 * VPN a lookup from this app would go into its own tunnel; see
 * android/engine/resolver.go). Public resolvers are the engine's fallback.
 */
object BootstrapDns {
    fun servers(ctx: Context, preferred: Network? = null): String {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return ""
        val nets = buildList {
            preferred?.let { add(it) }
            cm.activeNetwork?.let { add(it) }
            @Suppress("DEPRECATION") addAll(cm.allNetworks)
        }.distinct()
        val out = LinkedHashSet<String>()
        for (n in nets) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            cm.getLinkProperties(n)?.dnsServers?.forEach { a -> a.hostAddress?.let { out.add(it.substringBefore('%')) } }
        }
        return out.joinToString(",")
    }

    fun apply(ctx: Context, preferred: Network? = null) {
        runCatching { Engine.setBootstrapDNS(servers(ctx, preferred)) }
    }

    /** The real (non-VPN) network with internet access, if any. */
    fun underlying(ctx: Context): Network? {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return null
        @Suppress("DEPRECATION")
        return cm.allNetworks.firstOrNull { n ->
            val c = cm.getNetworkCapabilities(n) ?: return@firstOrNull false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }
    }
}
