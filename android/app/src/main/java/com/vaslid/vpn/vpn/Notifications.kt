package com.vaslid.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.vaslid.vpn.R
import com.vaslid.vpn.ui.MainActivity
import com.vaslid.vpn.util.Format
import org.json.JSONObject

object Notifications {
    const val CHANNEL = "vpn"
    const val ID = 1

    fun createChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW).apply {
            setShowBadge(false)
        })
    }

    /**
     * The VPN notification (v1.7.0, X-16): state, server and protocol,
     * elapsed time (system chronometer), live up/down speed and the
     * session's totals from the engine's own counters (Xray outbound
     * counters; strongSwan helper: TUN payload bytes, kept across rekeys and
     * engine restarts by ConnectionManager). Android's built-in IKEv2 client
     * gives the app no counters: state and time only. The panel's text
     * overrides apply. On the lock screen only "connected" shows (no server).
     */
    fun build(ctx: Context, state: VpnState, rates: JSONObject? = null): Notification {
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getBroadcast(ctx, 1, Intent(ctx, ActionReceiver::class.java).setAction(ActionReceiver.DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE)
        val fa = ctx.resources.configuration.locales[0].language == "fa"
        val texts = runCatching { com.vaslid.vpn.VaslidApp.get(ctx).session.accountFlow.value?.texts }.getOrNull() ?: emptyMap()
        fun txt(id: Int, key: String, vararg args: Any) = texts[key]?.let { if (fa) it.first else it.second }?.takeIf { it.isNotEmpty() }
            ?.let { com.vaslid.vpn.data.AppTexts.fill(it, args) } ?: ctx.getString(id, *args)
        val ep = when (state) { is VpnState.Connected -> state.endpoint; is VpnState.Connecting -> state.endpoint; is VpnState.Reconnecting -> state.endpoint; else -> null }
        val where = ep?.let { listOf(it.remark, it.variant.ifEmpty { it.protocol }).filter { s -> s.isNotEmpty() }.distinct().joinToString(" · ") } ?: ""
        val title = when (state) {
            is VpnState.Connected -> txt(R.string.state_connected, "state_connected")
            is VpnState.Connecting -> txt(R.string.state_connecting, "state_connecting")
            is VpnState.Reconnecting -> txt(R.string.state_reconnecting, "state_reconnecting")
            else -> txt(R.string.state_disconnected, "state_disconnected")
        }
        var text = when (state) {
            is VpnState.Reconnecting -> txt(R.string.traffic_blocked_while_reconnecting, "traffic_blocked_while_reconnecting")
            else -> where
        }
        var big: String? = null
        if (state is VpnState.Connected && rates != null) {
            // rates are per reading (5 s)
            val up = Format.rate(rates.optLong("up_rate") / 5, fa)
            val down = Format.rate(rates.optLong("down_rate") / 5, fa)
            val speeds = "↑ $up  ↓ $down"
            val totals = txt(R.string.notif_totals, "notif_totals", Format.bytes(rates.optLong("up"), fa), Format.bytes(rates.optLong("down"), fa))
            text = speeds
            big = listOf(where, speeds, totals).filter { it.isNotEmpty() }.joinToString("\n")
        }
        val public = NotificationCompat.Builder(ctx, CHANNEL).setSmallIcon(R.drawable.ic_tile).setContentTitle(title).build()
        val b = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(state.active)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(public)
            .addAction(0, txt(R.string.disconnect, "disconnect"), stop)
        if (big != null) b.setStyle(NotificationCompat.BigTextStyle().bigText(big))
        if (state is VpnState.Connected) b.setWhen(state.since).setShowWhen(true).setUsesChronometer(true)
        return b.build()
    }
}
