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

object Notifications {
    const val CHANNEL = "vpn"
    const val ID = 1

    fun createChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW).apply {
            setShowBadge(false)
        })
    }

    fun build(ctx: Context, state: VpnState, rates: String = ""): Notification {
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getBroadcast(ctx, 1, Intent(ctx, ActionReceiver::class.java).setAction(ActionReceiver.DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE)
        val (title, text) = when (state) {
            is VpnState.Connected -> ctx.getString(R.string.state_connected) to "${state.endpoint.remark} $rates".trim()
            is VpnState.Connecting -> ctx.getString(R.string.state_connecting) to state.endpoint.remark
            is VpnState.Reconnecting -> ctx.getString(R.string.state_reconnecting) to ctx.getString(R.string.traffic_blocked_while_reconnecting)
            else -> ctx.getString(R.string.state_disconnected) to ""
        }
        return NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(state.active)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, ctx.getString(R.string.disconnect), stop)
            .build()
    }
}
