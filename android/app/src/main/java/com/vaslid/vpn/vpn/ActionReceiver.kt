package com.vaslid.vpn.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.vaslid.vpn.VaslidApp

/** Notification actions (not exported: only our own PendingIntents). */
class ActionReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action == DISCONNECT) VaslidApp.get(ctx).connection.disconnect(userInitiated = true)
    }

    companion object {
        const val DISCONNECT = "com.vaslid.vpn.DISCONNECT"
    }
}
