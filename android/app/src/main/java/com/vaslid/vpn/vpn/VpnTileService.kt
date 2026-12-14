package com.vaslid.vpn.vpn

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.vaslid.vpn.R
import com.vaslid.vpn.VaslidApp
import com.vaslid.vpn.ui.MainActivity

/** Quick Settings tile: connect the selected endpoint / disconnect. */
class VpnTileService : TileService() {
    override fun onStartListening() = update()

    override fun onClick() {
        val app = VaslidApp.get(this)
        val c = app.connection
        if (c.state.value.active) {
            c.disconnect(userInitiated = true)
        } else {
            val ep = if (app.session.signedIn.value) c.selectedEndpoint() else null
            if (ep == null || (ep.engine == "xray" && VpnService.prepare(this) != null) || ep.engine == "ikev2" ||
                com.vaslid.vpn.update.UpdatePolicy.blocksConnect(app.session.cachedAccount())) {
                openApp() // sign in, choose, consent, a required update: needs the UI
            } else {
                c.connect(ep)
            }
        }
        update()
    }

    private fun openApp() {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(i)
        }
    }

    private fun update() {
        val t = qsTile ?: return
        val s = VaslidApp.get(this).connection.state.value
        t.state = if (s.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        t.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= 29) t.subtitle = getString(
            when (s) {
                is VpnState.Connected -> R.string.state_connected
                is VpnState.Connecting -> R.string.state_connecting
                is VpnState.Reconnecting -> R.string.state_reconnecting
                else -> R.string.state_disconnected
            })
        t.updateTile()
    }

    companion object {
        fun refresh(ctx: Context) {
            runCatching { requestListeningState(ctx, ComponentName(ctx, VpnTileService::class.java)) }
        }
    }
}
