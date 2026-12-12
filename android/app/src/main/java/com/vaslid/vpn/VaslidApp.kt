package com.vaslid.vpn

import android.app.Application
import android.content.Context
import com.vaslid.vpn.data.Session
import com.vaslid.vpn.vpn.ConnectionManager
import com.vaslid.vpn.vpn.Notifications

class VaslidApp : Application() {
    lateinit var session: Session
        private set
    lateinit var connection: ConnectionManager
        private set

    override fun onCreate() {
        super.onCreate()
        com.vaslid.vpn.data.charonAvailable = com.vaslid.vpn.vpn.CharonHelper.available(this)
        session = Session(this)
        connection = ConnectionManager(this, session)
        Notifications.createChannel(this)
    }

    companion object {
        fun get(ctx: Context): VaslidApp = ctx.applicationContext as VaslidApp
    }
}
