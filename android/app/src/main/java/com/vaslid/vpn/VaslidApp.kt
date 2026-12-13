package com.vaslid.vpn

import android.app.Application
import android.content.Context
import com.vaslid.vpn.data.Session
import com.vaslid.vpn.vpn.ConnectionManager
import com.vaslid.vpn.vpn.Notifications
import kotlinx.coroutines.launch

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
        // X-11: the panel asked every app to fetch again: after a random
        // delay within the panel's spread (not every phone in one second)
        session.onRefreshRequested = { rev, spread ->
            if (rev > session.refreshRevApplied && pendingRev.getAndSet(rev) < rev) appScope.launch {
                kotlinx.coroutines.delay(kotlin.random.Random.nextLong(0, (spread.coerceIn(0, 3600) * 1000L) + 1))
                refreshNow("panel")
            }
        }
        com.vaslid.vpn.data.RefreshWorker.schedule(this, session.accountFlow.value?.refresh?.periodicMinutes ?: 0)
    }

    private val appScope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO)
    private val pendingRev = java.util.concurrent.atomic.AtomicLong(0)
    private val refreshLock = kotlinx.coroutines.sync.Mutex()
    /** Last refresh outcome for the UI: "" = ok, "network", "server" or an API error code. */
    val refreshError = kotlinx.coroutines.flow.MutableStateFlow("")
    val refreshing = kotlinx.coroutines.flow.MutableStateFlow(false)

    /**
     * Fetches the account and the endpoints (UI button, app start, sign-in,
     * background worker, the panel's "refresh every app"). One at a time; a
     * running connection moves only when its own endpoint changed
     * (ConnectionManager.reconcile). Nothing is rotated, nobody signed out.
     * Returns true on success.
     */
    suspend fun refreshNow(source: String): Boolean {
        if (!session.signedIn.value) return false
        if (!refreshLock.tryLock()) { refreshLock.lock() ; refreshLock.unlock(); return refreshError.value.isEmpty() }
        refreshing.value = true
        try {
            val acc = session.account()
            val cfg = session.config()
            session.lastRefresh = System.currentTimeMillis()
            refreshError.value = ""
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) { connection.reconcile(cfg) }
            com.vaslid.vpn.data.RefreshWorker.schedule(this, acc.refresh.periodicMinutes)
            // the config just fetched satisfies every revision up to the account's
            val rev = maxOf(acc.refreshRev, pendingRev.get())
            if (rev > session.refreshRevApplied) {
                session.refreshRevApplied = rev
                // tell the panel now when no connection reports soon
                if (!connection.state.value.active) runCatching { session.reportState("disconnected") }
            }
            return true
        } catch (e: com.vaslid.vpn.data.ApiException) {
            refreshError.value = if (e.status >= 500) "server" else e.code.ifEmpty { "server" }
            return false
        } catch (_: Exception) {
            refreshError.value = "network"
            return false
        } finally {
            refreshing.value = false
            refreshLock.unlock()
        }
    }

    companion object {
        fun get(ctx: Context): VaslidApp = ctx.applicationContext as VaslidApp
    }
}
