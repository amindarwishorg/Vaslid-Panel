package com.vaslid.vpn

import android.app.Application
import android.content.Context
import com.vaslid.vpn.data.Session
import com.vaslid.vpn.vpn.ConnectionManager
import com.vaslid.vpn.vpn.Notifications
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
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
        activeRefresh()
    }

    /** The app is on screen (MainActivity started); set by the activity. */
    val uiVisible = kotlinx.coroutines.flow.MutableStateFlow(false)

    /**
     * v1.8.0: the panel's "while active" refresh: every N minutes while the
     * app is on screen or the VPN is on. A plain coroutine timer: no alarm,
     * no wake lock, so Doze simply pauses it; counted from the last
     * successful refresh (any source), a failure waits a full interval
     * again (no retry storm against the panel), with up to 10 % jitter.
     */
    private fun activeRefresh() = appScope.launch {
        combine(uiVisible, connection.state, session.accountFlow) { v, st, acc ->
            val m = acc?.refresh?.activeMinutes ?: 0
            if (m > 0 && (v || st.active)) m else 0
        }.distinctUntilChanged().collectLatest { m ->
            if (m == 0) return@collectLatest
            val period = m * 60_000L
            while (true) {
                val due = session.lastRefresh + period - System.currentTimeMillis()
                if (due > 0) { kotlinx.coroutines.delay(due + kotlin.random.Random.nextLong(0, period / 10 + 1)); continue }
                if (!refreshNow("active")) kotlinx.coroutines.delay(period)
            }
        }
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
