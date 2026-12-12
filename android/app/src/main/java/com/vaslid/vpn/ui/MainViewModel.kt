package com.vaslid.vpn.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.vaslid.engine.Engine
import com.vaslid.vpn.util.BootstrapDns
import com.vaslid.vpn.VaslidApp
import com.vaslid.vpn.data.Account
import com.vaslid.vpn.data.ApiException
import com.vaslid.vpn.data.AppConfigData
import com.vaslid.vpn.data.Bootstrap
import com.vaslid.vpn.data.PanelInfo
import com.vaslid.vpn.util.Format
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.ensureActive
import org.json.JSONObject
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import com.vaslid.vpn.data.Endpoint

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val va = VaslidApp.get(app)
    val session = va.session
    val connection = va.connection

    val panel = MutableStateFlow(session.resolvePanel())
    val pairCode = MutableStateFlow("")
    val loginBusy = MutableStateFlow(false)
    val loginError = MutableStateFlow<String?>(null)
    val loginErrorNetwork = MutableStateFlow(false)

    val account = MutableStateFlow(session.cachedAccount())
    val config = MutableStateFlow(session.cachedConfig())
    val offline = MutableStateFlow(false)
    val refreshing = MutableStateFlow(false)
    val selected = MutableStateFlow(session.selectedEndpoint)
    /** Last measurement per endpoint (v1.2.0): this app run only, never invented. */
    val pings = MutableStateFlow<Map<Long, Ping>>(emptyMap())
    /** Endpoints being measured now. */
    val testing = MutableStateFlow<Set<Long>>(emptySet())
    /** A group test in progress: measured / total (null = none). */
    val testRun = MutableStateFlow<Pair<Int, Int>?>(null)
    private var testJob: Job? = null
    /** Last successful refresh (ms) and the last refresh error ("" = none). */
    val lastRefresh = MutableStateFlow(session.lastRefresh)
    val refreshError = MutableStateFlow("")
    val gregorian = MutableStateFlow(session.gregorian)
    val autoReconnect = MutableStateFlow(session.autoReconnect)
    val mockLocation = MutableStateFlow(session.mockLocation)

    init {
        if (session.signedIn.value) refresh()
    }

    /** vaslid://pair link (from the subscription page QR). */
    fun pair(p: PanelInfo?, code: String?) {
        if (p != null && !session.signedIn.value) { panel.value = p; session.panel = p }
        if (code != null) pairCode.value = Format.normalizeCode(code)
    }

    fun setPanelAddress(s: String): Boolean {
        val base = Bootstrap.normalizeBase(s) ?: return false
        val p = PanelInfo(base, source = "manual")
        panel.value = p
        session.panel = p
        return true
    }

    fun login(code: String, fa: Boolean) {
        val p = panel.value ?: return
        val c = Format.normalizeCode(code)
        if (c.length != 6) return
        loginBusy.value = true
        loginError.value = null
        loginErrorNetwork.value = false
        viewModelScope.launch {
            try {
                session.login(p, c)
                connection.clearError()
                refresh()
            } catch (e: ApiException) {
                loginError.value = e.message(fa)
            } catch (_: Exception) {
                loginErrorNetwork.value = true
            } finally {
                loginBusy.value = false
            }
        }
    }

    /**
     * Fetches the account and the endpoints again (button, login, app start).
     * The selection is kept while it is still offered; the connection is
     * restarted only when its own endpoint changed (address, credentials,
     * certificates) or was withdrawn (ConnectionManager.reconcile).
     */
    fun refresh() {
        if (refreshing.value) return
        refreshing.value = true
        viewModelScope.launch {
            try {
                account.value = session.account()
                val cfg = session.config()
                config.value = cfg
                offline.value = false
                refreshError.value = ""
                lastRefresh.value = System.currentTimeMillis().also { session.lastRefresh = it }
                // a stored selection that disappeared falls back to the first usable endpoint
                if (cfg.endpoints.none { it.id == selected.value && it.usable }) {
                    cfg.endpoints.firstOrNull { it.usable }?.let { selected.value = it.id; session.selectedEndpoint = it.id }
                }
                // measurements of endpoints that are gone are dropped
                val ids = cfg.endpoints.map { it.id }.toSet()
                pings.value = pings.value.filterKeys { it in ids }
                connection.reconcile(cfg)
            } catch (e: ApiException) {
                offline.value = e.status >= 500
                refreshError.value = if (e.status >= 500) "server" else e.code.ifEmpty { "server" }
            } catch (_: Exception) {
                offline.value = true
                refreshError.value = "network"
            } finally {
                refreshing.value = false
            }
        }
    }

    fun select(id: Long) {
        selected.value = id
        session.selectedEndpoint = id
        // picking another server while connected moves the connection
        if (connection.state.value.active) {
            config.value?.endpoints?.firstOrNull { it.id == id }?.let { connection.switchTo(it) }
        }
    }

    /**
     * Measures one endpoint outside the running VPN (protected sockets; the
     * tunnel is not touched). Xray engines: setup = the first request
     * (DNS, TCP, TLS/REALITY, proxy, the server's request), rtt = the median
     * of warm requests on that connection. IKEv2/XAuth: the IKE_SA_INIT
     * round trip to the server's port 500 (median of 3). Before v1.2.0 the
     * app showed the setup alone (several round trips: e.g. 3238 ms).
     */
    private fun probe(ep: Endpoint): Ping {
        val at = System.currentTimeMillis()
        return try {
            BootstrapDns.apply(getApplication())
            val js = when (ep.engine) {
                "xray" -> Engine.probeDetail(ep.raw, "https://www.gstatic.com/generate_204", 8000, 3)
                "ikev2", "charon" -> Engine.probeIKE(ikeHost(ep), 500, 6000, 3)
                else -> return Ping(-1, -1, "", at, "unsupported")
            }
            val o = JSONObject(js)
            Ping(o.optLong("rtt_ms", -1), o.optLong("setup_ms", -1), o.optString("metric"), at, o.optString("error"))
        } catch (_: Exception) {
            Ping(-1, -1, "", at, "error")
        }
    }

    private fun ikeHost(ep: Endpoint): String = runCatching {
        JSONObject(ep.raw).optJSONObject("charon")?.optString("server")?.takeIf { it.isNotEmpty() }
    }.getOrNull() ?: ep.ikev2?.server?.takeIf { it.isNotEmpty() } ?: ep.address

    private suspend fun measure(ep: Endpoint): Ping {
        testing.value = testing.value + ep.id
        try {
            val p = withContext(Dispatchers.IO) { probe(ep) }
            pings.value = pings.value + (ep.id to p)
            return p
        } finally {
            testing.value = testing.value - ep.id
        }
    }

    /**
     * Measures the given endpoints (a protocol group), at most 3 at a time;
     * one that fails in the parallel pass is measured once more on its own
     * before it is shown as failed (parallel engine instances on a slow
     * phone can miss the timeout). Cancellable; one run at a time.
     */
    fun testGroup(ids: List<Long>) {
        val eps = config.value?.endpoints?.filter { it.id in ids && it.usable && it.engine in PINGABLE } ?: return
        if (eps.isEmpty()) return
        testJob?.cancel()
        testJob = viewModelScope.launch {
            var done = 0
            testRun.value = 0 to eps.size
            try {
                val sem = Semaphore(3)
                val failed = eps.map { ep ->
                    async {
                        sem.withPermit {
                            val p = measure(ep)
                            if (p.ok) { done++; testRun.value = done to eps.size; null } else ep
                        }
                    }
                }.awaitAll().filterNotNull()
                for (ep in failed) {
                    ensureActive()
                    measure(ep)
                    done++
                    testRun.value = done to eps.size
                }
            } finally {
                testRun.value = null
            }
        }
    }

    fun cancelTest() { testJob?.cancel(); testJob = null }

    fun testOne(id: Long) {
        val ep = config.value?.endpoints?.firstOrNull { it.id == id && it.usable && it.engine in PINGABLE } ?: return
        if (id in testing.value) return
        viewModelScope.launch { measure(ep) }
    }

    fun setGregorian(v: Boolean) { gregorian.value = v; session.gregorian = v }
    fun setAutoReconnect(v: Boolean) { autoReconnect.value = v; session.autoReconnect = v }
    fun setMockLocation(v: Boolean) { mockLocation.value = v; session.mockLocation = v; connection.mockSettingChanged() }

    fun toggleConnection() {
        val st = connection.state.value
        if (st.active) {
            connection.disconnect(userInitiated = true)
        } else {
            val ep = config.value?.endpoints?.firstOrNull { it.id == selected.value && it.usable } ?: return
            connection.connect(ep)
        }
    }

    fun logout() {
        connection.disconnect(userInitiated = true)
        viewModelScope.launch {
            session.logout()
            account.value = null
            config.value = null
            panel.value = session.resolvePanel()
        }
    }
}

/** Engines whose endpoints can be measured. */
val PINGABLE = setOf("xray", "ikev2", "charon")

/**
 * One measurement: [rttMs] the steady round trip, [setupMs] the connection
 * setup (Xray: first request; IKE: name lookup), -1 = not measured.
 */
data class Ping(val rttMs: Long, val setupMs: Long, val metric: String, val at: Long, val error: String = "") {
    val ok get() = error.isEmpty() && (rttMs >= 0 || setupMs >= 0)
    /** What the list shows: the steady round trip, else the setup. */
    val shownMs get() = if (rttMs >= 0) rttMs else setupMs
}
