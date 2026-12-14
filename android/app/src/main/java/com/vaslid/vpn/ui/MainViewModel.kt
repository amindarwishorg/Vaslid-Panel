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
import kotlinx.coroutines.currentCoroutineContext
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

    // shared with the background refresh and the connection (v1.7.0)
    val account = session.accountFlow
    val config = session.configFlow
    val offline = MutableStateFlow(false)
    val refreshing = va.refreshing
    val selected = MutableStateFlow(session.selectedEndpoint)
    /** Last measurement per endpoint (v1.2.0): this app run only, never invented. */
    val pings = MutableStateFlow<Map<Long, Ping>>(emptyMap())
    /** Endpoints being measured now. */
    val testing = MutableStateFlow<Set<Long>>(emptySet())
    /**
     * Group tests in progress (v1.4.0), per tab key (server|group): measured
     * / total. Each tab's test is its own job: starting or cancelling one
     * never touches another tab's, and the progress shown is the tab's own.
     */
    val testRuns = MutableStateFlow<Map<String, Pair<Int, Int>>>(emptyMap())
    private val testJobs = mutableMapOf<String, Job>()
    /** All measurements together (every tab, single tests): at most [PROBE_PARALLEL] engine instances at once. */
    private val probeSem = Semaphore(PROBE_PARALLEL)
    /** Sort the list by the measured delay (display only: never switches the connection). */
    val sortByPing = MutableStateFlow(session.sortByPing)
    /** Last successful refresh (ms) and the last refresh error ("" = none). */
    val lastRefresh = MutableStateFlow(session.lastRefresh)
    val refreshError = va.refreshError
    val gregorian = MutableStateFlow(session.gregorian)
    val autoReconnect = MutableStateFlow(session.autoReconnect)
    val mockLocation = MutableStateFlow(session.mockLocation)

    /** Set by a successful sign-in until the welcome popup was considered (X-12). */
    val justSignedIn = MutableStateFlow(false)
    /** set when Connect was refused because an update is required (the connection tab explains it) */
    val connectBlocked = MutableStateFlow(false)
    /** the Legal page (menu or Account shortcut) and the licence texts shown over everything */
    val legalOpen = MutableStateFlow(false)
    val notices = MutableStateFlow<List<String>?>(null)
    /** Popups shown in this app run (a "show every time" popup appears once per run). */
    val popupsThisRun = mutableSetOf<String>()

    init {
        // v1.7.0: the panel may turn off the fetch on app start (manual only / not on open)
        if (session.signedIn.value && (session.accountFlow.value?.refresh?.onOpen != false)) refresh()
    }

    /** vaslid://pair link (from the subscription page QR). */
    fun pair(p: PanelInfo?, code: String?) {
        if (p != null && !session.signedIn.value) { panel.value = p; session.panel = p }
        if (code != null) pairCode.value = Format.normalizeCode(code)
    }

    /** The panel's /info says to hide its address on the sign-in screen (v1.7.0). */
    val hideServerAddress = MutableStateFlow(false)

    /** Reads the panel's public /info (no account data, https only; the address is the stamped/paired/typed one). */
    fun loadPanelInfo() {
        val p = panel.value ?: run { hideServerAddress.value = false; return }
        viewModelScope.launch {
            hideServerAddress.value = runCatching { session.info(p.base).optBoolean("hide_server_address") }.getOrDefault(false) && p.source != "manual"
        }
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
                justSignedIn.value = true
                connection.clearError()
                refresh() // sign-in always fetches, whatever the refresh policy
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
        viewModelScope.launch {
            val ok = va.refreshNow("ui")
            offline.value = !ok && refreshError.value in setOf("network", "server")
            if (!ok) return@launch
            lastRefresh.value = session.lastRefresh
            val cfg = config.value ?: return@launch
            // a stored selection that disappeared falls back to the first usable endpoint
            if (cfg.endpoints.none { it.id == selected.value && it.usable }) {
                cfg.endpoints.firstOrNull { it.usable }?.let { selected.value = it.id; session.selectedEndpoint = it.id }
            }
            // measurements of endpoints that are gone are dropped
            val ids = cfg.endpoints.map { it.id }.toSet()
            pings.value = pings.value.filterKeys { it in ids }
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

    /**
     * The built-in IKEv2 client is Android's own VPN: this app cannot send
     * a probe past it, so a measurement taken while it runs is marked (the
     * delay includes the tunnel). With Xray and the strongSwan helper the
     * probes use protected sockets (outside the tunnel, kill switch intact).
     */
    private fun measuredInsideVpn(): Boolean = when (val st = connection.state.value) {
        is com.vaslid.vpn.vpn.VpnState.Connected -> st.endpoint.engine == "ikev2"
        is com.vaslid.vpn.vpn.VpnState.Reconnecting -> st.endpoint.engine == "ikev2"
        else -> false
    }

    /** Measures one endpoint under the shared limit; the result is stored unless the job was cancelled. */
    private suspend fun measure(ep: Endpoint): Ping = probeSem.withPermit {
        testing.value = testing.value + ep.id
        try {
            val inside = measuredInsideVpn()
            val p = withContext(Dispatchers.IO) { probe(ep) }.copy(insideVpn = inside)
            currentCoroutineContext().ensureActive() // a cancelled test leaves the earlier values
            pings.value = pings.value + (ep.id to p)
            p
        } finally {
            testing.value = testing.value - ep.id
        }
    }

    private fun setRun(key: String, v: Pair<Int, Int>?) {
        testRuns.value = if (v == null) testRuns.value - key else testRuns.value + (key to v)
    }

    /**
     * Measures the endpoints of one tab ([key]: server|group). Runs beside
     * the tests of other tabs; the whole app measures at most
     * [PROBE_PARALLEL] endpoints at once. One that fails in the parallel
     * pass is measured once more before it is shown as failed (parallel
     * engine instances on a slow phone can miss the timeout). Pressing the
     * tab's button while its test runs does nothing (Cancel stops it).
     */
    fun testGroup(key: String, ids: List<Long>) {
        val eps = config.value?.endpoints?.filter { it.id in ids && it.usable && it.engine in PINGABLE } ?: return
        if (eps.isEmpty() || testJobs[key]?.isActive == true) return
        val job = viewModelScope.launch {
            var done = 0
            setRun(key, 0 to eps.size)
            try {
                val failed = eps.map { ep ->
                    async {
                        val p = measure(ep)
                        if (p.ok) { done++; setRun(key, done to eps.size); null } else ep
                    }
                }.awaitAll().filterNotNull()
                for (ep in failed) {
                    ensureActive()
                    measure(ep)
                    done++
                    setRun(key, done to eps.size)
                }
            } finally {
                setRun(key, null)
            }
        }
        testJobs[key] = job
        job.invokeOnCompletion { if (testJobs[key] === job) testJobs.remove(key) }
    }

    fun cancelTest(key: String) { testJobs.remove(key)?.cancel(); setRun(key, null) }

    fun testOne(id: Long) {
        val ep = config.value?.endpoints?.firstOrNull { it.id == id && it.usable && it.engine in PINGABLE } ?: return
        if (id in testing.value) return
        viewModelScope.launch { measure(ep) }
    }

    fun setSortByPing(v: Boolean) { sortByPing.value = v; session.sortByPing = v }

    /**
     * v1.8.0: the optional speed test of the selected server, started by the
     * user. A separate engine instance with protected sockets (outside the
     * VPN, the running connection and the kill switch untouched), at most
     * [SPEED_DOWN] + [SPEED_UP] bytes and [SPEED_TIME_MS]: real traffic of
     * this account, counted in its quota by the server like any other.
     */
    val speed = MutableStateFlow<Speed?>(null)
    val speedRunning = MutableStateFlow(false)
    private var speedJob: Job? = null

    fun speedTest() {
        val ep = config.value?.endpoints?.firstOrNull { it.id == selected.value && it.usable && it.engine == "xray" } ?: return
        // isCompleted, not isActive: a cancelled job stays incomplete until
        // the blocking engine call returns, so start/cancel/start never runs
        // two engine instances at once (security review v1.8.0 L6)
        if (speedJob?.isCompleted == false) return
        speedJob = viewModelScope.launch {
            speedRunning.value = true
            speed.value = null
            try {
                val js = withContext(Dispatchers.IO) {
                    BootstrapDns.apply(getApplication())
                    Engine.speedTest(ep.raw, SPEED_DOWN_URL, SPEED_UP_URL, SPEED_DOWN, SPEED_UP, SPEED_TIME_MS)
                }
                currentCoroutineContext().ensureActive()
                val o = JSONObject(js)
                speed.value = Speed(ep.id, o.optLong("down_bps", -1), o.optLong("up_bps", -1),
                    o.optLong("down_bytes") + o.optLong("up_bytes"), o.optString("error"))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                speed.value = Speed(ep.id, -1, -1, 0, "error")
            } finally {
                speedRunning.value = false
            }
        }
    }

    /** Stops waiting for the result (the engine stops by its own limits within [SPEED_TIME_MS]). */
    fun cancelSpeedTest() { speedJob?.cancel(); speedRunning.value = false }

    fun setGregorian(v: Boolean) { gregorian.value = v; session.gregorian = v }
    fun setAutoReconnect(v: Boolean) { autoReconnect.value = v; session.autoReconnect = v }
    fun setMockLocation(v: Boolean) { mockLocation.value = v; session.mockLocation = v; connection.mockSettingChanged() }

    fun toggleConnection() {
        val st = connection.state.value
        if (st.active) {
            connection.disconnect(userInitiated = true)
        } else {
            val ep = config.value?.endpoints?.firstOrNull { it.id == selected.value && it.usable } ?: return
            // v1.8.0: a required update blocks new connections (never cuts a running one)
            if (com.vaslid.vpn.update.UpdatePolicy.blocksConnect(account.value)) { connectBlocked.value = true; return }
            connection.connect(ep)
        }
    }

    fun logout() {
        connection.disconnect(userInitiated = true)
        viewModelScope.launch {
            session.logout()
            account.value = null
            config.value = null
            com.vaslid.vpn.data.RefreshWorker.schedule(getApplication(), 0)
            panel.value = session.resolvePanel()
        }
    }
}

/** Speed test limits (the engine caps them again: 25 MB, 5 MB, 20 s). */
const val SPEED_DOWN = 10_000_000L
const val SPEED_UP = 2_000_000L
const val SPEED_TIME_MS = 15_000L
const val SPEED_DOWN_URL = "https://speed.cloudflare.com/__down?bytes=10000000"
const val SPEED_UP_URL = "https://speed.cloudflare.com/__up"

/** One speed test: bits per second (-1 = not measured) and the bytes it used. */
data class Speed(val endpointId: Long, val downBps: Long, val upBps: Long, val bytes: Long, val error: String)

/** Engines whose endpoints can be measured. */
val PINGABLE = setOf("xray", "ikev2", "charon")

/** Engine instances measuring at once, all tabs together (each holds a few MB and a CPU share). */
const val PROBE_PARALLEL = 3

/**
 * One measurement: [rttMs] the steady round trip, [setupMs] the connection
 * setup (Xray: first request; IKE: name lookup), -1 = not measured.
 */
data class Ping(val rttMs: Long, val setupMs: Long, val metric: String, val at: Long, val error: String = "",
                /** measured while Android's own IKEv2 VPN ran: the delay includes that tunnel */
                val insideVpn: Boolean = false) {
    val ok get() = error.isEmpty() && (rttMs >= 0 || setupMs >= 0)
    /** What the list shows: the steady round trip, else the setup. */
    val shownMs get() = if (rttMs >= 0) rttMs else setupMs
}
