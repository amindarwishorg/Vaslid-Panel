package com.vaslid.vpn.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat
import com.vaslid.engine.Engine
import com.vaslid.vpn.util.BootstrapDns
import com.vaslid.vpn.data.ApiException
import com.vaslid.vpn.data.AppConfigData
import com.vaslid.vpn.data.Endpoint
import com.vaslid.vpn.data.Session
import com.vaslid.vpn.location.MockLocation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

/**
 * The connection state machine.
 *
 * User intent rules: a connection the user started (or Always-on started)
 * is kept: on loss it is re-established with backoff when auto reconnect is
 * on. A disconnect by the user (button, notification, tile) is final:
 * nothing reconnects until the user connects again. The panel may refuse a
 * connection (session limit, account not active): that is final too.
 */
class ConnectionManager(private val ctx: Context, private val session: Session) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _state = MutableStateFlow<VpnState>(VpnState.Disconnected())
    val state: StateFlow<VpnState> = _state

    /** Intents the UI must launch (VPN consent, IKEv2 profile consent). */
    private val _consent = MutableSharedFlow<Intent>(extraBufferCapacity = 4)
    val consent: SharedFlow<Intent> = _consent

    /** Exit IP and location seen by the panel through the tunnel. */
    val exit = MutableStateFlow<JSONObject?>(null)
    val rates = MutableStateFlow<JSONObject?>(null)
    /** When the tunnel last passed a connectivity check (0: not yet). */
    val lastVerified = MutableStateFlow(0L)
    /**
     * Session traffic for the Connection tab (v1.2.0): the engines count
     * from their own start, so a reconnect (engine or helper restart) would
     * reset the figures; [fold] carries the finished run into the session.
     * Xray: the proxy outbound's counters. strongSwan helper: payload bytes
     * through the TUN (no ESP overhead, no double counting on rekey or a
     * new CHILD_SA). Shown to the user only: the quota is the server's
     * accounting, never these numbers.
     */
    private val traffic = SessionTraffic()
    private fun resetSessionTraffic() = traffic.reset()
    private fun fold() = traffic.fold()
    private fun sessionRates(up: Long, down: Long): JSONObject = traffic.reading(up, down).let {
        JSONObject().put("up", it.up).put("down", it.down).put("up_rate", it.upRate).put("down_rate", it.downRate)
    }

    /**
     * v1.8.0: when this VPN session began (0 = none). Kept across rekeys,
     * reconnects and a switch to another server, like the traffic totals:
     * the notification's timer and the Connection tab count the whole
     * session, not the last engine run.
     */
    private var sessionSince = 0L

    private fun since(): Long {
        if (sessionSince == 0L) sessionSince = System.currentTimeMillis()
        return sessionSince
    }

    /** A new session (the user connects from disconnected) or a move of a running one (totals kept). */
    private fun beginOrCarry(cur: Endpoint?) {
        if (_state.value.active) {
            // take the last reading of the run that ends, then carry it: no bytes lost, none counted twice
            cur?.let { runCatching { readRates(it) } }
            fold()
        } else {
            resetSessionTraffic()
            sessionSince = 0L
        }
    }

    private fun readRates(ep: Endpoint): JSONObject? = when (ep.engine) {
        "xray" -> runCatching { JSONObject(Engine.stats()) }.getOrNull()?.let { sessionRates(it.optLong("up"), it.optLong("down")) }
        "charon" -> VaslidVpnService.instance?.charonStats?.value?.let { (u, d) -> sessionRates(u, d) }
        else -> null
    }

    private var job: Job? = null
    private val generation = java.util.concurrent.atomic.AtomicLong()
    private var pending: Endpoint? = null
    private var dns: List<String> = emptyList()
    private val ikev2 by lazy { if (Build.VERSION.SDK_INT >= 30) Ikev2Controller(ctx) else null }
    private val mock by lazy { MockLocation(ctx) }
    /** Mock location state for the UI (off / active / not allowed / no location). */
    val mockStatus get() = mock.status

    private fun set(s: VpnState) {
        _state.value = s
        VaslidVpnService.instance?.let { svc -> if (s.active) svc.foreground(s) }
        VpnTileService.refresh(ctx)
    }

    /** After a new sign-in: an error of the previous session (e.g. "signed out by the panel") no longer applies. */
    fun clearError() {
        val s = _state.value
        if (s is VpnState.Disconnected && s.error != null) set(VpnState.Disconnected())
    }

    /** Endpoint of the stored selection from the cached config. */
    fun selectedEndpoint(): Endpoint? {
        val c = session.cachedConfig() ?: return null
        return c.endpoints.firstOrNull { it.id == session.selectedEndpoint && it.usable } ?: c.endpoints.firstOrNull { it.usable }
    }

    /**
     * The user picked another endpoint while a connection is active: move
     * the connection there. Xray → Xray restarts the engine inside the
     * running VpnService (the TUN stays up: no leak while switching); a
     * change of engine (IKEv2 ⇄ Xray) ends the current VPN first.
     */
    fun switchTo(ep: Endpoint) {
        val cur = activeEndpoint() ?: return
        if (cur.id == ep.id || !ep.usable) return
        restartOn(cur, ep)
    }

    private fun activeEndpoint(): Endpoint? = when (val s = _state.value) {
        is VpnState.Connecting -> s.endpoint
        is VpnState.Connected -> s.endpoint
        is VpnState.Reconnecting -> s.endpoint
        else -> null
    }

    /**
     * A refresh fetched the endpoints again (v1.2.0, refresh button). The
     * running connection is left alone unless the panel changed what it
     * uses: a blocked account or a withdrawn endpoint ends it (the error is
     * shown), changed connection parameters (address, port, credentials,
     * certificates, relay) restart it on the new ones. Display fields
     * (remark, location, access) never restart anything.
     */
    fun reconcile(cfg: AppConfigData) {
        val cur = activeEndpoint() ?: return
        dns = cfg.dns
        if (cfg.blocked.isNotEmpty()) { job?.cancel(); ikev2?.let { runCatching { it.stop() } }; return fail("account_${cfg.blocked}") }
        val fresh = cfg.endpoints.firstOrNull { it.id == cur.id && it.usable }
            ?: run { job?.cancel(); ikev2?.let { runCatching { it.stop() } }; return fail("endpoint_removed") }
        if (fresh.connKey == cur.connKey) return
        log("reconcile: endpoint ${cur.id} changed, restarting")
        restartOn(cur, fresh)
    }

    private fun restartOn(cur: Endpoint, ep: Endpoint) {
        if (cur.engine == "xray" && ep.engine == "xray") return connect(ep)
        job?.cancel()
        scope.launch {
            if (cur.engine == "ikev2") runCatching { ikev2?.stop() }
            else VaslidVpnService.instance?.let { it.teardown(); it.stopSelf() }
            connect(ep)
        }
    }

    /** Starts a connection the user asked for. */
    fun connect(ep: Endpoint) {
        if (!ep.usable) return
        session.wantConnected = true
        session.selectedEndpoint = ep.id
        val cur = activeEndpoint()
        job?.cancel()
        beginOrCarry(cur)
        set(VpnState.Connecting(ep))
        job = scope.launch {
            // fresh config when the panel is reachable (the endpoint may have
            // changed or been removed); the cached one otherwise
            val fresh = withTimeoutOrNull(8_000) {
                // v1.7.0: the panel may ask for a full refresh (account too) before connecting
                if (session.accountFlow.value?.refresh?.onConnect == true) runCatching { session.account() }
                runCatching { session.config() }.getOrNull()
            }
            val cfg = fresh ?: session.cachedConfig()
            if (cfg != null && cfg.blocked.isNotEmpty()) return@launch fail("account_${cfg.blocked}")
            val cur = cfg?.endpoints?.firstOrNull { it.id == ep.id && it.usable } ?: return@launch fail("endpoint_removed")
            dns = cfg.dns
            // the panel decides about concurrent sessions; unreachable
            // panel = allowed (the data plane enforces the account anyway)
            val t0 = System.currentTimeMillis()
            val st = withTimeoutOrNull(8_000) {
                try { session.reportState("connecting", cur.protocol, cur.id) } catch (e: ApiException) {
                    if (e.status == 401 || e.status == 403) JSONObject().put("allowed", false).put("reason", e.code) else null
                } catch (_: Exception) { null }
            }
            val t1 = System.currentTimeMillis()
            if (st != null && !st.optBoolean("allowed", true)) {
                return@launch fail(st.optString("reason").ifEmpty { "account_" + st.optString("status") })
            }
            // a wrong phone clock silently breaks time-checked protocols
            // (the server just closes): say so instead of retrying forever
            val serverMs = st?.optLong("server_time_ms", 0L) ?: 0L
            val limit = clockLimitSeconds(cur)
            if (serverMs > 0 && limit > 0) {
                val skew = Math.abs(serverMs - (t0 + t1) / 2) / 1000
                if (skew > limit) {
                    log("phone clock off by ${skew}s (limit ${limit}s for ${cur.protocol})")
                    return@launch fail("clock_skew", "$skew/$limit")
                }
            }
            when (cur.engine) {
                "xray", "charon" -> startXray(cur)
                "ikev2" -> startIkev2(cur)
            }
        }
    }

    private fun startXray(ep: Endpoint) {
        VpnService.prepare(ctx)?.let { intent ->
            pending = ep
            _consent.tryEmit(intent)
            return
        }
        pending = ep
        val i = Intent(ctx, VaslidVpnService::class.java).setAction(VaslidVpnService.ACTION_CONNECT)
        ContextCompat.startForegroundService(ctx, i)
    }

    /** VPN consent given: continue the pending connection. */
    fun onConsentGranted() {
        val ep = pending ?: return
        if (ep.engine == "ikev2") scope.launch { startIkev2(ep) } else startXray(ep) // xray and charon: VaslidVpnService
    }

    fun onConsentDenied() {
        pending = null
        session.wantConnected = false
        set(VpnState.Disconnected(VpnError("consent_denied")))
    }

    /** The service is up: start the engine for the pending endpoint. */
    fun onServiceStarted(svc: VaslidVpnService) {
        val ep = pending ?: run { svc.stopSelf(); return }
        job?.cancel()
        job = scope.launch { runXray(svc, ep) }
    }

    /** Started by Android (Always-on, boot): connect the last endpoint. */
    fun onSystemStart(svc: VaslidVpnService) {
        val ep = if (session.signedIn.value) selectedEndpoint() else null
        if (ep == null || (ep.engine != "xray" && ep.engine != "charon")) {
            svc.teardown(); svc.stopSelf(); return
        }
        session.wantConnected = true
        pending = ep
        beginOrCarry(activeEndpoint())
        set(VpnState.Connecting(ep))
        job?.cancel()
        job = scope.launch { runXray(svc, ep) }
    }

    /**
     * Runs the Xray connection until cancelled: start, verify, watch, recover.
     *
     * Only the newest run may touch the engine: a network change cancels the
     * running job and starts a new one, and a cancelled job that is still
     * inside a blocking check must not stop the engine its successor just
     * started (generation check; cancellation is never swallowed).
     */
    private suspend fun runXray(svc: VaslidVpnService, first: Endpoint) {
        var ep = first
        val gen = generation.incrementAndGet()
        fun mine() = generation.get() == gen
        var attempt = 0
        while (currentCoroutineContext().isActive && session.wantConnected && mine()) {
            val ok = try {
                fold() // a new engine run counts from zero; the session keeps the total
                svc.startEngine(ep, dns)
                verify()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (e.message == "vpn_permission") return fail("consent_denied")
                // the server refused the user name/password or the key: no retry loop
                if (e.message == "ike_auth" || e.message == "ike_peer_auth") return fail(e.message!!)
                if (e.message == "charon_missing") return fail("charon_missing")
                false
            }
            currentCoroutineContext().ensureActive()
            if (!mine()) return
            if (ok) {
                attempt = 0
                lastVerified.value = System.currentTimeMillis()
                set(VpnState.Connected(ep, since()))
                afterConnected(ep)
                // watch: two failed checks in a row = connection lost
                var misses = 0
                var beat = 0
                while (currentCoroutineContext().isActive && session.wantConnected && mine() && _state.value is VpnState.Connected) {
                    delay(5_000)
                    rates.value = readRates(ep)
                    // live speed and totals in the notification (X-16)
                    VaslidVpnService.instance?.let { svc -> (_state.value as? VpnState.Connected)?.let { svc.foreground(it, rates.value) } }
                    if (++beat % 4 == 0) {
                        misses = if (verify()) { lastVerified.value = System.currentTimeMillis(); 0 } else misses + 1
                        if (misses >= 2) break
                    }
                    if (beat % 60 == 0) { heartbeat(ep); recheckExit() }
                }
                currentCoroutineContext().ensureActive()
                if (!mine()) return
                if (_state.value !is VpnState.Connected && _state.value !is VpnState.Reconnecting) return
            }
            if (!session.wantConnected) return
            if (!session.autoReconnect) {
                svc.teardown()
                svc.stopSelf()
                mock.stop()
                return set(VpnState.Disconnected(VpnError("connection_lost")))
            }
            attempt++
            set(VpnState.Reconnecting(ep, attempt, if (ok) "lost" else "failed"))
            log("reconnect #$attempt (${if (ok) "lost" else "failed"})")
            // the TUN stays up while the engine restarts: traffic is held, not leaked
            svc.stopEngine()
            delay(BACKOFF[minOf(attempt - 1, BACKOFF.size - 1)] * 1000L)
            if (!mine()) return
            ep = reloadEndpoint(ep) ?: return
        }
    }

    /**
     * Before a retry: reload the config over the real network (the tunnel is
     * down). Reset links, a removed endpoint or a blocked account must not
     * keep the loop retrying stale credentials. Unreachable panel = keep the
     * endpoint (the data plane decides). null = connection ended here.
     */
    private suspend fun reloadEndpoint(ep: Endpoint): Endpoint? {
        if (BootstrapDns.underlying(ctx) == null) { log("reload: no real network"); return ep }
        BootstrapDns.apply(ctx)
        session.direct = true
        try {
            val cfg = withTimeoutOrNull(10_000) { session.config() } ?: run { log("reload: timeout"); return ep }
            currentCoroutineContext().ensureActive()
            log("reload: ok")
            if (cfg.blocked.isNotEmpty()) { fail("account_${cfg.blocked}"); return null }
            val fresh = cfg.endpoints.firstOrNull { it.id == ep.id && it.usable } ?: run { fail("endpoint_removed"); return null }
            dns = cfg.dns
            return fresh
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            log("reload: panel ${e.status} ${e.code}")
            if (e.status == 401 || e.status == 403) { fail(e.code); return null }
            return ep
        } catch (e: Exception) {
            log("reload: ${e.javaClass.simpleName}")
            return ep
        } finally {
            session.direct = false
        }
    }

    /**
     * True when the internet is reachable through the tunnel (cancellable).
     * The request goes through the engine's proxy outbound: the server
     * resolves the name, so no local (possibly negatively cached) DNS answer
     * from the offline period can fail it.
     */
    private suspend fun verify(): Boolean = runInterruptible(Dispatchers.IO) {
        val ep = when (val st = _state.value) { is VpnState.Connected -> st.endpoint; is VpnState.Connecting -> st.endpoint; is VpnState.Reconnecting -> st.endpoint; else -> pending }
        if (ep?.engine == "charon") {
            // IPsec: the app's own requests go through the tunnel (only the
            // helper's IKE sockets are protected)
            if (VaslidVpnService.instance?.charonStatus?.value?.let { it == "up" } == false) return@runInterruptible false
            CHECK_URLS.any { u -> runCatching { httpCheck(u) }.getOrDefault(false) }
        } else {
            CHECK_URLS.any { u -> runCatching { Engine.check(u, 6_000) }.getOrDefault(-1L) >= 0 }
        }
    }

    private fun httpCheck(u: String): Boolean {
        val c = java.net.URL(u).openConnection() as java.net.HttpURLConnection
        return try {
            c.connectTimeout = 6_000; c.readTimeout = 6_000; c.useCaches = false; c.instanceFollowRedirects = false
            c.responseCode in 200..399
        } finally { c.disconnect() }
    }

    /**
     * Largest clock difference the protocol accepts, in seconds (0 = not
     * time-checked): Shadowsocks 2022 30 s, VMess (AEAD) 120 s.
     */
    private fun clockLimitSeconds(ep: Endpoint): Long {
        if (ep.engine != "xray") return 0
        val ob = runCatching { JSONObject(ep.raw).optJSONObject("outbound") }.getOrNull() ?: return 0
        return when (ob.optString("protocol")) {
            "vmess" -> 120
            "shadowsocks" -> {
                val m = ob.optJSONObject("settings")?.optJSONArray("servers")?.optJSONObject(0)?.optString("method").orEmpty()
                if (m.startsWith("2022-")) 30 else 0
            }
            else -> 0
        }
    }

    private suspend fun afterConnected(ep: Endpoint) {
        runCatching { session.reportState("connected", ep.protocol, ep.id) }
        // exit IP as the panel sees it (the request goes through the tunnel)
        val who = runCatching { session.whoami() }.getOrNull()
        exit.value = who
        applyMock(who)
    }

    /**
     * W-30/W-31: the mock location follows the exit IP the panel sees through
     * the tunnel (city level, with its accuracy), only while the user has it
     * on and the administrator allows it; otherwise the test providers are
     * removed at once. Location.isMock stays true (never hidden).
     */
    private fun applyMock(who: JSONObject?) {
        val acc = session.cachedAccount()
        if (!session.mockLocation || acc?.mockLocationAllowed == false || _state.value !is VpnState.Connected) {
            mock.stop()
            if (mock.status.value != MockLocation.Status.OFF) mock.status.value = MockLocation.Status.OFF
            return
        }
        val geo = who?.optJSONObject("geo")
        if (geo != null) mock.start(geo.optDouble("lat"), geo.optDouble("lon"), geo.optDouble("accuracy_km", 5.0))
        else { mock.stop(); mock.status.value = MockLocation.Status.NO_LOCATION }
    }

    /** The user switched "sync location with the VPN": apply it now. */
    fun mockSettingChanged() = applyMock(exit.value)

    /** Exit IP again (with the heartbeat): a changed exit IP or location moves the mock location. */
    private suspend fun recheckExit() {
        val who = runCatching { session.whoami() }.getOrNull() ?: return
        val old = exit.value
        if (old?.optString("ip") == who.optString("ip") && old?.optJSONObject("geo")?.toString() == who.optJSONObject("geo")?.toString()) return
        log("exit IP or its location changed")
        exit.value = who
        applyMock(who)
    }

    private suspend fun heartbeat(ep: Endpoint) {
        val r = try { session.reportState("connected", ep.protocol, ep.id) } catch (e: ApiException) {
            if (e.status == 401) return disconnect(userInitiated = false, error = VpnError(e.code)) else null
        } catch (_: Exception) { null } ?: return
        if (!r.optBoolean("allowed", true)) {
            disconnect(userInitiated = false, error = VpnError(r.optString("reason").ifEmpty { "account_" + r.optString("status") }))
        }
    }

    private suspend fun startIkev2(ep: Endpoint) {
        val c = ikev2 ?: return fail("ikev2_android11")
        val p = ep.ikev2 ?: return fail("endpoint_removed")
        val consent = try { c.provision(p) } catch (e: Ikev2ServerIdMismatch) { return fail("ikev2_server_id") } catch (e: Exception) { return fail("ikev2_profile", e.message ?: "") }
        if (consent != null) {
            pending = ep
            _consent.tryEmit(consent)
            return
        }
        c.watch(onUp = {
            if (_state.value !is VpnState.Connected) {
                set(VpnState.Connected(ep, since()))
                scope.launch { afterConnected(ep) }
            }
        }, onDown = {
            if (_state.value is VpnState.Connected) {
                if (session.wantConnected && session.autoReconnect) {
                    set(VpnState.Reconnecting(ep, 1, "lost"))
                    scope.launch { delay(2_000); if (session.wantConnected) runCatching { c.start() } }
                } else {
                    mock.stop()
                    set(VpnState.Disconnected(VpnError("connection_lost")))
                }
            }
        })
        try { c.start() } catch (e: Exception) { return fail("ikev2_start", e.message ?: "") }
        // no VPN network within 30 s: failed (wrong server, blocked port)
        scope.launch {
            delay(30_000)
            if (_state.value is VpnState.Connecting) {
                c.stop()
                fail("timeout")
            }
        }
    }

    private fun fail(code: String, detail: String = "") {
        session.wantConnected = false
        pending = null
        VaslidVpnService.instance?.let { it.teardown(); it.stopSelf() }
        mock.stop()
        set(VpnState.Disconnected(VpnError(code, detail)))
    }

    /** Underlying network changed: restart quickly (sockets are gone). */
    fun onNetworkChanged(reason: String) {
        val s = _state.value
        val svc = VaslidVpnService.instance ?: return
        val ep = when (s) { is VpnState.Connected -> s.endpoint; is VpnState.Reconnecting -> s.endpoint; else -> return }
        if (!session.wantConnected) return
        pending = ep
        job?.cancel()
        set(VpnState.Reconnecting(ep, 0, reason))
        job = scope.launch { delay(500); runXray(svc, ep) }
    }

    fun onRevoked() {
        session.wantConnected = false
        job?.cancel()
        VaslidVpnService.instance?.let { it.teardown(); it.stopSelf() }
        mock.stop()
        set(VpnState.Disconnected(VpnError("revoked")))
    }

    /** Disconnect. userInitiated: final until the user connects again. */
    fun disconnect(userInitiated: Boolean, error: VpnError? = null) {
        session.wantConnected = false
        job?.cancel()
        val prev = _state.value
        set(VpnState.Disconnecting)
        pending = null
        scope.launch {
            VaslidVpnService.instance?.let { it.teardown(); it.stopSelf() }
            ikev2?.let { runCatching { it.stop() } }
            mock.stop()
            exit.value = null
            rates.value = null
            sessionSince = 0L
            set(VpnState.Disconnected(error))
            if (prev.active) runCatching { session.reportState("disconnected") }
        }
    }

    /** Diagnostics without secrets (states, error classes; never URLs or tokens). */
    private fun log(msg: String) { android.util.Log.i("VaslidConn", msg) }

    companion object {
        private val BACKOFF = longArrayOf(1, 2, 4, 8, 15, 30)
        private val CHECK_URLS = listOf("https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204")
    }
}
