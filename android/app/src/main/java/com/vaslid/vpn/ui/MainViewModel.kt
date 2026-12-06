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
import kotlinx.coroutines.async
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
    val delays = MutableStateFlow<Map<Long, Long>>(emptyMap())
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

    fun refresh() {
        if (refreshing.value) return
        refreshing.value = true
        viewModelScope.launch {
            try {
                account.value = session.account()
                config.value = session.config()
                offline.value = false
                // a stored selection that disappeared falls back to the first usable endpoint
                val cfg: AppConfigData? = config.value
                if (cfg != null && cfg.endpoints.none { it.id == selected.value && it.usable }) {
                    cfg.endpoints.firstOrNull { it.usable }?.let { select(it.id) }
                }
            } catch (e: ApiException) {
                offline.value = e.status >= 500
            } catch (_: Exception) {
                offline.value = true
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

    private fun probe(ep: Endpoint): Long =
        try { BootstrapDns.apply(getApplication()); Engine.probe(ep.raw, "https://www.gstatic.com/generate_204", 8000) } catch (_: Exception) { -1L }

    /**
     * Delay of every usable Xray endpoint, 4 at a time; an endpoint that
     * fails in the parallel pass is probed once more on its own before it is
     * shown as failed (parallel engine instances on a slow phone can miss
     * the timeout although the server is fine).
     */
    fun testAll() {
        val eps = config.value?.endpoints?.filter { it.engine == "xray" } ?: return
        viewModelScope.launch {
            val sem = Semaphore(4)
            val failed = eps.map { ep ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        val ms = probe(ep)
                        if (ms >= 0) delays.value = delays.value + (ep.id to ms)
                        if (ms < 0) ep else null
                    }
                }
            }.awaitAll().filterNotNull()
            for (ep in failed) {
                val ms = withContext(Dispatchers.IO) { probe(ep) }
                delays.value = delays.value + (ep.id to ms)
            }
        }
    }

    fun testOne(id: Long) {
        val ep = config.value?.endpoints?.firstOrNull { it.id == id && it.engine == "xray" } ?: return
        viewModelScope.launch {
            val ms = withContext(Dispatchers.IO) { probe(ep) }
            delays.value = delays.value + (id to ms)
        }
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
