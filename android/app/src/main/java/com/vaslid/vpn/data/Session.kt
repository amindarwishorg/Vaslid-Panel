package com.vaslid.vpn.data

import android.content.Context
import android.os.Build
import android.util.Base64
import com.vaslid.vpn.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * The signed-in state: panel, device id, tokens, cached account and
 * config. All network calls run on Dispatchers.IO.
 */
class Session(private val ctx: Context) {
    private val store = SecureStore(ctx)
    private val refreshLock = Mutex()

    private val _signedIn = MutableStateFlow(store.get("device_id") != null && DeviceKey.exists())
    val signedIn: StateFlow<Boolean> = _signedIn

    /** Why the user was signed out (shown on the login screen). */
    val signOutReason = MutableStateFlow<ApiException?>(null)

    var panel: PanelInfo?
        get() = store.get("panel")?.let { j -> JSONObject(j).let { PanelInfo(it.getString("base"), it.optString("name"), it.optString("source")) } }
        set(v) = store.put("panel", v?.let { JSONObject().put("base", it.base).put("name", it.name).put("source", it.source).toString() })

    /** The panel to use for login: stored, else the APK stamp. */
    fun resolvePanel(): PanelInfo? = panel ?: Bootstrap.fromApk(ctx)

    /**
     * Set while the tunnel is down during a reconnect: panel calls go out
     * through the engine's protected sockets instead of the dead tunnel.
     */
    @Volatile var direct: Boolean = false

    private fun api(): PanelApi = PanelApi(panel?.base ?: throw IllegalStateException("no panel"), direct)

    suspend fun info(base: String): JSONObject = withContext(Dispatchers.IO) { PanelApi(base).get("/info") }

    /** Enrols this installation with a login code. */
    suspend fun login(p: PanelInfo, code: String) = withContext(Dispatchers.IO) {
        val api = PanelApi(p.base)
        val nonce = api.post("/challenge").getString("nonce")
        val challenge = Base64.decode(nonce, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val en = DeviceKey.create(ctx, challenge)
        val kid = DeviceKey.keyId(en.spki)
        val chain = JSONArray().apply { en.chain.forEach { put(Base64.encodeToString(it, Base64.NO_WRAP)) } }
        val body = JSONObject()
            .put("code", code)
            .put("nonce", nonce)
            .put("public_key", Base64.encodeToString(en.spki, Base64.NO_WRAP))
            .put("signature", DeviceKey.sign("vaslid-enroll\n$nonce\n$kid"))
            .put("attestation", chain)
            .put("device", JSONObject()
                .put("name", "${Build.MANUFACTURER} ${Build.MODEL}".trim().take(60))
                .put("os_version", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
                .put("app_version", BuildConfig.VERSION_NAME)
                .put("app_build", BuildConfig.VERSION_CODE)
                .put("flavor", BuildConfig.FLAVOR))
        val r = try {
            api.post("/enroll", body)
        } catch (e: Exception) {
            DeviceKey.delete()
            throw e
        }
        panel = p
        store.put("device_id", r.getLong("device_id").toString())
        saveTokens(r.getJSONObject("tokens"))
        signOutReason.value = null
        _signedIn.value = true
    }

    private fun saveTokens(t: JSONObject) {
        store.put("access", t.getString("access_token"))
        store.put("refresh", t.getString("refresh_token"))
    }

    private suspend fun refresh() = refreshLock.withLock {
        val api = api()
        val id = store.get("device_id") ?: throw ApiException(401, "token_invalid", "", "")
        val nonce = api.post("/challenge").getString("nonce")
        val r = api.post("/token", JSONObject()
            .put("device_id", id.toLong())
            .put("refresh_token", store.get("refresh") ?: "")
            .put("nonce", nonce)
            .put("signature", DeviceKey.sign("vaslid-refresh\n$nonce\n$id")))
        saveTokens(r.getJSONObject("tokens"))
    }

    /** An authenticated call; refreshes once on an expired access token. */
    suspend fun <T> authed(block: (PanelApi, String) -> T): T = withContext(Dispatchers.IO) {
        val api = api()
        try {
            block(api, store.get("access") ?: throw ApiException(401, "token_invalid", "", ""))
        } catch (e: ApiException) {
            if (e.status != 401) throw e
            if (e.code == "device_revoked" || e.code == "account_deleted") { localSignOut(e); throw e }
            try {
                refresh()
            } catch (r: ApiException) {
                if (r.status == 401) localSignOut(r)
                throw r
            }
            block(api, store.get("access")!!)
        }
    }

    /** The cached account and endpoints, updated by every fetch (UI, background refresh, connect). */
    val accountFlow = MutableStateFlow(cachedAccount())
    val configFlow = MutableStateFlow(cachedConfig())

    suspend fun account(): Account {
        val o = authed { a, t -> a.get("/account", t) }
        store.put("account", o.toString())
        o.optJSONArray("bases")?.let { arr -> followBase((0 until arr.length()).map { arr.optString(it) }) }
        return Parse.account(o).also { accountFlow.value = it }
    }

    /**
     * v1.7.0 (§19): the panel lists its official app addresses. When this
     * app's address is no longer one of them (the subscription domain was
     * changed), it moves to the first official address that is valid HTTPS
     * and accepts this device's own token (same panel, same device). An
     * address that is still official is never replaced (operators may hand
     * out a mirror). Checked at most every 6 hours per target.
     */
    private suspend fun followBase(bases: List<String>) = withContext(Dispatchers.IO) {
        val cur = panel ?: return@withContext
        val official = bases.mapNotNull { Bootstrap.normalizeBase(it) }.distinct()
        if (official.isEmpty() || cur.base in official) return@withContext
        val me = store.get("device_id")?.toLongOrNull() ?: return@withContext
        val now = System.currentTimeMillis()
        for (nb in official) {
            val key = "base_try:" + nb
            if (now - (store.get(key)?.toLongOrNull() ?: 0L) < 6 * 3600_000L) continue
            store.put(key, now.toString())
            val ok = try {
                val t = store.get("access") ?: return@withContext
                PanelApi(nb, direct).get("/whoami", t).optLong("device_id", -1L) == me
            } catch (_: Exception) {
                false
            }
            if (ok) {
                panel = cur.copy(base = nb)
                return@withContext
            }
        }
    }

    fun cachedAccount(): Account? = store.get("account")?.let { runCatching { Parse.account(JSONObject(it)) }.getOrNull() }

    suspend fun config(): AppConfigData {
        val o = authed { a, t -> a.get("/config", t) }
        store.put("config", o.toString())
        return Parse.config(o).also { configFlow.value = it }
    }

    fun cachedConfig(): AppConfigData? = store.get("config")?.let { runCatching { Parse.config(JSONObject(it)) }.getOrNull() }

    /**
     * Reports the VPN state; the answer says whether connecting is allowed.
     * v1.7.0: also the "refresh every app" revision this app applied, and
     * the panel's current one (a newer one is handed to [onRefreshRequested]).
     */
    suspend fun reportState(state: String, protocol: String = "", hostId: Long = 0): JSONObject {
        val body = JSONObject().put("state", state).put("protocol", protocol).put("host_id", hostId)
        if (refreshRevApplied > 0) body.put("applied_rev", refreshRevApplied)
        return authed { a, t -> a.post("/state", body, t) }.also { r ->
            val rev = r.optLong("refresh_rev", 0)
            if (rev > refreshRevApplied) onRefreshRequested?.invoke(rev, r.optInt("refresh_spread_s", 0))
        }
    }

    /** Set by the app: the panel asked every app to fetch again (revision, spread in seconds). */
    @Volatile var onRefreshRequested: ((Long, Int) -> Unit)? = null

    suspend fun whoami(): JSONObject = authed { a, t -> a.get("/whoami", t) }

    suspend fun updateTicket(): JSONObject = authed { a, t -> a.post("/update-ticket", null, t) }

    /** Signs out on the panel (best effort) and locally. */
    suspend fun logout() {
        try { authed { a, t -> a.post("/logout", null, t) } } catch (_: Exception) {}
        localSignOut(null)
    }

    fun localSignOut(reason: ApiException?) {
        val p = panel
        store.clear()
        panel = p // keep the panel address for the next login
        DeviceKey.delete()
        signOutReason.value = reason
        _signedIn.value = false
    }

    // small non-secret preferences
    private val prefs = ctx.getSharedPreferences("vaslid_prefs", Context.MODE_PRIVATE)
    /** Last successful refresh of the account and endpoints (ms, 0 = never). */
    var lastRefresh: Long
        get() = prefs.getLong("last_refresh", 0)
        set(v) = prefs.edit().putLong("last_refresh", v).apply()

    var selectedEndpoint: Long
        get() = prefs.getLong("endpoint", 0)
        set(v) = prefs.edit().putLong("endpoint", v).apply()
    var autoReconnect: Boolean
        get() = prefs.getBoolean("auto_reconnect", true)
        set(v) = prefs.edit().putBoolean("auto_reconnect", v).apply()
    var mockLocation: Boolean
        get() = prefs.getBoolean("mock_location", false)
        set(v) = prefs.edit().putBoolean("mock_location", v).apply()
    /** The panel's "refresh every app" revision this app fetched and applied (X-11). */
    var refreshRevApplied: Long
        get() = prefs.getLong("refresh_rev_applied", 0)
        set(v) = prefs.edit().putLong("refresh_rev_applied", v).apply()
    /** How often this device showed each popup revision ("welcome:3" -> count). */
    fun popupShown(key: String): Int = prefs.getInt("popup_$key", 0)
    fun markPopupShown(key: String) = prefs.edit().putInt("popup_$key", popupShown(key) + 1).apply()
    var sortByPing: Boolean
        get() = prefs.getBoolean("sort_by_ping", false)
        set(v) = prefs.edit().putBoolean("sort_by_ping", v).apply()
    var gregorian: Boolean
        get() = prefs.getBoolean("gregorian", false)
        set(v) = prefs.edit().putBoolean("gregorian", v).apply()
    /** the user wants the VPN on (survives process death; Always-on/boot) */
    var wantConnected: Boolean
        get() = prefs.getBoolean("want_connected", false)
        set(v) = prefs.edit().putBoolean("want_connected", v).apply()
}
