package com.vaslid.vpn.data

import org.json.JSONArray
import org.json.JSONObject

/** One connection choice (panel AppEndpoint). [raw] goes to the engine as is. */
/** The strongSwan helper is part of this build (set at app start). */
@Volatile var charonAvailable = false

data class Endpoint(
    val id: Long,
    val protocol: String,
    val variant: String,
    val remark: String,
    val address: String,
    val port: Int,
    val security: String,
    val nodeName: String,
    val country: String,
    val countryCode: String = "", // ISO alpha-2 of the endpoint's IP location (v1.4.0 panels)
    val city: String = "",
    val securityClass: String = "", // reality | tls | tls_noverify | protocol | ipsec | none
    val access: String,
    /** What the panel says: xray | ikev2 (Android's built-in client) | charon (strongSwan helper) | none */
    val panelEngine: String,
    val reason: String,
    val ikev2: Ikev2Params?,
    val raw: String,
    /** The panel also sent helper parameters ("charon"); v1.5.0 panels do for every IKEv2 endpoint. */
    val hasCharon: Boolean = false,
) {
    /**
     * The engine this app runs (v1.2.0): an IKEv2 endpoint goes through the
     * strongSwan helper whenever this build has it and the panel sent its
     * parameters (traffic statistics, the app's own kill switch, reconnect
     * and MTU, Android < 11); Android's built-in IKEv2 stays the fallback.
     */
    val engine: String get() = if (panelEngine == "ikev2" && hasCharon && charonAvailable) "charon" else panelEngine
    val usable get() = engine == "xray" || engine == "ikev2" || (engine == "charon" && charonAvailable)

    /**
     * What the connection depends on: the panel's endpoint without its
     * display fields. Equal keys = a refresh needs no reconnect.
     */
    val connKey: String by lazy {
        runCatching {
            val o = JSONObject(raw)
            for (k in DISPLAY_KEYS) o.remove(k)
            canonical(o)
        }.getOrDefault(raw)
    }
}

private val DISPLAY_KEYS = listOf("remark", "node_name", "country", "country_code", "city", "access", "variant", "security_class", "reason")

/** JSON with sorted keys (the panel's key order is not part of the content). */
private fun canonical(v: Any?): String = when (v) {
    is JSONObject -> v.keys().asSequence().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + canonical(v.opt(it)) }
    is JSONArray -> (0 until v.length()).joinToString(",", "[", "]") { canonical(v.opt(it)) }
    is String -> JSONObject.quote(v)
    null -> "null"
    else -> v.toString()
}

data class Ikev2Params(val server: String, val remoteId: String, val username: String, val password: String, val caCert: String)

data class AppConfigData(val version: String, val dns: List<String>, val blocked: String, val endpoints: List<Endpoint>)

data class UpdateInfo(val versionName: String, val versionCode: Long, val mandatory: Boolean, val size: Long, val sha256: String,
                      val signer: String, val notesFa: String, val notesEn: String)

data class Account(
    val serverTime: Long,
    val username: String,
    val status: String,
    val expireAt: Long?,
    val onHold: Boolean,
    val onHoldDays: Int,
    val dataLimit: Long,
    val usedBytes: Long,
    val remainingBytes: Long,
    val speedLimitMbps: Int,
    val devices: Int,
    val maxDevices: Int,
    val loginCount: Int,
    val loginLimit: Int,
    val maxSessions: Int,
    val deviceId: Long,
    val deviceName: String,
    val confidence: String,
    val subscriptionUrl: String,
    val support: String,
    val helpUrl: String,
    val maintenanceFa: String,
    val maintenanceEn: String,
    val updateMsgFa: String,
    val updateMsgEn: String,
    val mockLocationAllowed: Boolean,
    val autoReconnectDefault: Boolean,
    val minVersionCode: Long,
    val settingsVersion: Int,
    val update: UpdateInfo?,
    /** phone clock minus server clock at fetch time (seconds) */
    val clockSkew: Long,
    val about: AboutInfo = AboutInfo(),
    /** v1.6.0: the panel hides the verified exit IP (display only). */
    val hideExitIp: Boolean = false,
    val legal: LegalInfo = LegalInfo(),
    /** v1.6.0: the panel's overrides of [AppTexts.KEYS] (fa, en; "" = the app's text). */
    val texts: Map<String, Pair<String, String>> = emptyMap(),
    // v1.7.0
    val refresh: RefreshPolicy = RefreshPolicy(),
    val popups: Map<String, Popup> = emptyMap(),
    val hideUnsupported: Boolean = false,
    /** the panel's current "refresh every app" revision (0 = none) */
    val refreshRev: Long = 0,
)

/** When the app fetches again (X-10); zero values = v1.6 behaviour (on open and sign-in). */
data class RefreshPolicy(val manualOnly: Boolean = false, val skipOnOpen: Boolean = false, val onConnect: Boolean = false, val intervalMinutes: Int = 0) {
    val onOpen get() = !manualOnly && !skipOnOpen
    val periodicMinutes get() = if (manualOnly || intervalMinutes < 15) 0 else intervalMinutes.coerceAtMost(30 * 24 * 60)
}

/** A panel popup (X-12): shown at most [maxShows] times per revision on this device (0 = whenever it applies). */
data class Popup(val enabled: Boolean, val titleFa: String, val titleEn: String, val textFa: String, val textEn: String,
                 val maxShows: Int, val rev: Int, val from: Long, val until: Long, val required: Boolean) {
    fun activeAt(nowSec: Long) = enabled && (from == 0L || nowSec >= from) && (until == 0L || nowSec < until)
}

/** The operator's part of the Legal section (the licenses always stay). */
data class LegalInfo(
    val operatorFa: String = "", val operatorEn: String = "", val privacyUrl: String = "", val termsUrl: String = "",
    val noticeFa: String = "", val noticeEn: String = "",
    // v1.7.0 (X-19): hidden from the Account tab (still reachable: Settings → Legal), title, link labels, order
    val hidden: Boolean = false, val titleFa: String = "", val titleEn: String = "",
    val privacyFa: String = "", val privacyEn: String = "", val termsFa: String = "", val termsEn: String = "",
    val order: List<String> = LEGAL_ITEMS,
)

val LEGAL_ITEMS = listOf("operator", "privacy", "terms", "notice", "licenses")

/** The texts the panel may replace (internal/store/apptexts.go) and their limits. */
object AppTexts {
    val KEYS = mapOf(
        "tab_connection" to 16, "tab_protocol" to 16, "tab_account" to 16, "connect" to 24, "disconnect" to 24,
        "state_connected" to 32, "state_connecting" to 32, "state_reconnecting" to 32, "state_disconnected" to 32,
        "selected_endpoint" to 40, "choose_endpoint" to 80, "exit_ip" to 40, "endpoints_title" to 40,
        "no_endpoints" to 160, "refresh" to 24, "account_title" to 40,
        // v1.7.0
        "auto_reconnect" to 32, "auto_reconnect_desc" to 160, "kill_switch" to 48, "mock_location" to 40, "upload" to 16, "download" to 16, "test_group" to 32, "ping_hint" to 120, "sort_by_ping" to 32, "data_usage" to 32, "devices" to 32, "support" to 32, "logout" to 24, "subscription_link" to 40, "legal_title" to 40,
    )

    /** One line, no markup or format characters, within the key's limit; otherwise "" (the app's text). */
    fun clean(key: String, v: String): String {
        val max = KEYS[key] ?: return ""
        val t = v.trim()
        return if (t.length > max || t.any { it.isISOControl() || it in "<>%" }) "" else t
    }
}

/**
 * The About section as the panel configures it (v1.5.0 panels; older ones
 * send nothing: every item shown with the app's own texts). The Legal
 * section (licenses, the source code offer) is not configurable.
 */
data class AboutInfo(
    val hidden: Boolean = false, val hideTitle: Boolean = false, val hideVersion: Boolean = false, val hideBrand: Boolean = false,
    val hideWebsite: Boolean = false, val hideSupport: Boolean = false, val hideSource: Boolean = false, val hideLicenses: Boolean = false,
    val titleFa: String = "", val titleEn: String = "", val brandFa: String = "", val brandEn: String = "",
    val websiteUrl: String = "", val websiteFa: String = "", val websiteEn: String = "",
    val supportUrl: String = "", val supportFa: String = "", val supportEn: String = "", val sourceUrl: String = "",
)

private fun JSONObject.optLongOrNull(k: String): Long? = if (isNull(k) || !has(k)) null else optLong(k)

object Parse {
    fun config(o: JSONObject): AppConfigData {
        val list = mutableListOf<Endpoint>()
        val arr = o.optJSONArray("endpoints") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val e = arr.getJSONObject(i)
            val ik = e.optJSONObject("ikev2")?.let {
                Ikev2Params(it.optString("server"), it.optString("remote_id"), it.optString("username"), it.optString("password"), it.optString("ca_cert"))
            }
            list += Endpoint(
                id = e.optLong("id"), protocol = e.optString("protocol"), variant = e.optString("variant"),
                remark = e.optString("remark"), address = e.optString("address"), port = e.optInt("port"),
                security = e.optString("security"), nodeName = e.optString("node_name"), country = e.optString("country"),
                countryCode = e.optString("country_code"), city = e.optString("city"), securityClass = e.optString("security_class"),
                access = e.optString("access"), panelEngine = e.optString("engine"), reason = e.optString("reason"),
                ikev2 = ik, raw = e.toString(), hasCharon = e.optJSONObject("charon") != null,
            )
        }
        val dns = mutableListOf<String>()
        o.optJSONArray("dns")?.let { for (i in 0 until it.length()) dns += it.optString(i) }
        return AppConfigData(o.optString("version"), dns, o.optString("blocked"), list)
    }

    fun account(o: JSONObject): Account {
        val u = o.getJSONObject("user")
        val a = o.optJSONObject("app") ?: JSONObject()
        val d = a.optJSONObject("this_device") ?: JSONObject()
        val s = o.optJSONObject("settings") ?: JSONObject()
        val up = o.optJSONObject("update")?.let {
            UpdateInfo(it.optString("version_name"), it.optLong("version_code"), it.optBoolean("mandatory"), it.optLong("size"),
                it.optString("sha256"), it.optString("signer_sha256"), it.optString("notes_fa"), it.optString("notes_en"))
        }
        val st = o.optLong("server_time")
        return Account(
            serverTime = st, username = u.optString("username"), status = u.optString("status"),
            expireAt = u.optLongOrNull("expire_at"), onHold = u.optBoolean("on_hold"), onHoldDays = u.optInt("on_hold_days"),
            dataLimit = u.optLong("data_limit"), usedBytes = u.optLong("used_bytes"), remainingBytes = u.optLong("remaining_bytes", -1),
            speedLimitMbps = u.optInt("speed_limit_mbps"),
            devices = a.optInt("devices"), maxDevices = a.optInt("max_devices"), loginCount = a.optInt("login_count"),
            loginLimit = a.optInt("login_limit"), maxSessions = a.optInt("max_sessions"),
            deviceId = d.optLong("id"), deviceName = d.optString("name"), confidence = d.optString("confidence"),
            subscriptionUrl = o.optString("subscription_url"),
            support = s.optString("support"), helpUrl = s.optString("help_url"),
            maintenanceFa = s.optString("maintenance_fa"), maintenanceEn = s.optString("maintenance_en"),
            updateMsgFa = s.optString("update_msg_fa"), updateMsgEn = s.optString("update_msg_en"),
            mockLocationAllowed = s.optBoolean("mock_location", true), autoReconnectDefault = s.optBoolean("auto_reconnect_default", true),
            minVersionCode = s.optLong("min_version_code"), settingsVersion = s.optInt("version"), update = up,
            clockSkew = if (st > 0) System.currentTimeMillis() / 1000 - st else 0,
            about = about(s.optJSONObject("about")),
            hideExitIp = s.optBoolean("hide_exit_ip"),
            legal = legal(s.optJSONObject("legal")),
            texts = texts(s.optJSONObject("texts")),
            refresh = s.optJSONObject("refresh")?.let { r ->
                RefreshPolicy(r.optBoolean("manual_only"), r.optBoolean("skip_on_open"), r.optBoolean("on_connect"), r.optInt("interval_minutes"))
            } ?: RefreshPolicy(),
            popups = popups(s.optJSONObject("popups")),
            hideUnsupported = s.optBoolean("hide_unsupported"),
            refreshRev = o.optLong("refresh_rev"),
        )
    }

    /** One line, no markup or bidi/format characters; otherwise "" (the app's text). */
    private fun plain(v: String, max: Int, multiline: Boolean): String {
        val t = v.trim()
        val bad = t.length > max || t.any { (it.isISOControl() && !(multiline && (it == '\n' || it == '\t'))) || it in "<>" ||
            it in '\u202A'..'\u202E' || it in '\u2066'..'\u2069' || it == '\u200E' || it == '\u200F' || it == '\u061C' }
        return if (bad) "" else t
    }

    fun popups(o: JSONObject?): Map<String, Popup> {
        if (o == null) return emptyMap()
        val m = mutableMapOf<String, Popup>()
        for (k in listOf("welcome", "maintenance", "update")) {
            val p = o.optJSONObject(k) ?: continue
            m[k] = Popup(p.optBoolean("enabled"), plain(p.optString("title_fa"), 60, false), plain(p.optString("title_en"), 60, false),
                plain(p.optString("text_fa"), 1000, true), plain(p.optString("text_en"), 1000, true),
                p.optInt("max_shows"), p.optInt("rev"), p.optLong("from"), p.optLong("until"), p.optBoolean("required"))
        }
        return m
    }

    fun legal(o: JSONObject?): LegalInfo {
        if (o == null) return LegalInfo()
        fun t(k: String, max: Int) = o.optString(k).trim().take(max)
        val order = o.optJSONArray("order")?.let { a -> (0 until a.length()).map { a.optString(it) }.filter { it in LEGAL_ITEMS }.distinct() } ?: emptyList()
        return LegalInfo(t("operator_fa", 80), t("operator_en", 80), link(o, "privacy_url", "https://"), link(o, "terms_url", "https://"),
            t("notice_fa", 2000), t("notice_en", 2000),
            hidden = o.optBoolean("hidden"), titleFa = plain(o.optString("title_fa"), 60, false), titleEn = plain(o.optString("title_en"), 60, false),
            privacyFa = plain(o.optString("privacy_label_fa"), 60, false), privacyEn = plain(o.optString("privacy_label_en"), 60, false),
            termsFa = plain(o.optString("terms_label_fa"), 60, false), termsEn = plain(o.optString("terms_label_en"), 60, false),
            // the licences are always in the list (an order that leaves them out keeps them last)
            order = (order + LEGAL_ITEMS.filter { it !in order }))
    }

    fun texts(o: JSONObject?): Map<String, Pair<String, String>> {
        if (o == null) return emptyMap()
        val m = mutableMapOf<String, Pair<String, String>>()
        for (k in o.keys()) {
            val v = o.optJSONObject(k) ?: continue
            val p = AppTexts.clean(k, v.optString("fa")) to AppTexts.clean(k, v.optString("en"))
            if (p.first.isNotEmpty() || p.second.isNotEmpty()) m[k] = p
        }
        return m
    }

    /** Links are shown only with the schemes the panel accepts. */
    private fun link(o: JSONObject, k: String, vararg schemes: String): String =
        o.optString(k).trim().takeIf { v -> schemes.any { v.lowercase().startsWith(it) && v.length > it.length } } ?: ""

    fun about(o: JSONObject?): AboutInfo {
        if (o == null) return AboutInfo()
        fun t(k: String) = o.optString(k).trim()
        return AboutInfo(
            hidden = o.optBoolean("hidden"), hideTitle = o.optBoolean("hide_title"), hideVersion = o.optBoolean("hide_version"),
            hideBrand = o.optBoolean("hide_brand"), hideWebsite = o.optBoolean("hide_website"), hideSupport = o.optBoolean("hide_support"),
            hideSource = o.optBoolean("hide_source"), hideLicenses = o.optBoolean("hide_licenses"),
            titleFa = t("title_fa"), titleEn = t("title_en"), brandFa = t("brand_fa"), brandEn = t("brand_en"),
            websiteUrl = link(o, "website_url", "https://"), websiteFa = t("website_label_fa"), websiteEn = t("website_label_en"),
            supportUrl = link(o, "support_url", "https://", "tg://", "mailto:"), supportFa = t("support_label_fa"), supportEn = t("support_label_en"),
            sourceUrl = link(o, "source_url", "https://"),
        )
    }
}
