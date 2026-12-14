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
data class RefreshPolicy(val manualOnly: Boolean = false, val skipOnOpen: Boolean = false, val onConnect: Boolean = false, val intervalMinutes: Int = 0,
                         /** v1.8.0: every so many minutes while the app is on screen or the VPN is on (0 = none) */
                         val activeMinutesRaw: Int = 0) {
    val onOpen get() = !manualOnly && !skipOnOpen
    val periodicMinutes get() = if (manualOnly || intervalMinutes < 15) 0 else intervalMinutes.coerceAtMost(30 * 24 * 60)
    val activeMinutes get() = if (manualOnly || activeMinutesRaw <= 0) 0 else activeMinutesRaw.coerceAtMost(24 * 60)
}

/** A panel popup (X-12): shown at most [maxShows] times per revision on this device (0 = whenever it applies). */
data class Popup(val enabled: Boolean, val titleFa: String, val titleEn: String, val textFa: String, val textEn: String,
                 val maxShows: Int, val rev: Int, val from: Long, val until: Long, val required: Boolean,
                 /** v1.8.0: the update dialog may be closed; independent of [required] (panel < v1.8.0: !required) */
                 val allowDismiss: Boolean = !required) {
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
    // v1.8.0: also hide the shortcut that replaces a hidden section; a line under the heading;
    // names of the licences / official source items; extra links; items switched off in the Account section
    val hideShortcut: Boolean = false, val descFa: String = "", val descEn: String = "",
    val licensesFa: String = "", val licensesEn: String = "", val sourceFa: String = "", val sourceEn: String = "",
    val links: List<LegalLink> = emptyList(), val off: Set<String> = emptySet(),
)

data class LegalLink(val labelFa: String, val labelEn: String, val url: String)

val LEGAL_ITEMS = listOf("operator", "privacy", "terms", "notice", "links", "licenses")

/** The texts the panel may replace (internal/store/apptexts.go) and their limits. */
object AppTexts {
    /** v1.8.0: every text the panel may change (internal/store/apptexts.go, kept equal by TestAppTextDefaultsMatchApp). */
    val KEYS = mapOf(
        "tab_connection" to 16, "tab_protocol" to 16, "tab_account" to 16, "menu" to 16, "login_title" to 40, "login_hint" to 160,
        "login_code" to 24, "login_button" to 24, "login_panel" to 24, "login_panel_address" to 60, "login_panel_ready" to 40, "login_change_panel" to 32,
        "login_panel_missing" to 200, "login_panel_invalid" to 80, "signed_out_revoked" to 160, "network_error" to 160, "connect" to 24, "disconnect" to 24,
        "state_connected" to 32, "state_connecting" to 32, "state_reconnecting" to 32, "state_disconnecting" to 32, "state_disconnected" to 32, "traffic_blocked_while_reconnecting" to 120,
        "selected_endpoint" to 40, "choose_endpoint" to 80, "exit_ip" to 40, "upload" to 16, "download" to 16, "duration" to 32,
        "stats_session_only" to 200, "health_checked_s" to 60, "health_checked_m" to 60, "auto_reconnect" to 32, "auto_reconnect_desc" to 160, "kill_switch" to 48,
        "kill_switch_on" to 48, "open_vpn_settings" to 32, "kill_switch_note" to 300, "mock_location" to 40, "mock_location_active" to 120, "mock_location_no_geo" to 120,
        "mock_location_open_dev" to 40, "open_developer_settings" to 40, "mock_location_note" to 300, "endpoints_title" to 40, "no_endpoints" to 160, "not_in_app" to 60,
        "access_dedicated" to 32, "access_selected" to 40, "access_public" to 32, "other_servers" to 40, "other_protocols" to 32, "unusable_show" to 80,
        "unusable_hide" to 80, "sec_protocol" to 40, "test_group" to 32, "test_delay" to 32, "test_all" to 32, "ping_hint" to 120,
        "sort_by_ping" to 32, "test_progress" to 24, "tested_ago" to 40, "delay_ms" to 16, "delay_failed" to 24, "ping_setup" to 40,
        "ping_inside_vpn" to 240, "refresh" to 24, "refreshing" to 32, "refreshed_ago" to 48, "last_updated" to 48, "refresh_failed_network" to 120,
        "refresh_failed_server" to 120, "offline_data" to 120, "retry" to 24, "ago_now" to 24, "ago_min" to 24, "ago_hour" to 24,
        "ago_day" to 24, "account_title" to 40, "username" to 24, "status" to 24, "expires" to 24, "never" to 24,
        "days_left" to 40, "on_hold_days" to 60, "data_usage" to 32, "data_of" to 40, "unlimited" to 24, "devices" to 32,
        "devices_of" to 24, "this_device" to 32, "subscription_link" to 40, "copy" to 16, "copied" to 16, "support" to 32,
        "help" to 24, "calendar" to 24, "language" to 24, "logout" to 24, "cancel" to 16, "ok" to 16,
        "close" to 16, "later" to 16, "status_active" to 32, "status_limited" to 32, "status_expired" to 32, "status_disabled" to 32,
        "status_on_hold" to 48, "about_title" to 40, "version" to 24, "source_code" to 32, "legal_title" to 40, "legal_more" to 40,
        "legal_operator" to 40, "notif_channel" to 40, "notif_totals" to 60, "popup_welcome_title" to 40, "popup_maintenance_title" to 40, "popup_update_title" to 40,
        "update_available" to 60, "update_required" to 120, "update_required_connect" to 120, "update_now" to 24, "update_downloading" to 48, "update_verifying" to 48,
        "update_installing" to 48, "update_failed" to 80, "update_browser" to 60, "update_play" to 120, "update_open_store" to 32, "err_generic" to 160,
        "err_session_limit" to 240, "err_device_limit" to 240, "err_ike_auth" to 240, "err_clock_skew" to 240, "err_account_limited" to 160, "err_account_expired" to 160,
        "err_account_disabled" to 160, "err_endpoint_removed" to 160, "err_consent_denied" to 160, "err_connection_lost" to 160, "err_revoked" to 160, "err_timeout" to 160,
        "err_app_disabled" to 160,
    )

    private val PLACEHOLDER = Regex("\\{[1-9]\\}")

    /** The values the app fills in ({1}, {2}: its %1$s, %2$s). */
    fun fill(v: String, args: Array<out Any>): String =
        PLACEHOLDER.replace(v) { m -> args.getOrNull(m.value[1] - '1')?.toString() ?: "" }

    /** One line, no markup or format characters, braces only as {1}..{9}, within the key's limit; otherwise "" (the app's text). */
    fun clean(key: String, v: String): String {
        val max = KEYS[key] ?: return ""
        val t = v.trim()
        val bad = t.length > max || t.any { it.isISOControl() || it in "<>%" } || PLACEHOLDER.replace(t, "").any { it == '{' || it == '}' }
        return if (bad) "" else t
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
                RefreshPolicy(r.optBoolean("manual_only"), r.optBoolean("skip_on_open"), r.optBoolean("on_connect"), r.optInt("interval_minutes"),
                    r.optInt("active_minutes"))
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
                p.optInt("max_shows"), p.optInt("rev"), p.optLong("from"), p.optLong("until"), p.optBoolean("required"),
                if (p.has("allow_dismiss")) p.optBoolean("allow_dismiss") else !p.optBoolean("required"))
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
            order = (order + LEGAL_ITEMS.filter { it !in order }),
            hideShortcut = o.optBoolean("hide_shortcut"),
            descFa = plain(o.optString("desc_fa"), 300, false), descEn = plain(o.optString("desc_en"), 300, false),
            licensesFa = plain(o.optString("licenses_label_fa"), 60, false), licensesEn = plain(o.optString("licenses_label_en"), 60, false),
            sourceFa = plain(o.optString("source_label_fa"), 60, false), sourceEn = plain(o.optString("source_label_en"), 60, false),
            links = o.optJSONArray("links")?.let { a -> (0 until minOf(a.length(), 5)).mapNotNull { i ->
                val l = a.optJSONObject(i) ?: return@mapNotNull null
                val u = link(l, "url", "https://").takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                LegalLink(plain(l.optString("label_fa"), 60, false), plain(l.optString("label_en"), 60, false), u)
                    .takeIf { it.labelFa.isNotEmpty() || it.labelEn.isNotEmpty() }
            } } ?: emptyList(),
            off = o.optJSONArray("off")?.let { a -> (0 until a.length()).map { a.optString(it) }.filter { it in LEGAL_ITEMS }.toSet() } ?: emptySet())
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
