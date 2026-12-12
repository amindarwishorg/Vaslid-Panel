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
        )
    }
}
