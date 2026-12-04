package com.vaslid.vpn.data

import com.vaslid.vpn.BuildConfig
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** An answer of the panel with an error code (docs/app-api.md). */
class ApiException(val status: Int, val code: String, val messageFa: String, val messageEn: String) :
    IOException("$status $code") {
    fun message(fa: Boolean) = if (fa) messageFa.ifEmpty { messageEn } else messageEn.ifEmpty { messageFa }
}

/**
 * HTTPS JSON client of /api/app/v1. TLS is verified against the system
 * trust store (network_security_config: no user CAs, no cleartext).
 * Calls normally go through the tunnel when it is up (the panel may be
 * reachable only that way, and whoami must see the exit IP).
 */
class PanelApi(private val base: String, private val direct: Boolean = false) {
    fun get(path: String, bearer: String? = null): JSONObject = call("GET", path, null, bearer)
    fun post(path: String, body: JSONObject? = null, bearer: String? = null): JSONObject = call("POST", path, body, bearer)

    private fun headers(bearer: String?, json: Boolean): Map<String, String> = buildMap {
        put("Accept", "application/json")
        put("User-Agent", "VaslidVPN/${BuildConfig.VERSION_NAME} (Android)")
        put("X-Vaslid-App-Version", BuildConfig.VERSION_NAME)
        put("X-Vaslid-App-Build", BuildConfig.VERSION_CODE.toString())
        if (bearer != null) put("Authorization", "Bearer $bearer")
        if (json) put("Content-Type", "application/json")
    }

    private fun result(st: Int, text: String): JSONObject {
        val json = try { JSONObject(text) } catch (_: Exception) { JSONObject() }
        if (st >= 400) {
            throw ApiException(st, json.optString("error", "http_$st"), json.optString("message_fa"), json.optString("message_en"))
        }
        return json
    }

    private fun call(method: String, path: String, body: JSONObject?, bearer: String?): JSONObject {
        val u = URL(base + "/api/app/v1" + path)
        if (u.protocol != "https") throw IOException("https required")
        if (direct) {
            // outside the tunnel (it is down): protected sockets in the engine
            val r = JSONObject(com.vaslid.engine.Engine.directRequest(method, u.toString(),
                JSONObject(headers(bearer, body != null) as Map<*, *>).toString(), body?.toString() ?: "", 20_000))
            if (r.has("error")) throw IOException(r.getString("error"))
            return result(r.getInt("status"), r.optString("body"))
        }
        val c = u.openConnection() as HttpURLConnection
        if (c !is HttpsURLConnection) throw IOException("https required")
        try {
            c.requestMethod = method
            c.connectTimeout = 12_000
            c.readTimeout = 20_000
            c.instanceFollowRedirects = false
            c.useCaches = false
            headers(bearer, body != null).forEach { (k, v) -> c.setRequestProperty(k, v) }
            if (body != null) {
                c.doOutput = true
                c.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val st = c.responseCode
            val stream = if (st >= 400) c.errorStream else c.inputStream
            val text = stream?.use { s -> s.readBytes().let { if (it.size > 4 shl 20) throw IOException("response too large") else String(it, Charsets.UTF_8) } } ?: ""
            return result(st, text)
        } finally {
            c.disconnect()
        }
    }
}
