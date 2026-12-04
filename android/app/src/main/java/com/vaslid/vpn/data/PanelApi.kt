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
 */
class PanelApi(private val base: String) {
    fun get(path: String, bearer: String? = null): JSONObject = call("GET", path, null, bearer)
    fun post(path: String, body: JSONObject? = null, bearer: String? = null): JSONObject = call("POST", path, body, bearer)

    private fun call(method: String, path: String, body: JSONObject?, bearer: String?): JSONObject {
        val c = URL(base + "/api/app/v1" + path).openConnection() as HttpURLConnection
        if (c !is HttpsURLConnection) throw IOException("https required")
        try {
            c.requestMethod = method
            c.connectTimeout = 12_000
            c.readTimeout = 20_000
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.setRequestProperty("Accept", "application/json")
            c.setRequestProperty("User-Agent", "VaslidVPN/${BuildConfig.VERSION_NAME} (Android)")
            c.setRequestProperty("X-Vaslid-App-Version", BuildConfig.VERSION_NAME)
            c.setRequestProperty("X-Vaslid-App-Build", BuildConfig.VERSION_CODE.toString())
            if (bearer != null) c.setRequestProperty("Authorization", "Bearer $bearer")
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val st = c.responseCode
            val stream = if (st >= 400) c.errorStream else c.inputStream
            val text = stream?.use { s -> s.readBytes().let { if (it.size > 4 shl 20) throw IOException("response too large") else String(it, Charsets.UTF_8) } } ?: ""
            val json = try { JSONObject(text) } catch (_: Exception) { JSONObject() }
            if (st >= 400) {
                throw ApiException(st, json.optString("error", "http_$st"), json.optString("message_fa"), json.optString("message_en"))
            }
            return json
        } finally {
            c.disconnect()
        }
    }
}
