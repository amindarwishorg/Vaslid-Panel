package com.vaslid.vpn.data

import android.content.Context
import android.net.Uri
import org.json.JSONObject
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The panel this app belongs to.
 *
 * Direct downloads carry the panel address in the APK Signing Block (an
 * ID-value pair "VSLD" added by the panel when serving the file; outside the
 * signed content, so the signature stays valid). Play builds and APKs from
 * elsewhere get it from a pairing link (vaslid://pair?panel=…&code=…) or the
 * user types it. Only https addresses are accepted.
 */
data class PanelInfo(val base: String, val name: String = "", val source: String)

object Bootstrap {
    private const val STAMP_ID = 0x56534c44
    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    fun fromApk(ctx: Context): PanelInfo? = try {
        readStamp(ctx.applicationInfo.sourceDir)?.let { parse(String(it, Charsets.UTF_8)) }
    } catch (_: Exception) {
        null
    }

    fun parse(json: String): PanelInfo? {
        val o = JSONObject(json)
        if (o.optInt("v") != 1) return null
        val base = normalizeBase(o.optString("panel")) ?: return null
        return PanelInfo(base, o.optString("name").take(40), "apk")
    }

    /** vaslid://pair?panel=https://…&code=ABC234 → (panel, code). */
    fun fromLink(uri: Uri): Pair<PanelInfo?, String?> {
        if (uri.scheme != "vaslid" || uri.host != "pair") return null to null
        val p = uri.getQueryParameter("panel")?.let { normalizeBase(it) }?.let { PanelInfo(it, source = "link") }
        return p to uri.getQueryParameter("code")
    }

    /** https://host[:port] without path; null for anything else. */
    fun normalizeBase(input: String): String? {
        var s = input.trim().trimEnd('/')
        if (s.isEmpty()) return null
        if (!s.contains("://")) s = "https://$s"
        val u = try { Uri.parse(s) } catch (_: Exception) { return null }
        if (u.scheme != "https" || u.host.isNullOrEmpty() || u.userInfo != null) return null
        if (!(u.path.isNullOrEmpty() || u.path == "/")) return null
        val host = u.host!!
        if (!Regex("^[A-Za-z0-9.-]{1,253}$").matches(host) && !host.contains(':')) return null
        return if (u.port > 0 && u.port != 443) "https://$host:${u.port}" else "https://$host"
    }

    /** Reads the VSLD pair from an APK file (null when absent). */
    fun readStamp(path: String): ByteArray? {
        RandomAccessFile(path, "r").use { f ->
            val len = f.length()
            // End of central directory: last 22..65557 bytes
            val tailLen = minOf(len, 65557L).toInt()
            val tail = ByteArray(tailLen)
            f.seek(len - tailLen); f.readFully(tail)
            var eocd = -1
            for (i in tailLen - 22 downTo 0) {
                if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4b.toByte() && tail[i + 2] == 5.toByte() && tail[i + 3] == 6.toByte()) { eocd = i; break }
            }
            if (eocd < 0) return null
            val cdOff = ByteBuffer.wrap(tail, eocd + 16, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xffffffffL
            if (cdOff < 32 || cdOff > len) return null
            val foot = ByteArray(24)
            f.seek(cdOff - 24); f.readFully(foot)
            if (!foot.copyOfRange(8, 24).contentEquals(MAGIC)) return null
            val size = ByteBuffer.wrap(foot, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
            if (size < 24 || size > cdOff - 8 || size > 16L shl 20) return null
            val start = cdOff - size - 8
            val block = ByteArray((size - 24).toInt())
            f.seek(start + 8); f.readFully(block)
            val b = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
            while (b.remaining() >= 12) {
                val l = b.long
                if (l < 4 || l > b.remaining()) return null
                val id = b.int
                val v = ByteArray((l - 4).toInt()); b.get(v)
                if (id == STAMP_ID) return v
            }
            return null
        }
    }
}
