package com.vaslid.vpn.util

import java.time.Instant
import java.time.ZoneId
import java.util.Locale

/** Number and date formatting for fa (Persian digits, Jalali) and en. */
object Format {
    private const val FA_DIGITS = "۰۱۲۳۴۵۶۷۸۹"

    fun digits(s: String, fa: Boolean): String =
        if (!fa) s else buildString { s.forEach { c -> append(if (c in '0'..'9') FA_DIGITS[c - '0'] else c) } }

    /** Binary units (KiB/MiB/GiB), as the panel counts quota. */
    fun bytes(n: Long, fa: Boolean): String {
        if (n < 0) return if (fa) "نامحدود" else "Unlimited"
        val units = if (fa) listOf("بایت", "KiB", "MiB", "GiB", "TiB") else listOf("B", "KiB", "MiB", "GiB", "TiB")
        var v = n.toDouble()
        var i = 0
        while (v >= 1024 && i < units.size - 1) { v /= 1024; i++ }
        val num = if (i == 0) "%d".format(Locale.US, n) else "%.2f".format(Locale.US, v)
        return digits(num, fa) + " " + units[i]
    }

    fun rate(bps: Long, fa: Boolean): String = bytes(bps, fa) + "/s"

    /** Date in the device time zone: Jalali (fa, default) or Gregorian. */
    fun date(unix: Long, fa: Boolean, gregorian: Boolean): String {
        val d = Instant.ofEpochSecond(unix).atZone(ZoneId.systemDefault())
        return if (fa && !gregorian) {
            val (y, m, day) = Jalali.fromGregorian(d.year, d.monthValue, d.dayOfMonth)
            digits("%04d/%02d/%02d %02d:%02d".format(Locale.US, y, m, day, d.hour, d.minute), true)
        } else {
            digits("%04d-%02d-%02d %02d:%02d".format(Locale.US, d.year, d.monthValue, d.dayOfMonth, d.hour, d.minute), fa)
        }
    }

    fun duration(sec: Long, fa: Boolean): String {
        val h = sec / 3600; val m = (sec % 3600) / 60; val s = sec % 60
        return digits("%02d:%02d:%02d".format(Locale.US, h, m, s), fa)
    }

    /** Login codes: Persian/Arabic digits → ASCII, separators removed, upper case. */
    fun normalizeCode(s: String): String = buildString {
        for (c in s) {
            val ascii = when (c) {
                in '۰'..'۹' -> '0' + (c - '۰')
                in '٠'..'٩' -> '0' + (c - '٠')
                else -> c
            }
            if (ascii.isLetterOrDigit() && ascii.code < 128) append(ascii.uppercaseChar())
        }
    }.take(6)
}
