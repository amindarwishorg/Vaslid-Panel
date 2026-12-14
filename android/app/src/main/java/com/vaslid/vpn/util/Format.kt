package com.vaslid.vpn.util

import java.time.Instant
import java.time.ZoneId
import java.util.Locale

/** Number and date formatting for fa (Persian digits, Jalali) and en. */
object Format {
    private const val FA_DIGITS = "۰۱۲۳۴۵۶۷۸۹"

    /**
     * Left-to-right isolate (U+2066 … U+2069): dates and times keep their
     * order inside right-to-left text.
     */
    fun ltr(s: String): String = "\u2066" + s + "\u2069"

    fun digits(s: String, fa: Boolean): String =
        if (!fa) s else buildString { s.forEach { c -> append(if (c in '0'..'9') FA_DIGITS[c - '0'] else c) } }

    /**
     * Sizes exactly as the subscription page writes them (pagefmt.go):
     * binary values (1 GB = 1024 MB = 2^30 bytes, as the panel counts
     * quota) with the labels the panel uses (B/KB/MB/GB; Persian words and
     * the Persian decimal separator), up to 2 decimals below 10, 1 below
     * 100, trailing zeros dropped.
     */
    fun bytes(n: Long, fa: Boolean): String {
        if (n < 0) return if (fa) "نامحدود" else "Unlimited"
        val units = if (fa) listOf("بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت", "پتابایت")
            else listOf("B", "KB", "MB", "GB", "TB", "PB")
        var v = n.toDouble()
        var i = 0
        while (v >= 1024 && i < units.size - 1) { v /= 1024; i++ }
        val dec = when { i == 0 -> 0; v < 10 -> 2; v < 100 -> 1; else -> 0 }
        var num = "%.${dec}f".format(Locale.US, v)
        if (num.contains('.')) num = num.trimEnd('0').trimEnd('.')
        return if (fa) digits(num, true).replace('.', '٫') + " " + units[i] else "$num ${units[i]}"
    }

    /** Bits per second as megabits (speed test). */
    fun mbps(bitsPerSec: Long, fa: Boolean): String {
        val v = String.format(Locale.US, "%.1f", maxOf(bitsPerSec, 0) / 1_000_000.0)
        return if (fa) digits(v, true).replace('.', '٫') + " مگابیت بر ثانیه" else "$v Mbps"
    }

    fun rate(bps: Long, fa: Boolean): String {
        val b = bytes(maxOf(bps, 0), fa)
        return if (fa) "$b بر ثانیه" else "$b/s"
    }

    /** Date in the device time zone: Jalali (fa, default) or Gregorian. */
    fun date(unix: Long, fa: Boolean, gregorian: Boolean): String {
        val d = Instant.ofEpochSecond(unix).atZone(ZoneId.systemDefault())
        return if (fa && !gregorian) {
            val (y, m, day) = Jalali.fromGregorian(d.year, d.monthValue, d.dayOfMonth)
            ltr(digits("%04d/%02d/%02d %02d:%02d".format(Locale.US, y, m, day, d.hour, d.minute), true))
        } else {
            val t = digits("%04d-%02d-%02d %02d:%02d".format(Locale.US, d.year, d.monthValue, d.dayOfMonth, d.hour, d.minute), fa)
            if (fa) ltr(t) else t
        }
    }

    fun duration(sec: Long, fa: Boolean): String {
        val h = sec / 3600; val m = (sec % 3600) / 60; val s = sec % 60
        val t = digits("%02d:%02d:%02d".format(Locale.US, h, m, s), fa)
        return if (fa) ltr(t) else t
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
