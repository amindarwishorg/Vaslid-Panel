package com.vaslid.vpn.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FormatTest {
    private val lri = "⁦"
    private val pdi = "⁩"

    @Test fun bytesEnglishBinaryUnits() {
        assertEquals("0 B", Format.bytes(0, false))
        assertEquals("1.00 KiB", Format.bytes(1024, false))
        assertEquals("792.55 MiB", Format.bytes(831_049_318, false))
        assertEquals("50.00 GiB", Format.bytes(50L shl 30, false))
        assertEquals("Unlimited", Format.bytes(-1, false))
    }

    // RTL: "number unit" stays together and in order (LTR isolate)
    @Test fun bytesPersianIsolated() {
        assertEquals("${lri}۷۹۲.۵۵ MiB$pdi", Format.bytes(831_049_318, true))
        assertEquals("${lri}۲.۸۱ KiB/s$pdi", Format.rate(2877, true))
        assertEquals("2.81 KiB/s", Format.rate(2877, false))
        assertEquals("۰ بایت", Format.bytes(0, true))
        assertEquals("نامحدود", Format.bytes(-1, true))
    }

    @Test fun durationIsolatedInPersian() {
        assertEquals("01:01:05", Format.duration(3665, false))
        assertEquals("${lri}۰۱:۰۱:۰۵$pdi", Format.duration(3665, true))
    }

    @Test fun loginCodeNormalisation() {
        assertEquals("AB3C7K", Format.normalizeCode("ab3-c7k"))
        assertEquals("AB3C7K", Format.normalizeCode(" ab ۳ c ٧ k "))
        assertEquals("ABCDEF", Format.normalizeCode("abcdefgh"))
        assertEquals("", Format.normalizeCode("—"))
    }

    @Test fun persianDigits() {
        assertEquals("۱۲۳۴۵۶۷۸۹۰", Format.digits("1234567890", true))
        assertEquals("v1.0", Format.digits("v1.0", false))
        assertTrue(Format.ltr("x").startsWith(lri))
    }
}
