package com.vaslid.vpn.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FormatTest {
    private val lri = "⁦"
    private val pdi = "⁩"

    // same text as the subscription page (internal/subscription pagefmt.go,
    // TestPageBytes): binary values, panel labels
    @Test fun bytesEnglishLikeSubscriptionPage() {
        assertEquals("0 B", Format.bytes(0, false))
        assertEquals("1 KB", Format.bytes(1024, false))
        assertEquals("793 MB", Format.bytes(831_049_318, false))
        assertEquals("3.25 GB", Format.bytes(3_489_660_928, false))
        assertEquals("50 GB", Format.bytes(50L shl 30, false))
        assertEquals("12.5 MB", Format.bytes(13_107_200, false))
        assertEquals("Unlimited", Format.bytes(-1, false))
    }

    @Test fun bytesPersianLikeSubscriptionPage() {
        assertEquals("۷۹۳ مگابایت", Format.bytes(831_049_318, true))
        assertEquals("۳٫۲۵ گیگابایت", Format.bytes(3_489_660_928, true))
        assertEquals("۲٫۸۱ کیلوبایت بر ثانیه", Format.rate(2877, true))
        assertEquals("2.81 KB/s", Format.rate(2877, false))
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
