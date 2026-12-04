package com.vaslid.vpn.util

import org.junit.Assert.assertEquals
import org.junit.Test

class JalaliTest {
    @Test fun knownDates() {
        assertEquals(Triple(1403, 1, 1), Jalali.fromGregorian(2024, 3, 20)) // Nowruz 1403
        assertEquals(Triple(1404, 1, 1), Jalali.fromGregorian(2025, 3, 21)) // Nowruz 1404
        assertEquals(Triple(1405, 9, 13), Jalali.fromGregorian(2026, 12, 4))
        assertEquals(Triple(1348, 10, 11), Jalali.fromGregorian(1970, 1, 1))
    }

    // 1403 is a Jalali leap year: Esfand has 30 days
    @Test fun leapYears() {
        assertEquals(Triple(1403, 12, 30), Jalali.fromGregorian(2025, 3, 20))
        assertEquals(Triple(1402, 12, 29), Jalali.fromGregorian(2024, 3, 19))
        assertEquals(Triple(1402, 12, 10), Jalali.fromGregorian(2024, 2, 29)) // Gregorian leap day
    }
}
