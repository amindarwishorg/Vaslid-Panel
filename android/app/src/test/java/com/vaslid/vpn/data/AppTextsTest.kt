package com.vaslid.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Test

/** v1.8.0: panel texts with placeholders. */
class AppTextsTest {
    @Test fun fillsPlaceholdersInAnyOrder() {
        assertEquals("2 / 1", AppTexts.fill("{2} / {1}", arrayOf(1, 2)))
        assertEquals("↑ 5 MB ↓ ", AppTexts.fill("↑ {1} ↓ {2}", arrayOf("5 MB"))) // a missing value is empty, never a crash
    }

    @Test fun cleanRefusesFormatAndStrayBraces() {
        assertEquals("{1} روز", AppTexts.clean("days_left", " {1} روز "))
        assertEquals("", AppTexts.clean("days_left", "%1\$s days"))
        assertEquals("", AppTexts.clean("connect", "Go {x}"))
        assertEquals("", AppTexts.clean("kill_switch_desc", "anything")) // a fixed warning is not offered
        assertEquals("Ask support first", AppTexts.clean("kill_switch_note", "Ask support first"))
    }
}
