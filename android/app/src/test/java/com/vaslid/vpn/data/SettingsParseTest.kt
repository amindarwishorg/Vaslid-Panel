package com.vaslid.vpn.data

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v1.6.0 panel settings: texts, legal information, the exit IP toggle. */
class SettingsParseTest {
    private fun acc(settings: String) = Parse.account(JSONObject("""{"user":{"username":"u"},"settings":$settings}"""))

    @Test fun olderPanelsSendNothing() {
        val a = acc("""{"version":3}""")
        assertFalse(a.hideExitIp)
        assertTrue(a.texts.isEmpty())
        assertEquals(LegalInfo(), a.legal)
    }

    @Test fun overridesAreCleaned() {
        val a = acc("""{"hide_exit_ip":true,"texts":{
            "connect":{"fa":" وصل شو ","en":"Go"},
            "disconnect":{"en":"100% off"},
            "state_connected":{"en":"line1\nline2"},
            "kill_switch_desc":{"fa":"not customisable"},
            "tab_account":{"en":"${"x".repeat(17)}"}}}""")
        assertTrue(a.hideExitIp)
        assertEquals("وصل شو" to "Go", a.texts["connect"])
        // "%", line breaks, unknown keys and too long texts fall back to the app's own
        assertEquals(setOf("connect"), a.texts.keys)
    }

    @Test fun legalLinksOnlyHttps() {
        val a = acc("""{"legal":{"operator_en":"Example Ltd","privacy_url":"https://example.com/p","terms_url":"javascript:alert(1)","notice_fa":"متن"}}""")
        assertEquals("Example Ltd", a.legal.operatorEn)
        assertEquals("https://example.com/p", a.legal.privacyUrl)
        assertEquals("", a.legal.termsUrl)
        assertEquals("متن", a.legal.noticeFa)
    }
}
