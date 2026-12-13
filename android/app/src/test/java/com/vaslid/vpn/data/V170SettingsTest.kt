package com.vaslid.vpn.data

import com.vaslid.vpn.BuildConfig
import com.vaslid.vpn.ui.duePopup
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v1.7.0 panel settings: refresh policy, popups, hidden unsupported endpoints, Legal options. */
class V170SettingsTest {
    private fun acc(settings: String, top: String = "") =
        Parse.account(JSONObject("""{"user":{"username":"u"},"app":{"login_count":1},"settings":$settings$top}"""))

    @Test fun olderPanelsKeepTheOldBehaviour() {
        val a = acc("""{"version":3}""")
        assertTrue(a.refresh.onOpen)
        assertEquals(0, a.refresh.periodicMinutes)
        assertTrue(a.popups.isEmpty())
        assertFalse(a.hideUnsupported)
        assertEquals(LEGAL_ITEMS, a.legal.order)
        assertFalse(a.legal.hidden)
    }

    @Test fun refreshPolicy() {
        assertFalse(acc("""{"refresh":{"manual_only":true,"interval_minutes":60}}""").refresh.onOpen)
        assertEquals(0, acc("""{"refresh":{"manual_only":true,"interval_minutes":60}}""").refresh.periodicMinutes)
        assertEquals(0, acc("""{"refresh":{"interval_minutes":5}}""").refresh.periodicMinutes)
        assertEquals(360, acc("""{"refresh":{"interval_minutes":360,"skip_on_open":true}}""").refresh.periodicMinutes)
        assertFalse(acc("""{"refresh":{"skip_on_open":true}}""").refresh.onOpen)
        assertEquals(7L, acc("{}", ""","refresh_rev":7""").refreshRev)
    }

    @Test fun legalOrderKeepsTheLicences() {
        val a = acc("""{"legal":{"hidden":true,"order":["terms","bogus","privacy","terms"],"title_fa":"قوانین","privacy_label_en":"Privacy ‮evil"}}""")
        assertTrue(a.legal.hidden)
        assertEquals(listOf("terms", "privacy", "operator", "notice", "licenses"), a.legal.order)
        assertEquals("قوانین", a.legal.titleFa)
        assertEquals("", a.legal.privacyEn) // bidi override refused
    }

    @Test fun popupRules() {
        val shown = mutableMapOf<String, Int>()
        val run = mutableSetOf<String>()
        val welcome = """"welcome":{"enabled":true,"text_fa":"سلام","max_shows":1,"rev":0}"""
        var a = acc("""{"popups":{$welcome}}""")
        // after sign-in, login count 1 <= 1
        assertEquals("welcome", duePopup(a, 0, true, { shown[it] ?: 0 }, run)?.kind)
        // not on a later app start (no reset)
        assertNull(duePopup(a, 0, false, { shown[it] ?: 0 }, run))
        // a reset (rev 1) shows it once more on every device
        a = acc("""{"popups":{"welcome":{"enabled":true,"text_fa":"سلام","max_shows":1,"rev":1}}}""")
        val d = duePopup(a, 0, false, { shown[it] ?: 0 }, run)!!
        shown[d.key] = 1; run += d.key
        assertNull(duePopup(a, 0, false, { shown[it] ?: 0 }, run))

        // maintenance within its dates, 0 = every app run but once per run
        val m = """{"popups":{"maintenance":{"enabled":true,"text_en":"x","max_shows":0,"from":100,"until":200}}}"""
        a = acc(m)
        assertNull(duePopup(a, 99, false, { 0 }, emptySet()))
        assertEquals("maintenance", duePopup(a, 150, false, { 5 }, emptySet())?.kind)
        assertNull(duePopup(a, 150, false, { 5 }, setOf("maintenance:0")))
        assertNull(duePopup(a, 200, false, { 0 }, emptySet()))

        // update: only when a newer version is offered; required = not dismissable, first in line
        val newer = BuildConfig.VERSION_CODE + 1
        val up = """"update":{"version_name":"99.0.0","version_code":$newer,"mandatory":false}"""
        a = acc("""{"popups":{"update":{"enabled":true,"required":true,"max_shows":1},${m.removePrefix("{\"popups\":{").removeSuffix("}}")}}}""", ",$up")
        val u = duePopup(a, 150, false, { 9 }, emptySet())!!
        assertEquals("update", u.kind); assertTrue(u.required)
        assertNull(duePopup(acc("""{"popups":{"update":{"enabled":true}}}"""), 0, false, { 0 }, emptySet()))
    }
}
