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
        // v1.8.0: while active, any minute count up to a day; manual only switches it off
        assertEquals(5, acc("""{"refresh":{"active_minutes":5}}""").refresh.activeMinutes)
        assertEquals(1440, acc("""{"refresh":{"active_minutes":99999}}""").refresh.activeMinutes)
        assertEquals(0, acc("""{"refresh":{"manual_only":true,"active_minutes":5}}""").refresh.activeMinutes)
        assertEquals(0, acc("""{"refresh":{}}""").refresh.activeMinutes)
    }

    @Test fun legalOrderKeepsTheLicences() {
        val a = acc("""{"legal":{"hidden":true,"order":["terms","bogus","privacy","terms"],"title_fa":"قوانین","privacy_label_en":"Privacy ‮evil"}}""")
        assertTrue(a.legal.hidden)
        assertEquals(listOf("terms", "privacy", "operator", "notice", "links", "licenses"), a.legal.order)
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
        // v1.8.0: a new revision (older panels' reset) never shows it to a signed-in device
        a = acc("""{"popups":{"welcome":{"enabled":true,"text_fa":"سلام","max_shows":1,"rev":1}}}""")
        assertNull(duePopup(a, 0, false, { shown[it] ?: 0 }, run))
        // a sign-in beyond max_shows (login count 2 > 1) does not show it; 0 = every sign-in
        val second = Parse.account(JSONObject("""{"user":{"username":"u"},"app":{"login_count":2},"settings":{"popups":{$welcome}}}"""))
        assertNull(duePopup(second, 0, true, { 0 }, emptySet()))
        val every = Parse.account(JSONObject("""{"user":{"username":"u"},"app":{"login_count":7},"settings":{"popups":{"welcome":{"enabled":true,"text_fa":"x","max_shows":0}}}}"""))
        assertEquals("welcome", duePopup(every, 0, true, { 0 }, emptySet())?.kind)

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
        assertEquals("update", u.kind); assertTrue(u.required); assertFalse(u.dismissible) // older panel: required = not dismissible
        assertNull(duePopup(acc("""{"popups":{"update":{"enabled":true}}}"""), 0, false, { 0 }, emptySet()))
    }

    /** v1.8.0: "required" and "allow dismiss" are independent; the counter never bypasses a dialog that cannot be closed. */
    @Test fun updateRequiredAndDismissAreIndependent() {
        val newer = BuildConfig.VERSION_CODE + 1
        val up = ""","update":{"version_name":"99.0.0","version_code":$newer,"mandatory":false}"""
        fun upd(req: Boolean, dis: Boolean, max: Int = 1) =
            acc("""{"popups":{"update":{"enabled":true,"required":$req,"allow_dismiss":$dis,"max_shows":$max}}}""", up)
        // optional + dismissible: counted
        upd(false, true).let { a ->
            val d = duePopup(a, 0, false, { 0 }, emptySet())!!
            assertFalse(d.required); assertTrue(d.dismissible)
            assertNull(duePopup(a, 0, false, { 1 }, emptySet()))
            assertFalse(com.vaslid.vpn.update.UpdatePolicy.blocksConnect(a))
        }
        // required + dismissible: due on every start (counter ignored), closable, blocks new connections
        upd(true, true).let { a ->
            val d = duePopup(a, 0, false, { 99 }, emptySet())!!
            assertTrue(d.required); assertTrue(d.dismissible)
            assertNull(duePopup(a, 0, false, { 99 }, setOf(d.key))) // once per app run
            assertTrue(com.vaslid.vpn.update.UpdatePolicy.blocksConnect(a))
        }
        // optional + not dismissible: the counter does not bypass it; connecting stays allowed
        upd(false, false).let { a ->
            val d = duePopup(a, 0, false, { 99 }, emptySet())!!
            assertFalse(d.required); assertFalse(d.dismissible)
            assertFalse(com.vaslid.vpn.update.UpdatePolicy.blocksConnect(a))
        }
        // required + not dismissible
        upd(true, false).let { a ->
            val d = duePopup(a, 0, false, { 99 }, emptySet())!!
            assertTrue(d.required); assertFalse(d.dismissible)
        }
        // a mandatory release is required and not dismissible whatever the dialog says
        val mand = acc("""{"popups":{"update":{"enabled":true,"required":false,"allow_dismiss":true}}}""",
            ""","update":{"version_name":"99.0.0","version_code":$newer,"mandatory":true}""")
        duePopup(mand, 0, false, { 99 }, emptySet())!!.let { assertTrue(it.required); assertFalse(it.dismissible) }
        // nothing newer: no dialog, no block
        val same = acc("""{"popups":{"update":{"enabled":true,"required":true,"allow_dismiss":false}}}""",
            ""","update":{"version_name":"${BuildConfig.VERSION_NAME}","version_code":${BuildConfig.VERSION_CODE},"mandatory":true}""")
        assertNull(duePopup(same, 0, false, { 0 }, emptySet()))
        assertFalse(com.vaslid.vpn.update.UpdatePolicy.blocksConnect(same))
    }

    /** v1.8.0: Legal can drop its shortcut, rename the licence/source items, add links and switch items off. */
    @Test fun legalV180Options() {
        val a = acc("""{"legal":{"hidden":true,"hide_shortcut":true,"desc_fa":"توضیح","licenses_label_en":"Open source","source_label_fa":"کد",
            "links":[{"label_fa":"قوانین","url":"https://x.example/r"},{"label_en":"bad","url":"http://x"},{"url":"https://y.example"}],
            "off":["notice","bogus","licenses"]}}""")
        assertTrue(a.legal.hidden); assertTrue(a.legal.hideShortcut)
        assertEquals("توضیح", a.legal.descFa); assertEquals("Open source", a.legal.licensesEn); assertEquals("کد", a.legal.sourceFa)
        assertEquals(1, a.legal.links.size) // http and label-less links dropped
        assertEquals(setOf("notice", "licenses"), a.legal.off)
        assertFalse(acc("""{"legal":{"hidden":true}}""").legal.hideShortcut) // older panels keep the shortcut
    }
}
