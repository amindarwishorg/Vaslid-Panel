package com.vaslid.vpn.data

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/** The refresh decision (ConnectionManager.reconcile): restart only when the connection parameters changed. */
class EndpointTest {
    private fun ep(o: JSONObject) = Parse.config(JSONObject().put("endpoints", org.json.JSONArray().put(o))).endpoints[0]
    private fun base() = JSONObject("""{"id":48,"protocol":"xray","engine":"xray","remark":"ded1 · a","address":"tun.example.com","port":20001,
        "node_name":"aws","country":"US","city":"San Jose","access":"dedicated","variant":"vless · reality","security_class":"reality",
        "outbound":{"protocol":"vless","settings":{"vnext":[{"address":"tun.example.com","port":20001,"users":[{"id":"u-1"}]}]}}}""")

    @Test fun displayChangesKeepTheKey() {
        val a = ep(base())
        val b = ep(base().put("remark", "ded1 · renamed").put("city", "Los Angeles").put("access", "public").put("variant", "x"))
        assertEquals(a.connKey, b.connKey)
    }

    @Test fun keyOrderDoesNotMatter() {
        val o = base()
        val reordered = JSONObject()
        o.keys().asSequence().toList().reversed().forEach { reordered.put(it, o.get(it)) }
        assertEquals(ep(o).connKey, ep(reordered).connKey)
    }

    @Test fun connectionChangesChangeTheKey() {
        val a = ep(base())
        val creds = base(); creds.getJSONObject("outbound").getJSONObject("settings").getJSONArray("vnext").getJSONObject(0)
            .getJSONArray("users").getJSONObject(0).put("id", "u-2")
        assertNotEquals(a.connKey, ep(creds).connKey)
        assertNotEquals(a.connKey, ep(base().put("port", 20002)).connKey)
        assertNotEquals(a.connKey, ep(base().put("address", "other.example.com")).connKey)
    }
}
