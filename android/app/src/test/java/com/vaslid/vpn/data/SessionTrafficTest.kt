package com.vaslid.vpn.data

import com.vaslid.vpn.vpn.SessionTraffic
import org.junit.Assert.assertEquals
import org.junit.Test

/** v1.8.0: session totals across rekey, reconnect and switch: no reset, no double count. */
class SessionTrafficTest {
    @Test fun totalsSurviveRestartsAndSwitches() {
        val t = SessionTraffic()
        t.reading(100, 1000)
        var r = t.reading(300, 5000)            // a rekey: the engine keeps counting
        assertEquals(300L, r.up); assertEquals(5000L, r.down); assertEquals(4000L, r.downRate)
        r = t.reading(50, 200)                   // the engine restarted unnoticed (reconnect)
        assertEquals(350L, r.up); assertEquals(5200L, r.down)
        t.fold()                                 // a switch to another server
        r = t.reading(10, 100)
        assertEquals(360L, r.up); assertEquals(5300L, r.down); assertEquals(100L, r.downRate)
        t.fold(); t.fold()                       // folding twice adds nothing
        r = t.reading(0, 0)
        assertEquals(360L, r.up); assertEquals(5300L, r.down)
        t.reset()                                // a new session
        assertEquals(0L, t.reading(0, 0).down)
    }
}
