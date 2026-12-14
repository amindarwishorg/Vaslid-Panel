package com.vaslid.vpn.vpn

/**
 * The traffic of one VPN session as the user sees it (v1.2.0, a class since
 * v1.8.0). Engines count from their own start; a rekey keeps counting, an
 * engine restart (reconnect, a switch to another server) starts again from
 * zero: [fold] carries the finished run into the session total, so totals
 * never reset within a session and nothing is counted twice. Display only:
 * the quota is the server's accounting.
 */
class SessionTraffic {
    data class Reading(val up: Long, val down: Long, val upRate: Long, val downRate: Long)

    private var accUp = 0L
    private var accDown = 0L
    private var runUp = 0L
    private var runDown = 0L
    private var lastUp = 0L
    private var lastDown = 0L

    /** A new session. */
    fun reset() { accUp = 0; accDown = 0; runUp = 0; runDown = 0; lastUp = 0; lastDown = 0 }

    /** The current engine run ended (its last reading is kept in the total). */
    fun fold() { accUp += runUp; accDown += runDown; runUp = 0; runDown = 0; lastUp = 0; lastDown = 0 }

    /** One reading of the running engine's counters (since its start); rates are per reading. */
    fun reading(up: Long, down: Long): Reading {
        if (up < runUp || down < runDown) fold() // the engine restarted between two readings
        runUp = up; runDown = down
        val r = Reading(accUp + up, accDown + down, maxOf(0L, up - lastUp), maxOf(0L, down - lastDown))
        lastUp = up; lastDown = down
        return r
    }
}
