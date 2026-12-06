package com.vaslid.vpn.util

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VersionsTest {
    private val c = 1_001_000L

    @Test fun higherCodeWins() {
        assertTrue(Versions.isNewer(c, "1.1.0", 1_000_000, "1.0.0"))
        assertFalse(Versions.isNewer(1_000_000, "1.0.0", c, "1.1.0"))
    }

    // found while testing app 1.1.0-rc.1: rc.1, rc.2 and 1.1.0 share one code
    @Test fun preReleasesOfOneVersion() {
        assertTrue(Versions.isNewer(c, "1.1.0-rc.2", c, "1.1.0-rc.1"))
        assertTrue(Versions.isNewer(c, "1.1.0", c, "1.1.0-rc.2"))
        assertTrue(Versions.isNewer(c, "1.1.0-rc.10", c, "1.1.0-rc.9"))
        assertFalse(Versions.isNewer(c, "1.1.0-rc.1", c, "1.1.0-rc.2"))
        assertFalse(Versions.isNewer(c, "1.1.0-rc.2", c, "1.1.0"))
        assertFalse(Versions.isNewer(c, "1.1.0", c, "1.1.0"))
        assertFalse(Versions.isNewer(c, "1.1.0-rc.1", c, "1.1.0-rc.1"))
    }

    @Test fun debugSuffixAndOrdering() {
        assertFalse(Versions.isNewer(c, "1.1.0-rc.1", c, "1.1.0-rc.1-debug"))
        assertTrue(Versions.isNewer(c, "1.1.0-rc.1", c, "1.1.0-alpha.3"))
        assertTrue(Versions.isNewer(c, "1.1.0-rc.1.1", c, "1.1.0-rc.1"))
    }
}
