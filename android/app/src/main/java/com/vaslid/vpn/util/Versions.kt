package com.vaslid.vpn.util

/**
 * Release ordering for in-app updates. A pre-release (1.1.0-rc.1) shares the
 * version code of the version it leads to (docs/v1.3.0-plan.md D1), so the
 * code alone cannot move a device from rc.1 to rc.2 or to the stable 1.1.0:
 * with equal codes the version names decide, in semantic-version order
 * (1.1.0-rc.1 < 1.1.0-rc.2 < 1.1.0). Never offers an older or the same build.
 */
object Versions {
    fun isNewer(offeredCode: Long, offeredName: String, myCode: Long, myName: String): Boolean {
        if (offeredCode != myCode) return offeredCode > myCode
        return compareNames(offeredName, myName) > 0
    }

    /** Semantic-version precedence of the pre-release parts; build metadata and a "-debug" suffix of this build are ignored. */
    fun compareNames(a: String, b: String): Int {
        val (ca, pa) = split(a)
        val (cb, pb) = split(b)
        if (ca != cb) return 0 // other core versions: the code decides
        if (pa == pb) return 0
        if (pa.isEmpty()) return 1 // a release ranks above its pre-releases
        if (pb.isEmpty()) return -1
        val xa = pa.split('.')
        val xb = pb.split('.')
        for (i in 0 until minOf(xa.size, xb.size)) {
            val na = xa[i].toLongOrNull()
            val nb = xb[i].toLongOrNull()
            val c = when {
                na != null && nb != null -> na.compareTo(nb)
                na != null -> -1
                nb != null -> 1
                else -> xa[i].compareTo(xb[i])
            }
            if (c != 0) return c
        }
        return xa.size.compareTo(xb.size)
    }

    private fun split(v: String): Pair<String, String> {
        val s = v.trim().substringBefore('+').removeSuffix("-debug")
        return s.substringBefore('-') to (if ('-' in s) s.substringAfter('-') else "")
    }
}
