package com.vaslid.vpn.update

import com.vaslid.vpn.BuildConfig
import com.vaslid.vpn.data.Account
import com.vaslid.vpn.util.Versions

/**
 * The panel's update rules for this installed version (v1.8.0). Two
 * independent settings of the update dialog: "required" (this version
 * starts no new VPN connection; a running one is never cut for it) and
 * "allow dismiss" (the dialog can be closed). A release marked mandatory or
 * a minimum version above ours is required and not dismissible.
 */
object UpdatePolicy {
    data class State(val available: Boolean, val required: Boolean, val dismissible: Boolean)

    fun of(a: Account?, nowSec: Long = System.currentTimeMillis() / 1000 - (a?.clockSkew ?: 0),
           versionCode: Long = BuildConfig.VERSION_CODE.toLong(), versionName: String = BuildConfig.VERSION_NAME): State {
        val up = a?.update?.takeIf { Versions.isNewer(it.versionCode, it.versionName, versionCode, versionName) }
            ?: return State(false, false, true)
        val p = a.popups["update"]
        val belowMin = a.minVersionCode > versionCode
        val hard = up.mandatory || belowMin
        val popupOn = p != null && p.activeAt(nowSec)
        val required = hard || (popupOn && p!!.required)
        val dismissible = !hard && (!popupOn || p!!.allowDismiss)
        return State(true, required, dismissible)
    }

    /** New connections are refused only when an installable update is required. */
    fun blocksConnect(a: Account?): Boolean = of(a).required
}
