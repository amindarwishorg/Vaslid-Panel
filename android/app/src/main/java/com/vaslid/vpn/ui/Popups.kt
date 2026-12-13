package com.vaslid.vpn.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaslid.vpn.BuildConfig
import com.vaslid.vpn.R
import com.vaslid.vpn.data.Account
import com.vaslid.vpn.data.Popup
import com.vaslid.vpn.update.Updater
import com.vaslid.vpn.util.Versions
import kotlinx.coroutines.launch

/** A popup that applies now: its kind, the panel's texts and the per-device counter key. */
internal data class Due(val kind: String, val p: Popup, val key: String, val required: Boolean = false)

/**
 * Which panel popup applies now (X-12), one at a time, most important
 * first: a required update, then an update, maintenance, welcome. Pure:
 * [shown] = how often this device showed a key, [thisRun] = keys shown in
 * this app run.
 */
internal fun duePopup(a: Account, nowSec: Long, justSignedIn: Boolean, shown: (String) -> Int, thisRun: Set<String>): Due? {
    fun counted(p: Popup, key: String) = key !in thisRun && (p.maxShows == 0 || shown(key) < p.maxShows)
    val up = a.update?.takeIf { Versions.isNewer(it.versionCode, it.versionName, BuildConfig.VERSION_CODE.toLong(), BuildConfig.VERSION_NAME) }
    a.popups["update"]?.takeIf { up != null && it.activeAt(nowSec) }?.let { p ->
        val required = p.required || up!!.mandatory || a.minVersionCode > BuildConfig.VERSION_CODE
        val key = "update:${p.rev}:${up!!.versionCode}"
        // a required update is asked for on every start; dismissing is not offered
        if (required && key !in thisRun || counted(p, key)) return Due("update", p, key, required)
    }
    a.popups["maintenance"]?.takeIf { it.activeAt(nowSec) }?.let { p ->
        val key = "maintenance:${p.rev}"
        if (counted(p, key)) return Due("maintenance", p, key)
    }
    a.popups["welcome"]?.takeIf { it.activeAt(nowSec) }?.let { p ->
        val key = "welcome:${p.rev}"
        // after a sign-in while the account's sign-ins (panel counter, kept
        // across reinstalls) are within max_shows; after a reset (new
        // revision) once on every device
        val ok = if (justSignedIn) p.maxShows == 0 || a.loginCount <= p.maxShows else p.rev > 0 && shown(key) == 0
        if (ok && key !in thisRun) return Due("welcome", p, key)
    }
    return null
}

@Composable
fun PopupHost(vm: MainViewModel) {
    val acc by vm.account.collectAsStateWithLifecycle()
    val just by vm.justSignedIn.collectAsStateWithLifecycle()
    var tick by remember { mutableIntStateOf(0) } // re-evaluates after a dismiss
    val a = acc ?: return
    val fa = isFa()
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    @Suppress("UNUSED_EXPRESSION") tick
    // the panel's clock (dates are the panel's): the phone's minus the skew measured at fetch
    val due = duePopup(a, System.currentTimeMillis() / 1000 - a.clockSkew, just, vm.session::popupShown, vm.popupsThisRun) ?: run {
        if (just) vm.justSignedIn.value = false
        return
    }
    val done: () -> Unit = {
        vm.popupsThisRun += due.key
        vm.session.markPopupShown(due.key)
        if (due.kind == "welcome") vm.justSignedIn.value = false
        tick++
    }
    val p = due.p
    val title = (if (fa) p.titleFa else p.titleEn).ifEmpty { if (fa) p.titleEn else p.titleFa }.ifEmpty {
        stringResource(when (due.kind) { "update" -> R.string.popup_update_title; "maintenance" -> R.string.popup_maintenance_title; else -> R.string.popup_welcome_title })
    }
    val text = (if (fa) p.textFa else p.textEn).ifEmpty { if (fa) p.textEn else p.textFa }.ifEmpty {
        if (due.kind == "update") stringResource(R.string.update_available, a.update?.versionName ?: "") else ""
    }
    AlertDialog(
        onDismissRequest = { if (!due.required) done() },
        properties = DialogProperties(dismissOnBackPress = !due.required, dismissOnClickOutside = !due.required),
        modifier = Modifier.testTag("popup_${due.kind}"),
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (text.isNotEmpty()) Text(text)
                if (due.required) Text(stringResource(R.string.update_required))
            }
        },
        confirmButton = {
            if (due.kind == "update") TextButton(onClick = {
                if (BuildConfig.SELF_UPDATE) scope.launch { Updater.run(ctx, vm.session) }
                else runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + ctx.packageName))) }
                // a required update stays on screen until the new version runs
                if (!due.required) done()
            }, modifier = Modifier.testTag("popup_update_now")) { Text(stringResource(if (BuildConfig.SELF_UPDATE) R.string.update_now else R.string.update_open_store)) }
            else TextButton(onClick = done, modifier = Modifier.testTag("popup_ok")) { Text(stringResource(R.string.ok)) }
        },
        dismissButton = if (due.kind == "update" && !due.required) ({ TextButton(onClick = done, modifier = Modifier.testTag("popup_later")) { Text(stringResource(R.string.later)) } }) else null,
    )
}
