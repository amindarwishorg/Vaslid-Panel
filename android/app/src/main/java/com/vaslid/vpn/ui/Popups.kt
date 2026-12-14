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
import com.vaslid.vpn.update.UpdatePolicy
import com.vaslid.vpn.update.Updater
import kotlinx.coroutines.launch

/** A popup that applies now: its kind, the panel's texts and the per-device counter key. */
internal data class Due(val kind: String, val p: Popup, val key: String, val required: Boolean = false, val dismissible: Boolean = true)

/**
 * Which panel popup applies now (X-12), one at a time, most important
 * first: a required update, then an update, maintenance, welcome. Pure:
 * [shown] = how often this device showed a key, [thisRun] = keys shown in
 * this app run.
 */
internal fun duePopup(a: Account, nowSec: Long, justSignedIn: Boolean, shown: (String) -> Int, thisRun: Set<String>,
                      versionCode: Long = BuildConfig.VERSION_CODE.toLong(), versionName: String = BuildConfig.VERSION_NAME): Due? {
    fun counted(p: Popup, key: String) = key !in thisRun && (p.maxShows == 0 || shown(key) < p.maxShows)
    val st = UpdatePolicy.of(a, nowSec, versionCode, versionName)
    if (st.available) {
        val up = a.update!!
        val p = a.popups["update"]?.takeIf { it.activeAt(nowSec) }
            ?: if (st.required) Popup(true, "", "", "", "", 0, 0, 0, 0, true, false) else null
        if (p != null) {
            val key = "update:${p.rev}:${up.versionCode}"
            // v1.8.0: a dialog that cannot be closed, or a required update, is
            // due on every start whatever the counter says (only a failed
            // attempt closes it, for that run: never a lock-out); otherwise the
            // panel's counter applies
            if (((!st.dismissible || st.required) && key !in thisRun) || counted(p, key))
                return Due("update", p, key, st.required, st.dismissible)
        }
    }
    a.popups["maintenance"]?.takeIf { it.activeAt(nowSec) }?.let { p ->
        val key = "maintenance:${p.rev}"
        if (counted(p, key)) return Due("maintenance", p, key)
    }
    a.popups["welcome"]?.takeIf { it.activeAt(nowSec) }?.let { p ->
        val key = "welcome:${p.rev}"
        // v1.8.0: only right after a sign-in with a login code, while the
        // account's sign-ins (panel counter, kept across reinstalls) are within
        // max_shows; never after an app restart, a refresh or a panel reset
        val ok = justSignedIn && (p.maxShows == 0 || a.loginCount <= p.maxShows)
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
        if (due.kind == "update") txt(R.string.update_available, "update_available", a.update?.versionName ?: "") else ""
    }
    val upd by Updater.status.collectAsStateWithLifecycle()
    val failed = due.kind == "update" && upd is Updater.Status.Failed
    // closable: by the panel's setting, or after a failed attempt (for this run only)
    val closable = due.dismissible || failed
    AlertDialog(
        onDismissRequest = { if (closable) done() },
        properties = DialogProperties(dismissOnBackPress = closable, dismissOnClickOutside = closable),
        modifier = Modifier.testTag("popup_${due.kind}"),
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (text.isNotEmpty()) Text(text)
                if (due.required) Text(txt(R.string.update_required, "update_required"))
                if (due.kind == "update") when (val s = upd) {
                    is Updater.Status.Downloading -> Text(txt(R.string.update_downloading, "update_downloading", com.vaslid.vpn.util.Format.bytes(s.done, fa)), Modifier.testTag("popup_update_progress"))
                    Updater.Status.Verifying -> Text(txt(R.string.update_verifying, "update_verifying"))
                    Updater.Status.Installing -> Text(txt(R.string.update_installing, "update_installing"))
                    is Updater.Status.Failed -> Text(txt(R.string.update_failed, "update_failed", s.code), color = androidx.compose.material3.MaterialTheme.colorScheme.error,
                        modifier = Modifier.testTag("popup_update_failed"))
                    else -> {}
                }
                // fallback when the in-app download cannot work: the subscription page offers the APK
                if (failed && a.subscriptionUrl.isNotEmpty()) TextButton(onClick = {
                    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(a.subscriptionUrl))) }
                }, modifier = Modifier.testTag("popup_update_browser")) { Text(txt(R.string.update_browser, "update_browser")) }
            }
        },
        confirmButton = {
            if (due.kind == "update") {
                val busy = upd is Updater.Status.Downloading || upd == Updater.Status.Verifying || upd == Updater.Status.Installing
                TextButton(enabled = !busy, onClick = {
                    if (BuildConfig.SELF_UPDATE) scope.launch { Updater.run(ctx, vm.session) }
                    else runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + ctx.packageName))) }
                    // a dialog that cannot be closed stays until the new version runs
                    if (due.dismissible && !BuildConfig.SELF_UPDATE) done()
                }, modifier = Modifier.testTag("popup_update_now")) {
                    Text(stringResource(if (!BuildConfig.SELF_UPDATE) R.string.update_open_store else if (failed) R.string.retry else R.string.update_now))
                }
            } else TextButton(onClick = done, modifier = Modifier.testTag("popup_ok")) { Text(txt(R.string.ok, "ok")) }
        },
        dismissButton = if (due.kind == "update" && closable) ({ TextButton(onClick = done, modifier = Modifier.testTag("popup_later")) {
            Text(stringResource(if (due.dismissible) R.string.later else R.string.close)) } }) else null,
    )
}
