package com.vaslid.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Surface
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaslid.vpn.BuildConfig
import com.vaslid.vpn.R
import com.vaslid.vpn.update.Updater
import com.vaslid.vpn.util.Versions
import com.vaslid.vpn.util.Format
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun AccountTab(vm: MainViewModel) {
    val fa = isFa()
    val ctx = LocalContext.current
    val acc by vm.account.collectAsStateWithLifecycle()
    val greg by vm.gregorian.collectAsStateWithLifecycle()
    val offline by vm.offline.collectAsStateWithLifecycle()
    val upd by Updater.status.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var confirm by remember { mutableStateOf(false) }
    val a = acc ?: return Text(txt(R.string.refresh, "refresh"), Modifier.padding(24.dp))

    Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (offline) Text(txt(R.string.offline_data, "offline_data"), color = MaterialTheme.colorScheme.tertiary, style = MaterialTheme.typography.bodySmall)
        (if (fa) a.maintenanceFa else a.maintenanceEn).takeIf { it.isNotBlank() }?.let { Section { Text(it, color = MaterialTheme.colorScheme.tertiary) } }

        // update
        a.update?.takeIf { Versions.isNewer(it.versionCode.toLong(), it.versionName, BuildConfig.VERSION_CODE.toLong(), BuildConfig.VERSION_NAME) }?.let { u ->
            Section(txt(R.string.update_available, "update_available", u.versionName)) {
                if (u.mandatory || a.minVersionCode > BuildConfig.VERSION_CODE) Text(txt(R.string.update_required, "update_required"), color = MaterialTheme.colorScheme.error)
                (if (fa) u.notesFa else u.notesEn).takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                if (!BuildConfig.SELF_UPDATE) Text(txt(R.string.update_play, "update_play"))
                else when (val s = upd) {
                    is Updater.Status.Downloading -> Text(txt(R.string.update_downloading, "update_downloading", Format.bytes(s.done, fa)))
                    Updater.Status.Verifying -> Text(txt(R.string.update_verifying, "update_verifying"))
                    Updater.Status.Installing -> Text(txt(R.string.update_installing, "update_installing"))
                    else -> {
                        if (s is Updater.Status.Failed) Text(txt(R.string.update_failed, "update_failed", s.code), color = MaterialTheme.colorScheme.error)
                        Button(onClick = { scope.launch { Updater.run(ctx, vm.session) } }) { Text(txt(R.string.update_now, "update_now")) }
                    }
                }
            }
        }

        Section(txt(R.string.account_title, "account_title")) {
            Line(txt(R.string.username, "username"), a.username, Modifier.testTag("username"))
            Line(txt(R.string.status, "status"), when {
                a.onHold -> txt(R.string.status_on_hold, "status_on_hold")
                a.status == "active" -> txt(R.string.status_active, "status_active")
                a.status == "limited" -> txt(R.string.status_limited, "status_limited")
                a.status == "expired" -> txt(R.string.status_expired, "status_expired")
                else -> txt(R.string.status_disabled, "status_disabled")
            })
            Line(txt(R.string.expires, "expires"), when {
                a.onHold && a.onHoldDays > 0 -> txt(R.string.on_hold_days, "on_hold_days", Format.digits(a.onHoldDays.toString(), fa))
                a.expireAt == null -> txt(R.string.never, "never")
                else -> {
                    // days from the server's clock, not the phone's
                    val days = maxOf(0L, (a.expireAt - a.serverTime) / 86400)
                    Format.date(a.expireAt, fa, greg) + " · " + txt(R.string.days_left, "days_left", Format.digits(days.toString(), fa))
                }
            })
        }

        Section(txt(R.string.data_usage, "data_usage")) {
            val limit = a.dataLimit
            Text(if (limit > 0) txt(R.string.data_of, "data_of", Format.bytes(a.usedBytes, fa), Format.bytes(limit, fa))
                 else Format.bytes(a.usedBytes, fa) + " · " + txt(R.string.unlimited, "unlimited"))
            if (limit > 0) LinearProgressIndicator(progress = { (a.usedBytes.toFloat() / limit).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
        }

        Section(txt(R.string.devices, "devices")) {
            Text(if (a.maxDevices > 0) txt(R.string.devices_of, "devices_of", Format.digits(a.devices.toString(), fa), Format.digits(a.maxDevices.toString(), fa))
                 else Format.digits(a.devices.toString(), fa))
            Line(txt(R.string.this_device, "this_device"), a.deviceName)
            Text(when (a.confidence) {
                "strongbox" -> stringResource(R.string.confidence_strongbox)
                "tee" -> stringResource(R.string.confidence_tee)
                else -> stringResource(R.string.confidence_software)
            }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        if (a.subscriptionUrl.isNotEmpty()) Section(txt(R.string.subscription_link, "subscription_link")) {
            Text(a.subscriptionUrl, style = MaterialTheme.typography.bodySmall)
            val copied = txt(R.string.copied, "copied")
            TextButton(onClick = {
                ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("subscription", a.subscriptionUrl))
                Toast.makeText(ctx, copied, Toast.LENGTH_SHORT).show()
            }) { Text(txt(R.string.copy, "copy")) }
        }

        Section {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(txt(R.string.calendar, "calendar"), Modifier.weight(1f))
                FilterChip(!greg, { vm.setGregorian(false) }, { Text(stringResource(R.string.calendar_jalali)) })
                FilterChip(greg, { vm.setGregorian(true) }, { Text(stringResource(R.string.calendar_gregorian)) })
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(txt(R.string.language, "language"), Modifier.weight(1f))
                FilterChip(fa, { setLanguage("fa") }, { Text("فارسی") })
                FilterChip(!fa, { setLanguage("en") }, { Text("English") })
            }
        }

        if (a.support.isNotBlank() || a.helpUrl.isNotBlank()) Section(txt(R.string.support, "support")) {
            if (a.support.isNotBlank()) Text(a.support)
            if (a.helpUrl.startsWith("https://")) TextButton(onClick = { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(a.helpUrl))) }) {
                Text(txt(R.string.help, "help"))
            }
        }

        // v1.5.0: the About section as the panel configures it (App
        // Management); the Legal section below is always there: the
        // open-source licences and the source code offer (the strongSwan
        // helper is GPLv2) cannot be removed from the app.
        val ab = a.about
        val open = { u: String -> runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u))) }; Unit }
        if (!ab.hidden) Section(if (ab.hideTitle) null else (if (fa) ab.titleFa else ab.titleEn).ifEmpty { txt(R.string.about_title, "about_title") },
            Modifier.testTag("about")) {
            if (!ab.hideVersion) Line(txt(R.string.version, "version"), "${BuildConfig.VERSION_NAME} (${BuildConfig.FLAVOR})")
            if (!ab.hideBrand) Text((if (fa) ab.brandFa else ab.brandEn).ifEmpty { stringResource(R.string.about_brand_default) },
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("about_brand"))
            if (!ab.hideWebsite && ab.websiteUrl.isNotEmpty()) TextButton(onClick = { open(ab.websiteUrl) }, modifier = Modifier.testTag("about_website")) {
                Text((if (fa) ab.websiteFa else ab.websiteEn).ifEmpty { stringResource(R.string.website) })
            }
            if (!ab.hideSupport && ab.supportUrl.isNotEmpty()) TextButton(onClick = { open(ab.supportUrl) }, modifier = Modifier.testTag("about_support")) {
                Text((if (fa) ab.supportFa else ab.supportEn).ifEmpty { txt(R.string.support, "support") })
            }
            if (!ab.hideSource) TextButton(onClick = { open(ab.sourceUrl.ifEmpty { SOURCE_URL }) }, modifier = Modifier.testTag("source")) {
                Text(txt(R.string.source_code, "source_code"))
            }
            if (!ab.hideLicenses) TextButton(onClick = { scope.launch { vm.notices.value = withContext(Dispatchers.IO) { loadNotices(ctx) } } },
                modifier = Modifier.testTag("licenses")) { Text(stringResource(R.string.licenses)) }
        }
        // v1.7.0 (X-19): the operator orders and names the Legal items and
        // may move the section out of the Account tab; the licences and the
        // source offer then stay one tap away ("Legal and licences" below)
        // v1.8.0: hidden + hide_shortcut removes both from this tab; menu → Legal always has everything
        val lg = a.legal
        val showLicences = { scope.launch { vm.notices.value = withContext(Dispatchers.IO) { loadNotices(ctx) } }; Unit }
        if (!lg.hidden) Section((if (fa) lg.titleFa else lg.titleEn).ifEmpty { txt(R.string.legal_title, "legal_title") }, Modifier.testTag("legal")) {
            LegalItems(a, fa, ab.hidden || ab.hideVersion, false, open, showLicences)
        } else if (!lg.hideShortcut) TextButton(onClick = { vm.legalOpen.value = true }, modifier = Modifier.testTag("legal_more")) { Text(txt(R.string.legal_more, "legal_more")) }

        OutlinedButton(onClick = { confirm = true }, modifier = Modifier.fillMaxWidth().testTag("logout")) { Text(txt(R.string.logout, "logout")) }
    }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text(txt(R.string.logout, "logout")) },
        text = { Text(stringResource(R.string.logout_confirm)) },
        confirmButton = { TextButton(onClick = { confirm = false; vm.logout() }) { Text(txt(R.string.logout, "logout")) } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text(txt(R.string.cancel, "cancel")) } },
    )
}

@Composable
private fun Line(k: String, v: String, modifier: Modifier = Modifier) {
    Row(modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(k, Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(v)
    }
}
