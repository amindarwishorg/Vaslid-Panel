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
    var notices by remember { mutableStateOf<List<String>?>(null) }
    val a = acc ?: return Text(stringResource(R.string.refresh), Modifier.padding(24.dp))

    Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (offline) Text(stringResource(R.string.offline_data), color = MaterialTheme.colorScheme.tertiary, style = MaterialTheme.typography.bodySmall)
        (if (fa) a.maintenanceFa else a.maintenanceEn).takeIf { it.isNotBlank() }?.let { Section { Text(it, color = MaterialTheme.colorScheme.tertiary) } }

        // update
        a.update?.takeIf { Versions.isNewer(it.versionCode.toLong(), it.versionName, BuildConfig.VERSION_CODE.toLong(), BuildConfig.VERSION_NAME) }?.let { u ->
            Section(stringResource(R.string.update_available, u.versionName)) {
                if (u.mandatory || a.minVersionCode > BuildConfig.VERSION_CODE) Text(stringResource(R.string.update_required), color = MaterialTheme.colorScheme.error)
                (if (fa) u.notesFa else u.notesEn).takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                if (!BuildConfig.SELF_UPDATE) Text(stringResource(R.string.update_play))
                else when (val s = upd) {
                    is Updater.Status.Downloading -> Text(stringResource(R.string.update_downloading, Format.bytes(s.done, fa)))
                    Updater.Status.Verifying -> Text(stringResource(R.string.update_verifying))
                    Updater.Status.Installing -> Text(stringResource(R.string.update_installing))
                    else -> {
                        if (s is Updater.Status.Failed) Text(stringResource(R.string.update_failed, s.code), color = MaterialTheme.colorScheme.error)
                        Button(onClick = { scope.launch { Updater.run(ctx, vm.session) } }) { Text(stringResource(R.string.update_now)) }
                    }
                }
            }
        }

        Section(txt(R.string.account_title, "account_title")) {
            Line(stringResource(R.string.username), a.username, Modifier.testTag("username"))
            Line(stringResource(R.string.status), when {
                a.onHold -> stringResource(R.string.status_on_hold)
                a.status == "active" -> stringResource(R.string.status_active)
                a.status == "limited" -> stringResource(R.string.status_limited)
                a.status == "expired" -> stringResource(R.string.status_expired)
                else -> stringResource(R.string.status_disabled)
            })
            Line(stringResource(R.string.expires), when {
                a.onHold && a.onHoldDays > 0 -> stringResource(R.string.on_hold_days, Format.digits(a.onHoldDays.toString(), fa))
                a.expireAt == null -> stringResource(R.string.never)
                else -> {
                    // days from the server's clock, not the phone's
                    val days = maxOf(0L, (a.expireAt - a.serverTime) / 86400)
                    Format.date(a.expireAt, fa, greg) + " · " + stringResource(R.string.days_left, Format.digits(days.toString(), fa))
                }
            })
        }

        Section(stringResource(R.string.data_usage)) {
            val limit = a.dataLimit
            Text(if (limit > 0) stringResource(R.string.data_of, Format.bytes(a.usedBytes, fa), Format.bytes(limit, fa))
                 else Format.bytes(a.usedBytes, fa) + " · " + stringResource(R.string.unlimited))
            if (limit > 0) LinearProgressIndicator(progress = { (a.usedBytes.toFloat() / limit).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
        }

        Section(stringResource(R.string.devices)) {
            Text(if (a.maxDevices > 0) stringResource(R.string.devices_of, Format.digits(a.devices.toString(), fa), Format.digits(a.maxDevices.toString(), fa))
                 else Format.digits(a.devices.toString(), fa))
            Line(stringResource(R.string.this_device), a.deviceName)
            Text(when (a.confidence) {
                "strongbox" -> stringResource(R.string.confidence_strongbox)
                "tee" -> stringResource(R.string.confidence_tee)
                else -> stringResource(R.string.confidence_software)
            }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        if (a.subscriptionUrl.isNotEmpty()) Section(stringResource(R.string.subscription_link)) {
            Text(a.subscriptionUrl, style = MaterialTheme.typography.bodySmall)
            val copied = stringResource(R.string.copied)
            TextButton(onClick = {
                ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("subscription", a.subscriptionUrl))
                Toast.makeText(ctx, copied, Toast.LENGTH_SHORT).show()
            }) { Text(stringResource(R.string.copy)) }
        }

        Section {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.calendar), Modifier.weight(1f))
                FilterChip(!greg, { vm.setGregorian(false) }, { Text(stringResource(R.string.calendar_jalali)) })
                FilterChip(greg, { vm.setGregorian(true) }, { Text(stringResource(R.string.calendar_gregorian)) })
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.language), Modifier.weight(1f))
                FilterChip(fa, { setLanguage("fa") }, { Text("فارسی") })
                FilterChip(!fa, { setLanguage("en") }, { Text("English") })
            }
        }

        if (a.support.isNotBlank() || a.helpUrl.isNotBlank()) Section(stringResource(R.string.support)) {
            if (a.support.isNotBlank()) Text(a.support)
            if (a.helpUrl.startsWith("https://")) TextButton(onClick = { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(a.helpUrl))) }) {
                Text(stringResource(R.string.help))
            }
        }

        // v1.5.0: the About section as the panel configures it (App
        // Management); the Legal section below is always there: the
        // open-source licences and the source code offer (the strongSwan
        // helper is GPLv2) cannot be removed from the app.
        val ab = a.about
        val open = { u: String -> runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u))) }; Unit }
        if (!ab.hidden) Section(if (ab.hideTitle) null else (if (fa) ab.titleFa else ab.titleEn).ifEmpty { stringResource(R.string.about_title) },
            Modifier.testTag("about")) {
            if (!ab.hideVersion) Line(stringResource(R.string.version), "${BuildConfig.VERSION_NAME} (${BuildConfig.FLAVOR})")
            if (!ab.hideBrand) Text((if (fa) ab.brandFa else ab.brandEn).ifEmpty { stringResource(R.string.about_brand_default) },
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("about_brand"))
            if (!ab.hideWebsite && ab.websiteUrl.isNotEmpty()) TextButton(onClick = { open(ab.websiteUrl) }, modifier = Modifier.testTag("about_website")) {
                Text((if (fa) ab.websiteFa else ab.websiteEn).ifEmpty { stringResource(R.string.website) })
            }
            if (!ab.hideSupport && ab.supportUrl.isNotEmpty()) TextButton(onClick = { open(ab.supportUrl) }, modifier = Modifier.testTag("about_support")) {
                Text((if (fa) ab.supportFa else ab.supportEn).ifEmpty { stringResource(R.string.support) })
            }
            if (!ab.hideSource) TextButton(onClick = { open(ab.sourceUrl.ifEmpty { SOURCE_URL }) }, modifier = Modifier.testTag("source")) {
                Text(stringResource(R.string.source_code))
            }
            if (!ab.hideLicenses) TextButton(onClick = { scope.launch { notices = withContext(Dispatchers.IO) { loadNotices(ctx) } } },
                modifier = Modifier.testTag("licenses")) { Text(stringResource(R.string.licenses)) }
        }
        Section(stringResource(R.string.legal_title), Modifier.testTag("legal")) {
            if (ab.hidden || ab.hideVersion) Line(stringResource(R.string.version), BuildConfig.VERSION_NAME)
            TextButton(onClick = { scope.launch { notices = withContext(Dispatchers.IO) { loadNotices(ctx) } } },
                modifier = Modifier.testTag("legal_licenses")) { Text(stringResource(R.string.licenses)) }
            TextButton(onClick = { open(SOURCE_URL) }, modifier = Modifier.testTag("legal_source")) { Text(stringResource(R.string.source_code_official)) }
            Text(stringResource(R.string.about_legal_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            // v1.6.0: the operator's legal information (panel); added to, never replacing, the above
            val lg = a.legal
            (if (fa) lg.operatorFa else lg.operatorEn).ifEmpty { if (fa) lg.operatorEn else lg.operatorFa }.takeIf { it.isNotEmpty() }?.let {
                Line(stringResource(R.string.legal_operator), it)
            }
            if (lg.privacyUrl.isNotEmpty()) TextButton(onClick = { open(lg.privacyUrl) }, modifier = Modifier.testTag("legal_privacy")) { Text(stringResource(R.string.legal_privacy)) }
            if (lg.termsUrl.isNotEmpty()) TextButton(onClick = { open(lg.termsUrl) }, modifier = Modifier.testTag("legal_terms")) { Text(stringResource(R.string.legal_terms)) }
            (if (fa) lg.noticeFa else lg.noticeEn).ifEmpty { if (fa) lg.noticeEn else lg.noticeFa }.takeIf { it.isNotEmpty() }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("legal_notice"))
            }
        }

        OutlinedButton(onClick = { confirm = true }, modifier = Modifier.fillMaxWidth().testTag("logout")) { Text(stringResource(R.string.logout)) }
    }
    notices?.let { paras ->
        Dialog(onDismissRequest = { notices = null }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(Modifier.fillMaxSize().padding(12.dp), shape = MaterialTheme.shapes.medium) {
                Column(Modifier.padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.licenses), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                        TextButton(onClick = { notices = null }) { Text(stringResource(R.string.close)) }
                    }
                    // license texts are English: shown left to right whatever the UI language
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        LazyColumn(Modifier.weight(1f).testTag("licenses_text")) {
                            items(paras) { p ->
                                Text(p, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp,
                                    style = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                                    modifier = Modifier.padding(bottom = 8.dp))
                            }
                        }
                    }
                }
            }
        }
    }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text(stringResource(R.string.logout)) },
        text = { Text(stringResource(R.string.logout_confirm)) },
        confirmButton = { TextButton(onClick = { confirm = false; vm.logout() }) { Text(stringResource(R.string.logout)) } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text(stringResource(R.string.cancel)) } },
    )
}

/** Third-party notices (generated at build time, scripts/android/notices.sh), by paragraph. */
private const val SOURCE_URL = "https://github.com/amindarwishorg/Vaslid-Panel"

private fun loadNotices(ctx: android.content.Context): List<String> = try {
    ctx.assets.open("third_party_notices.txt").bufferedReader().use { it.readText() }
        .split(Regex("\n\\s*\n")).map { it.trimEnd() }.filter { it.isNotBlank() }
} catch (_: Exception) {
    listOf("Notices not available in this build. Source and licences: https://github.com/amindarwishorg/Vaslid-Panel")
}

@Composable
private fun Line(k: String, v: String, modifier: Modifier = Modifier) {
    Row(modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(k, Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(v)
    }
}
