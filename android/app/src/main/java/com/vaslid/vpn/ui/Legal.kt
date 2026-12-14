package com.vaslid.vpn.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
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
import com.vaslid.vpn.data.Account
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal const val SOURCE_URL = "https://github.com/amindarwishorg/Vaslid-Panel"

/** Third-party notices (generated at build time, scripts/android/notices.sh), by paragraph. */
internal fun loadNotices(ctx: android.content.Context): List<String> = try {
    ctx.assets.open("third_party_notices.txt").bufferedReader().use { it.readText() }
        .split(Regex("\n\\s*\n")).map { it.trimEnd() }.filter { it.isNotBlank() }
} catch (_: Exception) {
    listOf("Notices not available in this build. Source and licences: $SOURCE_URL")
}

/**
 * The Legal items in the panel's order (v1.8.0: optional items can be
 * switched off, extra links, names of the licence and source items). With
 * [full] (the menu's Legal page) the licences, the official source and the
 * licence note are always listed: GPLv2 strongSwan, MPL 2.0 Xray-core.
 */
@Composable
internal fun LegalItems(a: Account, fa: Boolean, showVersion: Boolean, full: Boolean, open: (String) -> Unit, showLicences: () -> Unit) {
    val lg = a.legal
    fun pick(f: String, e: String) = (if (fa) f else e).ifEmpty { if (fa) e else f }
    pick(lg.descFa, lg.descEn).takeIf { it.isNotEmpty() }?.let {
        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("legal_desc"))
    }
    if (showVersion) LegalLine(txt(R.string.version, "version"), BuildConfig.VERSION_NAME)
    for (item in lg.order) {
        if (item in lg.off && !(full && item == "licenses")) continue
        when (item) {
            "operator" -> pick(lg.operatorFa, lg.operatorEn).takeIf { it.isNotEmpty() }?.let { LegalLine(txt(R.string.legal_operator, "legal_operator"), it) }
            "privacy" -> if (lg.privacyUrl.isNotEmpty()) TextButton(onClick = { open(lg.privacyUrl) }, modifier = Modifier.testTag("legal_privacy")) {
                Text((if (fa) lg.privacyFa else lg.privacyEn).ifEmpty { stringResource(R.string.legal_privacy) })
            }
            "terms" -> if (lg.termsUrl.isNotEmpty()) TextButton(onClick = { open(lg.termsUrl) }, modifier = Modifier.testTag("legal_terms")) {
                Text((if (fa) lg.termsFa else lg.termsEn).ifEmpty { stringResource(R.string.legal_terms) })
            }
            "notice" -> pick(lg.noticeFa, lg.noticeEn).takeIf { it.isNotEmpty() }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("legal_notice"))
            }
            "links" -> lg.links.forEachIndexed { i, l ->
                TextButton(onClick = { open(l.url) }, modifier = Modifier.testTag("legal_link_$i")) { Text(pick(l.labelFa, l.labelEn)) }
            }
            "licenses" -> {
                TextButton(onClick = showLicences, modifier = Modifier.testTag("legal_licenses")) {
                    Text(pick(lg.licensesFa, lg.licensesEn).ifEmpty { stringResource(R.string.licenses) })
                }
                TextButton(onClick = { open(SOURCE_URL) }, modifier = Modifier.testTag("legal_source")) {
                    Text(pick(lg.sourceFa, lg.sourceEn).ifEmpty { stringResource(R.string.source_code_official) })
                }
                Text(stringResource(R.string.about_legal_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
internal fun LegalLine(k: String, v: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(k, Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(v)
    }
}

/**
 * The Legal page (menu → Legal and licences, or the Account shortcut) and
 * the licence texts. Always complete, whatever the Account section shows.
 */
@Composable
fun LegalDialogHost(vm: MainViewModel) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val fa = isFa()
    val open by vm.legalOpen.collectAsStateWithLifecycle()
    val notices by vm.notices.collectAsStateWithLifecycle()
    val acc by vm.account.collectAsStateWithLifecycle()
    val openUrl = { u: String -> runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u))) }; Unit }
    val showLicences = { scope.launch { vm.notices.value = withContext(Dispatchers.IO) { loadNotices(ctx) } }; Unit }
    if (open) {
        val a = acc
        AlertDialog(onDismissRequest = { vm.legalOpen.value = false }, modifier = Modifier.testTag("legal_dialog"),
            title = { Text(a?.let { (if (fa) it.legal.titleFa else it.legal.titleEn) }.orEmpty().ifEmpty { txt(R.string.legal_title, "legal_title") }) },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                if (a != null) LegalItems(a, fa, true, true, openUrl) { vm.legalOpen.value = false; showLicences() }
                else {
                    // signed out: the app's own items only
                    LegalLine(txt(R.string.version, "version"), BuildConfig.VERSION_NAME)
                    TextButton(onClick = { vm.legalOpen.value = false; showLicences() }, modifier = Modifier.testTag("legal_licenses")) { Text(stringResource(R.string.licenses)) }
                    TextButton(onClick = { openUrl(SOURCE_URL) }, modifier = Modifier.testTag("legal_source")) { Text(stringResource(R.string.source_code_official)) }
                    Text(stringResource(R.string.about_legal_note), style = MaterialTheme.typography.bodySmall)
                }
            } },
            confirmButton = { TextButton(onClick = { vm.legalOpen.value = false }) { Text(txt(R.string.close, "close")) } })
    }
    notices?.let { paras ->
        Dialog(onDismissRequest = { vm.notices.value = null }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(Modifier.fillMaxSize().padding(12.dp), shape = MaterialTheme.shapes.medium) {
                Column(Modifier.padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.licenses), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                        TextButton(onClick = { vm.notices.value = null }) { Text(txt(R.string.close, "close")) }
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
}
