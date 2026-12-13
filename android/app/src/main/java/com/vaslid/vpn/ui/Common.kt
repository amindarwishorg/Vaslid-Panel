package com.vaslid.vpn.ui

import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.os.LocaleListCompat
import com.vaslid.vpn.R

/** True when the UI language is Persian (the default). */
@Composable
fun isFa(): Boolean = LocalConfiguration.current.locales[0].language != "en"

/** The panel's text overrides (v1.6.0), provided by HomeScreen. */
val LocalAppTexts = staticCompositionLocalOf<Map<String, Pair<String, String>>> { emptyMap() }

/** The app text [id], or the panel's override of [key] in the current language. */
@Composable
fun txt(id: Int, key: String): String {
    val o = LocalAppTexts.current[key]
    return (if (isFa()) o?.first else o?.second)?.takeIf { it.isNotEmpty() } ?: stringResource(id)
}

fun setLanguage(tag: String) = AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(tag))

@Composable
fun Section(title: String? = null, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(1.dp)) {
        Column(Modifier.padding(16.dp)) {
            if (title != null) Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp))
            content()
        }
    }
}

/** User-facing text of an error code (panel or connection). */
@Composable
fun errorText(code: String, detail: String = ""): String = when (code) {
    "session_limit" -> stringResource(R.string.err_session_limit)
    "device_limit" -> stringResource(R.string.err_device_limit)
    "ike_auth" -> stringResource(R.string.err_ike_auth)
    "ike_peer_auth" -> stringResource(R.string.err_ike_peer_auth)
    "charon_missing" -> stringResource(R.string.err_charon_missing)
    "clock_skew" -> detail.split("/").let { stringResource(R.string.err_clock_skew, it.getOrElse(0) { "?" }, it.getOrElse(1) { "?" }) }
    "account_limited" -> stringResource(R.string.err_account_limited)
    "account_expired" -> stringResource(R.string.err_account_expired)
    "account_disabled", "account_on_hold" -> stringResource(R.string.err_account_disabled)
    "endpoint_removed" -> stringResource(R.string.err_endpoint_removed)
    "consent_denied" -> stringResource(R.string.err_consent_denied)
    "connection_lost" -> stringResource(R.string.err_connection_lost)
    "revoked" -> stringResource(R.string.err_revoked)
    "device_revoked" -> stringResource(R.string.signed_out_revoked)
    "timeout" -> stringResource(R.string.err_timeout)
    "app_disabled" -> stringResource(R.string.err_app_disabled)
    "ikev2_android11" -> stringResource(R.string.reason_ikev2_android11)
    "ikev2_server_id" -> stringResource(R.string.reason_ikev2_server_id)
    else -> stringResource(R.string.err_generic, (code + " " + detail).trim())
}

/** Flag emoji for an ISO 3166-1 alpha-2 code ("" for anything else). */
fun flag(cc: String): String {
    val c = cc.trim().uppercase()
    if (c.length != 2 || c.any { it !in 'A'..'Z' }) return ""
    return String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
}
