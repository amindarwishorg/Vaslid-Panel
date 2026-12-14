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
fun txt(id: Int, key: String, vararg args: Any): String {
    val o = LocalAppTexts.current[key]
    val v = (if (isFa()) o?.first else o?.second)?.takeIf { it.isNotEmpty() }
    return if (v != null) com.vaslid.vpn.data.AppTexts.fill(v, args) else stringResource(id, *args)
}

/** A line the panel adds (v1.8.0 extras: next to a fixed warning, never instead of it); "" when unset. */
@Composable
fun note(key: String): String {
    val o = LocalAppTexts.current[key]
    return (if (isFa()) o?.first?.ifEmpty { o.second } else o?.second?.ifEmpty { o.first }).orEmpty()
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
    "session_limit" -> txt(R.string.err_session_limit, "err_session_limit")
    "device_limit" -> txt(R.string.err_device_limit, "err_device_limit")
    "ike_auth" -> txt(R.string.err_ike_auth, "err_ike_auth")
    "ike_peer_auth" -> stringResource(R.string.err_ike_peer_auth)
    "charon_missing" -> stringResource(R.string.err_charon_missing)
    "clock_skew" -> detail.split("/").let { txt(R.string.err_clock_skew, "err_clock_skew", it.getOrElse(0) { "?" }, it.getOrElse(1) { "?" }) }
    "account_limited" -> txt(R.string.err_account_limited, "err_account_limited")
    "account_expired" -> txt(R.string.err_account_expired, "err_account_expired")
    "account_disabled", "account_on_hold" -> txt(R.string.err_account_disabled, "err_account_disabled")
    "endpoint_removed" -> txt(R.string.err_endpoint_removed, "err_endpoint_removed")
    "consent_denied" -> txt(R.string.err_consent_denied, "err_consent_denied")
    "connection_lost" -> txt(R.string.err_connection_lost, "err_connection_lost")
    "revoked" -> txt(R.string.err_revoked, "err_revoked")
    "device_revoked" -> txt(R.string.signed_out_revoked, "signed_out_revoked")
    "timeout" -> txt(R.string.err_timeout, "err_timeout")
    "app_disabled" -> txt(R.string.err_app_disabled, "err_app_disabled")
    "ikev2_android11" -> stringResource(R.string.reason_ikev2_android11)
    "ikev2_server_id" -> stringResource(R.string.reason_ikev2_server_id)
    else -> txt(R.string.err_generic, "err_generic", (code + " " + detail).trim())
}

/** Flag emoji for an ISO 3166-1 alpha-2 code ("" for anything else). */
fun flag(cc: String): String {
    val c = cc.trim().uppercase()
    if (c.length != 2 || c.any { it !in 'A'..'Z' }) return ""
    return String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
}
