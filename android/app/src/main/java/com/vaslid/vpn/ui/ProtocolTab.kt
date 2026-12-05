package com.vaslid.vpn.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AssistChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaslid.vpn.R
import com.vaslid.vpn.data.Endpoint
import com.vaslid.vpn.util.Format

@Composable
fun ProtocolTab(vm: MainViewModel, onChosen: () -> Unit) {
    val fa = isFa()
    val cfg by vm.config.collectAsStateWithLifecycle()
    val sel by vm.selected.collectAsStateWithLifecycle()
    val delays by vm.delays.collectAsStateWithLifecycle()
    val offline by vm.offline.collectAsStateWithLifecycle()
    val eps = cfg?.endpoints ?: emptyList()
    // usable endpoints grouped by server (node), in the panel's order;
    // what the app cannot use is collapsed at the end with the reasons
    val groups = eps.filter { it.usable }.groupBy { Group(it.nodeName, it.countryCode, listOf(it.city, it.country).filter { p -> p.isNotEmpty() }.distinct()) }
    val other = eps.filterNot { it.usable }
    var showOther by rememberSaveable { mutableStateOf(false) }
    LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.testTag("endpoints")) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.endpoints_title), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                TextButton(onClick = { vm.refresh() }) { Text(stringResource(R.string.refresh)) }
                OutlinedButton(onClick = { vm.testAll() }) { Text(stringResource(R.string.test_all)) }
            }
            if (offline) Text(stringResource(R.string.offline_data), color = MaterialTheme.colorScheme.tertiary, style = MaterialTheme.typography.bodySmall)
        }
        if (eps.isEmpty()) item { Text(stringResource(R.string.no_endpoints)) }
        groups.forEach { (g, list) ->
            item(key = "g:${g.node}:${g.cc}:${g.place}") { GroupHeader(g, list.size, fa) }
            items(list, key = { it.id }) { ep ->
                EndpointRow(ep, ep.id == sel, delays[ep.id], fa, onSelect = { vm.select(ep.id); onChosen() }, onTest = { vm.testOne(ep.id) })
            }
        }
        if (other.isNotEmpty()) {
            item(key = "other") {
                TextButton(onClick = { showOther = !showOther }, modifier = Modifier.testTag("unusable_toggle")) {
                    Text(stringResource(if (showOther) R.string.unusable_hide else R.string.unusable_show, Format.digits(other.size.toString(), fa)))
                }
            }
            if (showOther) items(other, key = { it.id }) { ep ->
                EndpointRow(ep, false, null, fa, onSelect = {}, onTest = {})
            }
        }
    }
}

private data class Group(val node: String, val cc: String, val place: List<String>)

@Composable
private fun GroupHeader(g: Group, count: Int, fa: Boolean) {
    Row(Modifier.fillMaxWidth().padding(top = 6.dp).testTag("group"), verticalAlignment = Alignment.CenterVertically) {
        Text(flag(g.cc), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(end = 8.dp))
        Column(Modifier.weight(1f)) {
            Text(g.node.ifEmpty { stringResource(R.string.other_servers) }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            if (g.place.isNotEmpty()) Text(g.place.joinToString(" · "), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(Format.digits(count.toString(), fa), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** How the traffic is protected, as a short badge (security_class from the panel). */
@Composable
private fun SecurityBadge(cls: String) {
    val primary = MaterialTheme.colorScheme.primary
    val (label, color) = when (cls) {
        "reality" -> "REALITY" to Brand.Green
        "tls" -> "TLS" to Brand.Green
        "ipsec" -> "IPsec" to Brand.Green
        "protocol" -> stringResource(R.string.sec_protocol) to primary
        "tls_noverify", "none" -> stringResource(R.string.sec_weak) to Brand.Red
        else -> return
    }
    Surface(shape = RoundedCornerShape(6.dp), color = color.copy(alpha = 0.12f), modifier = Modifier.padding(top = 4.dp)) {
        Text(label, color = color, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
    }
}

@Composable
private fun EndpointRow(ep: Endpoint, selected: Boolean, delay: Long?, fa: Boolean, onSelect: () -> Unit, onTest: () -> Unit) {
    Section(modifier = Modifier.clickable(enabled = ep.usable) { onSelect() }.testTag("ep${ep.id}")) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected = selected, onClick = onSelect, enabled = ep.usable)
            Column(Modifier.weight(1f)) {
                // the node is in the group header: not repeated on every row
                val title = if (ep.usable && ep.nodeName.isNotEmpty() && ep.remark.startsWith(ep.nodeName + " · ")) ep.remark.removePrefix(ep.nodeName + " · ") else ep.remark
                Text(title, style = MaterialTheme.typography.titleSmall,
                    color = if (ep.usable) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant)
                Text((if (ep.usable) listOf(ep.variant) else listOf(ep.variant, ep.nodeName, ep.country)).filter { it.isNotEmpty() }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (ep.usable) SecurityBadge(ep.securityClass)
            }
            if (ep.engine == "xray") TextButton(onClick = onTest) {
                Text(when {
                    delay == null -> stringResource(R.string.test_delay)
                    delay < 0 -> stringResource(R.string.delay_failed)
                    else -> stringResource(R.string.delay_ms, Format.digits(delay.toString(), fa))
                }, color = when {
                    delay == null -> MaterialTheme.colorScheme.primary
                    delay < 0 -> Brand.Red
                    delay < 300 -> Brand.Green
                    else -> Brand.Amber
                })
            }
        }
        if (ep.access.isNotEmpty()) AssistChip(onClick = {}, label = {
            Text(when (ep.access) {
                "dedicated" -> stringResource(R.string.access_dedicated)
                "selected" -> stringResource(R.string.access_selected)
                else -> stringResource(R.string.access_public)
            })
        })
        if (!ep.usable) {
            Text(stringResource(R.string.not_in_app), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.tertiary)
            Text(when (if (ep.engine == "charon") "charon_missing" else ep.reason) {
                "charon_missing" -> stringResource(R.string.err_charon_missing)
                "legacy_vpn" -> stringResource(R.string.reason_legacy_vpn)
                "ikev2_psk_eap" -> stringResource(R.string.reason_ikev2_psk_eap)
                "ikev2_server_id" -> stringResource(R.string.reason_ikev2_server_id)
                "ikev2_cert_ecdsa" -> stringResource(R.string.reason_ikev2_cert_ecdsa)
                "plain_unencrypted" -> stringResource(R.string.reason_plain_unencrypted)
                "insecure_not_allowed" -> stringResource(R.string.reason_insecure_not_allowed)
                "insecure_tls_engine" -> stringResource(R.string.reason_insecure_tls_engine)
                else -> ep.reason
            }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (ep.engine == "ikev2" && android.os.Build.VERSION.SDK_INT < 30) {
            Text(stringResource(R.string.reason_ikev2_android11), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
        }
    }
}
