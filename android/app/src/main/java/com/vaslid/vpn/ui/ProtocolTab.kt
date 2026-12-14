package com.vaslid.vpn.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaslid.vpn.R
import com.vaslid.vpn.data.Endpoint
import com.vaslid.vpn.util.Format
import kotlinx.coroutines.delay

/**
 * Servers and protocols (v1.2.0): one tab per server (only when the panel
 * offers more than one), then one tab per protocol group of that server
 * (Xray first; empty groups are not shown). Tabs change only what is
 * listed: the connection moves only when the user picks an endpoint.
 */
@Composable
fun ProtocolTab(vm: MainViewModel, onChosen: () -> Unit) {
    val fa = isFa()
    val cfg by vm.config.collectAsStateWithLifecycle()
    val sel by vm.selected.collectAsStateWithLifecycle()
    val pings by vm.pings.collectAsStateWithLifecycle()
    val testing by vm.testing.collectAsStateWithLifecycle()
    val runs by vm.testRuns.collectAsStateWithLifecycle()
    val sortByPing by vm.sortByPing.collectAsStateWithLifecycle()
    val offline by vm.offline.collectAsStateWithLifecycle()
    val refreshing by vm.refreshing.collectAsStateWithLifecycle()
    val lastRefresh by vm.lastRefresh.collectAsStateWithLifecycle()
    val refreshError by vm.refreshError.collectAsStateWithLifecycle()
    val eps = cfg?.endpoints ?: emptyList()

    // servers in the panel's order; the endpoints the app cannot use stay
    // with their server, collapsed at the end
    val servers = eps.map { it.server() }.distinct()
    var serverKey by rememberSaveable { mutableStateOf("") }
    val selEp = eps.firstOrNull { it.id == sel }
    val server = servers.firstOrNull { it.key == serverKey } ?: selEp?.server()?.takeIf { it in servers } ?: servers.firstOrNull()
    val mine = eps.filter { server == null || it.server() == server }
    val groups = GROUPS.filter { g -> mine.any { it.usable && it.group() == g } }
    var groupKey by rememberSaveable { mutableStateOf("") }
    val group = groups.firstOrNull { it == groupKey }
        ?: selEp?.takeIf { it.server() == server && it.usable }?.group()?.takeIf { it in groups }
        ?: groups.firstOrNull()
    val unsorted = mine.filter { it.usable && it.group() == group }
    // sorted by the measured delay on request: measured first (fastest
    // first), then failed, then not measured; the panel's order otherwise
    val list = if (!sortByPing) unsorted else unsorted.sortedWith(compareBy<Endpoint>(
        { pings[it.id].let { p -> if (p == null) 2 else if (p.ok) 0 else 1 } },
        { pings[it.id]?.takeIf { p -> p.ok }?.shownMs ?: Long.MAX_VALUE }))
    val tabKey = (server?.key ?: "") + "|" + (group ?: "")
    val run = runs[tabKey]
    // v1.7.0 (X-13): the panel may hide the endpoints this app cannot run
    // (only those: a usable endpoint is never hidden here, even when it fails)
    val hideUnsupported = vm.account.collectAsStateWithLifecycle().value?.hideUnsupported == true
    val other = if (hideUnsupported) emptyList() else mine.filterNot { it.usable }
    var showOther by rememberSaveable { mutableStateOf(false) }

    // relative times stay current while the tab is open
    var now by androidx.compose.runtime.remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) { while (true) { delay(30_000); now = System.currentTimeMillis() } }

    Column(Modifier.testTag("endpoints")) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(txt(R.string.endpoints_title, "endpoints_title"), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (refreshing) CircularProgressIndicator(Modifier.size(18.dp).padding(end = 4.dp), strokeWidth = 2.dp)
                TextButton(onClick = { vm.refresh() }, enabled = !refreshing, modifier = Modifier.testTag("refresh")) {
                    Text(if (refreshing) txt(R.string.refreshing, "refreshing") else txt(R.string.refresh, "refresh"))
                }
            }
            when {
                refreshError.isNotEmpty() -> Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.testTag("refresh_error")) {
                    Text(stringResource(if (refreshError == "network") R.string.refresh_failed_network else R.string.refresh_failed_server),
                        color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                    TextButton(onClick = { vm.refresh() }, enabled = !refreshing) { Text(txt(R.string.retry, "retry")) }
                }
                lastRefresh > 0 -> Text(txt(R.string.refreshed_ago, "refreshed_ago", ago(now - lastRefresh, fa)),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("refreshed"))
            }
            if (offline) Text(txt(R.string.offline_data, "offline_data"), color = MaterialTheme.colorScheme.tertiary, style = MaterialTheme.typography.bodySmall)
        }

        if (servers.size > 1 && server != null) {
            PrimaryScrollableTabRow(selectedTabIndex = servers.indexOf(server).coerceAtLeast(0), edgePadding = 12.dp,
                modifier = Modifier.padding(top = 6.dp).testTag("server_tabs")) {
                servers.forEach { s ->
                    Tab(selected = s == server, onClick = { serverKey = s.key; showOther = false }, modifier = Modifier.testTag("server:${s.node}"),
                        text = {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(listOf(flag(s.cc), s.node.ifEmpty { txt(R.string.other_servers, "other_servers") }).filter { it.isNotEmpty() }.joinToString(" "),
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                                if (s.place.isNotEmpty()) Text(s.place, style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        })
                }
            }
        } else if (server != null) {
            ServerHeader(server, Modifier.padding(horizontal = 16.dp, vertical = 6.dp))
        }

        if (groups.size > 1) {
            PrimaryScrollableTabRow(selectedTabIndex = groups.indexOf(group).coerceAtLeast(0), edgePadding = 12.dp, modifier = Modifier.testTag("group_tabs")) {
                groups.forEach { g ->
                    val n = mine.count { it.usable && it.group() == g }
                    Tab(selected = g == group, onClick = { groupKey = g }, modifier = Modifier.testTag("group:$g"),
                        text = { Text(groupLabel(g) + " · " + Format.digits(n.toString(), fa), maxLines = 1) })
                }
            }
        }

        LazyColumn(contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.weight(1f)) {
            if (eps.isEmpty()) item { Text(txt(R.string.no_endpoints, "no_endpoints")) }
            if (list.isNotEmpty()) item(key = "group_test") {
                GroupTest(list, pings, run, fa, now, sortByPing, onSort = { vm.setSortByPing(it) },
                    onTest = { vm.testGroup(tabKey, list.map { it.id }) }, onCancel = { vm.cancelTest(tabKey) })
            }
            items(list, key = { it.id }) { ep ->
                EndpointRow(ep, ep.id == sel, pings[ep.id], ep.id in testing, fa,
                    onSelect = { vm.select(ep.id); onChosen() }, onTest = { vm.testOne(ep.id) })
            }
            if (other.isNotEmpty()) {
                item(key = "other") {
                    TextButton(onClick = { showOther = !showOther }, modifier = Modifier.testTag("unusable_toggle")) {
                        Text(stringResource(if (showOther) R.string.unusable_hide else R.string.unusable_show, Format.digits(other.size.toString(), fa)))
                    }
                }
                if (showOther) items(other, key = { it.id }) { ep ->
                    EndpointRow(ep, false, null, false, fa, onSelect = {}, onTest = {})
                }
            }
        }
    }
}

private data class Server(val node: String, val cc: String, val place: String) {
    val key get() = "$node|$cc|$place"
}

private fun Endpoint.server() = Server(nodeName, countryCode, listOf(city, country).filter { it.isNotEmpty() }.distinct().joinToString(" · "))

/** Protocol groups in the order shown (Xray first, the default). */
private val GROUPS = listOf("xray", "hysteria2", "wireguard", "ikev2", "ipsec", "other")

private fun Endpoint.group() = when (protocol) {
    "xray", "vless", "vmess", "trojan", "shadowsocks" -> "xray"
    "hysteria2", "wireguard", "ikev2", "ipsec" -> protocol
    else -> "other"
}

@Composable
private fun groupLabel(g: String) = when (g) {
    "xray" -> "Xray"
    "hysteria2" -> "Hysteria2"
    "wireguard" -> "WireGuard"
    "ikev2" -> "IKEv2"
    "ipsec" -> "IPsec/XAuth"
    else -> txt(R.string.other_protocols, "other_protocols")
}

@Composable
private fun ServerHeader(s: Server, modifier: Modifier) {
    Row(modifier.fillMaxWidth().testTag("group"), verticalAlignment = Alignment.CenterVertically) {
        if (s.cc.isNotEmpty()) Text(flag(s.cc), style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(end = 8.dp))
        Column(Modifier.weight(1f)) {
            Text(s.node.ifEmpty { txt(R.string.other_servers, "other_servers") }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            if (s.place.isNotEmpty()) Text(s.place, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun GroupTest(list: List<Endpoint>, pings: Map<Long, Ping>, run: Pair<Int, Int>?, fa: Boolean, now: Long,
                      sortByPing: Boolean, onSort: (Boolean) -> Unit, onTest: () -> Unit, onCancel: () -> Unit) {
    val testable = list.any { it.engine in PINGABLE }
    if (!testable) return
    Column(Modifier.fillMaxWidth().testTag("group_test")) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            val last = list.mapNotNull { pings[it.id]?.at }.maxOrNull()
            Text(if (last != null) txt(R.string.tested_ago, "tested_ago", ago(now - last, fa)) else txt(R.string.ping_hint, "ping_hint"),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
            if (run == null) OutlinedButton(onClick = onTest, modifier = Modifier.testTag("test_group")) { Text(txt(R.string.test_group, "test_group")) }
            else TextButton(onClick = onCancel, modifier = Modifier.testTag("test_cancel")) { Text(txt(R.string.cancel, "cancel")) }
        }
        if (run != null) {
            LinearProgressIndicator(progress = { if (run.second > 0) run.first.toFloat() / run.second else 0f },
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp))
            Text(txt(R.string.test_progress, "test_progress", Format.digits(run.first.toString(), fa), Format.digits(run.second.toString(), fa)),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (list.any { pings[it.id]?.insideVpn == true }) Text(txt(R.string.ping_inside_vpn, "ping_inside_vpn"),
            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary, modifier = Modifier.testTag("ping_inside_vpn"))
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { onSort(!sortByPing) }.testTag("sort_by_ping")) {
            Checkbox(checked = sortByPing, onCheckedChange = onSort)
            Text(txt(R.string.sort_by_ping, "sort_by_ping"), style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** "now", "5 min", "2 h", … in the UI language. */
@Composable
private fun ago(ms: Long, fa: Boolean): String {
    val m = (ms / 60_000).coerceAtLeast(0)
    return when {
        m < 1 -> txt(R.string.ago_now, "ago_now")
        m < 60 -> txt(R.string.ago_min, "ago_min", Format.digits(m.toString(), fa))
        m < 48 * 60 -> txt(R.string.ago_hour, "ago_hour", Format.digits((m / 60).toString(), fa))
        else -> txt(R.string.ago_day, "ago_day", Format.digits((m / 1440).toString(), fa))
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
        "protocol" -> txt(R.string.sec_protocol, "sec_protocol") to primary
        "tls_noverify", "none" -> stringResource(R.string.sec_weak) to Brand.Red
        else -> return
    }
    Surface(shape = RoundedCornerShape(6.dp), color = color.copy(alpha = 0.12f), modifier = Modifier.padding(top = 4.dp)) {
        Text(label, color = color, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
    }
}

@Composable
private fun PingButton(p: Ping?, busy: Boolean, fa: Boolean, onTest: () -> Unit) {
    val failed = txt(R.string.delay_failed, "delay_failed")
    TextButton(onClick = onTest, enabled = !busy, modifier = Modifier.testTag("ping")) {
        if (busy) { CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp); return@TextButton }
        Column(horizontalAlignment = Alignment.End) {
            val ms = p?.shownMs ?: -1
            val desc = when {
                p == null -> txt(R.string.test_delay, "test_delay")
                !p.ok -> failed
                else -> txt(R.string.delay_ms, "delay_ms", Format.digits(ms.toString(), fa))
            }
            Text(desc, color = when {
                p == null -> MaterialTheme.colorScheme.primary
                !p.ok -> Brand.Red
                ms < 300 -> Brand.Green
                else -> Brand.Amber
            }, modifier = Modifier.semantics { contentDescription = desc })
            // the first connection's setup, when the steady round trip is shown
            if (p != null && p.ok && p.rttMs >= 0 && p.setupMs >= 0 && p.metric == "http")
                Text(txt(R.string.ping_setup, "ping_setup", Format.digits(p.setupMs.toString(), fa)), style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (p != null && p.ok && p.metric == "ike") Text(stringResource(R.string.ping_ike), style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun EndpointRow(ep: Endpoint, selected: Boolean, ping: Ping?, busy: Boolean, fa: Boolean, onSelect: () -> Unit, onTest: () -> Unit) {
    Section(modifier = Modifier.clickable(enabled = ep.usable) { onSelect() }.testTag("ep${ep.id}")) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected = selected, onClick = onSelect, enabled = ep.usable)
            Column(Modifier.weight(1f)) {
                // the node is in the server tab/header: not repeated on every row
                val title = if (ep.usable && ep.nodeName.isNotEmpty() && ep.remark.startsWith(ep.nodeName + " · ")) ep.remark.removePrefix(ep.nodeName + " · ") else ep.remark
                Text(title, style = MaterialTheme.typography.titleSmall,
                    color = if (ep.usable) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant)
                Text((if (ep.usable) listOf(ep.variant) else listOf(ep.variant, ep.nodeName, ep.country)).filter { it.isNotEmpty() }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (ep.usable) SecurityBadge(ep.securityClass)
            }
            if (ep.usable && ep.engine in PINGABLE) PingButton(ping, busy, fa, onTest)
        }
        if (ep.access.isNotEmpty()) AssistChip(onClick = {}, label = {
            Text(when (ep.access) {
                "dedicated" -> txt(R.string.access_dedicated, "access_dedicated")
                "selected" -> txt(R.string.access_selected, "access_selected")
                else -> txt(R.string.access_public, "access_public")
            })
        })
        if (!ep.usable) {
            Text(txt(R.string.not_in_app, "not_in_app"), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.tertiary)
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
