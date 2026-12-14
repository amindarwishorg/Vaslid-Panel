package com.vaslid.vpn.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaslid.vpn.R
import com.vaslid.vpn.location.MockLocation
import com.vaslid.vpn.vpn.VaslidVpnService
import com.vaslid.vpn.vpn.VpnState
import com.vaslid.vpn.util.Format
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun ConnectionTab(vm: MainViewModel, onChoose: () -> Unit) {
    val fa = isFa()
    val ctx = LocalContext.current
    val state by vm.connection.state.collectAsStateWithLifecycle()
    val cfg by vm.config.collectAsStateWithLifecycle()
    val sel by vm.selected.collectAsStateWithLifecycle()
    val exit by vm.connection.exit.collectAsStateWithLifecycle()
    val rates by vm.connection.rates.collectAsStateWithLifecycle()
    val auto by vm.autoReconnect.collectAsStateWithLifecycle()
    val mock by vm.mockLocation.collectAsStateWithLifecycle()
    val acc by vm.account.collectAsStateWithLifecycle()
    val ep = cfg?.endpoints?.firstOrNull { it.id == sel && it.usable }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(state) { while (state is VpnState.Connected) { now = System.currentTimeMillis(); delay(1000) } }

    val verifiedAt by vm.connection.lastVerified.collectAsStateWithLifecycle()
    val color by animateColorAsState(when (val st = state) {
        is VpnState.Connected -> Brand.Green
        is VpnState.Connecting, is VpnState.Reconnecting -> Brand.Amber
        is VpnState.Disconnected -> if (st.error != null) Brand.Red else Brand.Slate
        else -> Brand.Slate
    }, label = "state")
    val busy = state is VpnState.Connecting || state is VpnState.Reconnecting
    val label = when (state) {
        is VpnState.Connected -> txt(R.string.state_connected, "state_connected")
        is VpnState.Connecting -> txt(R.string.state_connecting, "state_connecting")
        is VpnState.Reconnecting -> txt(R.string.state_reconnecting, "state_reconnecting")
        is VpnState.Disconnecting -> txt(R.string.state_disconnecting, "state_disconnecting")
        else -> txt(R.string.state_disconnected, "state_disconnected")
    }
    Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally) {
        // the big button; a turning ring while the tunnel is being set up
        Box(Modifier.padding(top = 12.dp).size(200.dp), contentAlignment = Alignment.Center) {
        if (busy) CircularProgressIndicator(Modifier.size(200.dp).testTag("connecting_ring"), color = color, strokeWidth = 4.dp)
        Box(Modifier.size(184.dp).clip(CircleShape).border(6.dp, color.copy(alpha = 0.35f), CircleShape)
            .background(color.copy(alpha = 0.12f))
            .clickable(enabled = ep != null || state.active) { vm.toggleConnection() }
            .semantics { contentDescription = label }
            .testTag("connect"),
            contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Power, null, Modifier.size(64.dp), tint = color)
                Text(if (state.active) txt(R.string.disconnect, "disconnect") else txt(R.string.connect, "connect"), color = color,
                    fontWeight = FontWeight.SemiBold)
            }
        }
        }
        Text(label, style = MaterialTheme.typography.titleLarge, color = color, modifier = Modifier.testTag("state"))
        val s = state
        if (s is VpnState.Connected) Text(Format.duration((now - s.since) / 1000, fa), style = MaterialTheme.typography.titleMedium)
        if (s is VpnState.Reconnecting) Text(txt(R.string.traffic_blocked_while_reconnecting, "traffic_blocked_while_reconnecting"), textAlign = TextAlign.Center,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (s is VpnState.Disconnected && s.error != null) Text(errorText(s.error.code, s.error.detail), color = MaterialTheme.colorScheme.error,
            textAlign = TextAlign.Center, modifier = Modifier.testTag("error"))
        // v1.8.0: a required update blocks new connections; say so and offer it here
        if (!state.active && com.vaslid.vpn.update.UpdatePolicy.blocksConnect(acc)) {
            val ctx = androidx.compose.ui.platform.LocalContext.current
            val scope = androidx.compose.runtime.rememberCoroutineScope()
            Text(txt(R.string.update_required_connect, "update_required_connect"), color = MaterialTheme.colorScheme.error,
                textAlign = TextAlign.Center, modifier = Modifier.testTag("update_blocks_connect"))
            androidx.compose.material3.TextButton(onClick = {
                if (com.vaslid.vpn.BuildConfig.SELF_UPDATE) scope.launch { com.vaslid.vpn.update.Updater.run(ctx, vm.session) }
                else runCatching { ctx.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse("market://details?id=" + ctx.packageName))) }
            }) { Text(stringResource(if (com.vaslid.vpn.BuildConfig.SELF_UPDATE) R.string.update_now else R.string.update_open_store)) }
        }

        Section(txt(R.string.selected_endpoint, "selected_endpoint"), Modifier.clickable { onChoose() }) {
            if (ep == null) Text(txt(R.string.choose_endpoint, "choose_endpoint"), color = MaterialTheme.colorScheme.primary)
            else {
                Text(ep.remark, style = MaterialTheme.typography.titleMedium)
                Text(listOf(ep.variant, ep.nodeName, ep.country).filter { it.isNotEmpty() }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        // v1.8.0: optional speed test of the selected server (outside the VPN, limited, counted in the quota)
        if (ep != null && ep.engine == "xray") {
            val sp by vm.speed.collectAsStateWithLifecycle()
            val running by vm.speedRunning.collectAsStateWithLifecycle()
            Section(stringResource(R.string.speed_test), Modifier.testTag("speed_test")) {
                Text(stringResource(R.string.speed_test_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                sp?.takeIf { it.endpointId == ep.id }?.let { r ->
                    if (r.downBps >= 0 || r.upBps >= 0) Text(stringResource(R.string.speed_result,
                        if (r.downBps >= 0) Format.mbps(r.downBps, fa) else "—", if (r.upBps >= 0) Format.mbps(r.upBps, fa) else "—"),
                        modifier = Modifier.testTag("speed_result"))
                    if (r.error.isNotEmpty()) Text(stringResource(R.string.speed_failed), color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("speed_error"))
                    if (r.bytes > 0) Text(stringResource(R.string.speed_used, Format.bytes(r.bytes, fa)), style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    androidx.compose.material3.OutlinedButton(onClick = { vm.speedTest() }, enabled = !running, modifier = Modifier.testTag("speed_start")) {
                        Text(stringResource(if (running) R.string.speed_running else R.string.speed_start))
                    }
                    if (running) androidx.compose.material3.TextButton(onClick = { vm.cancelSpeedTest() }) { Text(txt(R.string.cancel, "cancel")) }
                }
            }
        }
        if (s is VpnState.Connected) {
            Section {
                // Android's built-in IKEv2 runs in the system: it gives the
                // app no byte counts (no misleading zeros)
                if (s.endpoint.engine == "ikev2") Text(stringResource(R.string.ikev2_no_stats), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Stat(txt(R.string.upload, "upload"), Format.rate((rates?.optLong("up_rate") ?: 0) / 5, fa), Format.bytes(rates?.optLong("up") ?: 0, fa))
                        Stat(txt(R.string.download, "download"), Format.rate((rates?.optLong("down_rate") ?: 0) / 5, fa), Format.bytes(rates?.optLong("down") ?: 0, fa))
                    }
                    Text(txt(R.string.stats_session_only, "stats_session_only"), style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                // v1.6.0: the panel may hide the exit IP and its place (display only)
                val showExit = acc?.hideExitIp != true
                if (showExit) exit?.optString("ip")?.takeIf { it.isNotEmpty() }?.let {
                    Text(txt(R.string.exit_ip, "exit_ip") + ": " + it, modifier = Modifier.padding(top = 8.dp).testTag("exit_ip"))
                }
                if (showExit) exit?.optJSONObject("geo")?.let { g ->
                    val place = listOf(g.optString("city"), g.optString("country")).filter { it.isNotEmpty() }.joinToString(" · ")
                    if (place.isNotEmpty()) Text(flag(g.optString("country_code")) + " " + place, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.testTag("exit_place"))
                }
                val ago = ((now - verifiedAt) / 1000).coerceAtLeast(0)
                if (verifiedAt > 0) Text(if (ago < 120) txt(R.string.health_checked_s, "health_checked_s", Format.digits(ago.toString(), fa))
                    else txt(R.string.health_checked_m, "health_checked_m", Format.digits((ago / 60).toString(), fa)),
                    style = MaterialTheme.typography.labelSmall, color = Brand.Green, modifier = Modifier.padding(top = 4.dp).testTag("health"))
            }
        }
        Section {
            Toggle(txt(R.string.auto_reconnect, "auto_reconnect"), txt(R.string.auto_reconnect_desc, "auto_reconnect_desc"), auto) { vm.setAutoReconnect(it) }
        }
        Section(txt(R.string.kill_switch, "kill_switch")) {
            val svc = VaslidVpnService.instance
            Text(if (svc?.lockdown == true) txt(R.string.kill_switch_on, "kill_switch_on") else stringResource(R.string.kill_switch_desc),
                style = MaterialTheme.typography.bodySmall)
            // v1.8.0: the operator's own line, under the app's fixed text
            note("kill_switch_note").takeIf { it.isNotEmpty() }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("kill_switch_note"))
            }
            TextButton(onClick = { ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }) { Text(txt(R.string.open_vpn_settings, "open_vpn_settings")) }
        }
        if (acc?.mockLocationAllowed != false) Section {
            Toggle(txt(R.string.mock_location, "mock_location"), stringResource(R.string.mock_location_desc), mock) { vm.setMockLocation(it) }
            note("mock_location_note").takeIf { it.isNotEmpty() }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("mock_location_note"))
            }
            val ms by vm.connection.mockStatus.collectAsStateWithLifecycle()
            if (mock) when (ms) {
                MockLocation.Status.ACTIVE -> Text(txt(R.string.mock_location_active, "mock_location_active"), color = Brand.Green, modifier = Modifier.testTag("mock_status"))
                MockLocation.Status.NOT_ALLOWED -> {
                    Text(stringResource(R.string.mock_location_not_allowed), color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("mock_status"))
                    val ctx = androidx.compose.ui.platform.LocalContext.current
                    // public Settings intent; when Developer options are off
                    // the system shows "About phone" guidance instead
                    TextButton(onClick = {
                        runCatching { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) }
                            .onFailure { runCatching { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_DEVICE_INFO_SETTINGS).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) } }
                    }, modifier = Modifier.testTag("mock_open_dev")) { Text(txt(R.string.mock_location_open_dev, "mock_location_open_dev")) }
                }
                MockLocation.Status.NO_LOCATION -> Text(txt(R.string.mock_location_no_geo, "mock_location_no_geo"), color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("mock_status"))
                else -> {}
            }
            TextButton(onClick = { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)) }) {
                Text(txt(R.string.open_developer_settings, "open_developer_settings"))
            }
        }
    }
}

@Composable
private fun Stat(title: String, rate: String, total: String) {
    Column {
        Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(rate, style = MaterialTheme.typography.titleMedium)
        Text(total, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun Toggle(title: String, desc: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(desc, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(value, onChange)
    }
}

