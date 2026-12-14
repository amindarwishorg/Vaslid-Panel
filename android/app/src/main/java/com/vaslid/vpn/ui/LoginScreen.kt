package com.vaslid.vpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaslid.vpn.R
import com.vaslid.vpn.util.Format

@Composable
fun LoginScreen(vm: MainViewModel) {
    val fa = isFa()
    val panel by vm.panel.collectAsStateWithLifecycle()
    val busy by vm.loginBusy.collectAsStateWithLifecycle()
    val err by vm.loginError.collectAsStateWithLifecycle()
    val netErr by vm.loginErrorNetwork.collectAsStateWithLifecycle()
    val signOut by vm.session.signOutReason.collectAsStateWithLifecycle()
    val paired by vm.pairCode.collectAsStateWithLifecycle()
    var code by rememberSaveable { mutableStateOf("") }
    var editPanel by rememberSaveable { mutableStateOf(false) }
    var panelText by rememberSaveable { mutableStateOf("") }
    var panelBad by remember { mutableStateOf(false) }
    LaunchedEffect(paired) { if (paired.isNotEmpty()) code = paired }
    // v1.7.0 (X-21): the panel may hide the address the app already has
    val hideAddr by vm.hideServerAddress.collectAsStateWithLifecycle()
    LaunchedEffect(panel?.base) { vm.loadPanelInfo() }

    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            Modifier.safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = { setLanguage(if (fa) "en" else "fa") }) { Text(if (fa) "English" else "فارسی") }
            }
            BrandMark(88.dp)
            Text(txt(R.string.login_title, "login_title"), style = MaterialTheme.typography.headlineSmall)
            if (signOut != null) {
                Text(signOut!!.message(fa).ifEmpty { txt(R.string.signed_out_revoked, "signed_out_revoked") },
                    color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
            }
            // which panel this app talks to
            if (panel != null && !editPanel) {
                Section(txt(R.string.login_panel, "login_panel")) {
                    val addr = panel!!.base.removePrefix("https://")
                    Text(panel!!.name.ifEmpty { if (hideAddr) txt(R.string.login_panel_ready, "login_panel_ready") else addr },
                        style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("panel_shown"))
                    // v1.7.0 (§19): the user sees where the login code goes
                    // (unless the operator hides it) and can always change
                    // the service address, also in a stamped APK (recovery
                    // after the operator moved the subscription domain)
                    if (panel!!.name.isNotEmpty() && !hideAddr) {
                        Text(addr, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.testTag("panel_address"))
                    }
                    TextButton(onClick = { editPanel = true; panelText = if (hideAddr) "" else panel!!.base }) {
                        Text(txt(R.string.login_change_panel, "login_change_panel"))
                    }
                }
            } else {
                if (panel == null) Text(txt(R.string.login_panel_missing, "login_panel_missing"), textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedTextField(panelText, { panelText = it; panelBad = false }, Modifier.fillMaxWidth().testTag("panel"),
                    label = { Text(txt(R.string.login_panel_address, "login_panel_address")) }, singleLine = true,
                    isError = panelBad, supportingText = { if (panelBad) Text(txt(R.string.login_panel_invalid, "login_panel_invalid")) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { if (vm.setPanelAddress(panelText)) editPanel = false else panelBad = true }))
                Button({ if (vm.setPanelAddress(panelText)) editPanel = false else panelBad = true }) { Text(txt(R.string.ok, "ok")) }
            }
            Text(txt(R.string.login_hint, "login_hint"), textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedTextField(
                value = code,
                onValueChange = { code = Format.normalizeCode(it) },
                modifier = Modifier.fillMaxWidth().testTag("code"),
                label = { Text(txt(R.string.login_code, "login_code")) },
                singleLine = true,
                textStyle = MaterialTheme.typography.headlineSmall.copy(fontFamily = FontFamily.Monospace, letterSpacing = 8.sp, textAlign = TextAlign.Center),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, keyboardType = KeyboardType.Ascii,
                    autoCorrectEnabled = false, imeAction = ImeAction.Go),
                keyboardActions = KeyboardActions(onGo = { vm.login(code, fa) }),
                isError = err != null || netErr,
                supportingText = {
                    when {
                        err != null -> Text(err!!)
                        netErr -> Text(txt(R.string.network_error, "network_error"))
                    }
                },
            )
            Button(onClick = { vm.login(code, fa) }, enabled = !busy && code.length == 6 && panel != null && !editPanel,
                modifier = Modifier.fillMaxWidth().height(52.dp).testTag("login")) {
                if (busy) CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp) else Text(txt(R.string.login_button, "login_button"))
            }
            Spacer(Modifier.height(8.dp))
            Text(stringResource(R.string.login_privacy), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
    }
}
