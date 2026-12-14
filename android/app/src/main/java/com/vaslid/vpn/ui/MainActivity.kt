package com.vaslid.vpn.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.vaslid.vpn.data.Bootstrap
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    private val vm: MainViewModel by viewModels()

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) vm.connection.onConsentGranted() else vm.connection.onConsentDenied()
    }
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // Persian first: until the user picks a language, the UI is Persian
        // whatever the phone's language. (Here, not in Application.onCreate:
        // AppCompat ignores the call while no activity exists.)
        val ui = getSharedPreferences("ui", MODE_PRIVATE)
        if (!ui.getBoolean("lang_init", false)) {
            ui.edit().putBoolean("lang_init", true).apply()
            if (androidx.appcompat.app.AppCompatDelegate.getApplicationLocales().isEmpty) setLanguage("fa")
        }
        handleLink(intent)
        if (Build.VERSION.SDK_INT >= 33) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        lifecycleScope.launch { vm.connection.consent.collect { consent.launch(it) } }
        setContent {
            VaslidTheme {
                val signedIn by vm.session.signedIn.collectAsStateWithLifecycle()
                // test tags visible to UI Automator (emulator tests drive the app by them)
                @OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
                androidx.compose.foundation.layout.Box(androidx.compose.ui.Modifier.semantics { testTagsAsResourceId = true }) {
                    if (signedIn) { HomeScreen(vm); PopupHost(vm) } else {
                        // v1.8.0: the panel's texts of the last sign-in on this phone
                        val texts = remember(signedIn) { vm.session.loginTexts() }
                        androidx.compose.runtime.CompositionLocalProvider(LocalAppTexts provides texts) { LoginScreen(vm) }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleLink(intent)
    }

    override fun onStart() {
        super.onStart()
        com.vaslid.vpn.VaslidApp.get(this).uiVisible.value = true
    }

    override fun onStop() {
        super.onStop()
        com.vaslid.vpn.VaslidApp.get(this).uiVisible.value = false
    }

    override fun onResume() {
        super.onResume()
        // v1.7.0: the panel's refresh policy (manual only / not on open)
        if (vm.session.signedIn.value && vm.session.accountFlow.value?.refresh?.onOpen != false) vm.refresh()
    }

    private fun handleLink(i: Intent?) {
        val u = i?.data ?: return
        val (p, code) = Bootstrap.fromLink(u)
        vm.pair(p, code)
    }
}
