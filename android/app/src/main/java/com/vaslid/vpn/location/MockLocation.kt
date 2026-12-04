package com.vaslid.vpn.location

import android.content.Context
import android.location.Location
import android.location.LocationManager
import android.location.provider.ProviderProperties
import android.os.Build
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Optional "sync location with the VPN": while connected, the phone's GPS
 * and network location report the approximate location the panel has for
 * the verified exit IP (city level, with its accuracy). Uses Android's
 * test providers, so it works only after the user selects Vaslid VPN as the
 * mock location app in Developer options; otherwise [status] says why.
 * Stopping removes the test providers (real location returns at once).
 */
class MockLocation(private val ctx: Context) {
    enum class Status { OFF, ACTIVE, NOT_ALLOWED, NO_LOCATION }

    val status = MutableStateFlow(Status.OFF)
    private val lm = ctx.getSystemService(LocationManager::class.java)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var job: Job? = null
    private val providers = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)

    fun start(lat: Double, lon: Double, accuracyKm: Double) {
        stop()
        if (lat.isNaN() || lon.isNaN() || (lat == 0.0 && lon == 0.0)) { status.value = Status.NO_LOCATION; return }
        try {
            for (p in providers) {
                runCatching { lm.removeTestProvider(p) }
                if (Build.VERSION.SDK_INT >= 31) {
                    lm.addTestProvider(p, false, false, false, false, true, true, true,
                        ProviderProperties.POWER_USAGE_LOW, ProviderProperties.ACCURACY_FINE)
                } else {
                    @Suppress("DEPRECATION")
                    lm.addTestProvider(p, false, false, false, false, true, true, true, 1, 1)
                }
                lm.setTestProviderEnabled(p, true)
            }
        } catch (_: SecurityException) {
            status.value = Status.NOT_ALLOWED
            return
        }
        status.value = Status.ACTIVE
        val acc = (accuracyKm * 1000).toFloat().coerceIn(50f, 50_000f)
        job = scope.launch {
            while (isActive) {
                for (p in providers) {
                    val l = Location(p).apply {
                        latitude = lat; longitude = lon; accuracy = acc
                        altitude = 0.0; time = System.currentTimeMillis()
                        elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
                    }
                    try { lm.setTestProviderLocation(p, l) } catch (_: Exception) { status.value = Status.NOT_ALLOWED; return@launch }
                }
                delay(2_000)
            }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
        for (p in providers) runCatching { lm.removeTestProvider(p) }
        if (status.value == Status.ACTIVE) status.value = Status.OFF
    }
}
