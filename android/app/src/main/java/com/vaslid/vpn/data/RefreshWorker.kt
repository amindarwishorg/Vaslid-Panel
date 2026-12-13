package com.vaslid.vpn.data

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.vaslid.vpn.VaslidApp
import java.util.concurrent.TimeUnit

/**
 * The periodic refresh the panel may ask for (X-10): WorkManager, network
 * required, at least 15 minutes, postponed by Doze and battery saver like
 * every background job (no wake lock, no exact alarm). A failure retries
 * with WorkManager's exponential backoff.
 */
class RefreshWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val app = VaslidApp.get(applicationContext)
        if (!app.session.signedIn.value) return Result.success()
        return if (app.refreshNow("periodic")) Result.success() else Result.retry()
    }

    companion object {
        private const val NAME = "vaslid-refresh"
        private var scheduled = -1

        /** Schedules (minutes ≥ 15) or cancels (0) the periodic refresh; no-op when unchanged. */
        fun schedule(ctx: Context, minutes: Int) {
            if (minutes == scheduled) return
            val wm = WorkManager.getInstance(ctx)
            if (minutes < 15) {
                wm.cancelUniqueWork(NAME)
            } else {
                // a few minutes of flex: Android batches it with other jobs
                val req = PeriodicWorkRequestBuilder<RefreshWorker>(minutes.toLong(), TimeUnit.MINUTES, (minutes / 4).coerceIn(5, 120).toLong(), TimeUnit.MINUTES)
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                    .build()
                wm.enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.UPDATE, req)
            }
            scheduled = minutes
        }
    }
}
