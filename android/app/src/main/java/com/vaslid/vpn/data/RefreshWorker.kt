package com.vaslid.vpn.data

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.vaslid.vpn.VaslidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * The periodic refresh the panel may ask for (X-10): Android's
 * JobScheduler (no library), network required, at least 15 minutes,
 * postponed by Doze, App Standby and battery saver like every background
 * job (no wake lock, no exact alarm). A failure is rescheduled with the
 * system's exponential backoff. (v1.4.0-rc.1 used WorkManager 2.10, whose
 * Room database R8 broke at start: replaced.)
 */
class RefreshWorker : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val app = VaslidApp.get(applicationContext)
        if (!app.session.signedIn.value) return false
        job = scope.launch {
            val ok = app.refreshNow("periodic")
            jobFinished(params, !ok)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        job?.cancel()
        return true // try again later
    }

    companion object {
        private const val ID = 0x7651 // "vQ"
        private var scheduled = -1

        /** Schedules (minutes ≥ 15) or cancels (0) the periodic refresh; no-op when unchanged. */
        fun schedule(ctx: Context, minutes: Int) {
            if (minutes == scheduled) return
            val js = ctx.getSystemService(JobScheduler::class.java) ?: return
            if (minutes < 15) {
                js.cancel(ID)
            } else {
                val period = minutes * 60_000L
                val info = JobInfo.Builder(ID, ComponentName(ctx, RefreshWorker::class.java))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    // a few minutes of flex: Android batches it with other jobs
                    .setPeriodic(period, (period / 4).coerceIn(5 * 60_000L, 120 * 60_000L))
                    .setPersisted(false)
                    .setBackoffCriteria(60_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                    .build()
                js.schedule(info)
            }
            scheduled = minutes
        }
    }
}
