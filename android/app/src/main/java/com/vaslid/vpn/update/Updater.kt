package com.vaslid.vpn.update

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import com.vaslid.vpn.BuildConfig
import com.vaslid.vpn.data.Session
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Update from the panel (direct builds only; Play builds update through
 * Play). The file must match the sha256 the panel announced, and its
 * signing certificate must be the one this installed app is signed with
 * (Android enforces that too; checking first gives a clear message).
 */
object Updater {
    sealed class Status {
        data object Idle : Status()
        data class Downloading(val done: Long, val total: Long) : Status()
        data object Verifying : Status()
        data object Installing : Status()
        data class Failed(val code: String) : Status()
    }

    val status = MutableStateFlow<Status>(Status.Idle)

    suspend fun run(ctx: Context, session: Session) = withContext(Dispatchers.IO) {
        if (!BuildConfig.SELF_UPDATE) return@withContext
        try {
            val t = session.updateTicket()
            val f = File(ctx.cacheDir, "update.apk")
            download(t.getString("url"), f, t.optLong("size"))
            status.value = Status.Verifying
            if (sha256(f) != t.getString("sha256")) { f.delete(); status.value = Status.Failed("hash_mismatch"); return@withContext }
            val ours = signer(ctx.packageManager.getPackageInfo(ctx.packageName, signingFlags()))
            val theirs = ctx.packageManager.getPackageArchiveInfo(f.path, signingFlags())?.let { signer(it) }
            if (theirs == null || theirs != ours || theirs != t.optString("signer_sha256")) {
                f.delete(); status.value = Status.Failed("signer_mismatch"); return@withContext
            }
            status.value = Status.Installing
            install(ctx, f)
        } catch (e: Exception) {
            status.value = Status.Failed("download_failed")
        }
    }

    private fun download(url: String, f: File, size: Long) {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15_000; c.readTimeout = 30_000
        try {
            if (c.responseCode != 200) throw IllegalStateException("http ${c.responseCode}")
            var done = 0L
            c.inputStream.use { inp ->
                f.outputStream().use { out ->
                    val buf = ByteArray(64 shl 10)
                    while (true) {
                        val n = inp.read(buf); if (n < 0) break
                        out.write(buf, 0, n); done += n
                        if (done > 400L shl 20) throw IllegalStateException("too large")
                        status.value = Status.Downloading(done, size)
                    }
                }
            }
        } finally { c.disconnect() }
    }

    private fun sha256(f: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { i -> val b = ByteArray(64 shl 10); while (true) { val n = i.read(b); if (n < 0) break; md.update(b, 0, n) } }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    @Suppress("DEPRECATION")
    private fun signingFlags() = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

    @Suppress("DEPRECATION")
    private fun signer(p: PackageInfo): String? {
        val sig = if (Build.VERSION.SDK_INT >= 28) p.signingInfo?.apkContentsSigners?.firstOrNull() else p.signatures?.firstOrNull()
        return sig?.toByteArray()?.let { MessageDigest.getInstance("SHA-256").digest(it).joinToString("") { b -> "%02x".format(b) } }
    }

    private fun install(ctx: Context, f: File) {
        val pi = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(ctx.packageName)
        if (Build.VERSION.SDK_INT >= 31) params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        val id = pi.createSession(params)
        pi.openSession(id).use { s ->
            s.openWrite("base.apk", 0, f.length()).use { out -> f.inputStream().use { it.copyTo(out) }; s.fsync(out) }
            val cb = PendingIntent.getBroadcast(ctx, id, Intent(ctx, InstallReceiver::class.java),
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            s.commit(cb.intentSender)
        }
    }
}

/** PackageInstaller results: asks the user when Android requires it. */
class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java) else intent.getParcelableExtra(Intent.EXTRA_INTENT)
                confirm?.let { ctx.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            }
            PackageInstaller.STATUS_SUCCESS -> Updater.status.value = Updater.Status.Idle
            else -> Updater.status.value = Updater.Status.Failed("install_failed")
        }
    }
}
