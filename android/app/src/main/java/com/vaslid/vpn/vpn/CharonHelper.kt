package com.vaslid.vpn.vpn

import android.content.Context
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.util.Log
import com.vaslid.vpn.BuildConfig
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.DataInputStream
import java.io.File
import java.io.FileDescriptor
import java.io.IOException
import java.security.SecureRandom

/**
 * IKEv2 PSK + EAP and IKEv1 PSK + XAuth through strongSwan's charon (v1.4.0,
 * W-25/W-26): Android's own VPN API offers neither. charon runs as a
 * separate program (libvaslidcharon.so, GPLv2+, source in android/charon),
 * started here and spoken to only over a local socket:
 *
 *  - it asks us to VpnService.protect() its IKE sockets (descriptor passed);
 *  - when the CHILD_SA is up it asks for the TUN device with the virtual
 *    IP, DNS servers and routes it negotiated; we build it with the
 *    VpnService.Builder and pass the descriptor back; ESP runs in user
 *    space inside the helper (libipsec);
 *  - it reports its state (up, down, auth, peer_auth, unreachable, lookup,
 *    error) and the payload bytes through the TUN (stats).
 *
 * The socket is in the abstract namespace under a random name; only a peer
 * with this app's UID is accepted (another app could otherwise ask for the
 * TUN device). The configuration (credentials) is sent only to it.
 */
class CharonHelper(private val svc: VaslidVpnService) {
    /** Last state reported by the helper ("" before the first). */
    val status = MutableStateFlow("")

    /** Payload bytes (up, down) through the TUN since the helper started (t=stats, v1.2.0 helpers). */
    val stats = MutableStateFlow<Pair<Long, Long>?>(null)

    private var proc: java.lang.Process? = null
    private var server: LocalServerSocket? = null
    private var conn: LocalSocket? = null
    @Volatile private var pid = 0
    @Volatile private var stopped = false

    /**
     * caCert: ikev2-cert-eap only, PEM of the core's own CA (empty = system CAs).
     * mtu: TUN MTU from the panel (0 = the helper's default); sized to a relay tunnel.
     */
    data class Config(val mode: String, val server: String, val port: Int, val remoteId: String,
                      val username: String, val password: String, val psk: String, val caCert: String = "", val mtu: Int = 0)

    /** Starts the helper; the state arrives in [status]. Blocking (off the main thread). */
    fun start(cfg: Config) {
        stop()
        stopped = false
        status.value = ""
        stats.value = null
        val dir = svc.applicationInfo.nativeLibraryDir
        val exe = File(dir, EXE)
        if (!exe.canExecute()) throw IOException("charon_missing")
        val name = "vaslid-charon-" + ByteArray(12).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val srv = LocalServerSocket(name)
        server = srv
        val pb = ProcessBuilder(exe.path, name).redirectErrorStream(true)
        pb.environment()["LD_LIBRARY_PATH"] = dir
        val p = pb.start()
        proc = p
        Thread({ drain(p) }, "charon-out").apply { isDaemon = true }.start()

        // accept our helper only (same UID), with a deadline
        val acceptor = Thread {
            try { Thread.sleep(10_000) } catch (_: InterruptedException) { return@Thread }
            if (conn == null) runCatching { srv.close() }
        }.apply { isDaemon = true; start() }
        val c = try { srv.accept() } catch (e: IOException) { stop(); throw IOException("charon_start") }
        acceptor.interrupt()
        runCatching { srv.close() }
        server = null
        val cred = c.peerCredentials
        if (cred.uid != Process.myUid()) {
            runCatching { c.close() }
            stop()
            throw IOException("charon_peer")
        }
        conn = c
        val input = DataInputStream(c.inputStream)
        val hello = readFrame(input)
        if (hello.first("t") != "hello") { stop(); throw IOException("charon_start") }
        pid = hello.first("pid")?.toIntOrNull() ?: cred.pid
        Log.i(TAG, "helper started (strongSwan ${hello.first("version")})")
        writeFrame(c, listOf(
            "mode" to cfg.mode, "server" to cfg.server, "port" to cfg.port.toString(),
            "remote_id" to cfg.remoteId, "username" to cfg.username,
            "password" to cfg.password, "psk" to cfg.psk, "ca_cert" to cfg.caCert,
        ) + (if (cfg.mtu > 0) listOf("mtu" to cfg.mtu.toString()) else emptyList()), null)
        Thread({ serve(c, input) }, "charon-ipc").apply { isDaemon = true }.start()
    }

    /** The network changed: the helper protects its sockets again and roams. */
    fun roam() {
        if (pid > 0) Process.sendSignal(pid, Process.SIGNAL_USR1)
    }

    /** Stops the helper (it deletes its IKE_SA first, up to 2 s). */
    fun stop() {
        stopped = true
        val p = proc
        proc = null
        runCatching { conn?.close() }
        conn = null
        runCatching { server?.close() }
        server = null
        if (p != null) {
            p.destroy() // SIGTERM: the helper sends the IKE delete
            val t = Thread {
                try { Thread.sleep(3_000) } catch (_: InterruptedException) {}
                if (p.isAlive) p.destroyForcibly()
            }
            t.isDaemon = true
            t.start()
        }
        pid = 0
    }

    private fun serve(c: LocalSocket, input: DataInputStream) {
        try {
            while (true) {
                val m = readFrame(input)
                when (m.first("t")) {
                    "protect" -> {
                        val fds = c.ancillaryFileDescriptors
                        val ok = fds?.isNotEmpty() == true && fds.all { fd -> protectFd(fd) }
                        fds?.forEach { runCatching { Os.close(it) } }
                        writeFrame(c, listOf("t" to if (ok) "ok" else "fail"), null)
                    }
                    "tun" -> {
                        val pfd = runCatching { svc.establishCharonTun(m) }.onFailure { Log.w(TAG, "TUN: ${it.message}") }.getOrNull()
                        if (pfd == null) writeFrame(c, listOf("t" to "fail"), null)
                        else writeFrame(c, listOf("t" to "ok"), pfd.fileDescriptor)
                    }
                    "stats" -> {
                        val up = m.first("up")?.toLongOrNull()
                        val down = m.first("down")?.toLongOrNull()
                        if (up != null && down != null) stats.value = up to down
                    }
                    "status" -> {
                        val s = m.first("s").orEmpty()
                        Log.i(TAG, "state $s")
                        status.value = s
                    }
                }
            }
        } catch (_: IOException) {
            // helper gone
        }
        if (!stopped) status.value = "exit"
    }

    private fun protectFd(fd: FileDescriptor): Boolean = try {
        ParcelFileDescriptor.dup(fd).use { svc.protect(it.fd) }
    } catch (_: Exception) { false }

    private fun drain(p: java.lang.Process) {
        runCatching {
            p.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { if (BuildConfig.DEBUG) Log.d(TAG, it) }
            }
        }
    }

    class Frame(val pairs: List<Pair<String, String>>) {
        fun first(k: String) = pairs.firstOrNull { it.first == k }?.second
        fun all(k: String) = pairs.filter { it.first == k }.map { it.second }
    }

    private fun readFrame(input: DataInputStream): Frame {
        val len = input.readInt()
        if (len < 0 || len > MAX_FRAME) throw IOException("frame")
        val buf = ByteArray(len)
        input.readFully(buf)
        val parts = String(buf, Charsets.UTF_8).split('\u0000')
        val pairs = ArrayList<Pair<String, String>>()
        var i = 0
        while (i + 1 < parts.size) { pairs += parts[i] to parts[i + 1]; i += 2 }
        return Frame(pairs)
    }

    private fun writeFrame(c: LocalSocket, pairs: List<Pair<String, String>>, fd: FileDescriptor?) {
        val body = java.io.ByteArrayOutputStream()
        for ((k, v) in pairs) {
            require('\u0000' !in k && '\u0000' !in v)
            body.write(k.toByteArray(Charsets.UTF_8)); body.write(0)
            body.write(v.toByteArray(Charsets.UTF_8)); body.write(0)
        }
        val b = body.toByteArray()
        val frame = ByteArray(4 + b.size)
        frame[0] = (b.size ushr 24).toByte(); frame[1] = (b.size ushr 16).toByte()
        frame[2] = (b.size ushr 8).toByte(); frame[3] = b.size.toByte()
        System.arraycopy(b, 0, frame, 4, b.size)
        synchronized(c) {
            if (fd != null) c.setFileDescriptorsForSend(arrayOf(fd))
            try { c.outputStream.write(frame); c.outputStream.flush() } finally {
                if (fd != null) c.setFileDescriptorsForSend(null)
            }
        }
        java.util.Arrays.fill(b, 0)
        java.util.Arrays.fill(frame, 0)
    }

    companion object {
        private const val TAG = "VaslidCharon"
        const val EXE = "libvaslidcharon.so"
        private const val MAX_FRAME = 64 * 1024

        /** The helper is part of this build (it is not built for every ABI in development). */
        fun available(ctx: Context): Boolean = File(ctx.applicationInfo.nativeLibraryDir, EXE).canExecute()
    }
}
