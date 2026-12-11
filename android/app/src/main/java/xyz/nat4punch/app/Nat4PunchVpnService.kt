package xyz.nat4punch.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

class Nat4PunchVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundNotification()
        NativeBridge.initRuntime(filesDir.absolutePath, 17080)
        NativeBridge.registerTunOpener(this)
        return START_STICKY
    }

    /**
     * Called from Rust via JNI once Cloudflare Worker assigns our 10.66.0.x virtual IP.
     * Establishes the Android TUN interface and returns the raw file descriptor.
     */
    @Suppress("unused")
    fun openTun(virtualIp: String, mtu: Int): Int {
        synchronized(this) {
            try {
                tunInterface?.close()
            } catch (_: Exception) {
            }
            val builder = Builder()
                .setSession("nat4punch")
                .setMtu(mtu.coerceIn(1280, 1500))
                .addAddress(virtualIp, 24)
                .addRoute("10.66.0.0", 24)

            // Prevent our own P2P UDP / signaling sockets from looping back into the VPN TUN
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }

            val pfd = builder.establish() ?: return -1
            tunInterface = pfd
            return pfd.fd
        }
    }

    private fun startForegroundNotification() {
        val channelId = "nat4punch_vpn"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                channelId,
                "nat4punch Mesh VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("nat4punch Mesh VPN 运行中")
            .setContentText("ChaCha20-Poly1305 端到端加密 · 控制台 http://127.0.0.1:17080")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()
        startForeground(17080, notification)
    }

    override fun onDestroy() {
        NativeBridge.stopVpn()
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        super.onDestroy()
    }
}
