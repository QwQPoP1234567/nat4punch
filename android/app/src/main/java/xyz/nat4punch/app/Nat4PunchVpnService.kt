package xyz.nat4punch.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.util.concurrent.Executors

class Nat4PunchVpnService : VpnService() {

    companion object {
        const val ACTION_STOP_VPN = "xyz.nat4punch.app.ACTION_STOP_VPN"
        const val ACTION_CLOSE_TUN = "xyz.nat4punch.app.ACTION_CLOSE_TUN"
        private const val CHANNEL_ID = "nat4punch_vpn_keepalive"
        private const val NOTIF_ID = 17080
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private val bgExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile
    private var keepAliveRunning = false

    private val statusSyncRunnable = object : Runnable {
        override fun run() {
            if (!keepAliveRunning) return
            bgExecutor.execute {
                try {
                    val conn = (URL("http://127.0.0.1:17080/api/status").openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 2000
                        readTimeout = 2500
                    }
                    if (conn.responseCode in 200..299) {
                        val text = conn.inputStream.use {
                            BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText()
                        }
                        val st = JSONObject(text)
                        val running = st.optBoolean("running", false)
                        val vip = st.optString("my_virtual_ip", "")
                        val room = st.optString("room", "")
                        val peers = st.optJSONArray("peers")?.length() ?: 0
                        val title = if (running && vip.isNotBlank()) {
                            "nat4punch 已连接 · $vip"
                        } else {
                            "nat4punch 后台保活运行中"
                        }
                        val body = if (running) {
                            "房间: $room · 在线 ${peers + 1} 人 · ChaCha20 加密保活"
                        } else {
                            "VPN 服务已就绪 · 点击打开原生控制台组网"
                        }
                        mainHandler.post { updateNotification(title, body) }
                    }
                    conn.disconnect()
                } catch (_: Exception) {
                }
            }
            mainHandler.postDelayed(this, 6000)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_CLOSE_TUN) {
            synchronized(this) {
                try {
                    tunInterface?.close()
                } catch (_: Exception) {
                }
                tunInterface = null
            }
            updateNotification("nat4punch 已断开", "虚拟网卡已释放 · 点击打开控制台重新连接")
            return START_STICKY
        }

        if (intent?.action == ACTION_STOP_VPN) {
            keepAliveRunning = false
            mainHandler.removeCallbacks(statusSyncRunnable)
            NativeBridge.stopVpn()
            try {
                tunInterface?.close()
            } catch (_: Exception) {
            }
            tunInterface = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        startForeground(
            NOTIF_ID,
            buildNotification("nat4punch 后台保活运行中", "VPN 服务已就绪 · 点击打开原生控制台")
        )
        NativeBridge.initRuntime(filesDir.absolutePath, 17080)
        NativeBridge.registerTunOpener(this)

        if (!keepAliveRunning) {
            keepAliveRunning = true
            mainHandler.removeCallbacks(statusSyncRunnable)
            mainHandler.postDelayed(statusSyncRunnable, 2000)
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Keep foreground notification & VPN service alive when user swipes app from recents
        val restart = Intent(applicationContext, Nat4PunchVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(restart)
        } else {
            startService(restart)
        }
        super.onTaskRemoved(rootIntent)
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
            mainHandler.post {
                updateNotification("nat4punch 已连接 · $virtualIp", "虚拟网卡已就绪 · 后台保活运行中")
            }
            return pfd.fd
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "nat4punch 后台保活与状态通知",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "保持 nat4punch Mesh VPN 后台不断链并显示实时虚拟 IP 状态"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(title: String, content: String): Notification {
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(this, 0, openIntent, piFlags)

        val stopIntent = Intent(this, Nat4PunchVpnService::class.java).apply {
            action = ACTION_STOP_VPN
        }
        val stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder
            .setContentTitle(title)
            .setContentText(content)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(openPi)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "断开停止",
                    stopPi
                ).build()
            )
            .build()
    }

    private fun updateNotification(title: String, content: String) {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.notify(NOTIF_ID, buildNotification(title, content))
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        keepAliveRunning = false
        mainHandler.removeCallbacks(statusSyncRunnable)
        NativeBridge.stopVpn()
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        super.onDestroy()
    }
}
