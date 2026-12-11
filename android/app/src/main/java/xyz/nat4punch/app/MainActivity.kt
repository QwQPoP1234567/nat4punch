package xyz.nat4punch.app

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {

    private val vpnRequestCode = 1001
    private lateinit var statusLabel: TextView
    private lateinit var webView: WebView
    private var dashboardUrl: String = "http://127.0.0.1:17080"

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        dashboardUrl = NativeBridge.initRuntime(filesDir.absolutePath, 17080)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0F141C"))
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(28, 24, 28, 24)
            setBackgroundColor(Color.parseColor("#171F2B"))
        }

        statusLabel = TextView(this).apply {
            text = "Android VPN 服务：未授权"
            setTextColor(Color.parseColor("#E6EDF7"))
            textSize = 14f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        val btnAuth = Button(this).apply {
            text = "授权并启动 VPN 服务"
            setOnClickListener { prepareAndStartVpnService() }
        }

        topBar.addView(statusLabel)
        topBar.addView(btnAuth)
        root.addView(topBar)

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            webViewClient = WebViewClient()
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        root.addView(webView)
        setContentView(root)

        // Automatically request Android VpnService permission on first open
        prepareAndStartVpnService()

        // Slight delay so Rust HTTP server finishes binding 127.0.0.1:17080
        Handler(Looper.getMainLooper()).postDelayed({
            webView.loadUrl(dashboardUrl)
        }, 400)
    }

    private fun prepareAndStartVpnService() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, vpnRequestCode)
        } else {
            startVpnServiceNow()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == vpnRequestCode && resultCode == RESULT_OK) {
            startVpnServiceNow()
        } else {
            statusLabel.text = "Android VPN 授权被取消"
        }
    }

    private fun startVpnServiceNow() {
        val svc = Intent(this, Nat4PunchVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc)
        } else {
            startService(svc)
        }
        statusLabel.text = "Android VPN 服务已就绪 · 请在下方启动组网"
    }
}
