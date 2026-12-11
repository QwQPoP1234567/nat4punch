package xyz.nat4punch.app

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {

    private val vpnRequestCode = 1001
    private lateinit var statusDot: View
    private lateinit var statusLabel: TextView
    private lateinit var btnAuth: Button
    private lateinit var webView: WebView
    private var dashboardUrl: String = "http://127.0.0.1:17080"

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Match status bar & navigation bar to top bar color
        window.statusBarColor = Color.parseColor("#171F2B")
        window.navigationBarColor = Color.parseColor("#0F141C")

        dashboardUrl = NativeBridge.initRuntime(filesDir.absolutePath, 17080)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0F141C"))
            fitsSystemWindows = true
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setBackgroundColor(Color.parseColor("#171F2B"))
        }

        statusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(9), dp(9)).apply {
                marginEnd = dp(8)
            }
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.parseColor("#FBBF24"))
            }
        }

        statusLabel = TextView(this).apply {
            text = "VPN 服务待授权"
            setTextColor(Color.parseColor("#E6EDF7"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        val btnBg = GradientDrawable().apply {
            cornerRadius = dp(8).toFloat()
            setColor(Color.parseColor("#0D6EFD"))
        }
        btnAuth = Button(this).apply {
            text = "授权 VPN"
            isAllCaps = false
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            background = btnBg
            minHeight = 0
            minimumHeight = 0
            setPadding(dp(14), dp(7), dp(14), dp(7))
            setOnClickListener { prepareAndStartVpnService() }
        }

        topBar.addView(statusDot)
        topBar.addView(statusLabel)
        topBar.addView(btnAuth)

        val divider = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1)
            )
            setBackgroundColor(Color.parseColor("#283446"))
        }

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#0F141C"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            settings.builtInZoomControls = false
            settings.displayZoomControls = false
            addJavascriptInterface(AndroidUpdaterBridge(), "AndroidUpdater")
            webViewClient = WebViewClient()
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        root.addView(topBar)
        root.addView(divider)
        root.addView(webView)
        setContentView(root)

        // Respect notch / cutout / system bar insets cleanly on Android 11+
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT_WATCH) {
            root.setOnApplyWindowInsetsListener { v, insets ->
                @Suppress("DEPRECATION")
                v.setPadding(
                    insets.systemWindowInsetLeft,
                    insets.systemWindowInsetTop,
                    insets.systemWindowInsetRight,
                    insets.systemWindowInsetBottom
                )
                insets
            }
        }

        prepareAndStartVpnService()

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
            statusLabel.text = "VPN 授权被取消，点右侧重试"
            (statusDot.background as? GradientDrawable)?.setColor(Color.parseColor("#F87171"))
        }
    }

    private fun startVpnServiceNow() {
        val svc = Intent(this, Nat4PunchVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc)
        } else {
            startService(svc)
        }
        statusLabel.text = "Android VPN 已就绪"
        (statusDot.background as? GradientDrawable)?.setColor(Color.parseColor("#4ADE80"))
        btnAuth.text = "重新授权"
    }

    inner class AndroidUpdaterBridge {
        @JavascriptInterface
        fun installApk() {
            runOnUiThread {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                        !packageManager.canRequestPackageInstalls()
                    ) {
                        val settingsIntent = Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:$packageName")
                        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        startActivity(settingsIntent)
                        return@runOnUiThread
                    }
                    val apkUri = Uri.parse("content://xyz.nat4punch.app.apkprovider/update.apk")
                    val intent = Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(apkUri, "application/vnd.android.package-archive")
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    startActivity(intent)
                } catch (_: Exception) {
                }
            }
        }
    }
}
