package xyz.nat4punch.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject

class MainActivity : Activity() {

    private val vpnRequestCode = 1001
    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var api: LocalApiClient

    // Theme palette (Tailscale-inspired sleek dark native UI)
    private val cBg = Color.parseColor("#0B1019")
    private val cSurface = Color.parseColor("#141C2B")
    private val cSurfaceAlt = Color.parseColor("#1B2538")
    private val cBorder = Color.parseColor("#25334A")
    private val cText = Color.parseColor("#F1F5F9")
    private val cMuted = Color.parseColor("#94A3B8")
    private val cBlue = Color.parseColor("#3B82F6")
    private val cGreen = Color.parseColor("#22C55E")
    private val cPurple = Color.parseColor("#A855F7")
    private val cAmber = Color.parseColor("#F59E0B")
    private val cRed = Color.parseColor("#EF4444")

    // Top bar & privacy banner
    private lateinit var topStatusDot: View
    private lateinit var topStatusSub: TextView
    private lateinit var btnVpnAuth: Button
    private lateinit var btnUpdate: Button
    private lateinit var telemetryBanner: LinearLayout

    // Tab views & nav items
    private val tabPages = arrayOfNulls<View>(4)
    private val tabNavLabels = arrayOfNulls<TextView>(4)
    private val tabNavBars = arrayOfNulls<View>(4)
    private var activeTab = 0

    // Tab 0: Monitor
    private lateinit var statVipVal: TextView
    private lateinit var statNatVal: TextView
    private lateinit var statRoomVal: TextView
    private lateinit var statCryptoVal: TextView
    private lateinit var punchQueueBanner: TextView
    private lateinit var topoToggleTitle: TextView
    private lateinit var topoContainer: LinearLayout
    private lateinit var topoView: TopologyCanvasView
    private var topoExpanded = false
    private lateinit var peerCountBadge: TextView
    private lateinit var peerListContainer: LinearLayout

    // Tab 1: Connect / Settings
    private lateinit var inputRoom: EditText
    private lateinit var inputPass: EditText
    private lateinit var inputIp: EditText
    private lateinit var inputSignal: EditText
    private lateinit var spinnerPreset: Spinner
    private lateinit var spinnerMaxHops: Spinner
    private lateinit var swIpv6: Switch
    private lateinit var swUpnp: Switch
    private lateinit var swRelay: Switch
    private lateinit var swNoP2pFwd: Switch
    private lateinit var swTelemetry: Switch
    private lateinit var roomCfgHint: TextView
    private var isHydratingConfig = false

    // Tab 2: Port Forwards
    private lateinit var spinnerFwdProto: Spinner
    private lateinit var inputFwdListen: EditText
    private lateinit var inputFwdTarget: EditText
    private lateinit var localFwdContainer: LinearLayout
    private lateinit var roomFwdContainer: LinearLayout

    // Tab 3: Logs
    private lateinit var inputLogFilter: EditText
    private lateinit var swLogAutoScroll: Switch
    private lateinit var logScrollView: ScrollView
    private lateinit var logTextView: TextView
    private var cachedLogs: List<String> = emptyList()

    // Polling loop
    private var pollingActive = false
    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!pollingActive) return
            refreshStatusAndLogs()
            mainHandler.postDelayed(this, 2500)
        }
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    private fun roundedBg(fillColor: Int, radiusDp: Int = 12, strokeColor: Int? = null, strokeDp: Int = 1): GradientDrawable =
        GradientDrawable().apply {
            cornerRadius = dp(radiusDp).toFloat()
            setColor(fillColor)
            if (strokeColor != null) {
                setStroke(dp(strokeDp), strokeColor)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = cSurface
        window.navigationBarColor = cSurface

        val baseUrl = NativeBridge.initRuntime(filesDir.absolutePath, 17080)
        api = LocalApiClient(baseUrl)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(cBg)
            fitsSystemWindows = true
        }

        // 1. Top Native AppBar
        root.addView(buildTopBar())
        root.addView(dividerLine())

        // 2. First-run Anonymous Telemetry Consent Banner
        telemetryBanner = buildTelemetryBanner()
        root.addView(telemetryBanner)

        // 3. Main 4-Tab Content Frame
        val contentFrame = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        tabPages[0] = buildMonitorTab()
        tabPages[1] = buildConnectTab()
        tabPages[2] = buildForwardsTab()
        tabPages[3] = buildLogsTab()
        tabPages.forEachIndexed { idx, view ->
            if (view != null) {
                view.visibility = if (idx == 0) View.VISIBLE else View.GONE
                contentFrame.addView(view)
            }
        }
        root.addView(contentFrame)

        // 4. Bottom Native 4-Tab Navigation Bar
        root.addView(dividerLine())
        root.addView(buildBottomNavBar())

        setContentView(root)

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

        switchTab(0)
        requestNotificationPermissionIfNeeded()
        prepareAndStartVpnService()

        // Hydrate saved config & check updates shortly after Rust HTTP server binds
        mainHandler.postDelayed({
            loadSavedConfig()
            refreshStatusAndLogs()
            checkUpdateSilently()
        }, 450)
    }

    override fun onResume() {
        super.onResume()
        pollingActive = true
        mainHandler.removeCallbacks(pollRunnable)
        mainHandler.postDelayed(pollRunnable, 800)
    }

    override fun onPause() {
        pollingActive = false
        mainHandler.removeCallbacks(pollRunnable)
        super.onPause()
    }

    // ==================== UI Builders ====================

    private fun dividerLine(): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        setBackgroundColor(cBorder)
    }

    private fun buildTopBar(): View {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(cSurface)
            setPadding(dp(14), dp(10), dp(14), dp(10))
        }

        topStatusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(10), dp(10)).apply { marginEnd = dp(10) }
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(cAmber)
            }
        }

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val titleTv = TextView(this).apply {
            text = "nat4punch"
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            typeface = Typeface.DEFAULT_BOLD
        }
        topStatusSub = TextView(this).apply {
            text = "VPN 待授权 · 点击连接"
            setTextColor(cMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        }
        titleCol.addView(titleTv)
        titleCol.addView(topStatusSub)

        btnUpdate = smallPillButton("更新", cSurfaceAlt, cText) {
            checkUpdateInteractive()
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6)
        }

        btnVpnAuth = smallPillButton("授权 VPN", cBlue, Color.WHITE) {
            prepareAndStartVpnService()
        }

        bar.addView(topStatusDot)
        bar.addView(titleCol)
        bar.addView(btnUpdate)
        bar.addView(btnVpnAuth)
        return bar
    }

    private fun buildTelemetryBanner(): LinearLayout {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setBackgroundColor(cSurfaceAlt)
            setPadding(dp(14), dp(10), dp(14), dp(10))
        }
        val msg = TextView(this).apply {
            text = "📊 匿名打洞统计提示：默认仅匿名上报 NAT类型/平台/版本/策略/耗时 用于官网展示与算法升级，绝不收集 IP、房间号或密码。"
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setLineSpacing(dp(2).toFloat(), 1f)
        }
        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(8), 0, 0)
        }
        actions.addView(smallPillButton("官网大盘", cSurface, cBlue) {
            openExternalUrl("https://p2p2.8615768.xyz/")
        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(8) })
        actions.addView(smallPillButton("我知道了", cBlue, Color.WHITE) {
            saveTelemetryConfig(true, true)
        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(8) })
        actions.addView(smallPillButton("关闭上报", cSurface, cRed) {
            saveTelemetryConfig(false, true)
        })
        box.addView(msg)
        box.addView(actions)
        return box
    }

    private fun buildBottomNavBar(): View {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(cSurface)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(58)
            )
        }
        val items = listOf("监控", "连接", "转发", "日志")
        val icons = listOf("📡", "⚡", "🔀", "📜")
        items.forEachIndexed { idx, label ->
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
                setOnClickListener { switchTab(idx) }
            }
            val indicator = View(this).apply {
                layoutParams = LinearLayout.LayoutParams(dp(28), dp(3)).apply { bottomMargin = dp(4) }
                background = roundedBg(cBlue, 2)
            }
            val tv = TextView(this).apply {
                text = "${icons[idx]}\n$label"
                gravity = Gravity.CENTER
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setLineSpacing(dp(1).toFloat(), 1f)
            }
            tabNavBars[idx] = indicator
            tabNavLabels[idx] = tv
            col.addView(indicator)
            col.addView(tv)
            bar.addView(col)
        }
        return bar
    }

    private fun switchTab(idx: Int) {
        activeTab = idx
        for (i in 0..3) {
            tabPages[i]?.visibility = if (i == idx) View.VISIBLE else View.GONE
            tabNavBars[i]?.visibility = if (i == idx) View.VISIBLE else View.INVISIBLE
            tabNavLabels[i]?.apply {
                setTextColor(if (i == idx) cBlue else cMuted)
                typeface = if (i == idx) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            }
        }
        if (idx == 3) {
            fetchLogsNow()
        }
    }

    // ==================== Tab 0: Monitor ====================

    private fun buildMonitorTab(): View {
        val scroll = ScrollView(this).apply { isFillViewport = true }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(24))
        }

        // 2x2 Stat Grid
        val row1 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = dp(8)
            }
        }
        val (vipCard, vipVal) = buildStatCard("本机虚拟 IP (点按复制)", "-")
        statVipVal = vipVal
        vipCard.setOnClickListener {
            val v = statVipVal.text.toString()
            if (v.startsWith("10.")) copyText("虚拟 IP", v)
        }
        val (natCard, natVal) = buildStatCard("本机 NAT4 类型", "未检测")
        statNatVal = natVal
        row1.addView(vipCard, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        row1.addView(natCard, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        col.addView(row1)

        val row2 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = dp(10)
            }
        }
        val (roomCard, roomVal) = buildStatCard("当前房间 / 节点 ID", "-")
        statRoomVal = roomVal
        val (cryptoCard, cryptoVal) = buildStatCard("加密与直连状态", "ChaCha20 · 纯直连")
        statCryptoVal = cryptoVal
        row2.addView(roomCard, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        row2.addView(cryptoCard, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        col.addView(row2)

        // Punch Queue Banner
        punchQueueBanner = TextView(this).apply {
            visibility = View.GONE
            background = roundedBg(cSurfaceAlt, 10, cAmber)
            setTextColor(cAmber)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = dp(10)
            }
        }
        col.addView(punchQueueBanner)

        // Collapsible Native Topology Card (default collapsed)
        val topoCard = cardContainer()
        topoToggleTitle = TextView(this).apply {
            text = "▶ 实时网络拓扑图（点击展开）"
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = Typeface.DEFAULT_BOLD
            setPadding(0, dp(2), 0, dp(2))
            setOnClickListener {
                topoExpanded = !topoExpanded
                topoContainer.visibility = if (topoExpanded) View.VISIBLE else View.GONE
                topoToggleTitle.text = if (topoExpanded) "▼ 实时网络拓扑图（点击收起）" else "▶ 实时网络拓扑图（点击展开）"
            }
        }
        topoCard.addView(topoToggleTitle)

        topoContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(10), 0, 0)
        }
        topoView = TopologyCanvasView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(240))
            background = roundedBg(cBg, 10, cBorder)
        }
        val legend = TextView(this).apply {
            text = "图例：🟢 绿实线=公网直连  🔵 蓝实线=同局域网直连  🟣 紫虚线箭头=经由中转节点转发"
            setTextColor(cMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setPadding(0, dp(6), 0, 0)
        }
        topoContainer.addView(topoView)
        topoContainer.addView(legend)
        topoCard.addView(topoContainer)
        col.addView(topoCard)

        // Peers Header
        val peerHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(6), dp(2), dp(8))
        }
        val peerTitle = TextView(this).apply {
            text = "房间在线成员 & 5s Ping 实时监控"
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            typeface = Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        peerCountBadge = TextView(this).apply {
            text = "0 人在线"
            setTextColor(cBlue)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            background = roundedBg(cSurfaceAlt, 99, cBorder)
            setPadding(dp(10), dp(3), dp(10), dp(3))
        }
        peerHeader.addView(peerTitle)
        peerHeader.addView(peerCountBadge)
        col.addView(peerHeader)

        peerListContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(peerListContainer)

        scroll.addView(col)
        return scroll
    }

    private fun buildStatCard(label: String, initialValue: String): Pair<LinearLayout, TextView> {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(cSurface, 12, cBorder)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        val lbl = TextView(this).apply {
            text = label
            setTextColor(cMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        }
        val valTv = TextView(this).apply {
            text = initialValue
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            typeface = Typeface.DEFAULT_BOLD
            setPadding(0, dp(4), 0, 0)
        }
        box.addView(lbl)
        box.addView(valTv)
        return box to valTv
    }

    // ==================== Tab 1: Connect / Config ====================

    private fun buildConnectTab(): View {
        val scroll = ScrollView(this).apply { isFillViewport = true }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(24))
        }

        val card = cardContainer()
        card.addView(sectionHeading("房间与加密组网配置"))

        inputRoom = addLabeledInput(card, "房间号 (Room)", "mynet", false)
        inputPass = addLabeledInput(card, "房间密码 (相同房间+密码才可互通)", "留空为无密码", true)
        inputIp = addLabeledInput(card, "固定虚拟 IP (留空自动分配 10.66.0.x)", "例如 10.66.0.10", false)
        inputSignal = addLabeledInput(card, "信令 WebSocket 地址", "wss://p2p2-q.8615768.xyz/ws", false)

        // Preset Spinner
        card.addView(fieldLabel("NAT4 打洞强度（选择即刻生效）"))
        spinnerPreset = Spinner(this).apply {
            background = roundedBg(cSurfaceAlt, 8, cBorder)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            adapter = darkSpinnerAdapter(
                listOf("激进模式 (512 Socket × 4波，推荐)", "狂暴模式 (1024 Socket × 5波，极限)", "温和模式 (256 Socket × 2波)")
            )
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                    if (!isHydratingConfig) applyLiveConfig()
                }
                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
        }
        card.addView(spinnerPreset, matchWrap(bottom = 10))

        // Max Hops Spinner
        card.addView(fieldLabel("P2P 最大接力跳数（下发房间全员）"))
        spinnerMaxHops = Spinner(this).apply {
            background = roundedBg(cSurfaceAlt, 8, cBorder)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            adapter = darkSpinnerAdapter(listOf("最多 5 跳（均衡延迟与带宽，推荐）", "最多 3 跳", "最多 2 跳", "1 跳（仅直连）"))
        }
        card.addView(spinnerMaxHops, matchWrap(bottom = 12))

        // Switches
        swIpv6 = addSwitchRow(card, "启用 IPv6 直连（立即生效）", true) { if (!isHydratingConfig) applyLiveConfig() }
        swUpnp = addSwitchRow(card, "启用 UPnP / NAT-PMP / 多跳 PCP", true) { if (!isHydratingConfig) applyLiveConfig() }
        swRelay = addSwitchRow(card, "启用 Worker 中继兜底（默认关闭）", false) {}
        swNoP2pFwd = addSwitchRow(card, "不允许从我这里进行 P2P 转发（立即生效）", false) { if (!isHydratingConfig) applyLiveConfig() }
        swTelemetry = addSwitchRow(card, "匿名上报打洞成功率（不含 IP/密码）", true) { checked ->
            if (!isHydratingConfig) saveTelemetryConfig(checked, true)
        }

        // Primary Actions
        val btnRow1 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(12), 0, dp(8))
        }
        btnRow1.addView(actionButton("启动虚拟局域网", cBlue, Color.WHITE) { startVpn() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.3f).apply { marginEnd = dp(8) })
        btnRow1.addView(actionButton("断开停止", cRed, Color.WHITE) { stopVpn() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        card.addView(btnRow1)

        val btnRow2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        btnRow2.addView(actionButton("检测 NAT4/IPv6", cSurfaceAlt, cText) { runProbe() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        btnRow2.addView(actionButton("下发全员配置", cSurfaceAlt, cText) { pushRoomConfig() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        card.addView(btnRow2)

        val btnSite = actionButton("📊 打开官网历史成功率大盘 (p2p2.8615768.xyz)", cSurfaceAlt, cBlue) {
            openExternalUrl("https://p2p2.8615768.xyz/")
        }
        card.addView(btnSite, matchWrap(top = 8))

        val btnBattery = actionButton("🔋 开启后台保活（忽略电池优化）", cSurfaceAlt, cGreen) {
            requestBatteryOptimizationWhitelist()
        }
        card.addView(btnBattery, matchWrap(top = 8))

        roomCfgHint = TextView(this).apply {
            visibility = View.GONE
            setTextColor(cMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setPadding(0, dp(8), 0, 0)
        }
        card.addView(roomCfgHint)

        col.addView(card)
        scroll.addView(col)
        return scroll
    }

    // ==================== Tab 2: Port Forwards ====================

    private fun buildForwardsTab(): View {
        val scroll = ScrollView(this).apply { isFillViewport = true }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(24))
        }

        val addCard = cardContainer()
        addCard.addView(sectionHeading("添加端口转发规则"))

        addCard.addView(fieldLabel("协议类型"))
        spinnerFwdProto = Spinner(this).apply {
            background = roundedBg(cSurfaceAlt, 8, cBorder)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            adapter = darkSpinnerAdapter(listOf("TCP", "UDP"))
        }
        addCard.addView(spinnerFwdProto, matchWrap(bottom = 8))

        inputFwdListen = addLabeledInput(addCard, "本机监听地址", "0.0.0.0:13389", false).apply {
            setText("0.0.0.0:13389")
        }
        inputFwdTarget = addLabeledInput(addCard, "转发目标地址 (虚拟 IP:端口)", "10.66.0.2:3389", false)

        addCard.addView(actionButton("添加端口转发", cBlue, Color.WHITE) { addForwardRule() }, matchWrap(top = 8))
        col.addView(addCard)

        val localCard = cardContainer()
        localCard.addView(sectionHeading("本机已配置转发"))
        localFwdContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        localCard.addView(localFwdContainer)
        col.addView(localCard)

        val roomCard = cardContainer()
        roomCard.addView(sectionHeading("房间内所有人的共享端口转发"))
        roomFwdContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        roomCard.addView(roomFwdContainer)
        col.addView(roomCard)

        scroll.addView(col)
        return scroll
    }

    // ==================== Tab 3: Logs ====================

    private fun buildLogsTab(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }

        val toolRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = matchWrap(bottom = 8)
        }
        inputLogFilter = EditText(this).apply {
            hint = "过滤日志关键词..."
            setHintTextColor(cMuted)
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            background = roundedBg(cSurface, 8, cBorder)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            isSingleLine = true
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { renderLogs() }
                override fun afterTextChanged(s: Editable?) {}
            })
        }
        toolRow.addView(inputLogFilter)
        toolRow.addView(smallPillButton("复制", cSurfaceAlt, cText) {
            copyText("日志", logTextView.text.toString())
        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6) })
        toolRow.addView(smallPillButton("清空", cSurfaceAlt, cRed) { clearLogs() })
        root.addView(toolRow)

        swLogAutoScroll = addSwitchRow(root, "自动滚动到最新日志", true) {}

        logScrollView = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
            background = roundedBg(cSurface, 10, cBorder)
            setPadding(dp(10), dp(10), dp(10), dp(10))
        }
        logTextView = TextView(this).apply {
            text = "正在加载实时日志..."
            setTextColor(Color.parseColor("#CBD5E1"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        logScrollView.addView(logTextView)
        root.addView(logScrollView)
        return root
    }

    // ==================== Data & API Integration ====================

    private fun loadSavedConfig() {
        api.get("/api/config") { cfg, _ ->
            if (cfg == null) return@get
            isHydratingConfig = true
            try {
                if (cfg.has("room")) inputRoom.setText(cfg.optString("room", "mynet"))
                if (cfg.has("password")) inputPass.setText(cfg.optString("password", ""))
                if (cfg.has("ip")) inputIp.setText(cfg.optString("ip", ""))
                if (cfg.optString("signal").isNotBlank()) inputSignal.setText(cfg.optString("signal"))
                val presetIdx = when (cfg.optString("preset", "aggressive")) {
                    "extreme" -> 1
                    "mild" -> 2
                    else -> 0
                }
                spinnerPreset.setSelection(presetIdx)
                swIpv6.isChecked = !cfg.optBoolean("disable_ipv6", false)
                swUpnp.isChecked = !cfg.optBoolean("disable_upnp", false)
                swRelay.isChecked = cfg.optBoolean("enable_relay", false)
                swNoP2pFwd.isChecked = cfg.optBoolean("no_p2p_forward", false)
                val telOn = cfg.optBoolean("telemetry_enabled", true)
                swTelemetry.isChecked = telOn
                val ack = cfg.optBoolean("telemetry_notice_ack", false)
                telemetryBanner.visibility = if (ack) View.GONE else View.VISIBLE
            } finally {
                isHydratingConfig = false
            }
        }
    }

    private fun fetchLogsNow() {
        api.getArray("/api/logs") { arr, _ ->
            if (arr == null) return@getArray
            val list = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) list.add(arr.optString(i))
            cachedLogs = list
            renderLogs()
        }
    }

    private fun refreshStatusAndLogs() {
        api.get("/api/status") { st, _ ->
            if (st != null) renderStatus(st)
        }
        if (activeTab == 3) {
            fetchLogsNow()
        }
    }

    private fun renderStatus(st: JSONObject) {
        val running = st.optBoolean("running", false)
        val myVip = st.optString("my_virtual_ip", "").ifBlank { "-" }
        val myPeerId = st.optString("my_peer_id", "").ifBlank { "-" }
        val myName = st.optString("my_device_name", "").ifBlank { myPeerId }
        val room = st.optString("room", "").ifBlank { "-" }
        val natType = LocalApiClient.cnNatType(st.optString("local_nat_type", "未检测"))
        val relayOn = st.optBoolean("relay_enabled", false)

        statVipVal.text = myVip
        statNatVal.text = natType
        statRoomVal.text = "$room / $myName"
        statCryptoVal.text = if (relayOn) "ChaCha20 · 中继兜底" else "ChaCha20 · 纯直连"

        if (running) {
            topStatusSub.text = "在线 $myVip · 房间 $room"
            (topStatusDot.background as? GradientDrawable)?.setColor(cGreen)
        } else {
            topStatusSub.text = "未连接 · 切到「连接」启动"
            (topStatusDot.background as? GradientDrawable)?.setColor(cAmber)
        }

        // Room Config hint
        val rc = st.optJSONObject("room_config")
        if (rc != null) {
            roomCfgHint.visibility = View.VISIBLE
            val fwdStr = if (rc.optBoolean("no_p2p_forward_all")) "全员禁止转发" else "允许转发(最多${rc.optInt("max_mesh_hops", 5)}跳)"
            roomCfgHint.text = "已同步房间下发配置：$fwdStr · 档位=${rc.optString("preset")} (由 ${rc.optString("updated_by")} 下发)"
        }

        // Active punch queue banner
        val activePairs = st.optJSONArray("active_punch_pairs")
        val waitCnt = st.optInt("waiting_punch_count", 0)
        val pairList = mutableListOf<String>()
        if (activePairs != null) {
            for (i in 0 until activePairs.length()) pairList.add(activePairs.optString(i))
        }
        if (pairList.isNotEmpty() || waitCnt > 0) {
            punchQueueBanner.visibility = View.VISIBLE
            val pText = if (pairList.isNotEmpty()) "正在打洞: ${pairList.joinToString(", ")}" else "准备打洞中"
            val wText = if (waitCnt > 0) " · 排队等待: $waitCnt 对" else ""
            punchQueueBanner.text = "⚡ $pText$wText"
        } else {
            punchQueueBanner.visibility = View.GONE
        }

        // Peers & Topology
        val peersArr = st.optJSONArray("peers") ?: JSONArray()
        val onlineTotal = if (running && myVip != "-") peersArr.length() + 1 else peersArr.length()
        peerCountBadge.text = "$onlineTotal 人在线"

        renderPeersList(running, myVip, myPeerId, myName, natType, peersArr)
        if (topoExpanded) {
            updateTopologyGraph(running, myVip, myName, peersArr, st.optJSONArray("topology_edges"), st.optJSONArray("topology_hop_paths"))
        }

        // Forwards
        if (activeTab == 2) {
            renderForwardsList(st.optJSONArray("forwards"), st.optJSONArray("room_forwards"))
        }
    }

    private fun renderPeersList(
        running: Boolean,
        myVip: String,
        myPeerId: String,
        myName: String,
        myNat: String,
        peersArr: JSONArray
    ) {
        peerListContainer.removeAllViews()
        if (!running && peersArr.length() == 0) {
            peerListContainer.addView(emptyHint("尚未加入房间，请点击底部「连接」启动虚拟局域网"))
            return
        }

        // Self card
        if (running && myVip != "-") {
            peerListContainer.addView(
                buildPeerCard(
                    isSelf = true,
                    peerId = myPeerId,
                    deviceName = myName,
                    vip = myVip,
                    linkMode = "SELF",
                    strategy = myNat,
                    endpoint = "Android VpnService (nat4punch)",
                    rttText = "0.0 ms",
                    lossText = "0.0%",
                    speedText = "",
                    speedTesting = false
                )
            )
        }

        for (i in 0 until peersArr.length()) {
            val p = peersArr.optJSONObject(i) ?: continue
            val rtt = if (!p.isNull("rtt_ms")) String.format("%.1f ms", p.optDouble("rtt_ms")) else "-"
            val loss = String.format("%.1f%%", p.optDouble("loss_pct", 0.0))
            val testing = p.optBoolean("speed_testing", false)
            val speedText = when {
                testing -> "测速中..."
                !p.isNull("speed_up_mbps") || !p.isNull("speed_down_mbps") -> {
                    val up = if (!p.isNull("speed_up_mbps")) String.format("↑%.1f", p.optDouble("speed_up_mbps")) else "↑-"
                    val dn = if (!p.isNull("speed_down_mbps")) String.format("↓%.1f", p.optDouble("speed_down_mbps")) else "↓-"
                    "$up / $dn Mbps"
                }
                else -> p.optString("speed_note", "")
            }
            peerListContainer.addView(
                buildPeerCard(
                    isSelf = false,
                    peerId = p.optString("peer_id"),
                    deviceName = p.optString("device_name").ifBlank { p.optString("peer_id") },
                    vip = p.optString("virtual_ip"),
                    linkMode = p.optString("link_mode"),
                    strategy = LocalApiClient.cnStrategy(p.optString("strategy")),
                    endpoint = p.optString("endpoint").ifBlank { "-" },
                    rttText = rtt,
                    lossText = loss,
                    speedText = speedText,
                    speedTesting = testing
                )
            )
        }
    }

    private fun buildPeerCard(
        isSelf: Boolean,
        peerId: String,
        deviceName: String,
        vip: String,
        linkMode: String,
        strategy: String,
        endpoint: String,
        rttText: String,
        lossText: String,
        speedText: String,
        speedTesting: Boolean
    ): View {
        val card = cardContainer()

        // Row 1: Name + VIP + Mode Badge
        val topRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val nameTv = TextView(this).apply {
            text = if (isSelf) "$deviceName (本机)" else deviceName
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            typeface = Typeface.DEFAULT_BOLD
        }
        val ipTv = TextView(this).apply {
            text = "$vip · ID $peerId"
            setTextColor(cMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.MONOSPACE
        }
        titleCol.addView(nameTv)
        titleCol.addView(ipTv)

        val badgeColor = when (linkMode) {
            "SELF" -> cBlue
            "DIRECT" -> cGreen
            "HOP" -> cPurple
            "PUNCHING", "QUEUED", "RELAY" -> cAmber
            else -> cRed
        }
        val badge = TextView(this).apply {
            text = LocalApiClient.cnLinkMode(linkMode)
            setTextColor(badgeColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            typeface = Typeface.DEFAULT_BOLD
            background = roundedBg(Color.argb(36, Color.red(badgeColor), Color.green(badgeColor), Color.blue(badgeColor)), 99, badgeColor)
            setPadding(dp(10), dp(3), dp(10), dp(3))
        }
        topRow.addView(titleCol)
        topRow.addView(badge)
        card.addView(topRow)

        // Row 2: Strategy & Endpoint & RTT
        val detailTv = TextView(this).apply {
            val speedPart = if (speedText.isNotBlank()) "\n测速: $speedText" else ""
            text = "策略: $strategy\n对端: $endpoint\n5s Ping: $rttText · 丢包: $lossText$speedPart"
            setTextColor(cMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setLineSpacing(dp(3).toFloat(), 1f)
            setPadding(0, dp(8), 0, dp(8))
        }
        card.addView(detailTv)

        // Row 3: Native Action Buttons
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        btnRow.addView(smallPillButton("复制IP", cSurfaceAlt, cText) {
            copyText("虚拟 IP", vip)
        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6) })

        btnRow.addView(smallPillButton("改名", cSurfaceAlt, cText) {
            showRenameDialog(peerId, deviceName)
        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6) })

        if (!isSelf) {
            if (linkMode == "DIRECT" || linkMode == "HOP") {
                btnRow.addView(smallPillButton(if (speedTesting) "测速中" else "测速", cSurfaceAlt, cBlue) {
                    if (!speedTesting) runSpeedTest(vip)
                }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6) })
            }
            if (linkMode == "HOP") {
                btnRow.addView(smallPillButton("手动打洞", cSurfaceAlt, cPurple) {
                    triggerManualPunch(vip)
                }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(6) })
            }
            btnRow.addView(smallPillButton("转发到此", cSurfaceAlt, cGreen) {
                inputFwdTarget.setText("$vip:3389")
                switchTab(2)
                toast("已填入目标 $vip:3389")
            })
        }
        card.addView(btnRow)
        return card
    }

    private fun updateTopologyGraph(
        running: Boolean,
        myVip: String,
        myName: String,
        peersArr: JSONArray,
        edgesArr: JSONArray?,
        hopArr: JSONArray?
    ) {
        val nodes = mutableListOf<TopoNode>()
        if (running && myVip != "-") {
            nodes.add(TopoNode(myVip, myName, true, "SELF"))
        }
        for (i in 0 until peersArr.length()) {
            val p = peersArr.optJSONObject(i) ?: continue
            val vip = p.optString("virtual_ip")
            if (vip.isNotBlank()) {
                nodes.add(
                    TopoNode(
                        ip = vip,
                        label = p.optString("device_name").ifBlank { vip },
                        isSelf = false,
                        linkMode = p.optString("link_mode")
                    )
                )
            }
        }
        val edges = mutableListOf<TopoEdge>()
        if (edgesArr != null) {
            for (i in 0 until edgesArr.length()) {
                val e = edgesArr.optJSONObject(i) ?: continue
                edges.add(TopoEdge(e.optString("from_ip"), e.optString("to_ip"), e.optBoolean("is_lan")))
            }
        }
        val hops = mutableListOf<TopoHopPath>()
        if (hopArr != null) {
            for (i in 0 until hopArr.length()) {
                val h = hopArr.optJSONObject(i) ?: continue
                val arr = h.optJSONArray("hops") ?: continue
                val list = mutableListOf<String>()
                for (j in 0 until arr.length()) list.add(arr.optString(j))
                hops.add(TopoHopPath(h.optString("target_ip"), list, h.optBoolean("is_lan_hop")))
            }
        }
        topoView.updateData(nodes, edges, hops)
    }

    private fun renderForwardsList(localArr: JSONArray?, roomArr: JSONArray?) {
        localFwdContainer.removeAllViews()
        if (localArr == null || localArr.length() == 0) {
            localFwdContainer.addView(emptyHint("暂无本机端口转发规则"))
        } else {
            for (i in 0 until localArr.length()) {
                val f = localArr.optJSONObject(i) ?: continue
                val id = f.optInt("id")
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = roundedBg(cSurfaceAlt, 8, cBorder)
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    layoutParams = matchWrap(bottom = 6)
                }
                val tv = TextView(this).apply {
                    text = "[${f.optString("proto").uppercase()}] ${f.optString("listen")} → ${f.optString("target")}"
                    setTextColor(cText)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    typeface = Typeface.MONOSPACE
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                row.addView(tv)
                row.addView(smallPillButton("删除", cSurface, cRed) { removeForwardRule(id) })
                localFwdContainer.addView(row)
            }
        }

        roomFwdContainer.removeAllViews()
        if (roomArr == null || roomArr.length() == 0) {
            roomFwdContainer.addView(emptyHint("房间内暂无共享端口转发"))
        } else {
            for (i in 0 until roomArr.length()) {
                val r = roomArr.optJSONObject(i) ?: continue
                val accessAddr = r.optString("access_addr")
                val proto = r.optString("proto").uppercase()
                val owner = r.optString("owner_virtual_ip")
                val box = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    background = roundedBg(cSurfaceAlt, 8, cBorder)
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    layoutParams = matchWrap(bottom = 8)
                }
                val tv = TextView(this).apply {
                    text = "[$proto] $accessAddr\n来源: $owner → ${r.optString("target")}"
                    setTextColor(cText)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setLineSpacing(dp(2).toFloat(), 1f)
                }
                val btnRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(0, dp(6), 0, 0)
                }
                btnRow.addView(smallPillButton("一键访问", cBlue, Color.WHITE) {
                    openExternalUrl("http://$accessAddr")
                }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = dp(8) })
                btnRow.addView(smallPillButton("复制 IP:端口", cSurface, cText) {
                    copyText("转发地址", accessAddr)
                })
                box.addView(tv)
                box.addView(btnRow)
                roomFwdContainer.addView(box)
            }
        }
    }

    private fun renderLogs() {
        val kw = inputLogFilter.text.toString().trim().lowercase()
        val filtered = if (kw.isEmpty()) cachedLogs else cachedLogs.filter { it.lowercase().contains(kw) }
        logTextView.text = if (filtered.isEmpty()) "暂无匹配日志" else filtered.joinToString("\n")
        if (swLogAutoScroll.isChecked) {
            logScrollView.post { logScrollView.fullScroll(View.FOCUS_DOWN) }
        }
    }

    // ==================== Actions ====================

    private fun selectedPresetKey(): String = when (spinnerPreset.selectedItemPosition) {
        1 -> "extreme"
        2 -> "mild"
        else -> "aggressive"
    }

    private fun selectedMaxHops(): Int = when (spinnerMaxHops.selectedItemPosition) {
        1 -> 3
        2 -> 2
        3 -> 1
        else -> 5
    }

    private fun startVpn() {
        val payload = JSONObject().apply {
            put("room", inputRoom.text.toString().trim())
            put("password", inputPass.text.toString())
            put("ip", inputIp.text.toString().trim())
            put("signal", inputSignal.text.toString().trim())
            put("preset", selectedPresetKey())
            put("disable_ipv6", !swIpv6.isChecked)
            put("disable_upnp", !swUpnp.isChecked)
            put("enable_relay", swRelay.isChecked)
            put("no_p2p_forward", swNoP2pFwd.isChecked)
        }
        toast("正在启动虚拟局域网...")
        api.post("/api/vpn/start", payload) { res, err ->
            if (res?.optBoolean("ok") == true) {
                toast("已启动，正在加入房间并打洞")
                switchTab(0)
                refreshStatusAndLogs()
            } else {
                toast("启动失败: ${res?.optString("error") ?: err}")
            }
        }
    }

    private fun stopVpn() {
        toast("正在安全断开虚拟局域网...")
        api.post("/api/vpn/stop", JSONObject(), 8000) { res, err ->
            try {
                val closeIntent = Intent(this, Nat4PunchVpnService::class.java).apply {
                    action = Nat4PunchVpnService.ACTION_CLOSE_TUN
                }
                startService(closeIntent)
            } catch (_: Exception) {
            }
            toast(if (res?.optBoolean("ok") == true) "已彻底断开虚拟局域网" else "停止失败: ${err ?: ""}")
            refreshStatusAndLogs()
        }
    }

    private fun runProbe() {
        toast("正在检测本机 NAT4 / IPv6...")
        api.post("/api/probe", JSONObject(), 15000) { res, err ->
            if (res?.optBoolean("ok") == true) {
                toast("检测完成，请查看监控页或日志")
                refreshStatusAndLogs()
            } else {
                toast("检测失败: ${res?.optString("error") ?: err}")
            }
        }
    }

    private fun applyLiveConfig() {
        val payload = JSONObject().apply {
            put("preset", selectedPresetKey())
            put("disable_ipv6", !swIpv6.isChecked)
            put("disable_upnp", !swUpnp.isChecked)
            put("no_p2p_forward", swNoP2pFwd.isChecked)
        }
        api.post("/api/vpn/live-config", payload) { res, _ ->
            if (res?.optBoolean("ok") == true) toast("配置已立即生效")
        }
    }

    private fun pushRoomConfig() {
        val payload = JSONObject().apply {
            put("no_p2p_forward_all", swNoP2pFwd.isChecked)
            put("max_mesh_hops", selectedMaxHops())
            put("preset", selectedPresetKey())
        }
        api.post("/api/room/config", payload) { res, err ->
            toast(if (res?.optBoolean("ok") == true) "已下发给房间所有人" else "下发失败: ${res?.optString("error") ?: err}")
        }
    }

    private fun saveTelemetryConfig(enabled: Boolean, ack: Boolean) {
        isHydratingConfig = true
        swTelemetry.isChecked = enabled
        isHydratingConfig = false
        if (ack) telemetryBanner.visibility = View.GONE
        val payload = JSONObject().apply {
            put("telemetry_enabled", enabled)
            put("telemetry_notice_ack", ack)
        }
        api.post("/api/telemetry-config", payload) { res, _ ->
            toast(res?.optString("message") ?: if (enabled) "已开启匿名统计上报" else "已关闭匿名统计上报")
        }
    }

    private fun addForwardRule() {
        val payload = JSONObject().apply {
            put("proto", if (spinnerFwdProto.selectedItemPosition == 1) "udp" else "tcp")
            put("listen", inputFwdListen.text.toString().trim())
            put("target", inputFwdTarget.text.toString().trim())
        }
        api.post("/api/forwards/add", payload) { res, err ->
            toast(if (res?.optBoolean("ok") == true) "已添加转发规则" else "添加失败: ${res?.optString("error") ?: err}")
            refreshStatusAndLogs()
        }
    }

    private fun removeForwardRule(id: Int) {
        api.post("/api/forwards/remove", JSONObject().apply { put("id", id) }) { res, _ ->
            if (res?.optBoolean("ok") == true) toast("已删除转发规则")
            refreshStatusAndLogs()
        }
    }

    private fun runSpeedTest(targetIp: String) {
        toast("开始上下行测速 ($targetIp)...")
        api.post("/api/speedtest", JSONObject().apply { put("target_ip", targetIp) }) { res, err ->
            if (res?.optBoolean("ok") != true) toast("测速失败: ${res?.optString("error") ?: err}")
            refreshStatusAndLogs()
        }
    }

    private fun triggerManualPunch(targetIp: String) {
        toast("正在对 $targetIp 发起手动直连打洞...")
        api.post("/api/vpn/manual-punch", JSONObject().apply { put("target_ip", targetIp) }) { res, err ->
            toast(if (res?.optBoolean("ok") == true) "已触发手动打洞" else "触发失败: ${res?.optString("error") ?: err}")
            refreshStatusAndLogs()
        }
    }

    private fun showRenameDialog(targetPeerId: String, currentName: String) {
        val et = EditText(this).apply {
            setText(currentName)
            setSelection(currentName.length)
            hint = "输入新设备名称"
        }
        AlertDialog.Builder(this)
            .setTitle("修改设备名称 ($targetPeerId)")
            .setView(et)
            .setPositiveButton("保存") { _, _ ->
                val newName = et.text.toString().trim()
                if (newName.isNotEmpty()) {
                    api.post("/api/peer/rename", JSONObject().apply {
                        put("target_peer_id", targetPeerId)
                        put("name", newName)
                    }) { res, err ->
                        toast(if (res?.optBoolean("ok") == true) "设备名称已更新" else "改名失败: ${res?.optString("error") ?: err}")
                        refreshStatusAndLogs()
                    }
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun clearLogs() {
        api.post("/api/logs/clear") { _, _ ->
            cachedLogs = emptyList()
            renderLogs()
            toast("日志已清空")
        }
    }

    // ==================== Update Checker & Native APK Installer ====================

    private fun checkUpdateSilently() {
        api.get("/api/update/check") { res, _ ->
            if (res?.optBoolean("has_update") == true) {
                val latest = res.optString("latest_version", "")
                btnUpdate.text = "新版 $latest"
                btnUpdate.background = roundedBg(cGreen, 8)
                btnUpdate.setTextColor(Color.WHITE)
            }
        }
    }

    private fun checkUpdateInteractive() {
        toast("正在检查新版本...")
        api.get("/api/update/check") { res, err ->
            if (res == null) {
                toast("检查更新失败: ${err ?: ""}")
                return@get
            }
            if (!res.optBoolean("has_update", false)) {
                toast("当前已是最新版本 (${res.optString("current_version", "")})")
                return@get
            }
            val latest = res.optString("latest_version", "")
            val notes = res.optString("release_notes", "包含最新 NAT4 穿透算法与体验优化")
            AlertDialog.Builder(this)
                .setTitle("发现新版本 $latest")
                .setMessage(notes.take(500))
                .setPositiveButton("下载并安装 APK") { _, _ ->
                    toast("正在后台下载 APK...")
                    api.post("/api/update/apply", JSONObject(), 60000) { applyRes, applyErr ->
                        if (applyRes?.optBoolean("ok") == true) {
                            installApk()
                        } else {
                            toast("下载失败: ${applyRes?.optString("error") ?: applyErr}")
                        }
                    }
                }
                .setNegativeButton("稍后再说", null)
                .show()
        }
    }

    private fun installApk() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                !packageManager.canRequestPackageInstalls()
            ) {
                val settingsIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:$packageName")
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                startActivity(settingsIntent)
                toast("请允许安装未知来源应用后重试")
                return
            }
            val apkUri = Uri.parse("content://xyz.nat4punch.app.apkprovider/update.apk")
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(apkUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(intent)
        } catch (e: Exception) {
            toast("拉起安装失败: ${e.message}")
        }
    }

    // ==================== Notification & Battery Keep-Alive ====================

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1002)
            }
        }
    }

    private fun requestBatteryOptimizationWhitelist() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                if (pm.isIgnoringBatteryOptimizations(packageName)) {
                    toast("已在电池优化白名单中，通知保活运行中")
                    return
                }
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } else {
                toast("当前系统版本无需额外电池优化设置")
            }
        } catch (e: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) {
                toast("请手动在系统电池设置中允许 nat4punch 后台运行")
            }
        }
    }

    // ==================== VPN Permission ====================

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
            topStatusSub.text = "VPN 授权被取消，点右上角重试"
            (topStatusDot.background as? GradientDrawable)?.setColor(cRed)
        }
    }

    private fun startVpnServiceNow() {
        val svc = Intent(this, Nat4PunchVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc)
        } else {
            startService(svc)
        }
        btnVpnAuth.text = "VPN 就绪"
        btnVpnAuth.background = roundedBg(cSurfaceAlt, 8, cGreen)
        btnVpnAuth.setTextColor(cGreen)
    }

    // ==================== Small UI Helpers ====================

    private fun cardContainer(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = roundedBg(cSurface, 12, cBorder)
        setPadding(dp(14), dp(12), dp(14), dp(12))
        layoutParams = matchWrap(bottom = 10)
    }

    private fun sectionHeading(title: String): TextView = TextView(this).apply {
        text = title
        setTextColor(cText)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        typeface = Typeface.DEFAULT_BOLD
        setPadding(0, 0, 0, dp(10))
    }

    private fun fieldLabel(textStr: String): TextView = TextView(this).apply {
        text = textStr
        setTextColor(cMuted)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setPadding(0, dp(2), 0, dp(4))
    }

    private fun addLabeledInput(parent: LinearLayout, label: String, hintText: String, isPassword: Boolean): EditText {
        parent.addView(fieldLabel(label))
        val et = EditText(this).apply {
            hint = hintText
            setHintTextColor(Color.parseColor("#64748B"))
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            background = roundedBg(cSurfaceAlt, 8, cBorder)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            isSingleLine = true
            if (isPassword) {
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
        }
        parent.addView(et, matchWrap(bottom = 10))
        return et
    }

    private fun addSwitchRow(parent: LinearLayout, label: String, initial: Boolean, onChange: (Boolean) -> Unit): Switch {
        val sw = Switch(this).apply {
            text = label
            isChecked = initial
            setTextColor(cText)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, dp(6), 0, dp(6))
            setOnCheckedChangeListener { _, checked -> onChange(checked) }
        }
        parent.addView(sw, matchWrap(bottom = 2))
        return sw
    }

    private fun smallPillButton(textStr: String, bgColor: Int, txtColor: Int, onClick: () -> Unit): Button =
        Button(this).apply {
            text = textStr
            isAllCaps = false
            setTextColor(txtColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            background = roundedBg(bgColor, 8, if (bgColor == cSurfaceAlt || bgColor == cSurface) cBorder else null)
            minWidth = 0
            minimumWidth = 0
            minHeight = 0
            minimumHeight = 0
            setPadding(dp(11), dp(6), dp(11), dp(6))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            setOnClickListener { onClick() }
        }

    private fun actionButton(textStr: String, bgColor: Int, txtColor: Int, onClick: () -> Unit): Button =
        Button(this).apply {
            text = textStr
            isAllCaps = false
            setTextColor(txtColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            typeface = Typeface.DEFAULT_BOLD
            background = roundedBg(bgColor, 10, if (bgColor == cSurfaceAlt) cBorder else null)
            minHeight = 0
            minimumHeight = 0
            setPadding(dp(12), dp(11), dp(12), dp(11))
            setOnClickListener { onClick() }
        }

    private fun emptyHint(msg: String): TextView = TextView(this).apply {
        text = msg
        setTextColor(cMuted)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        gravity = Gravity.CENTER
        setPadding(dp(12), dp(18), dp(12), dp(18))
    }

    private fun darkSpinnerAdapter(items: List<String>): ArrayAdapter<String> =
        object : ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val tv = super.getView(position, convertView, parent) as TextView
                tv.setTextColor(cText)
                tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                return tv
            }

            override fun getDropDownView(position: Int, convertView: View?, parent: ViewGroup): View {
                val tv = super.getDropDownView(position, convertView, parent) as TextView
                tv.setBackgroundColor(cSurface)
                tv.setTextColor(cText)
                tv.setPadding(dp(14), dp(12), dp(14), dp(12))
                tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                return tv
            }
        }

    private fun matchWrap(top: Int = 0, bottom: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(top)
            bottomMargin = dp(bottom)
        }

    private fun copyText(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast("已复制$label: $text")
    }

    private fun openExternalUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: Exception) {
            toast("无法打开链接: ${e.message}")
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
