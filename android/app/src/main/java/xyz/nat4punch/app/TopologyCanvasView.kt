package xyz.nat4punch.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.Path
import android.view.View
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

data class TopoNode(
    val ip: String,
    val label: String,
    val isSelf: Boolean,
    val linkMode: String
)

data class TopoEdge(
    val fromIp: String,
    val toIp: String,
    val isLan: Boolean
)

data class TopoHopPath(
    val targetIp: String,
    val hops: List<String>,
    val isLanHop: Boolean
)

/**
 * 100% Native Android Canvas Topology Graph:
 * - Solid green lines: direct WAN P2P links
 * - Solid cyan lines: same-LAN direct links
 * - Dashed purple curved lines with arrowheads: multi-hop P2P forwarding paths routed THROUGH relay nodes
 */
class TopologyCanvasView(context: Context) : View(context) {

    private var nodes: List<TopoNode> = emptyList()
    private var edges: List<TopoEdge> = emptyList()
    private var hopPaths: List<TopoHopPath> = emptyList()

    private val density = resources.displayMetrics.density
    private fun dp(v: Float) = v * density

    private val edgeWanPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#22C55E")
        strokeWidth = dp(2.2f)
        style = Paint.Style.STROKE
    }

    private val edgeLanPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#38BDF8")
        strokeWidth = dp(2.4f)
        style = Paint.Style.STROKE
    }

    private val hopPathPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#A855F7")
        strokeWidth = dp(2.4f)
        style = Paint.Style.STROKE
        pathEffect = DashPathEffect(floatArrayOf(dp(6f), dp(4f)), 0f)
    }

    private val hopArrowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#A855F7")
        style = Paint.Style.FILL
    }

    private val nodeFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }

    private val nodeStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = dp(2.2f)
    }

    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#E6EDF7")
        textSize = dp(11f)
        textAlign = Paint.Align.CENTER
    }

    private val subTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#94A3B8")
        textSize = dp(9.5f)
        textAlign = Paint.Align.CENTER
    }

    private val relayBadgePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#C084FC")
        textSize = dp(9.5f)
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }

    fun updateData(newNodes: List<TopoNode>, newEdges: List<TopoEdge>, newHopPaths: List<TopoHopPath>) {
        nodes = newNodes
        edges = newEdges
        hopPaths = newHopPaths
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        if (nodes.isEmpty()) {
            subTextPaint.textSize = dp(12f)
            canvas.drawText("启动虚拟局域网后将实时绘制节点拓扑", w / 2f, h / 2f, subTextPaint)
            subTextPaint.textSize = dp(9.5f)
            return
        }

        val cx = w / 2f
        val cy = h / 2f - dp(6f)
        val radius = min(w, h) * 0.34f
        val nodeR = dp(16f)

        val posMap = HashMap<String, Pair<Float, Float>>()
        if (nodes.size == 1) {
            posMap[nodes[0].ip] = cx to cy
        } else {
            val step = (2.0 * PI) / nodes.size
            nodes.forEachIndexed { idx, node ->
                val angle = -PI / 2.0 + idx * step
                val x = cx + (radius * cos(angle)).toFloat()
                val y = cy + (radius * sin(angle)).toFloat()
                posMap[node.ip] = x to y
            }
        }

        // Identify intermediate relay nodes
        val relayNodes = HashSet<String>()
        for (hp in hopPaths) {
            if (hp.hops.size >= 3) {
                for (i in 1 until hp.hops.size - 1) {
                    relayNodes.add(hp.hops[i])
                }
            }
        }

        // 1. Draw direct edges
        val drawnPairs = HashSet<String>()
        for (edge in edges) {
            val a = posMap[edge.fromIp] ?: continue
            val b = posMap[edge.toIp] ?: continue
            val key = if (edge.fromIp < edge.toIp) "${edge.fromIp}|${edge.toIp}" else "${edge.toIp}|${edge.fromIp}"
            if (!drawnPairs.add(key)) continue
            canvas.drawLine(a.first, a.second, b.first, b.second, if (edge.isLan) edgeLanPaint else edgeWanPaint)
        }

        // 2. Draw multi-hop forwarding paths segment-by-segment (curved purple dashed arrows THROUGH relay nodes)
        for (hp in hopPaths) {
            if (hp.hops.size < 2) continue
            for (i in 0 until hp.hops.size - 1) {
                val p1 = posMap[hp.hops[i]] ?: continue
                val p2 = posMap[hp.hops[i + 1]] ?: continue
                val dx = p2.first - p1.first
                val dy = p2.second - p1.second
                val dist = kotlin.math.hypot(dx.toDouble(), dy.toDouble()).toFloat().coerceAtLeast(1f)
                val mx = (p1.first + p2.first) / 2f - (dy / dist) * dp(18f)
                val my = (p1.second + p2.second) / 2f + (dx / dist) * dp(18f)

                val path = Path().apply {
                    moveTo(p1.first, p1.second)
                    quadTo(mx, my, p2.first, p2.second)
                }
                canvas.drawPath(path, hopPathPaint)

                // Arrowhead near destination node
                val ang = atan2((p2.second - my).toDouble(), (p2.first - mx).toDouble())
                val tipX = p2.first - (cos(ang) * (nodeR + dp(3f))).toFloat()
                val tipY = p2.second - (sin(ang) * (nodeR + dp(3f))).toFloat()
                val arrSize = dp(7f)
                val arrow = Path().apply {
                    moveTo(tipX, tipY)
                    lineTo(
                        tipX - (arrSize * cos(ang - 0.5)).toFloat(),
                        tipY - (arrSize * sin(ang - 0.5)).toFloat()
                    )
                    lineTo(
                        tipX - (arrSize * cos(ang + 0.5)).toFloat(),
                        tipY - (arrSize * sin(ang + 0.5)).toFloat()
                    )
                    close()
                }
                canvas.drawPath(arrow, hopArrowPaint)
            }
        }

        // 3. Draw nodes
        for (node in nodes) {
            val (x, y) = posMap[node.ip] ?: continue
            val isRelay = relayNodes.contains(node.ip)
            val fillColor = when {
                node.isSelf -> Color.parseColor("#1D4ED8")
                node.linkMode == "DIRECT" -> Color.parseColor("#15803D")
                node.linkMode == "HOP" -> Color.parseColor("#6D28D9")
                else -> Color.parseColor("#334155")
            }
            val strokeColor = when {
                node.isSelf -> Color.parseColor("#60A5FA")
                isRelay -> Color.parseColor("#C084FC")
                node.linkMode == "DIRECT" -> Color.parseColor("#4ADE80")
                else -> Color.parseColor("#64748B")
            }
            nodeFillPaint.color = fillColor
            nodeStrokePaint.color = strokeColor
            canvas.drawCircle(x, y, nodeR, nodeFillPaint)
            canvas.drawCircle(x, y, nodeR, nodeStrokePaint)

            val shortIp = "." + node.ip.substringAfterLast('.')
            canvas.drawText(shortIp, x, y + dp(4f), textPaint)

            val caption = if (node.isSelf) "${node.label}(本机)" else node.label
            canvas.drawText(caption.take(12), x, y + nodeR + dp(13f), subTextPaint)
            if (isRelay) {
                canvas.drawText("中转中", x, y - nodeR - dp(5f), relayBadgePaint)
            }
        }
    }
}
