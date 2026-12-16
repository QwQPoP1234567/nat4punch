package xyz.nat4punch.app

import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.util.concurrent.Executors

/**
 * Lightweight zero-dependency HTTP client communicating with the local embedded Rust API
 * (`http://127.0.0.1:17080/api/...`).
 */
class LocalApiClient(private val baseUrl: String) {
    private val executor = Executors.newFixedThreadPool(3)
    private val mainHandler = Handler(Looper.getMainLooper())

    fun get(path: String, onDone: (JSONObject?, String?) -> Unit) {
        executor.execute {
            try {
                val conn = (URL(baseUrl + path).openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 2500
                    readTimeout = 4000
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() } ?: "{}"
                conn.disconnect()
                val json = JSONObject(text)
                mainHandler.post { onDone(json, null) }
            } catch (e: Exception) {
                mainHandler.post { onDone(null, e.message ?: "请求失败") }
            }
        }
    }

    fun getArray(path: String, onDone: (JSONArray?, String?) -> Unit) {
        executor.execute {
            try {
                val conn = (URL(baseUrl + path).openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 2500
                    readTimeout = 4000
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() } ?: "[]"
                conn.disconnect()
                val arr = JSONArray(text)
                mainHandler.post { onDone(arr, null) }
            } catch (e: Exception) {
                mainHandler.post { onDone(null, e.message ?: "请求失败") }
            }
        }
    }

    fun post(path: String, body: JSONObject? = null, timeoutMs: Int = 6000, onDone: (JSONObject?, String?) -> Unit) {
        executor.execute {
            try {
                val conn = (URL(baseUrl + path).openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 3000
                    readTimeout = timeoutMs
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use {
                    it.write((body ?: JSONObject()).toString())
                    it.flush()
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() } ?: "{}"
                conn.disconnect()
                val json = JSONObject(text)
                mainHandler.post { onDone(json, null) }
            } catch (e: Exception) {
                mainHandler.post { onDone(null, e.message ?: "请求失败") }
            }
        }
    }

    companion object {
        private val STRATEGY_CN = mapOf(
            "LAN-Direct" to "同局域网直连",
            "LAN/Hairpin-Gentle-Direct" to "同局域网 / 温和回环直连",
            "LAN/UPnP-Direct" to "同局域网 / UPnP / PCP 并行直连",
            "IPv6-Direct" to "多 IPv6 并发直连",
            "UPnP-Direct" to "UPnP/NAT-PMP 映射直连",
            "UPnP/PCP-Direct" to "UPnP / 多跳 PCP (RFC 6887) 映射直连",
            "UPnP/NAT-PMP" to "UPnP/NAT-PMP 映射直连",
            "PortPreservation-Strike" to "源端口保持突袭直连",
            "QUIC-PathChallenge-Direct" to "QUIC 路径验证 / 漂移锁定直连",
            "N4X-QUIC-Mimic-Direct" to "N4X 自创协议 (QUIC 变形伪装)",
            "N4X-DNS-Mimic-Direct" to "N4X 自创协议 (DNS 变形伪装)",
            "TCP-P2P-Direct" to "ICE-TCP 8端口矩阵直连 (免UDP限速)",
            "Fake-TCP-Raw" to "Fake-TCP 伪状态机直连",
            "ESP-Proto50-Direct" to "IPsec ESP(50) 绕道直连",
            "GRE-Proto47-Direct" to "GRE(47) 绕道直连",
            "ICMP-Echo-Tunnel" to "ICMP(1) Echo 隧道直连",
            "UDPLite-Proto136-Direct" to "UDP-Lite(136) 绕道直连",
            "TCP-Assisted-UDP-Direct" to "TCP 同时打开辅助直连",
            "Cone/Predict-Direct" to "锥形 / 端口速度预测直连",
            "Dual-NAT4-PortPrediction-Matrix" to "双 NAT4 端口预测矩阵",
            "Cone-vs-NAT4-PBA-ExpandingSweep" to "锥形对 PBA 三环扩扫",
            "NAT4-PBA-BlockStrike" to "NAT4 端口块 (PBA) 定向扫射",
            "NAT4-PBA-vs-Cone-Punch" to "PBA 对锥形稳态打洞",
            "NAT4-SuperBirthday-MultiSocket" to "NAT4 超级生日多套接字",
            "NAT4-SuperBirthday-PortSpray" to "NAT4 全端口超级扫射",
            "Dual-Random-NAT4-AggressiveMatrix" to "双随机 NAT4 多波矩阵",
            "P2P-LanHop" to "同局域网转发 (免打洞·保护路由)",
            "P2P-MultiHop" to "P2P 成员转发 (已覆盖·免打洞)",
            "WSS-Relay" to "Worker 中继转发",
            "NAT4 Punching" to "正在执行 NAT4 打洞..."
        )

        fun cnStrategy(s: String): String {
            if (s.isBlank()) return "-"
            return STRATEGY_CN[s] ?: s
        }

        fun cnLinkMode(mode: String): String = when (mode) {
            "SELF" -> "本机"
            "DIRECT" -> "直连"
            "HOP" -> "P2P转发"
            "RELAY" -> "中继"
            "PUNCHING" -> "打洞中"
            "QUEUED" -> "排队中"
            "FAILED" -> "连接失败"
            "OFFLINE" -> "已离线"
            else -> mode
        }

        fun cnNatType(raw: String): String {
            if (raw.isBlank() || raw == "未检测") return "未检测"
            if (raw == "Cone") return "锥形 NAT (NAT1~3)"
            if (raw == "SymmetricRandom") return "对称 NAT4 (全范围随机)"
            if (raw == "Unknown") return "未知"
            Regex("""SymmetricEasyInc\s*\{\s*step:\s*(\d+)\s*\}""").find(raw)?.let {
                return "对称 NAT4 (递增 +${it.groupValues[1]})"
            }
            Regex("""SymmetricEasyDec\s*\{\s*step:\s*(\d+)\s*\}""").find(raw)?.let {
                return "对称 NAT4 (递减 -${it.groupValues[1]})"
            }
            Regex("""SymmetricPortBlock\s*\{\s*min_port:\s*(\d+),\s*max_port:\s*(\d+)\s*\}""").find(raw)?.let {
                return "对称 NAT4 (端口块 ${it.groupValues[1]}..${it.groupValues[2]})"
            }
            return raw
        }
    }
}
