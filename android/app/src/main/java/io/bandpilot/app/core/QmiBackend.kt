package io.bandpilot.app.core

import android.content.Context
import java.io.File

/**
 * 高通 QMI 锁频段后端（clean-room 实现）。
 *
 * 骁龙基带不向 AP 暴露 AT 串口，但 QMI over QRTR 可达：原生小工具
 * qmi_helper（assets 内，root 运行）负责 QRTR 服务发现与一发一收，
 * 本类负责 TLV 编解码、掩码换算与安全护栏。
 *
 * 协议事实来源（未复制任何第三方代码）：libqmi-glib 公开文档
 * （NAS Get/Set System Selection Preference 0x0034/0x0033、Bind
 * Subscription 0x0045、DMS Get Band Capabilities 0x0045）、Linux
 * 内核 QRTR 接口、qcom-band-menu README 的协议说明。
 */
object QmiProtocol {
    /** TLV 列表解析：id -> value bytes。 */
    fun parseTlvs(hex: String): Map<Int, ByteArray> {
        val bytes = hexToBytes(hex) ?: return emptyMap()
        val out = LinkedHashMap<Int, ByteArray>()
        var i = 0
        while (i + 3 <= bytes.size) {
            val id = bytes[i].toInt() and 0xff
            val len = (bytes[i + 1].toInt() and 0xff) or ((bytes[i + 2].toInt() and 0xff) shl 8)
            if (i + 3 + len > bytes.size) break
            out[id] = bytes.copyOfRange(i + 3, i + 3 + len)
            i += 3 + len
        }
        return out
    }

    /** 结果 TLV 0x02：result/error 均为 0 才算成功。 */
    fun resultOk(tlvs: Map<Int, ByteArray>): Boolean {
        val v = tlvs[0x02] ?: return false
        if (v.size < 4) return false
        return v.all { it.toInt() == 0 }
    }

    /** 结果 TLV 0x02 的 error code（result u16 + error u16 小端）；无则 -1。 */
    fun errorCode(tlvs: Map<Int, ByteArray>): Int {
        val v = tlvs[0x02] ?: return -1
        if (v.size < 4) return -1
        return (v[2].toInt() and 0xff) or ((v[3].toInt() and 0xff) shl 8)
    }

    /** QMI protocol error 常用码名（libqmi 公开枚举），未知只报数值。 */
    fun errorName(code: Int): String {
        val name = when (code) {
            0 -> "NONE"; 1 -> "MALFORMED_MESSAGE"; 2 -> "NO_MEMORY"; 3 -> "INTERNAL"
            4 -> "ABORTED"; 5 -> "CLIENT_IDS_EXHAUSTED"; 7 -> "INVALID_CLIENT_ID"
            9 -> "INVALID_HANDLE"; 10 -> "INVALID_PROFILE"; 13 -> "NO_NETWORK_FOUND"
            14 -> "CALL_FAILED"; 15 -> "OUT_OF_CALL"; 16 -> "NOT_PROVISIONED"
            17 -> "MISSING_ARGUMENT"; 19 -> "DEVICE_IN_USE"; 20 -> "NETWORK_UNSUPPORTED"
            21 -> "DEVICE_UNSUPPORTED"; 22 -> "NO_EFFECT"; 24 -> "INVALID_PDP_TYPE"
            26 -> "INVALID_PROFILE_TYPE"; 30 -> "AUTHENTICATION_FAILED"
            33 -> "UIM_UNINITIALIZED"; 35 -> "INCORRECT_APN"; 41 -> "INVALID_ARGUMENT"
            43 -> "NO_ENTRY"; 44 -> "DEVICE_STORAGE_FULL"; 45 -> "DEVICE_NOT_READY"
            46 -> "NETWORK_NOT_READY"; 48 -> "WMS_MESSAGE_NOT_SENT"; 50 -> "WMS_ENCODING"
            52 -> "INVALID_TRANSITION"
            else -> null
        }
        return if (name != null) "QMI_ERR_$name($code)" else "QMI_ERR_$code"
    }

    fun hexToBytes(hex: String): ByteArray? {
        val s = hex.trim()
        if (s.length % 2 != 0) return null
        return runCatching {
            ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        }.getOrNull()
    }

    fun bytesToHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    fun tlv(id: Int, value: ByteArray): ByteArray =
        byteArrayOf(id.toByte(), (value.size and 0xff).toByte(), ((value.size shr 8) and 0xff).toByte()) + value

    /** LTE B1-B64 掩码：bit = band-1，8 字节小端。 */
    fun lteMask(bands: Set<Int>): ByteArray {
        var mask = 0L
        for (b in bands) if (b in 1..64) mask = mask or (1L shl (b - 1))
        return ByteArray(8) { ((mask shr (8 * it)) and 0xff).toByte() }
    }

    fun lteBands(mask: ByteArray?): Set<Int> {
        if (mask == null) return emptySet()
        val out = sortedSetOf<Int>()
        for (b in 1..64) {
            val byte = mask.getOrNull((b - 1) / 8)?.toInt() ?: 0
            if (byte and (1 shl ((b - 1) % 8)) != 0) out += b
        }
        return out
    }

    /** NR 掩码：64 字节位图，bit = band-1（n78 -> bit 77）。 */
    fun nrMask(bands: Set<Int>): ByteArray {
        val mask = ByteArray(64)
        for (b in bands) {
            if (b in 1..512) mask[(b - 1) / 8] = (mask[(b - 1) / 8].toInt() or (1 shl ((b - 1) % 8))).toByte()
        }
        return mask
    }

    fun nrBands(mask: ByteArray?): Set<Int> {
        if (mask == null) return emptySet()
        val out = sortedSetOf<Int>()
        for (b in 1..512) {
            val byte = mask.getOrNull((b - 1) / 8)?.toInt() ?: 0
            if (byte and (1 shl ((b - 1) % 8)) != 0) out += b
        }
        return out.filter { it <= 261 }.toSet()
    }

    /**
     * 组装 Set System Selection Preference (0x0033) 的 TLV：
     * LTE 0x15、NR-SA 0x2F、NR-NSA 0x30、change duration 0x17=1（永久）。
     * 只写传入的制式（null = 不动该制式）。
     */
    fun buildSetTlvs(lte: Set<Int>?, nrSa: Set<Int>?, nrNsa: Set<Int>?): ByteArray {
        var out = ByteArray(0)
        if (lte != null) out += tlv(0x15, lteMask(lte))
        if (nrSa != null) out += tlv(0x2F, nrMask(nrSa))
        if (nrNsa != null) out += tlv(0x30, nrMask(nrNsa))
        out += tlv(0x17, byteArrayOf(1))
        return out
    }
}

data class QmiState(
    val lte: Set<Int>,
    val nrSa: Set<Int>,
    val nrNsa: Set<Int>,
    val hwLte: Set<Int>,
    val hwNr: Set<Int>,
) {
    fun describe(): String {
        fun fmt(s: Set<Int>, p: String) =
            if (s.isEmpty()) "未读到" else s.sorted().joinToString("/") { "$p$it" }
        return "当前 LTE ${fmt(lte, "B")} · NR-SA ${fmt(nrSa, "n")} · NR-NSA ${fmt(nrNsa, "n")}\n" +
            "硬件支持 LTE ${fmt(hwLte, "B")} · NR ${fmt(hwNr, "n")}"
    }
}

class QmiBackend(private val ctx: Context) {
    @Volatile private var helperPath: String? = null

    /** 把 assets 里的原生工具落到 filesDir 并加执行权限（root 运行）。 */
    private fun ensureHelper(): String? {
        helperPath?.let { return it }
        return runCatching {
            val dst = File(ctx.filesDir, "qmi_helper")
            ctx.assets.open("qmi_helper").use { input ->
                dst.outputStream().use { input.copyTo(it) }
            }
            dst.setExecutable(true, false)
            helperPath = dst.absolutePath
            dst.absolutePath
        }.getOrNull()
    }

    /** 跑一发 QMI 请求，返回响应 TLV hex；失败返回 null 并把原因写进 lastError。 */
    var lastError: String = ""
        private set

    fun request(service: Int, sim: Int, msgidHex: String, tlvHex: String): String? {
        if (!RootShell.isRoot()) {
            lastError = "QMI 通道需要 root 授权"
            return null
        }
        val helper = ensureHelper()
        if (helper == null) {
            lastError = "原生 QMI 工具缺失（assets/qmi_helper 未打包）"
            return null
        }
        val r = RootShell.run("chmod 755 '$helper'; '$helper' $service $sim $msgidHex $tlvHex", 15_000)
        val line = r.out.lineSequence().firstOrNull { it.startsWith("OK ") || it.startsWith("ERR ") }?.trim()
        if (line == null || line.startsWith("ERR")) {
            lastError = line?.removePrefix("ERR ") ?: "无响应（${r.compact()}）"
            return null
        }
        return line.removePrefix("OK ").trim()
    }

    /**
     * 同一 QMI 客户端上顺序跑多步（WDS bind-mux / set-ip-family 状态
     * 是 per-client 的，初始化与读取必须同客户端）。steps 为
     * (msgidHex, tlvHex) 列表，返回每步响应 TLV hex（失败为 null）。
     */
    fun requestSeq(service: Int, sim: Int, steps: List<Pair<String, String>>): List<String?> {
        if (!RootShell.isRoot()) {
            lastError = "QMI 通道需要 root 授权"
            return steps.map { null }
        }
        val helper = ensureHelper()
        if (helper == null) {
            lastError = "原生 QMI 工具缺失（assets/qmi_helper 未打包）"
            return steps.map { null }
        }
        val spec = steps.joinToString(",") { "${it.first}:${it.second}" }
        val r = RootShell.run("chmod 755 '$helper'; '$helper' seq $service $sim '$spec'", 30_000)
        val out = MutableList<String?>(steps.size) { null }
        for (line in r.out.lineSequence()) {
            val m = Regex("""^STEP (\d+) (OK|ERR) ?(.*)$""").find(line.trim()) ?: continue
            val idx = m.groupValues[1].toIntOrNull() ?: continue
            if (idx !in out.indices) continue
            if (m.groupValues[2] == "OK") out[idx] = m.groupValues[3].trim()
            else lastError = m.groupValues[3].trim()
        }
        return out
    }

    /** 读当前偏好（NAS 0x0034）+ 硬件支持（DMS 0x0045）。 */
    fun readState(sim: Int = 0): QmiState? {
        val resp = request(3, sim, "0034", "-") ?: return null
        val tlvs = QmiProtocol.parseTlvs(resp)
        if (!QmiProtocol.resultOk(tlvs)) {
            lastError = "NAS 读取被基带拒绝"
            return null
        }
        var hwLte = emptySet<Int>()
        var hwNr = emptySet<Int>()
        request(2, -1, "0045", "-")?.let { caps ->
            val ct = QmiProtocol.parseTlvs(caps)
            // DMS 能力 TLV 布局随固件变化：LTE 掩码与 NR 频段数组尽力解析，
            // 解析不到就留空，UI 退回常用频段表，不阻塞锁频。
            hwLte = QmiProtocol.lteBands(ct[0x11] ?: ct[0x10])
            val nrArr = ct[0x13] ?: ct[0x12]
            if (nrArr != null && nrArr.size >= 2) {
                val count = (nrArr[0].toInt() and 0xff) or ((nrArr[1].toInt() and 0xff) shl 8)
                val bands = sortedSetOf<Int>()
                var i = 2
                var read = 0
                while (read < count && i + 1 < nrArr.size) {
                    val b = (nrArr[i].toInt() and 0xff) or ((nrArr[i + 1].toInt() and 0xff) shl 8)
                    if (b in 1..261) bands += b
                    i += 2
                    read++
                }
                hwNr = bands
            }
        }
        return QmiState(
            lte = QmiProtocol.lteBands(tlvs[0x15]),
            nrSa = QmiProtocol.nrBands(tlvs[0x2C]),
            nrNsa = QmiProtocol.nrBands(tlvs[0x2D]),
            hwLte = hwLte,
            hwNr = hwNr,
        )
    }

    /**
     * 应用锁频。护栏：任一制式掩码为空直接拒绝（防空掩码掉网）；
     * NSA 有频段但 LTE 为空拦截（NSA 需 LTE 锚点）。
     * 应用前由调用方快照当前状态，失败可回滚。
     */
    fun apply(sim: Int, lte: Set<Int>, nrSa: Set<Int>, nrNsa: Set<Int>): OpResult {
        if (lte.isEmpty() || nrSa.isEmpty() || nrNsa.isEmpty()) {
            return OpResult(false, "已拦截：LTE / NR-SA / NR-NSA 任一为空都会写成空掩码，可能直接掉网；每组至少勾一个频段")
        }
        val tlvs = QmiProtocol.buildSetTlvs(lte, nrSa, nrNsa)
        val resp = request(3, sim, "0033", QmiProtocol.bytesToHex(tlvs))
            ?: return OpResult(false, "QMI 写入失败：$lastError")
        if (!QmiProtocol.resultOk(QmiProtocol.parseTlvs(resp))) {
            return OpResult(false, "基带拒绝了锁频写入（result TLV 非 0）")
        }
        return OpResult(true, "QMI 锁频已下发：LTE ${lte.sorted()} · NR-SA ${nrSa.sorted()} · NR-NSA ${nrNsa.sorted()}")
    }

    /** 恢复默认：把掩码写回硬件支持全集（读不到硬件集时拒绝盲写）。 */
    fun restore(sim: Int, state: QmiState): OpResult {
        if (state.hwLte.isEmpty() || state.hwNr.isEmpty()) {
            return OpResult(false, "未读到硬件支持频段，拒绝盲写恢复；请先点「读取当前」或用 qcom-band-menu 恢复")
        }
        return apply(sim, state.hwLte, state.hwNr, state.hwNr)
    }

    // ---- fast-qmi2 新增：QCI / 信号 / CA / NR 模式 / RAT（clean-room，协议事实见文件头） ----

    private fun u32le(b: ByteArray, off: Int): Long {
        if (off + 4 > b.size) return -1
        return (b[off].toLong() and 0xff) or ((b[off + 1].toLong() and 0xff) shl 8) or
            ((b[off + 2].toLong() and 0xff) shl 16) or ((b[off + 3].toLong() and 0xff) shl 24)
    }
    private fun i16le(b: ByteArray, off: Int): Int {
        if (off + 2 > b.size) return Int.MIN_VALUE
        val v = (b[off].toInt() and 0xff) or ((b[off + 1].toInt() and 0xff) shl 8)
        return if (v >= 0x8000) v - 0x10000 else v
    }
    private fun u16le(b: ByteArray, off: Int): Int =
        if (off + 2 > b.size) -1 else (b[off].toInt() and 0xff) or ((b[off + 1].toInt() and 0xff) shl 8)

    /**
     * QCI 等级显示（只读；QCI/5QI 由运营商核心网分配，终端不可改）。
     *
     * fast-qmi4（真机实锤后重写）：qmi3 六路全 OUT_OF_CALL(15)——
     * WDS 客户端没绑订阅/没绑到实际数据通道，基带认为不在通话中。
     * 本版：先枚举真实 rmnet 接口推导 mux，再按订阅 0/1 依次
     * Bind Subscription (0x00AF) + Bind Mux Data Port (0x00A2，真实
     * mux) + Get Packet Service Status (0x0022) + Get Current
     * Settings (0x002D)，并输出诊断行（接口/订阅/PSS/承载 RAT）。
     *
     * 协议事实（libqmi 公开文档，clean-room）：Bind Subscription
     * 0x00AF TLV 0x01 订阅号 u32；Get Bind Subscription 0x00B0
     * 输出 TLV 0x10；PSS 0x0022 输出 TLV 0x01 连接状态（2=已连接）；
     * Get Current Data Bearer Technology 0x0044 输出 TLV 0x01
     * （network type u8 + RAT mask u32，LTE=1<<5、5GNR=1<<10）；
     * rmnet_dataN 的 mux id 按 libqmi 约定为 N+1。
     * 重要：公开协议里 Get Current Settings 的 granted QoS 只有
     * UMTS/GPRS TLV，LTE QCI 授予值与 5G 5QI 都不经 WDS 暴露；
     * profile 里的 LTE QoS TLV 0x2E 是终端请求值。故本函数能读到
     * 的上限是：附着成功 + APN/IP 族 + UMTS granted QoS（如有）+
     * profile 请求 QCI（明确标注），读不到授予 QCI 时如实说明。
     */
    fun readQci(): String {
        val diag = mutableListOf<String>()
        // 1) 枚举真实数据接口，推导 mux 候选（默认路由接口优先）。
        val ifaces = enumerateDataIfaces()
        diag += "数据接口：" + if (ifaces.isEmpty()) "未枚举到 rmnet（可能 Wi-Fi 优先/数据关闭）"
            else ifaces.joinToString("、") { "${it.name}(${it.state}${if (it.isDefault) ",默认路由" else ""},mux候选${it.muxCandidates})" }
        // 2) 无绑定诊断：当前订阅绑定 / PSS / 承载 RAT。
        val diagSteps = listOf("00B0" to "-", "0022" to "-", "0044" to "-")
        val diagResps = requestSeq(1, -1, diagSteps)
        diagResps.getOrNull(0)?.let { parseDiagBindSub(it)?.let { s -> diag += "WDS 当前绑定订阅：$s" } }
        diagResps.getOrNull(1)?.let { diag += "Packet Service：${parsePss(it)}" }
        var bearerRat = ""
        diagResps.getOrNull(2)?.let { bearerRat = parseBearerRat(it); diag += "数据承载：$bearerRat" }

        val reqMask = (1 shl 0) or (1 shl 3) or (1 shl 5) or (1 shl 8) or (1 shl 15) or (1 shl 17)
        val gcs = QmiProtocol.bytesToHex(QmiProtocol.tlv(0x10, u32Bytes(reqMask.toLong())))
        val ipFam4 = QmiProtocol.bytesToHex(QmiProtocol.tlv(0x01, byteArrayOf(4)))
        fun bindSub(sub: Int) = "00AF" to QmiProtocol.bytesToHex(QmiProtocol.tlv(0x01, u32Bytes(sub.toLong())))
        fun bindMux(epType: Int, mux: Int): Pair<String, String> {
            val ep = ByteArray(8); ep[0] = epType.toByte()
            return "00A2" to QmiProtocol.bytesToHex(
                QmiProtocol.tlv(0x10, ep) + QmiProtocol.tlv(0x11, byteArrayOf(mux.toByte())))
        }
        // 3) 尝试矩阵：订阅 0/1 ×（只绑订阅 / 绑订阅+真实 mux embedded/bam-dmux）。
        val muxTries = ifaces.take(2).flatMap { f ->
            f.muxCandidates.take(2).flatMap { mux -> listOf(4 to mux, 5 to mux) }
        }.distinct().take(4)
        val attempts = mutableListOf<Pair<String, List<Pair<String, String>>>>()
        for (sub in listOf(0, 1)) {
            attempts += "订阅$sub" to listOf(bindSub(sub), "0022" to "-", "004D" to ipFam4, "002D" to gcs)
            for ((ep, mux) in muxTries) {
                attempts += "订阅$sub+mux$mux/ep$ep" to listOf(
                    bindSub(sub), bindMux(ep, mux), "0022" to "-", "004D" to ipFam4, "002D" to gcs)
            }
        }
        val failures = mutableListOf<String>()
        var sawOutOfCall = false
        for ((name, steps) in attempts) {
            val resps = requestSeq(1, -1, steps)
            val pss = resps.getOrNull(steps.size - 3)
            val resp = resps.lastOrNull()
            if (resp == null) { failures += "$name:无响应($lastError)"; continue }
            val tlvs = QmiProtocol.parseTlvs(resp)
            if (!QmiProtocol.resultOk(tlvs)) {
                val code = QmiProtocol.errorCode(tlvs)
                if (code == 15) sawOutOfCall = true
                failures += "$name:${QmiProtocol.errorName(code)}" +
                    (pss?.let { "(PSS ${parsePss(it)})" } ?: "")
                continue
            }
            // 附着成功：组装能读到的全部信息，QCI 授予值如实标注读不到。
            val lines = mutableListOf<String>()
            formatLteQos(tlvs, "LTE 承载")?.let { lines += it }
            tlvs[0x17]?.takeIf { it.size >= 17 }?.let { umts ->
                lines += "UMTS granted QoS：流量等级 ${umts[0].toInt() and 0xff}，最大下行 ${u32le(umts, 5)} bit/s"
            }
            tlvs[0x14]?.let { apn ->
                lines += "当前 APN：${String(apn, Charsets.UTF_8).trim('\u0000', ' ')}"
            }
            tlvs[0x2B]?.firstOrNull()?.let { lines += "IP 族：IPv${it.toInt() and 0xff}" }
            lines += "已附着数据承载（$name）。公开 QMI 协议里 WDS granted QoS 只有 UMTS/GPRS，" +
                "LTE QCI 授予值与 5G SA 的 5QI 不经 WDS 暴露，终端读不到授予等级。"
            if (bearerRat.contains("5GNR")) lines += "当前 5G NR 承载：5QI 无公开读取路；切 NSA/LTE 后也只能读 profile 请求值（见下）。"
            readProfileQci()?.let { lines += it }
            lines += diag.joinToString("\n")
            return lines.joinToString("\n")
        }
        // 4) 全失败：区分未附着 vs 固件不暴露，附 profile 请求值兜底。
        val head = if (sawOutOfCall)
            "QCI 读不到：WDS 客户端未附着到数据承载（OUT_OF_CALL），不是固件不暴露。" +
            "请确认移动数据已开、未开飞行模式、电信卡为数据卡后重试；5G SA 下 5QI 本就无公开读取路。"
        else "QCI 读不到：各路均被基带拒绝（见错误码）。"
        val lines = mutableListOf(head, "各路结果：" + failures.joinToString("；"))
        readProfileQci()?.let { lines += it }
        lines += diag.joinToString("\n")
        lines += "替代查看：运营商 App/套餐页等级说明。QCI/5QI 由运营商分配，终端不可改。"
        return lines.joinToString("\n")
    }

    private data class DataIface(val name: String, val state: String, val isDefault: Boolean, val muxCandidates: List<Int>)

    /** root 枚举 rmnet 接口与默认路由，推导 mux 候选（rmnet_dataN -> N+1、N）。 */
    private fun enumerateDataIfaces(): List<DataIface> {
        if (!RootShell.isRoot()) return emptyList()
        val cmd = "for i in /sys/class/net/rmnet* /sys/class/net/ccmni*; do " +
            "[ -e \"\$i\" ] && echo \"IF \$(basename \$i) \$(cat \$i/operstate 2>/dev/null)\"; done; " +
            "ip route show default 2>/dev/null | head -3"
        val r = RootShell.run(cmd, 10_000)
        var defaultDev: String? = null
        val found = mutableListOf<DataIface>()
        for (line in r.out.lineSequence()) {
            val t = line.trim()
            if (t.startsWith("default") && defaultDev == null)
                defaultDev = Regex("""dev (\S+)""").find(t)?.groupValues?.get(1)
            if (!t.startsWith("IF ")) continue
            val parts = t.split(" ")
            val name = parts.getOrNull(1) ?: continue
            val state = parts.getOrNull(2) ?: "?"
            val num = Regex("""(\d+)$""").find(name)?.groupValues?.get(1)?.toIntOrNull() ?: continue
            found += DataIface(name, state, false, listOf(num + 1, num).distinct())
        }
        return found.map { it.copy(isDefault = it.name == defaultDev) }
            .sortedWith(compareByDescending<DataIface> { it.isDefault }
                .thenByDescending { it.state == "up" }.thenBy { it.name })
    }

    private fun u32Bytes(v: Long) = ByteArray(4) { ((v shr (8 * it)) and 0xff).toByte() }

    private fun parseDiagBindSub(respHex: String): String? {
        val tlvs = QmiProtocol.parseTlvs(respHex)
        if (!QmiProtocol.resultOk(tlvs)) return "读不到(${QmiProtocol.errorName(QmiProtocol.errorCode(tlvs))})"
        val v = tlvs[0x10] ?: return "未绑定"
        return if (v.size >= 4) "订阅 ${u32le(v, 0)}" else "未绑定"
    }

    private fun parsePss(respHex: String): String {
        val tlvs = QmiProtocol.parseTlvs(respHex)
        if (!QmiProtocol.resultOk(tlvs)) return QmiProtocol.errorName(QmiProtocol.errorCode(tlvs))
        return when (tlvs[0x01]?.firstOrNull()?.toInt()?.and(0xff)) {
            1 -> "已断开"; 2 -> "已连接"; 3 -> "挂起"; 4 -> "鉴权中"; else -> "未知"
        }
    }

    private fun parseBearerRat(respHex: String): String {
        val tlvs = QmiProtocol.parseTlvs(respHex)
        if (!QmiProtocol.resultOk(tlvs)) return "读不到(${QmiProtocol.errorName(QmiProtocol.errorCode(tlvs))})"
        val v = tlvs[0x01] ?: return "无承载信息"
        if (v.size < 5) return "无承载信息"
        val mask = u32le(v, 1)
        val rats = mutableListOf<String>()
        if (mask and (1L shl 10) != 0L) rats += "5GNR"
        if (mask and (1L shl 5) != 0L) rats += "LTE"
        if (mask and (1L shl 0) != 0L) rats += "WCDMA"
        if (mask and (1L shl 15) != 0L) rats += "空承载"
        return if (rats.isEmpty()) "RAT掩码0x${mask.toString(16)}" else rats.joinToString("+")
    }

    /** profile 里配置的 LTE QoS 请求值（非网络授予），读不到返回 null。 */
    private fun readProfileQci(): String? {
        val tries = listOf(
            "002C" to QmiProtocol.bytesToHex(QmiProtocol.tlv(0x01, byteArrayOf(0))),
            "002B" to QmiProtocol.bytesToHex(QmiProtocol.tlv(0x01, byteArrayOf(0, 1))),
        )
        for ((msgid, tlv) in tries) {
            val resp = request(1, -1, msgid, tlv) ?: continue
            val tlvs = QmiProtocol.parseTlvs(resp)
            if (!QmiProtocol.resultOk(tlvs)) continue
            formatLteQos(tlvs, "profile 配置请求值，非网络授予")?.let { return it }
        }
        return null
    }

    /** 解析 LTE QoS Parameters TLV 0x2E（QCI u8 + GBR/MBR 下/上行 u32 bit/s）。 */
    private fun formatLteQos(tlvs: Map<Int, ByteArray>, source: String): String? {
        val lte = tlvs[0x2E] ?: return null
        if (lte.size < 17) return null
        val qci = lte[0].toInt() and 0xff
        fun mbps(v: Long) = if (v <= 0) "未设置" else "%.1f Mbps".format(v / 1_000_000.0)
        return "QCI $qci（$source，运营商分配，不可改）\n" +
            "GBR 下行 ${mbps(u32le(lte, 1))} · MBR 下行 ${mbps(u32le(lte, 5))}\n" +
            "GBR 上行 ${mbps(u32le(lte, 9))} · MBR 上行 ${mbps(u32le(lte, 13))}"
    }

    /** NAS Get Signal Info 0x004F：LTE TLV 0x14 / NR TLV 0x17。 */
    fun readSignal(): String {
        val resp = request(3, 0, "004F", "-") ?: return "QMI 信号读不到：$lastError"
        val tlvs = QmiProtocol.parseTlvs(resp)
        if (!QmiProtocol.resultOk(tlvs)) return "QMI 信号读不到：基带拒绝"
        val parts = mutableListOf<String>()
        tlvs[0x14]?.let { b ->
            if (b.size >= 6) parts += "LTE RSSI ${b[0].toInt()} dBm · RSRQ ${b[1].toInt()} dB · RSRP ${i16le(b, 2)} dBm · SNR ${i16le(b, 4) / 10.0} dB"
        }
        tlvs[0x17]?.let { b ->
            if (b.size >= 4) parts += "NR RSRP ${i16le(b, 0)} dBm · SNR ${i16le(b, 2) / 10.0} dB"
        }
        return if (parts.isEmpty()) "QMI 信号读不到：响应无 LTE/NR 信号 TLV" else parts.joinToString("\n")
    }

    /** NAS Get LTE Cphy CA Info 0x00AC：PCell TLV 0x13 / SCell TLV 0x12。 */
    fun readCa(): String {
        val resp = request(3, 0, "00AC", "-") ?: return "载波聚合读不到：$lastError"
        val tlvs = QmiProtocol.parseTlvs(resp)
        if (!QmiProtocol.resultOk(tlvs)) return "载波聚合读不到：基带拒绝（可能未聚合或不支持）"
        fun cell(b: ByteArray?, name: String): String? {
            if (b == null || b.size < 8) return null
            return "$name PCI ${u16le(b, 0)} · EARFCN ${u16le(b, 2)} · 带宽码 ${u32le(b, 4)}"
        }
        val p = cell(tlvs[0x13], "PCell")
        val s = cell(tlvs[0x12], "SCell")
        return when {
            p != null && s != null -> "LTE CA 聚合中\n$p\n$s"
            p != null -> "未见 SCell（单载波）\n$p"
            else -> "载波聚合读不到：响应无 PCell 信息"
        }
    }

    /** NR 模式读：NAS 0x0034 TLV 0x2B（4 字节，0=SA+NSA 1=NSA only 2=SA only）。 */
    fun readNrMode(): Int? {
        val resp = request(3, 0, "0034", "-") ?: return null
        val tlvs = QmiProtocol.parseTlvs(resp)
        val v = tlvs[0x2B] ?: return null
        if (v.size < 4) return null
        return u32le(v, 0).toInt().takeIf { it in 0..2 }
    }

    /** NR 模式写：NAS 0x0033 TLV 0x2E + change duration 永久。 */
    fun setNrMode(mode: Int): OpResult {
        if (mode !in 0..2) return OpResult(false, "NR 模式参数非法：$mode")
        val tlvs = QmiProtocol.tlv(0x2E, byteArrayOf(mode.toByte(), 0, 0, 0)) +
            QmiProtocol.tlv(0x17, byteArrayOf(1))
        val resp = request(3, 0, "0033", QmiProtocol.bytesToHex(tlvs))
            ?: return OpResult(false, "NR 模式写入失败：$lastError")
        if (!QmiProtocol.resultOk(QmiProtocol.parseTlvs(resp)))
            return OpResult(false, "基带拒绝 NR 模式写入（result TLV 非 0）")
        val label = listOf("SA+NSA 自动", "NSA only", "SA only")[mode]
        return OpResult(true, "NR 模式已下发：$label")
    }

    /** RAT 偏好写：NAS 0x0033 TLV 0x11（位图 GSM 0x04 / UMTS 0x08 / LTE 0x10 / NR 0x40）。 */
    fun setRatMask(mask: Int): OpResult {
        if (mask == 0) return OpResult(false, "已拦截：RAT 掩码为空会掉网")
        val tlvs = QmiProtocol.tlv(0x11, byteArrayOf(
            (mask and 0xff).toByte(), ((mask shr 8) and 0xff).toByte(), 0, 0)) +
            QmiProtocol.tlv(0x17, byteArrayOf(1))
        val resp = request(3, 0, "0033", QmiProtocol.bytesToHex(tlvs))
            ?: return OpResult(false, "RAT 写入失败：$lastError")
        if (!QmiProtocol.resultOk(QmiProtocol.parseTlvs(resp)))
            return OpResult(false, "基带拒绝 RAT 写入（result TLV 非 0）")
        return OpResult(true, "RAT 偏好已下发（掩码 0x${mask.toString(16)})")
    }
}
