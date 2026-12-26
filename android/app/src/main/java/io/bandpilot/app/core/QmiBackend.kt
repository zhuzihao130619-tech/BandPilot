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
     * QCI 等级显示：WDS(服务1) Get Current Settings 0x002D，请求全部设置，
     * 解析 LTE QoS Parameters TLV 0x2E（QCI u8 + GBR/MBR 下行/上行 u32，单位 bit/s）。
     * 只读；QCI 由运营商核心网分配，终端不可改。读不到返回说明文本，不编造。
     */
    fun readQci(): String {
        val req = QmiProtocol.tlv(0x10, byteArrayOf(-1, -1, -1, -1))
        val resp = request(1, -1, "002D", QmiProtocol.bytesToHex(req))
            ?: return "QCI 读不到：WDS 无响应（$lastError）。QCI 由运营商分配，终端不可改。"
        val tlvs = QmiProtocol.parseTlvs(resp)
        if (!QmiProtocol.resultOk(tlvs)) return "QCI 读不到：基带拒绝 WDS 读取。QCI 由运营商分配，终端不可改。"
        val lte = tlvs[0x2E]
        if (lte != null && lte.size >= 17) {
            val qci = lte[0].toInt() and 0xff
            fun mbps(v: Long) = if (v <= 0) "未设置" else "%.1f Mbps".format(v / 1_000_000.0)
            return "QCI $qci（LTE 承载，运营商分配，不可改）\n" +
                "GBR 下行 ${mbps(u32le(lte, 1))} · MBR 下行 ${mbps(u32le(lte, 5))}\n" +
                "GBR 上行 ${mbps(u32le(lte, 9))} · MBR 上行 ${mbps(u32le(lte, 13))}"
        }
        val umts = tlvs[0x17]
        if (umts != null && umts.size >= 17) {
            return "当前为 UMTS 承载 QoS（无 LTE QCI）：流量等级 ${umts[0].toInt() and 0xff}，" +
                "最大下行 ${u32le(umts, 5)} bit/s。QCI 由运营商分配，不可改。"
        }
        return "QCI 读不到：响应里没有 LTE QoS 参数（可能在 5G SA 承载或基带不暴露）。QCI/5QI 由运营商分配，终端不可改。"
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
