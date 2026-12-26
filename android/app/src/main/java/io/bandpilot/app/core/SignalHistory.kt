package io.bandpilot.app.core

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.view.View
import java.io.File

/** 信号历史：服务小区 RSRP/RSRQ/SINR 本地记录（filesDir 文本，保留 2 小时）。 */
data class SignalPoint(val ts: Long, val rsrp: Int?, val rsrq: Int?, val sinr: Int?)

class SignalHistory(private val ctx: Context) {
    private val file: File get() = File(ctx.filesDir, "signal_history.txt")
    private val points = mutableListOf<SignalPoint>()
    private var loaded = false
    private var lastSave = 0L

    @Synchronized
    fun load(): List<SignalPoint> {
        if (!loaded) {
            loaded = true
            runCatching {
                if (file.exists()) file.readLines().forEach { line ->
                    val p = line.split(",")
                    if (p.size == 4) points += SignalPoint(
                        p[0].toLong(), p[1].toIntOrNull(), p[2].toIntOrNull(), p[3].toIntOrNull(),
                    )
                }
            }
            prune()
        }
        return points.toList()
    }

    @Synchronized
    fun record(cell: CellSample?) {
        if (cell == null) return
        load()
        val now = System.currentTimeMillis()
        if (points.lastOrNull()?.let { now - it.ts < 900 } == true) return
        points += SignalPoint(now, cell.rsrp, cell.rsrq, cell.sinr)
        prune()
        if (now - lastSave > 10_000) {
            lastSave = now
            runCatching {
                file.writeText(points.joinToString("\n") {
                    "${it.ts},${it.rsrp ?: ""},${it.rsrq ?: ""},${it.sinr ?: ""}"
                })
            }
        }
    }

    private fun prune() {
        val cutoff = System.currentTimeMillis() - 2 * 3600_000L
        points.removeAll { it.ts < cutoff }
    }

    fun window(minutes: Int): List<SignalPoint> {
        val cutoff = System.currentTimeMillis() - minutes * 60_000L
        return load().filter { it.ts >= cutoff }
    }
}

/** 三线曲线：RSRP 蓝 / RSRQ 橙 / SINR 绿，各自归一化到固定量程。 */
class SignalChartView(ctx: Context) : View(ctx) {
    var points: List<SignalPoint> = emptyList()
        set(v) { field = v; invalidate() }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 3f; strokeCap = Paint.Cap.ROUND
    }
    private val grid = Paint().apply { color = Color.argb(40, 128, 128, 128); strokeWidth = 1f }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0 || h <= 0) return
        for (i in 1..3) canvas.drawLine(0f, h * i / 4, w, h * i / 4, grid)
        if (points.size < 2) return
        val t0 = points.first().ts; val t1 = points.last().ts.coerceAtLeast(t0 + 1)
        fun line(color: Int, min: Float, max: Float, pick: (SignalPoint) -> Int?) {
            paint.color = color
            val path = Path(); var started = false
            for (p in points) {
                val v = pick(p) ?: continue
                val x = (p.ts - t0).toFloat() / (t1 - t0) * w
                val y = h - ((v - min) / (max - min)).coerceIn(0f, 1f) * h
                if (!started) { path.moveTo(x, y); started = true } else path.lineTo(x, y)
            }
            if (started) canvas.drawPath(path, paint)
        }
        line(Color.rgb(33, 150, 243), -140f, -50f) { it.rsrp }
        line(Color.rgb(255, 145, 0), -25f, -3f) { it.rsrq }
        line(Color.rgb(46, 204, 113), -10f, 35f) { it.sinr }
    }
}
