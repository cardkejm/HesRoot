// SPDX-License-Identifier: MIT
// Copyright (c) 2026 cardkejm

package com.hesroot.winpad

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.graphics.drawable.StateListDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.text.style.StyleSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowInsetsController
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import rikka.shizuku.Shizuku
import java.io.File
import java.lang.reflect.Method
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * HesRoot — WIN Pad (HES-W00) 一键临时 root
 *  - shell 通道 A：内置 shell 服务（ShellDaemon，app_process uid 2000，adb 启动 start.sh）
 *  - shell 通道 B：Shizuku（已装 Shizuku 并授权时自动优先使用）
 *  - 提权链：默认 CVE-2026-53362；另有 53361 / 99491 / 143466 / HyperBreak / 97935 / 143204 / hoc 等
 *  - 管理器：KernelSU 官方 3.3.2 / SukiSU Nova 3.0.0
 */
class MainActivity : Activity() {

    companion object {
        const val EXPECTED_MODEL = "HES-W00"
        const val EXPECTED_KERNEL = "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k"

        const val ID_MANAGER_KSU = 1001
        const val ID_MANAGER_SUKISU = 1002
        const val ID_CHAIN_143466 = 2001
        const val ID_CHAIN_99491 = 2002
        const val ID_CHAIN_99233 = 2003
        const val ID_CHAIN_99235 = 2004
        const val ID_CHAIN_99490 = 2005
        const val ID_CHAIN_143204 = 2006
        const val ID_CHAIN_97935 = 2007
        const val ID_CHAIN_HOC = 2008
        const val ID_CHAIN_53362 = 2009
        const val ID_CHAIN_53361 = 2010
        const val SHIZUKU_REQ = 4242
        const val LOG_HINT = "就绪。先启动 shell 服务（adb start.sh 或 Shizuku 授权），再点「一键提权」。\n日志不会自动清空，保留最近 5 次提权记录（点右上角「历史」查看）；可长按选择文字，或用「复制 / 保存」导出。\n"

        const val REPO_URL = "https://github.com/cardkejm/HesRoot"
        const val SHIZUKU_URL = "https://github.com/RikkaApps/Shizuku/releases"
        const val GATE_SECONDS = 120   // 143204 需要开机 ≥120 秒
    }

    // ---------------------------------------------------------------- 配色（深色卡片风）

    private val cBgTop = 0xFF0A1120.toInt()
    private val cBgBottom = 0xFF131E36.toInt()
    private val cCard = 0xFF182233.toInt()
    private val cCardStroke = 0xFF2A3752.toInt()
    private val cText = 0xFFEAF0FA.toInt()
    private val cMuted = 0xFF8FA0B8.toInt()
    private val cAccent = 0xFF2FD7AE.toInt()
    private val cBlue = 0xFF6CB6FF.toInt()
    private val cWarn = 0xFFF5C451.toInt()
    private val cDanger = 0xFFFF7B72.toInt()
    private val cConsole = 0xFF0A1322.toInt()
    private val cConsoleText = 0xFFB9C8DB.toInt()

    private val ui = Handler(Looper.getMainLooper())
    private val pool = Executors.newSingleThreadExecutor()

    private lateinit var logView: TextView
    private var logScroll: ScrollView? = null
    private lateinit var rootBtn: TextView
    private lateinit var channelHintView: TextView
    private lateinit var heroDot: TextView
    private lateinit var heroTitle: TextView
    private lateinit var heroSub: TextView
    private lateinit var tileChannel: TextView
    private lateinit var tileSel: TextView
    private lateinit var tileBoot: TextView
    private lateinit var chainDescView: TextView
    private lateinit var chainConView: TextView
    private lateinit var tile143204: TextView
    private lateinit var tileSelBox: LinearLayout
    private lateinit var tileBootBox: LinearLayout
    private lateinit var moreBox: LinearLayout
    private lateinit var moreToggle: TextView
    private var moreExpanded = false
    private var aboutExpanded = false
    private var logAtBottom = true
    private var logRunActive = false
    private val logRunBuf = StringBuilder()
    private var logRunChain = ""
    private var logRunStamp = ""
    private var aboutBody: LinearLayout? = null
    private var aboutArrow: TextView? = null
    private val chainTiles = linkedMapOf<Int, TextView>()
    private val managerTiles = linkedMapOf<Int, TextView>()
    private val interactiveViews = mutableListOf<View>()

    private var selManagerId = ID_MANAGER_KSU
    private var selChainId = ID_CHAIN_53362
    private var busyMode = 0              // 0 = 空闲，1 = 提权中，2 = 清理中
    private var busyStartAt = 0L
    private var busyChainLabel = ""

    private data class ChainOpt(val id: Int, val code: String, val label: String, val tag: String, val desc: String, val con: String)

    // 按实测成功率排序：53362（默认，干净 boot 7/7）→ 99491 → 143466 为常用前 3 条；其余收进「更多方案」
    private val chainOpts = listOf(
        ChainOpt(ID_CHAIN_53362, "53362", "CVE-2026-53362", "IPv6 fraggap · 默认最稳",
            "IPv6 fraggap 15B 越界写 → sock_rmem_free 5 写 → ko_patch/finit_module · 干净 boot 实测 7/7 · 0 panic",
            "需要干净 boot（已加载管理器时先重启）；临时 root 重启即失效；勿 ksud unload"),
        ChainOpt(ID_CHAIN_99491, "99491", "CVE-2026-99491", "rootd 通道 · 稳",
            "rootd 通道 · 30-60 秒 · 本机实测多次成功 · 可能短暂掉蓝牙",
            "可能短暂掉蓝牙（重启恢复）；晚加载后管理器可能需重装识别（已自动修复）"),
        ChainOpt(ID_CHAIN_143466, "143466", "CVE-2026-143466", "pinet6 UAF · 快",
            "IPV6_ADDRFORM UAF · 实测 2/2 · 未命中可安全重试 · 成功后勿杀进程",
            "成功后 x143466 挂起持 fd 不能杀；未命中要重试"),
        ChainOpt(ID_CHAIN_53361, "53361", "CVE-2026-53361", "unix GC UAF · 需重试",
            "AF_UNIX GC 失步 → pipe_buffers UAF → cred 直改 · 干净 boot 实测通过 · 可能需 1~3 次尝试",
            "释放管道后轮转失败须重启再试；成功后保留 2 个 root keepalive 进程（重启清理）"),
        ChainOpt(ID_CHAIN_99233, "99233", "CVE-2026-99233", "tracefs fake-ring",
            "tracefs fake-ring 写 cred + UMH finit_module · 实测 1/1 · HWP240yes 默认",
            "失败/中断要重启设备；会改写 cred 与 tracefs 状态"),
        ChainOpt(ID_CHAIN_99235, "99235", "CVE-2026-99235", "tracefs hist · anchor",
            "tracefs hist 写 cred · 实测 1/1 · 借用 99233 的 UHID slide anchor",
            "失败要重启（残留会拒绝重跑）；依赖 anchor 取 slide"),
        ChainOpt(ID_CHAIN_99490, "99490", "CVE-2026-99490", "Wacom fake-parse",
            "Wacom fake-parse 写 selinux_state/cred · 实测 1/1 · wprobe 取 slide",
            "失败可能 panic；单次尝试，失败要重启"),
        ChainOpt(ID_CHAIN_97935, "97935", "CVE-2026-97935", "hist UAF · Enforcing",
            "tracefs hist UAF · 实测 1/1 · 不翻转 permissive · 单次，未命中须重启",
            "一次机会，失败要重启；请勿强杀 cve97935"),
        ChainOpt(ID_CHAIN_HOC, "hoc", "HOneClick 125", "HOneClick Wacom · 实验",
            "HOneClick 99491-125：Wacom touch UAF + UHID · 实测 1/1 · 仅 KernelSU",
            "实验链；LKM 32680 与官方管理器 32767 不匹配（红条「需要更新内核」）；仅 KernelSU"),
        ChainOpt(ID_CHAIN_143204, "143204", "CVE-2026-143204", "两阶段 · 需开机≥120s",
            "P1 Permissive+slide → P2 cap_effective · 实测 0/1（重启）· 单次，未命中须重启",
            "实测 0/1 会重启；需开机≥120s 且 CPU 空闲；未命中保留隔离进程")
    )
    private val primaryChainCount = 3   // 常用：前 3 条；其余收进「更多方案」

    private val logBuf = StringBuilder()
    private var busy = false

    private val poller = object : Runnable {
        override fun run() {
            updateStatus()
            ui.postDelayed(this, 500)
        }
    }

    // ---------------------------------------------------------------- UI 基础件

    private val den: Float get() = resources.displayMetrics.density
    private fun dp(v: Int): Int = (v * den + 0.5f).toInt()

    private fun round(color: Int, radiusDp: Float, stroke: Int = 0, strokeDp: Float = 1f): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusDp * den
            setColor(color)
            if (stroke != 0) setStroke(dp(strokeDp.toInt().coerceAtLeast(1)), stroke)
        }

    private fun rippled(content: android.graphics.drawable.Drawable, rippleColor: Int = 0x40FFFFFF): RippleDrawable =
        RippleDrawable(ColorStateList.valueOf(rippleColor), content, null)

    private fun tv(text: CharSequence, size: Float = 13.5f, color: Int = cText,
                   bold: Boolean = false, mono: Boolean = false): TextView =
        TextView(this).apply {
            this.text = text
            setTextSize(TypedValue.COMPLEX_UNIT_SP, size)
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            if (mono) setTypeface(Typeface.MONOSPACE)
        }

    private fun card(pad: Int = 14): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(pad), dp(pad), dp(pad), dp(pad))
            background = round(cCard, 18f, cCardStroke)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }

    private fun sectionTitle(s: String): TextView = tv(s, 13.5f, cAccent, true).apply {
        letterSpacing = 0.02f
        setPadding(0, 0, 0, dp(6))
    }

    private fun pill(s: String, color: Int = cAccent): TextView =
        tv(s, 11f, color, true).apply {
            setPadding(dp(8), dp(3), dp(8), dp(3))
            background = round((color and 0x00FFFFFF) or 0x1F000000, 999f, (color and 0x00FFFFFF) or 0x55000000)
        }

    /** kind: 0 = 描边，1 = 主按钮（渐变），2 = 强调描边（Shizuku） */
    private fun button(label: String, kind: Int, onClick: () -> Unit): TextView {
        val b = TextView(this).apply {
            text = label
            gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, if (kind == 1) 16.5f else 14f)
            setTypeface(typeface, Typeface.BOLD)
            isClickable = true
            isFocusable = true
            when (kind) {
                1 -> {
                    setTextColor(0xFF04241B.toInt())
                    val g = GradientDrawable(
                        GradientDrawable.Orientation.LEFT_RIGHT,
                        intArrayOf(0xFF3BE3BE.toInt(), 0xFF2BCB93.toInt())
                    )
                    g.cornerRadius = 16f * den
                    background = rippled(g, 0x55FFFFFF)
                    elevation = 2f * den
                    setPadding(dp(14), dp(16), dp(14), dp(16))
                }
                2 -> {
                    setTextColor(cAccent)
                    background = rippled(round(0xFF102E2B.toInt(), 12f, 0xFF1F6F5C.toInt()), 0x402FD7AE)
                    setPadding(dp(14), dp(12), dp(14), dp(12))
                }
                3 -> {
                    setTextColor(cWarn)
                    background = rippled(round(0x1AF5C451.toInt(), 12f, 0x66F5C451.toInt()), 0x40F5C451)
                    setPadding(dp(12), dp(11), dp(12), dp(11))
                }
                else -> {
                    setTextColor(cText)
                    background = rippled(round(0xFF1A2438.toInt(), 12f, cCardStroke), 0x30FFFFFF)
                    setPadding(dp(12), dp(11), dp(12), dp(11))
                }
            }
            setOnClickListener { onClick() }
        }
        return b
    }

    // ---------------------------------------------------------------- UI 布局

    private fun buildUi(): View {
        interactiveViews.clear()
        val land = resources.configuration.orientation == Configuration.ORIENTATION_LANDSCAPE
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(cBgTop, cBgBottom))
            setPadding(dp(if (land) 18 else 14), dp(if (land) 10 else 14), dp(if (land) 18 else 14), dp(10))
        }
        root.addView(headerView(land))

        if (land) {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val left = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            buildControls(left)
            val leftScroll = ScrollView(this).apply { isFillViewport = true }
            leftScroll.addView(left)
            row.addView(leftScroll, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 0.52f).apply { marginEnd = dp(14) })

            val right = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            buildLog(right, fill = true)
            row.addView(right, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 0.48f))

            root.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f).apply { topMargin = dp(2) })
        } else {
            val scroll = ScrollView(this).apply { isFillViewport = true }
            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            buildControls(col)
            buildLog(col, fill = false)
            scroll.addView(col)
            root.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        }
        return root
    }

    private fun headerView(land: Boolean): View {
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(tv("HesRoot", if (land) 23f else 28f, cText, true))
        col.addView(tv("HONOR WIN Pad · HES-W00 · 临时 root（重启失效）", 11.5f, cMuted))
        row.addView(col, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        val ver = try { packageManager.getPackageInfo(packageName, 0).versionName } catch (t: Throwable) { "" }
        row.addView(pill("v" + (ver ?: "")))
        row.setPadding(0, 0, 0, dp(8))
        return row
    }

    private fun buildControls(parent: LinearLayout) {
        parent.addView(buildHeroCard())
        parent.addView(buildChannelCard())
        parent.addView(buildManagerCard())
        parent.addView(buildChainCard())

        rootBtn = button("一键提权", 1) { startRoot() }
        parent.addView(rootBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2); bottomMargin = dp(8) })

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val openBtn = button("打开管理器", 0) {
            val pkg = if (selManagerId == ID_MANAGER_SUKISU) "com.sukisu.nova" else "me.weishu.kernelsu"
            if (!launchPkg(pkg)) toast("未安装 $pkg（提权成功后会自动装/修）")
        }
        val cleanBtn = button("🧹 清理痕迹", 3) { confirmCleanTraces() }
        interactiveViews += openBtn
        interactiveViews += cleanBtn
        row.addView(openBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        row.addView(cleanBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        parent.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(12) })

        parent.addView(buildAboutCard())
    }

    /** 状态大卡：大标题（未提权 / 已提权）+ 3 个统计格（授权通道 / SELinux / 开机时长） */
    private fun buildHeroCard(): View {
        val c = card(16)
        val top = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        heroDot = TextView(this).apply {
            text = "●"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
            setTextColor(cMuted)
        }
        top.addView(heroDot)
        val tcol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        heroTitle = tv("未提权", 21f, cText, true)
        heroSub = tv("临时 root · 仅本次开机有效", 11.5f, cMuted)
        tcol.addView(heroTitle)
        tcol.addView(heroSub)
        top.addView(tcol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(8) })
        c.addView(top)

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        tileChannel = tv("…", 12.5f, cText, true)
        tileSel = tv("…", 12.5f, cText, true)
        tileBoot = tv("…", 12.5f, cText, true)
        row.addView(statTile("授权通道", tileChannel), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        tileSelBox = statTile("SELinux", tileSel)
        row.addView(tileSelBox, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        tileBootBox = statTile("开机时长", tileBoot)
        row.addView(tileBootBox, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        c.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) })

        c.addView(tv("${Build.MODEL} · ${Build.DISPLAY} · 内核 ${System.getProperty("os.version") ?: "?"}", 10.5f, cMuted, mono = false).apply {
            setPadding(0, dp(8), 0, 0)
        })
        return c
    }

    private fun statTile(label: String, value: TextView): LinearLayout {
        val t = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(9), dp(7), dp(9), dp(7))
            background = round(0xFF121C2E.toInt(), 12f, 0xFF233150.toInt())
        }
        t.addView(tv(label, 10f, cMuted))
        t.addView(value)
        return t
    }

    private fun tileBg(): StateListDrawable {
        val sl = StateListDrawable()
        sl.addState(intArrayOf(android.R.attr.state_selected), round(0x262FD7AE.toInt(), 12f, 0xCC2FD7AE.toInt()))
        sl.addState(intArrayOf(), round(0xFF121B2D.toInt(), 12f, 0xFF26334D.toInt()))
        return sl
    }

    private fun buildChannelCard(): View {
        val c = card()
        c.addView(sectionTitle("① 连接通道"))
        c.addView(tv("选一种方式连接 shell 通道：", 12f, cMuted))

        val adbBtn = button("ADB 启动", 2) { adbConnectAction() }
        val shizukuBtn = button("Shizuku 授权", 2) { requestShizuku() }
        interactiveViews += adbBtn
        interactiveViews += shizukuBtn
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(adbBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        row.addView(shizukuBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        c.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })

        channelHintView = tv("", 11f, cMuted).apply { setLineSpacing(0f, 1.15f) }
        c.addView(channelHintView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        return c
    }

    /** 「ADB 启动」按钮：复制 adb 命令并弹出提示 */
    private fun adbConnectAction() {
        try {
            if (ShellChannel.daemonAlive(this)) {
                toast("adb 内置 shell 已在运行")
                return
            }
            ShellChannel.writeStartScript(this)
            val cmd = ShellChannel.adbCommand(this)
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("hesroot-start", cmd))
            AlertDialog.Builder(this)
                .setTitle("ADB 启动命令（已复制）")
                .setMessage("在电脑上执行一次（每次开机执行一次）：\n\n$cmd\n\n执行后 App 会自动连上（500ms 刷新状态）。")
                .setPositiveButton("好", null)
                .show()
        } catch (t: Throwable) {
            toast("失败：${t.message}")
        }
    }

    private fun optionSpanned(title: String, sub: String): SpannableStringBuilder {
        val ssb = SpannableStringBuilder()
        ssb.append(title)
        ssb.setSpan(StyleSpan(Typeface.BOLD), 0, ssb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        ssb.append("\n")
        val st = ssb.length
        ssb.append(sub)
        ssb.setSpan(RelativeSizeSpan(0.82f), st, ssb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        ssb.setSpan(ForegroundColorSpan(cMuted), st, ssb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        return ssb
    }

    private fun tileTextColor(): ColorStateList = ColorStateList(
        arrayOf(intArrayOf(android.R.attr.state_selected), intArrayOf()),
        intArrayOf(cAccent, cText)
    )

    private fun buildManagerCard(): View {
        val c = card()
        c.addView(sectionTitle("② 管理器"))
        managerTiles.clear()
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(managerTile(ID_MANAGER_KSU, "KernelSU 官方 3.3.2", "me.weishu.kernelsu · 32767"),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        row.addView(managerTile(ID_MANAGER_SUKISU, "SukiSU Nova 3.0.0", "com.sukisu.nova · 35000"),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        c.addView(row)
        refreshManagerSelection()
        return c
    }

    private fun managerTile(id: Int, title: String, sub: String): TextView {
        val t = tv(optionSpanned(title, sub), 12.5f, cText)
        t.setPadding(dp(10), dp(8), dp(10), dp(8))
        t.background = tileBg()
        t.setTextColor(tileTextColor())
        t.isClickable = true
        t.setOnClickListener { if (busy) return@setOnClickListener; selManagerId = id; refreshManagerSelection() }
        managerTiles[id] = t
        interactiveViews += t
        return t
    }

    private fun refreshManagerSelection() {
        for ((id, t) in managerTiles) t.isSelected = (id == selManagerId)
    }

    private fun chainGrid(list: List<ChainOpt>): LinearLayout {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        var i = 0
        while (i < list.size) {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val o1 = list[i]
            val t1 = chainTile(o1)
            if (o1.id == ID_CHAIN_143204) tile143204 = t1
            row.addView(t1, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
            if (i + 1 < list.size) {
                val o2 = list[i + 1]
                val t2 = chainTile(o2)
                if (o2.id == ID_CHAIN_143204) tile143204 = t2
                row.addView(t2, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            } else {
                row.addView(View(this), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            }
            box.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(8) })
            i += 2
        }
        return box
    }

    private fun buildChainCard(): View {
        val c = card()
        c.addView(sectionTitle("③ 提权链"))
        c.addView(tv("默认 CVE-2026-53362（干净 boot 实测最稳）· 其余按实测成功率排序", 11.5f, cMuted).apply { setPadding(0, 0, 0, dp(6)) })
        chainTiles.clear()

        c.addView(chainGrid(chainOpts.take(primaryChainCount)))

        moreToggle = tv("", 12.5f, cBlue, true).apply {
            setPadding(dp(4), dp(6), dp(4), dp(10))
            setOnClickListener { moreExpanded = !moreExpanded; applyMoreState() }
        }
        c.addView(moreToggle)

        moreBox = chainGrid(chainOpts.drop(primaryChainCount))
        c.addView(moreBox)
        applyMoreState()

        val detail = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = round(0xFF111A2B.toInt(), 12f, 0xFF233150.toInt())
        }
        chainDescView = tv("", 11.5f, cText).apply { setLineSpacing(0f, 1.2f) }
        detail.addView(chainDescView)
        chainConView = tv("", 11f, cWarn).apply {
            setLineSpacing(0f, 1.2f)
            setPadding(0, dp(3), 0, 0)
        }
        detail.addView(chainConView)
        c.addView(detail, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2) })
        refreshChainSelection()
        return c
    }

    private fun applyMoreState() {
        if (::moreBox.isInitialized) moreBox.visibility = if (moreExpanded) View.VISIBLE else View.GONE
        if (::moreToggle.isInitialized) {
            moreToggle.text = if (moreExpanded) "收起更多方案 ▴" else "更多方案（${chainOpts.size - primaryChainCount} 条）▾"
        }
    }

    private fun chainTile(o: ChainOpt): TextView {
        val t = tv(optionSpanned(o.label, o.tag), 12.5f, cText)
        t.setPadding(dp(9), dp(8), dp(9), dp(8))
        t.background = tileBg()
        t.setTextColor(tileTextColor())
        t.isClickable = true
        t.setOnClickListener { if (busy) return@setOnClickListener; selChainId = o.id; refreshChainSelection() }
        chainTiles[o.id] = t
        interactiveViews += t
        return t
    }

    private fun refreshChainSelection() {
        for ((id, t) in chainTiles) t.isSelected = (id == selChainId)
        updateChainDetail()
    }

    /** 选中链的说明 + 143204 的开机门限（倒计时 / 已满足） */
    private fun updateChainDetail() {
        val opt = chainOpts.firstOrNull { it.id == selChainId } ?: chainOpts[0]
        val upSec = SystemClock.elapsedRealtime() / 1000
        val gate = if (upSec >= GATE_SECONDS) "已满足 ✓" else "还需 ${GATE_SECONDS - upSec} 秒"
        if (::chainDescView.isInitialized) {
            val extra = if (opt.code == "143204") " · 开机门限 $gate" else ""
            chainDescView.text = "当前选择 ${opt.label}：${opt.desc}$extra"
        }
        if (::chainConView.isInitialized) chainConView.text = "⚠ 缺点：${opt.con}"
        if (::tile143204.isInitialized) {
            tile143204.text = optionSpanned("CVE-2026-143204", "两阶段 · $gate")
        }
    }

    private fun buildAboutCard(): View {
        val c = card()
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(tv("来源 / 关于", 13.5f, cAccent, true).apply { letterSpacing = 0.02f },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        val arrow = tv("▾", 13f, cMuted, true).apply { setPadding(dp(6), 0, dp(2), 0) }
        head.addView(arrow)
        head.isClickable = true
        head.setOnClickListener { aboutExpanded = !aboutExpanded; applyAboutState() }
        c.addView(head)

        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(tv("源码（GitHub 开源）", 12f, cMuted).apply { setPadding(0, dp(8), 0, 0) })
        body.addView(tv(REPO_URL, 12.5f, cBlue, true).apply {
            setTextIsSelectable(true)
            setPadding(0, dp(2), 0, dp(4))
            setOnClickListener {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(REPO_URL)))
                } catch (t: Throwable) { toast("打不开链接：${t.message}") }
            }
        })
        body.addView(tv("方案来源 / 致谢", 12f, cMuted))
        body.addView(tv(
            "• 99491（rootd）、143466：HWP240yes（mingyu0401）、hnubl（@hawyn）\n" +
                "• 53361：kernelctf 通用 AF_UNIX GC 利用（Honor HES-W00 移植）\n" +
                "• 53362：AwesomeHyper（OnePlus 原链，Honor HES-W00 移植）\n" +
                "• 99233 / 99235 / 99490：HyperBreak（@青木信史）\n" +
                "• 97935：fvhfn-ai（CVE-2026-97935 + CVE-2026-99163）\n" +
                "• hoc（HOneClick 125）：superboyyy/HOneClick（exp125 / 99491-125）\n" +
                "• CVE-2026-143204 / 143466 披露：v4bel / UAR；RebirthRoot 参考\n" +
                "• 143204 就绪判定思路：HonorTempRoot（LJ6776）\n" +
                "• KernelSU / SukiSU Nova / Shizuku / Stellar（通道思路）",
            11f, cMuted
        ).apply { setLineSpacing(0f, 1.2f); setPadding(0, dp(2), 0, 0) })
        body.addView(tv("许可证：MIT（本项目代码）· 第三方组件按各自许可，见 NOTICE.md（点击查看）", 11f, cBlue, true).apply {
            setPadding(0, dp(6), 0, 0)
            setOnClickListener {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$REPO_URL/blob/main/NOTICE.md")))
                } catch (t: Throwable) { toast("打不开链接：${t.message}") }
            }
        })
        c.addView(body)
        aboutBody = body
        aboutArrow = arrow
        applyAboutState()
        return c
    }

    private fun applyAboutState() {
        aboutBody?.visibility = if (aboutExpanded) View.VISIBLE else View.GONE
        aboutArrow?.text = if (aboutExpanded) "▴" else "▾"
    }

    private fun fmtUptime(sec: Long): String {
        val h = sec / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return if (h > 0) "${h} 时 ${m} 分 ${s} 秒" else if (m > 0) "${m} 分 ${s} 秒" else "${s} 秒"
    }

    private fun consoleButton(label: String, onClick: () -> Unit): TextView =
        tv(label, 11.5f, cMuted, true).apply {
            setPadding(dp(10), dp(5), dp(10), dp(5))
            background = rippled(round(0xFF1A2438.toInt(), 8f, cCardStroke), 0x30FFFFFF)
            isClickable = true
            setOnClickListener { onClick() }
        }

    private fun buildLog(parent: LinearLayout, fill: Boolean) {
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(tv("日志", 13.5f, cAccent, true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        val btnHistory = consoleButton("历史") { showHistoryDialog() }
        val btnCopy = consoleButton("复制") { copyLog() }
        val btnSave = consoleButton("保存") { saveLog() }
        val btnClear = consoleButton("清空") {
            logBuf.setLength(0)
            logView.text = ""
            logAtBottom = true
            logScroll?.scrollTo(0, 0)
            toast("已清空当前显示（最近 5 次提权历史仍保留）")
        }
        head.addView(btnHistory, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginEnd = dp(6) })
        head.addView(btnCopy, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginEnd = dp(6) })
        head.addView(btnSave, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginEnd = dp(6) })
        head.addView(btnClear, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        parent.addView(head, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(2); bottomMargin = dp(6)
        })

        // 日志面板：ScrollView 负责拖拽滚动/滚动条，TextView 负责文本显示与长按选择；
        // 不再给 TextView 设 ScrollingMovementMethod（它与父 ScrollView 抢触摸，横屏会滚不动）。
        logView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(Typeface.MONOSPACE)
            setTextColor(cConsoleText)
            setTextIsSelectable(true)
            setPadding(dp(12), dp(10), dp(12), dp(12))
            setLineSpacing(0f, 1.22f)
            text = logBuf.toString().ifEmpty { LOG_HINT }
        }
        val sv = ScrollView(this).apply {
            isFillViewport = false
            isVerticalScrollBarEnabled = true
            scrollBarStyle = View.SCROLLBARS_INSIDE_INSET
            isScrollbarFadingEnabled = false
            clipToPadding = false
            background = round(cConsole, 14f, 0xFF223250.toInt())
            addView(logView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            setOnScrollChangeListener { v, _, _, _, _ -> logAtBottom = !v.canScrollVertically(1) }
        }
        logScroll = sv
        logAtBottom = true
        if (fill) {
            parent.addView(sv, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        } else {
            parent.addView(sv, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(300)))
        }
    }

    private fun copyLog() {
        try {
            val text = logBuf.toString().ifEmpty { logView.text.toString() }
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("hesroot-log", text))
            toast("日志已复制（${text.lines().size} 行）")
        } catch (t: Throwable) {
            toast("复制失败：${t.message}")
        }
    }

    private fun saveLog() {
        try {
            val text = logBuf.toString().ifEmpty { logView.text.toString() }
            val dir = File(getExternalFilesDir(null), "logs").apply { mkdirs() }
            val name = "hesroot-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".log"
            val f = File(dir, name)
            f.writeText(text, Charsets.UTF_8)
            AlertDialog.Builder(this)
                .setTitle("日志已保存")
                .setMessage("已保存到：\n${f.absolutePath}\n\n可发到电脑：\nadb pull \"${f.absolutePath}\"")
                .setPositiveButton("好", null)
                .show()
            log("日志已保存：${f.absolutePath}")
        } catch (t: Throwable) {
            toast("保存失败：${t.message}")
        }
    }

    // ---------------------------------------------------------------- 生命周期

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try { ShellChannel.writeStartScript(this) } catch (t: Throwable) { }
        setContentView(buildUi())
        styleWindow()
        loadLatestHistory()
        try { Shizuku.addRequestPermissionResultListener(shizukuPermissionListener) } catch (t: Throwable) { }
        ui.post(poller)
    }

    private fun styleWindow() {
        window.statusBarColor = cBgTop
        window.navigationBarColor = cBgTop
        if (Build.VERSION.SDK_INT >= 30) {
            window.insetsController?.setSystemBarsAppearance(
                0,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            )
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = 0
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        rebuildUi()
    }

    private fun rebuildUi() {
        val oldLog = logBuf.toString()
        setContentView(buildUi())
        styleWindow()
        logView.text = oldLog.ifEmpty { LOG_HINT }
        logAtBottom = true
        logScroll?.post { logScroll?.fullScroll(View.FOCUS_DOWN) }
        applyBusyUi()
        updateStatus()
    }

    override fun onResume() {
        super.onResume()
        lastProbeAt = 0
        updateStatus()
    }

    override fun onDestroy() {
        ui.removeCallbacks(poller)
        try { Shizuku.removeRequestPermissionResultListener(shizukuPermissionListener) } catch (t: Throwable) { }
        pool.shutdownNow()
        super.onDestroy()
    }

    // ---------------------------------------------------------------- 小工具

    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()

    private fun openUrl(url: String) {
        try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (t: Throwable) { toast("打不开链接：${t.message}") }
    }

    private fun copyCmd() {
        try {
            ShellChannel.writeStartScript(this)
            val cmd = ShellChannel.adbCommand(this)
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("hesroot-start", cmd))
            toast("已复制：$cmd")
        } catch (t: Throwable) {
            toast("复制失败：${t.message}")
        }
    }

    private fun launchPkg(pkg: String): Boolean {
        val i = packageManager.getLaunchIntentForPackage(pkg) ?: return false
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try { startActivity(i); true } catch (t: Throwable) { false }
    }

    private fun now(): String = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())

    private fun log(s: String) {
        ui.post {
            val sv = logScroll
            // 由 ScrollView 的滚动监听维护 logAtBottom：位于底部时自动跟随；
            // 用户上滚查看历史时暂停跟随，滚回底部后恢复。
            val follow = logAtBottom
            val line = now() + "  " + s + "\n"
            logBuf.append(line)
            if (logRunActive) logRunBuf.append(line)
            logView.text = logBuf.toString()
            if (follow) sv?.post { sv.fullScroll(View.FOCUS_DOWN) }
        }
    }

    // ---- 提权历史：保留最近 5 次提权记录（文件保存在 App 外部 files/history/，重启后仍在）----

    private fun runHistoryFiles(): List<File> {
        val dir = File(getExternalFilesDir(null), "history")
        val arr = dir.listFiles { f -> f.isFile && f.name.startsWith("run-") && f.name.endsWith(".log") } ?: return emptyList()
        return arr.sortedByDescending { it.name }
    }

    private fun saveRunHistory(ok: Boolean) {
        if (!logRunActive) return
        logRunActive = false
        val text = logRunBuf.toString()
        if (text.isBlank()) return
        try {
            val dir = File(getExternalFilesDir(null), "history").apply { mkdirs() }
            val name = "run-${logRunStamp}-${logRunChain}-${if (ok) "OK" else "FAIL"}.log"
            File(dir, name).writeText(text, Charsets.UTF_8)
            runHistoryFiles().drop(5).forEach { runCatching { it.delete() } }
        } catch (t: Throwable) { }
    }

    private fun loadLatestHistory() {
        try {
            if (logBuf.isNotEmpty()) return
            val f = runHistoryFiles().firstOrNull() ?: return
            val text = f.readText(Charsets.UTF_8)
            if (text.isBlank()) return
            logBuf.append(text)
            logView.text = text
            logAtBottom = true
            logScroll?.post { logScroll?.fullScroll(View.FOCUS_DOWN) }
        } catch (t: Throwable) { }
    }

    private fun showHistoryDialog() {
        val files = runHistoryFiles()
        if (files.isEmpty()) {
            toast("暂无历史记录（提权记录会保留最近 5 次）")
            return
        }
        val labels = files.map { f ->
            val base = f.name.removePrefix("run-").removeSuffix(".log")
            val p = base.split("-")
            if (p.size >= 4) {
                val d = p[0]; val tm = p[1]; val chain = p[2]; val res = p[3]
                val resCn = if (res == "OK") "成功" else "失败"
                val sizeStr = if (f.length() < 1024) "${f.length()} B" else "${f.length() / 1024} KB"
                "${d.substring(0, 4)}-${d.substring(4, 6)}-${d.substring(6, 8)} ${tm.substring(0, 2)}:${tm.substring(2, 4)}:${tm.substring(4, 6)} · 链 $chain · $resCn · $sizeStr"
            } else f.name
        }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("最近 ${files.size} 次提权记录（最多保留 5 次）")
            .setItems(labels) { _, which ->
                try {
                    val text = files[which].readText(Charsets.UTF_8)
                    logBuf.setLength(0)
                    logBuf.append(text)
                    logView.text = text
                    logAtBottom = true
                    logScroll?.post { logScroll?.fullScroll(View.FOCUS_DOWN) }
                    toast("已载入历史日志：${files[which].name}")
                } catch (t: Throwable) {
                    toast("读取失败：${t.message}")
                }
            }
            .setPositiveButton("关闭", null)
            .show()
    }

    private fun applyBusyUi() {
        val locked = busy
        for (v in interactiveViews) {
            v.isEnabled = !locked
            v.alpha = if (locked) 0.45f else 1f
        }
        if (::rootBtn.isInitialized) {
            rootBtn.isEnabled = !locked
            rootBtn.alpha = if (locked) 0.5f else 1f
            rootBtn.text = when {
                !locked -> "一键提权"
                busyMode == 2 -> "🧹 清理中…"
                else -> "⏳ 提权中…"
            }
        }
    }

    // ---------------------------------------------------------------- 状态 / 通道

    @Volatile private var selText = ""
    @Volatile private var rootText = "未提权"
    @Volatile private var probing = false
    private var lastProbeAt = 0L

    private fun shizukuAlive(): Boolean = try { Shizuku.pingBinder() } catch (t: Throwable) { false }

    private fun shizukuGranted(): Boolean = try {
        Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (t: Throwable) { false }

    private fun hasPkg(pkg: String): Boolean = try {
        packageManager.getPackageInfo(pkg, 0)
        true
    } catch (t: Throwable) { false }

    private fun updateStatus() {
        val adbAlive = try { ShellChannel.daemonAlive(this) } catch (t: Throwable) { false }
        val shAlive = shizukuAlive()
        val shGranted = shAlive && shizukuGranted()

        val channelShort: String
        val channelColor: Int
        when {
            shGranted -> { channelShort = "Shizuku"; channelColor = cBlue }
            adbAlive -> { channelShort = "adb 内置"; channelColor = cAccent }
            shAlive -> { channelShort = "Shizuku 未授权"; channelColor = cWarn }
            else -> { channelShort = "无授权"; channelColor = cDanger }
        }

        // 500ms 轮询只做本地读取；每 1s 在后台做一次合并 shell 探测（getenforce + 模块 + su）
        val now = SystemClock.elapsedRealtime()
        if ((shGranted || adbAlive) && !probing && now - lastProbeAt >= 1000) {
            lastProbeAt = now
            probing = true
            Thread {
                try { probeShell() } catch (t: Throwable) { } finally { probing = false }
            }.start()
        }
        if (!(shGranted || adbAlive)) {
            rootText = "未提权"
            selText = ""
        }

        val sel = when {
            selText.isNotEmpty() -> selText
            selinuxEnforcing() -> "Enforcing"
            else -> "—"
        }

        // SELinux / 开机时长 始终显示（本地读取即可，无需先连通道）
        if (::tileSelBox.isInitialized) {
            tileSelBox.visibility = View.VISIBLE
            tileBootBox.visibility = View.VISIBLE
        }

        // ---- 状态大卡
        val rooted = rootText.startsWith("已提权")
        val loaded = rootText.startsWith("KernelSU")
        when {
            rooted -> {
                heroDot.setTextColor(cAccent)
                heroTitle.text = "已提权"
                val sub = rootText.removePrefix("已提权").trim().removePrefix("→").trim()
                heroSub.text = (if (sub.isEmpty()) "临时 root 生效中" else sub) + " · 仅本次开机有效"
            }
            loaded -> {
                heroDot.setTextColor(cWarn)
                heroTitle.text = "已加载未生效"
                heroSub.text = rootText
            }
            else -> {
                heroDot.setTextColor(if (shGranted || adbAlive) cBlue else cMuted)
                heroTitle.text = "未提权"
                heroSub.text = when {
                    shGranted || adbAlive -> "通道已就绪 · 点下方「一键提权」"
                    shAlive -> "Shizuku 未授权 · 点「获取 Shizuku 权限」"
                    else -> "先在电脑上跑一次 adb start.sh · 或授权 Shizuku"
                }
            }
        }

        tileChannel.text = channelShort
        tileChannel.setTextColor(channelColor)
        tileSel.text = sel
        tileSel.setTextColor(when (sel) { "Enforcing" -> cBlue; "Permissive" -> cWarn; else -> cMuted })
        val upSec = SystemClock.elapsedRealtime() / 1000
        tileBoot.text = fmtUptime(upSec)

        if (::channelHintView.isInitialized) {
            channelHintView.text = when {
                shGranted -> "Shizuku 已授权 ✓ · 已连接"
                adbAlive -> "adb 内置 shell 已连接 ✓（500ms 刷新状态）"
                shAlive -> "Shizuku 服务在运行但未授权 —— 点「Shizuku 授权」"
                else -> "点「ADB 启动」复制命令 → 电脑上 adb 执行一次；或装好/启动 Shizuku 后点「Shizuku 授权」"
            }
            channelHintView.setTextColor(when {
                shGranted || adbAlive -> cAccent
                shAlive -> cWarn
                else -> cMuted
            })
        }

        updateChainDetail()

        // 提权 / 清理进行中：状态大卡与主按钮显示计时，防止误操作
        if (busy) {
            val el = ((SystemClock.elapsedRealtime() - busyStartAt) / 1000).coerceAtLeast(0)
            if (busyMode == 2) {
                heroDot.setTextColor(cWarn)
                heroTitle.text = "正在清理…"
                heroSub.text = "清理临时文件 · 已用时 ${el}s"
                if (::rootBtn.isInitialized) rootBtn.text = "🧹 清理中… ${el}s"
            } else {
                heroDot.setTextColor(cBlue)
                heroTitle.text = "正在提权…"
                heroSub.text = "运行 ${busyChainLabel} · 已用时 ${el}s · 请勿离开"
                if (::rootBtn.isInitialized) rootBtn.text = "⏳ 提权中… ${el}s"
            }
        }
    }

    /** 通过 shell 通道执行命令：Shizuku 已授权则用 Shizuku，否则用内置 adb shell 服务。 */
    private fun sh(cmd: String, timeoutMs: Long = 300_000L): String {
        if (shizukuGranted()) return shizukuExec(cmd)
        // ShellChannel.run 的返回值末尾带一行 "__exit__=N" 哨兵，这里剥掉
        val raw = ShellChannel.run(this, cmd, timeoutMs)
        val idx = raw.lastIndexOf("\n__exit__=")
        return if (idx >= 0) raw.substring(0, idx) else raw
    }

    // Shizuku 13.1.5 把 Shizuku.newProcess 变 private 了，直接反射调它
    private val shizukuNewProcess: Method by lazy {
        Shizuku::class.java.getDeclaredMethod(
            "newProcess",
            arrayOf<String>().javaClass, arrayOf<String>().javaClass, String::class.java
        ).apply { isAccessible = true }
    }

    private fun shizukuExec(cmd: String): String {
        val p = shizukuNewProcess.invoke(null, arrayOf("sh", "-c", cmd), null, null) as Process
        val out = p.inputStream.bufferedReader().use { it.readText() }
        p.waitFor()
        return out
    }

    /** 一次 shell 调用拿到 SELinux + kernelsu 模块 + su 身份（合并探测，降低刷新延迟） */
    private fun probeShell() {
        val cmd = "echo E=$(getenforce 2>/dev/null); echo M=$(grep -cE '^kernelsu(_lkm)? ' /proc/modules 2>/dev/null); " +
            "echo S=$( (/system/bin/su -c id 2>&1; su -c id 2>&1) | grep -m1 uid=0 )"
        val o = sh(cmd, 6000)
        var enf = ""
        var mod = ""
        var su = ""
        for (line in o.lines()) {
            when {
                line.startsWith("E=") -> enf = line.substring(2).trim()
                line.startsWith("M=") -> mod = line.substring(2).trim()
                line.startsWith("S=") -> su = line.substring(2).trim()
            }
        }
        selText = when {
            enf.contains("Enforcing") -> "Enforcing"
            enf.contains("Permissive") -> "Permissive"
            else -> ""
        }
        rootText = when {
            mod != "1" -> "未提权"
            su.contains("uid=0") -> when {
                hasPkg("me.weishu.kernelsu") -> "已提权 → KernelSU 官方 3.3.2"
                hasPkg("com.sukisu.nova") -> "已提权 → SukiSU Nova 3.0.0"
                else -> "已提权（kernelsu 已加载）"
            }
            else -> "KernelSU 已加载，su 未通过（建议重启）"
        }
    }

    private fun selinuxEnforcing(): Boolean = try {
        File("/sys/fs/selinux/enforce").readText().trim() == "1"
    } catch (t: Throwable) { false }

    private val shizukuPermissionListener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode == SHIZUKU_REQ) {
            toast(if (grantResult == PackageManager.PERMISSION_GRANTED) "Shizuku 授权成功" else "Shizuku 授权未通过")
            updateStatus()
        }
    }

    /** 「获取 Shizuku 权限」按钮 */
    private fun requestShizuku() {
        try {
            if (!hasPkg("moe.shizuku.privileged.api")) {
                AlertDialog.Builder(this)
                    .setTitle("未安装 Shizuku")
                    .setMessage("Shizuku 未安装。\n\n官方下载（GitHub Releases）：\n" + SHIZUKU_URL +
                        "\n\n装好后启动 Shizuku 服务，再回来点「Shizuku 授权」。")
                    .setPositiveButton("打开下载页") { _, _ -> openUrl(SHIZUKU_URL) }
                    .setNegativeButton("取消", null)
                    .show()
                return
            }
            if (!shizukuAlive()) {
                toast("Shizuku 服务未运行：请先打开 Shizuku App 启动服务（无线调试 / adb）")
                return
            }
            if (shizukuGranted()) {
                toast("Shizuku 已授权 ✓")
                updateStatus()
                return
            }
            Shizuku.requestPermission(SHIZUKU_REQ)
        } catch (t: Throwable) {
            toast("请求 Shizuku 权限失败：${t.message}")
        }
    }

    private fun copyAssetTree(assetPath: String, dest: File) {
        val children = assets.list(assetPath)
        if (children != null && children.isNotEmpty()) {
            dest.mkdirs()
            for (c in children) copyAssetTree("$assetPath/$c", File(dest, c))
        } else {
            dest.parentFile?.mkdirs()
            assets.open(assetPath).use { ins -> dest.outputStream().use { ins.copyTo(it) } }
        }
    }

    // ---------------------------------------------------------------- 清理提权痕迹

    private fun confirmCleanTraces() {
        if (busy) return
        val hasChannel = shizukuGranted() || ShellChannel.daemonAlive(this)
        if (!hasChannel) {
            toast("没有可用的 shell 通道：先 adb 跑 start.sh 或授权 Shizuku 才能清理")
            return
        }
        AlertDialog.Builder(this)
            .setTitle("清理提权痕迹？")
            .setMessage(
                "将删除：\n" +
                    "• /data/local/tmp 下的提权临时文件（winpad-ksu、winpad-hb、winpad-97935、hnubl-99491、hesroot*、cve* 日志等）\n" +
                    "• /data/adb 下的 KernelSU 用户态残留（ksud、ksu/、modules/、service.d/ 等；有 root 时）\n" +
                    "• App 的 stage 缓存\n\n" +
                    "不会删除：已安装的管理器 App；已加载的内核模块（不要 ksud unload，重启后自动消失）。\n" +
                    "清理后要继续用 root，需重启再提权。"
            )
            .setPositiveButton("清理") { _, _ -> doCleanTraces() }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun doCleanTraces() {
        if (busy) return
        busy = true
        busyMode = 2
        busyStartAt = SystemClock.elapsedRealtime()
        logAtBottom = true
        logScroll?.post { logScroll?.fullScroll(View.FOCUS_DOWN) }
        applyBusyUi()
        updateStatus()
        if (logBuf.isNotEmpty()) log("")
        log("=== 清理提权痕迹 ===")
        Thread {
            try {
                val out1 = sh(
                    "rm -rf /data/local/tmp/winpad-ksu /data/local/tmp/winpad-hb /data/local/tmp/winpad-97935 " +
                        "/data/local/tmp/hnubl-99491 /data/local/tmp/hesroot /data/local/tmp/hesroot-hc " +
                        "/data/local/tmp/hesroot-hc-exp.log /data/local/tmp/hnubl-99491-root.sock " +
                        "/data/local/tmp/ksuwork /data/local/tmp/x143466* /data/local/tmp/x466_fake.bin " +
                        "/data/local/tmp/ko_patch /data/local/tmp/ko_syms-125.txt /data/local/tmp/ksu-template-125.ko " +
                        "/data/local/tmp/ksud /data/local/tmp/root_stage.sh /data/local/tmp/ksu-patched* " +
                        "/data/local/tmp/cve[0-9]*; echo CLEAN_LOCAL_DONE", 60000
                )
                log("  /data/local/tmp：" + (if (out1.contains("CLEAN_LOCAL_DONE")) "临时文件已清理" else "清理命令异常"))

                val suOk = sh("(/system/bin/su -c id 2>&1; su -c id 2>&1) | grep -m1 uid=0", 6000).contains("uid=0")
                if (suOk) {
                    val out2 = sh(
                        "su -c 'rm -f /data/local/tmp/hnubl-99491-root.sock; rm -rf /data/adb/ksu /data/adb/ksud /data/adb/modules /data/adb/modules_update /data/adb/service.d; echo CLEAN_ADB_DONE' 2>&1",
                        60000
                    )
                    log("  /data/adb：" + (if (out2.contains("CLEAN_ADB_DONE")) "KernelSU 用户态残留已清理" else "清理失败（可能权限不足）"))
                } else {
                    log("  /data/adb：当前无 root，跳过（重启后再提权才可清）")
                }
                try { File(getExternalFilesDir(null), "stage").deleteRecursively() } catch (t: Throwable) { }
                log("  App stage 缓存：已清理")
                log("=== 清理完成（内核模块仍在，重启后消失；不要 ksud unload）===")
            } catch (t: Throwable) {
                log("清理异常：${t.javaClass.simpleName}: ${t.message}")
            } finally {
                busy = false
                busyMode = 0
                lastProbeAt = 0
                ui.post {
                    applyBusyUi()
                    updateStatus()
                }
            }
        }.start()
    }

    // ---------------------------------------------------------------- 提权流程

    private fun startRoot() {
        if (busy) return
        if (!shizukuGranted() && !ShellChannel.daemonAlive(this)) {
            copyCmd()
            toast("没有可用的 shell 通道：先 adb 跑 start.sh（已复制命令）或授权 Shizuku，再点「一键提权」")
            return
        }
        val flavor = if (selManagerId == ID_MANAGER_SUKISU) 1 else 0
        val opt = chainOpts.firstOrNull { it.id == selChainId } ?: chainOpts.first()

        if (opt.code == "143204" || opt.code == "97935" || opt.code == "53361") {
            val bootSec = android.os.SystemClock.elapsedRealtime() / 1000
            val msg = if (opt.code == "143204") {
                "143204 的竞态对时序敏感（开机 120 秒内 / CPU 繁忙时更容易未命中）。当前开机 ${bootSec} 秒" +
                    (if (bootSec < 120) "（⚠ 建议等 ≥120 秒）" else "（已 ≥120 秒）") + "。\n" +
                    "未命中会保留隔离进程 —— 本次开机不能再试，必须手动重启设备；请不要强杀 cve143204 进程。\n\n仍要执行吗？"
            } else if (opt.code == "53361") {
                "53361 依赖 AF_UNIX GC 竞态：未命中会自动重试；一旦在释放管道后的 Step9 轮转未命中，" +
                    "本次开机就不能再试，必须手动重启设备（请不要强杀 exp53361 进程）。\n" +
                    "成功后会在后台保留 2 个 root keepalive 进程，重启即清理。\n\n仍要执行吗？"
            } else {
                "97935 一旦触发 S1，本次开机就不可重复执行；失败后须手动重启设备，且请勿强杀 cve97935 进程。\n\n仍要执行吗？"
            }
            AlertDialog.Builder(this)
                .setTitle("确认使用 CVE-2026-${opt.code}？")
                .setMessage(msg)
                .setPositiveButton("仍然执行") { _, _ -> launchRoot(opt.code, flavor) }
                .setNegativeButton("取消", null)
                .show()
            return
        }
        launchRoot(opt.code, flavor)
    }

    private fun launchRoot(chain: String, flavor: Int) {
        busy = true
        busyMode = 1
        busyStartAt = SystemClock.elapsedRealtime()
        busyChainLabel = "CVE-2026-$chain"
        logRunActive = true
        logRunBuf.setLength(0)
        logRunChain = chain
        logRunStamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        logAtBottom = true
        logScroll?.post { logScroll?.fullScroll(View.FOCUS_DOWN) }
        applyBusyUi()
        updateStatus()
        if (logBuf.isNotEmpty()) log("")
        log("=== 开始：链 $chain / ${if (flavor == 0) "KernelSU 官方 3.3.2" else "SukiSU Nova 3.0.0"} ===")
        pool.execute { runRoot(chain, flavor) }
    }

    private fun runRoot(chain: String, flavor: Int) {
        var ok = false
        try {
            val kern = System.getProperty("os.version") ?: ""
            if (Build.MODEL != EXPECTED_MODEL) { log("✗ 型号 ${Build.MODEL} 不是 HES-W00，已停止"); return }
            if (kern != EXPECTED_KERNEL) { log("✗ 内核不匹配：$kern"); return }
            log("设备检查通过：${Build.MODEL} / $kern")

            if (chain == "hoc") {
                if (flavor != 0) { log("✗ HOneClick 99491-125 实验链目前只支持 KernelSU 官方管理器（SukiSU 的 LKM 未内置）"); return }
                if (runHoc99491()) {
                    ok = true
                    log("✓ HOneClick 99491-125 实验链提权成功")
                } else {
                    log("✗ HOneClick 99491-125 实验链未成功（见上方日志）")
                }
                return
            }

            log("部署套件（先拷到 App 外置目录，再 cp 到 /data/local/tmp）…")
            deploy(flavor)
            log("部署完成")

            val backend = if (flavor == 0) "ksu" else "sukisu"
            val pkg = if (flavor == 0) "me.weishu.kernelsu" else "com.sukisu.nova"
            log("运行 chain.sh $chain $backend $pkg …（可能 30s~5min，请稍等）")
            val out = sh("sh /data/local/tmp/winpad-ksu/chain.sh $chain $backend $pkg 2>&1", 900_000L)
            out.trim().lines().filter { it.isNotEmpty() }.forEach { log("  " + it) }

            val mod = sh("grep -cE '^kernelsu(_lkm)? ' /proc/modules").trim()
            if (mod == "1") {
                ok = true
                log("✓ KernelSU 内核模块已加载")
                // 以 su -c id 实际可用为准（HonorTempRoot 的做法）；有的链 su 在 /system/bin/su
                val suid = sh("(/system/bin/su -c id 2>&1; su -c id 2>&1) | grep -m1 uid=0").trim()
                if (suid.contains("uid=0")) log("✓ su 验证通过：$suid") else log("… 模块已加载但 su 未返回 uid=0，请在管理器里确认")
                enroll(flavor)
            } else if (out.contains("REBOOT_REQUIRED")) {
                log("⚠ 链报告内核现场已不可恢复：本次开机不能再试，请重启设备（重启后恢复正常，重新提权即可）")
            } else {
                log("✗ 未检测到 kernelsu 模块：可能未命中（可直接再点一次「一键提权」）")
            }
        } catch (t: Throwable) {
            log("异常：${t.javaClass.simpleName}: ${t.message}")
        } finally {
            if (ok) log("=== 完成 ===")
            val runOk = ok
            busy = false
            busyMode = 0
            lastProbeAt = 0
            ui.post {
                saveRunHistory(runOk)
                applyBusyUi()
                updateStatus()
            }
        }
    }

    private fun deploy(flavor: Int) {
        // 1) 把 assets(kit, manager) 拷到 App 外置 files/stage（shell 可读）
        val stage = File(getExternalFilesDir(null), "stage")
        stage.deleteRecursively()
        stage.mkdirs()
        copyAssetTree("kit", File(stage, "kit"))
        copyAssetTree("manager", File(stage, "manager"))
        val s = stage.absolutePath
        log("  staged → $s")

        // 2) 用 shell 服务把文件 cp 到 /data/local/tmp 目标位置
        val tpl = if (flavor == 0) "kit/ksu/template-ksu-332.ko" else "kit/ksu/template-sukisu.ko"
        val ksud = if (flavor == 0) "kit/ksu/ksud-ksu-332" else "kit/ksu/ksud-sukisu"
        val syms = if (flavor == 0) "kit/ksu/syms-ksu-332.txt" else "kit/ksu/syms-sukisu.txt"
        val sb = StringBuilder()
        sb.append("rm -rf /data/local/tmp/winpad-ksu /data/local/tmp/winpad-hb /data/local/tmp/hnubl-99491 /data/local/tmp/hesroot; ")
        sb.append("mkdir -p /data/local/tmp/winpad-ksu /data/local/tmp/winpad-hb /data/local/tmp/hnubl-99491 /data/local/tmp/hesroot; ")
        // 整目录拷贝：winpad-hb = 全部提权链（143466 / 53362 / 53361 / 99233 / 99235 / 99490 / 143204 / 97935）
        sb.append("cp -rf '$s/kit/chains/.' /data/local/tmp/winpad-hb/ || echo CPFAIL:chains; ")
        // hnubl-99491 = 99491 rootd 通道（flow.sh / exp / su / kernels）
        sb.append("cp -rf '$s/kit/chain/.' /data/local/tmp/hnubl-99491/ || echo CPFAIL:99491; ")
        sb.append("chmod -R 755 /data/local/tmp/winpad-hb /data/local/tmp/hnubl-99491; ")
        fun cp(src: String, dst: String, mode: String) {
            sb.append("cp -f '$s/$src' '$dst' && chmod $mode '$dst' || echo CPFAIL:$dst; ")
        }
        cp("kit/chain.sh", "/data/local/tmp/winpad-ksu/chain.sh", "755")
        cp("kit/flow.sh", "/data/local/tmp/winpad-ksu/flow.sh", "755")
        cp("kit/ksu/ko_patch", "/data/local/tmp/winpad-ksu/ko_patch", "755")
        cp(tpl, "/data/local/tmp/winpad-ksu/ksu-template.ko", "644")
        cp(ksud, "/data/local/tmp/winpad-ksu/ksud", "755")
        cp(syms, "/data/local/tmp/winpad-ksu/syms.txt", "644")
        sb.append("echo DEPLOY_DONE")
        val out = sh(sb.toString())
        if (!out.contains("DEPLOY_DONE")) {
            throw RuntimeException("部署失败：" + out.takeLast(300))
        }
        if (out.contains("CPFAIL")) {
            throw RuntimeException("有文件拷贝失败：" + out.lines().filter { it.contains("CPFAIL") }.joinToString("; "))
        }
    }

    // ---------------------------------------------------------------- HOneClick 99491-125（实验链）

    /**
     * HOneClick 2.1 的 CVE-2026-99491「125」写法（与 hnubl 99491 的 rootd 路线不同）：
     *   tracefs 泄漏 KASLR slide → Wacom touch_input UAF（回收 input_dev）→ UHID 伪造 input_dev 写 cred
     *   → 写 sig_enforce/selinux → finit_module 加载它自己的 ksu-template-125.ko
     *   → ksu_grant（KSU_IOCTL_GRANT_ROOT）→ root_stage.sh（ksud install / su_compat）
     *
     * 资产取自 HOneClick 2.1 源码，按 HES-125（g890797cbdad4）的 profile：AAP-125 的 exp/syms/LKM。
     * 静态核对：timer_link=alloc_posix_timer+0x28、cred_link=prepare_creds+0x2c、
     *           AVC lows 在 avc_compute_av 内；HES 125 内核含 wacom_remove_shared_data / touch_input。
     * ⚠ 未在 HES-W00 上实测（同内核串的 YLE-W00 在 HOneClick issue #14 报告 slide 失败）→ 实验选项。
     */
    private fun runHoc99491(): Boolean {
        val w = "/data/local/tmp/hesroot-hc"
        val stageHoc = File(getExternalFilesDir(null), "stage/hoc")
        stageHoc.deleteRecursively()
        stageHoc.mkdirs()
        copyAssetTree("kit/hoc", stageHoc)
        val s = stageHoc.absolutePath
        log("  staged hoc → $s")

        val prep = "rm -rf $w; mkdir -p $w; " +
            "cp -f '$s/exp125' $w/exp125 && chmod 755 $w/exp125; " +
            "cp -f '$s/ko_patch' $w/ko_patch && chmod 755 $w/ko_patch; " +
            "cp -f '$s/ksu_grant' $w/ksu_grant && chmod 755 $w/ksu_grant; " +
            "cp -f '$s/ksu_grant.sh' $w/ksu_grant.sh && chmod 755 $w/ksu_grant.sh; " +
            "cp -f '$s/root_stage.sh' $w/root_stage.sh && chmod 755 $w/root_stage.sh; " +
            "cp -f '$s/ksud' $w/ksud && chmod 755 $w/ksud; " +
            "cp -f '$s/ko_syms-125.txt' $w/ko_syms-125.txt; " +
            "cp -f '$s/ksu-template-125.ko' $w/ksu-template-125.ko; " +
            "cp -f '$s/ko_patch' '$s/ko_syms-125.txt' '$s/ksu-template-125.ko' '$s/ksud' '$s/root_stage.sh' /data/local/tmp/ && " +
            "chmod 755 /data/local/tmp/ko_patch /data/local/tmp/ksud /data/local/tmp/root_stage.sh; " +
            "chmod 644 /data/local/tmp/ko_syms-125.txt /data/local/tmp/ksu-template-125.ko; echo HOC_STAGED"
        val po = sh(prep)
        if (!po.contains("HOC_STAGED")) {
            log("✗ hoc 部署失败：" + po.takeLast(200))
            return false
        }
        log("  hoc 部署完成")

        log("运行 exp125 --stage pwn --no-avc --spray 512 …（HOneClick 官方说 1-5 分钟）")
        val out = sh("cd $w && ./exp125 --stage pwn --no-avc --spray 512 2>&1 | tee /data/local/tmp/hesroot-hc-exp.log", 600_000L)
        out.trim().lines().filter { it.isNotEmpty() }.takeLast(30).forEach { log("  " + it.take(200)) }
        if (!out.contains("LOADKSU DONE module_live=1")) {
            log("✗ exp125 没有到 LOADKSU DONE module_live=1（可能 slide/写原语未命中；同 YLE-W00 的 issue #14）")
            return false
        }
        log("✓ exp125: LOADKSU DONE module_live=1")

        log("初始化 KernelSU 用户态（ksu_grant → root_stage.sh）…")
        // root_stage.sh 用 HONOR_WORK 当工作目录（ksu_grant execve 不传 $1），必须带上这个 env
        val g = sh("cd $w && HONOR_WORK=$w ./ksu_grant 2>&1", 180_000L)
        g.trim().lines().filter { it.isNotEmpty() }.takeLast(12).forEach { log("  " + it.take(200)) }
        if (!g.contains("grant_root_rc=0") || !g.contains("ROOT_STAGE_OK")) {
            log("✗ ksu_grant 未通过（grant_root_rc / ROOT_STAGE_OK 缺失）")
            return false
        }
        val rid = sh("cat $w/root_id 2>/dev/null; echo; /system/bin/su -c id 2>&1 | head -2").trim()
        log("  root identity: " + rid.replace("\n", " | ").take(200))
        return rid.contains("uid=0")
    }

    /**
     * 内核模块 init 时（SELinux permissive 窗口）会 track_throne 扫 /data/system/packages.list 认出管理器。
     * 若那时没认出（或之后才装管理器），管理器会显示「未安装」。
     * 修复：setenforce 0 → pm install -r 管理器（触发 packages.list 变化 → track_throne）→ setenforce 1。
     */
    private fun enroll(flavor: Int) {
        val pkg = if (flavor == 0) "me.weishu.kernelsu" else "com.sukisu.nova"
        val apkName = if (flavor == 0) "KernelSU_3.3.2.apk" else "SukiSU_Nova_3.0.0.apk"
        val mgrSrc = File(getExternalFilesDir(null), "stage/manager/$apkName").absolutePath

        var dm = sh("su -c dmesg")
        if (dm.contains("Crowning manager")) {
            log("✓ 内核已认出管理器（$pkg）")
            return
        }

        log("内核还没认出管理器 → 执行「管理器识别修复」")
        log("  " + sh("cp -f '$mgrSrc' /data/local/tmp/hesroot/mgr.apk && chmod 644 /data/local/tmp/hesroot/mgr.apk && echo OK").trim())
        log("  " + sh("ls -l /data/local/tmp/hesroot/mgr.apk").trim())

        val inst = sh("pm list packages | grep -F $pkg")
        if (inst.isBlank()) {
            log("  未安装 $pkg，先安装 …")
            log("  " + sh("pm install -r /data/local/tmp/hesroot/mgr.apk 2>&1").trim())
        }

        log("  setenforce 0 …")
        sh("su -c setenforce 0")
        log("  重装管理器（触发 track_throne）…")
        log("  " + sh("pm install -r /data/local/tmp/hesroot/mgr.apk 2>&1").trim())
        Thread.sleep(3000)
        log("  setenforce 1 …")
        sh("su -c setenforce 1")

        dm = sh("su -c dmesg")
        dm.lines()
            .filter { it.contains("Crowning") || it.contains("is_manager") || it.contains("manager") }
            .takeLast(6)
            .forEach { log("  " + it.takeLast(120)) }

        if (dm.contains("Crowning manager")) {
            log("✓ 管理器识别修复成功：打开 $pkg 应显示「工作中」")
        } else {
            log("… 仍未看到 Crowning：到管理器里确认，或重启后再试")
        }
    }
}

