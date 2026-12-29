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
import android.text.method.ScrollingMovementMethod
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
 *  - 提权链：CVE-2026-143466（快）/ CVE-2026-99491（稳）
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
        const val SHIZUKU_REQ = 4242
        const val LOG_HINT = "就绪。先启动 shell 服务（adb start.sh 或 Shizuku 授权），再点「一键提权」。\n"

        const val REPO_URL = "https://github.com/cardkejm/HesRoot"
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
    private lateinit var rootBtn: TextView
    private lateinit var managerGroup: RadioGroup
    private lateinit var chainGroup: RadioGroup
    private lateinit var cmdView: TextView
    private lateinit var chipChannel: TextView
    private lateinit var chipRoot: TextView
    private lateinit var chipSel: TextView
    private lateinit var bootValue: TextView
    private lateinit var rb143204: RadioButton

    private var selManagerId = ID_MANAGER_KSU
    private var selChainId = ID_CHAIN_99491

    private data class ChainOpt(val id: Int, val code: String, val title: String, val sub: String)

    private val chainOpts = listOf(
        ChainOpt(ID_CHAIN_143466, "143466", "CVE-2026-143466 · 快", "IPV6_ADDRFORM UAF · 未命中可安全重试 · 成功后勿杀进程"),
        ChainOpt(ID_CHAIN_99491, "99491", "CVE-2026-99491 · 稳（推荐）", "rootd 通道 · 30-60 秒 · 本机实测成功 · 可能短暂掉蓝牙"),
        ChainOpt(ID_CHAIN_99233, "99233", "CVE-2026-99233 · HyperBreak", "tracefs fake-ring 写 cred + UMH finit_module · HWP240yes 默认"),
        ChainOpt(ID_CHAIN_99235, "99235", "CVE-2026-99235 · HyperBreak", "tracefs hist 写 cred · 借用 99233 的 UHID slide anchor"),
        ChainOpt(ID_CHAIN_99490, "99490", "CVE-2026-99490 · HyperBreak", "Wacom fake-parse 写 selinux_state/cred · wprobe 取 slide"),
        ChainOpt(ID_CHAIN_143204, "143204", "CVE-2026-143204 · 两阶段", "P1 Permissive+slide → P2 cap_effective · 单次，未命中须重启"),
        ChainOpt(ID_CHAIN_97935, "97935", "CVE-2026-97935 · 全程 Enforcing", "tracefs hist UAF · 不翻转 permissive · 单次，未命中须重启"),
        ChainOpt(ID_CHAIN_HOC, "hoc", "CVE-2026-99491 · HOneClick 125（实验）", "Wacom touch UAF + UHID · tracefs slide · 仅 KernelSU · 未本机验证")
    )

    private val logBuf = StringBuilder()
    private var busy = false

    private val poller = object : Runnable {
        override fun run() {
            updateStatus()
            ui.postDelayed(this, 2000)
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
        parent.addView(buildDeviceCard())
        parent.addView(buildChannelCard())
        parent.addView(buildManagerCard())
        parent.addView(buildChainCard())

        rootBtn = button("一键提权", 1) { startRoot() }
        parent.addView(rootBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2); bottomMargin = dp(8) })

        parent.addView(button("打开管理器", 0) {
            val pkg = if (selManagerId == ID_MANAGER_SUKISU) "com.sukisu.nova" else "me.weishu.kernelsu"
            if (!launchPkg(pkg)) toast("未安装 $pkg（提权成功后会自动装/修）")
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(12) })

        parent.addView(buildAboutCard())
    }

    private fun buildDeviceCard(): View {
        val c = card()
        c.addView(sectionTitle("设备状态"))
        c.addView(kvRow("型号", "${Build.MODEL} · ${Build.DISPLAY}"))
        c.addView(kvRow("内核", System.getProperty("os.version") ?: "?", mono = true, size = 11.5f))
        bootValue = tv("…", 12.5f, cText)
        val bootRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(2), 0, dp(2))
        }
        bootRow.addView(tv("开机", 12f, cMuted), LinearLayout.LayoutParams(dp(58), LinearLayout.LayoutParams.WRAP_CONTENT))
        bootRow.addView(bootValue, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        c.addView(bootRow)

        chipChannel = chip()
        chipRoot = chip()
        chipSel = chip()
        c.addView(chipLine("授权通道", chipChannel))
        c.addView(chipLine("提权状态", chipRoot))
        c.addView(chipLine("SELinux", chipSel))
        return c
    }

    private fun kvRow(k: String, v: String, mono: Boolean = false, size: Float = 12.5f): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(2), 0, dp(2))
        }
        row.addView(tv(k, 12f, cMuted), LinearLayout.LayoutParams(dp(58), LinearLayout.LayoutParams.WRAP_CONTENT))
        row.addView(tv(v, size, cText, mono = mono), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        return row
    }

    private fun chip(): TextView = tv("…", 11.5f, cMuted, true).apply {
        setPadding(dp(10), dp(4), dp(10), dp(4))
        background = round(0xFF223049.toInt(), 999f)
    }

    private fun chipLine(label: String, chip: TextView): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(3), 0, dp(3))
        }
        row.addView(tv(label, 12f, cMuted), LinearLayout.LayoutParams(dp(58), LinearLayout.LayoutParams.WRAP_CONTENT))
        row.addView(chip, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        return row
    }

    private fun buildChannelCard(): View {
        val c = card()
        c.addView(sectionTitle("① 连接通道"))
        c.addView(tv("内置 shell 服务（app_process，uid 2000）· 无需安装 Stellar / Shizuku。\n每次开机在电脑上执行一次：", 12f, cMuted).apply {
            setLineSpacing(0f, 1.15f)
        })

        cmdView = tv(ShellChannel.adbCommand(this), 10.5f, 0xFFBFD4F2.toInt(), mono = true).apply {
            setTextIsSelectable(true)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = round(cConsole, 10f, 0xFF223250.toInt())
            setLineSpacing(0f, 1.2f)
        }
        c.addView(cmdView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(8); bottomMargin = dp(8)
        })

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(button("复制 adb 启动命令", 0) { copyCmd() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        row.addView(button("刷新状态", 0) {
            updateStatus()
            toast(if (ShellChannel.daemonAlive(this@MainActivity)) "shell 服务运行中" else "shell 服务未运行")
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        c.addView(row)

        c.addView(button("获取 Shizuku 权限", 2) { requestShizuku() },
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })

        c.addView(tv("已装 Shizuku 并启动服务时：点上面按钮授权后会自动走 Shizuku 通道（优先于内置服务）。", 11f, cMuted).apply {
            setPadding(0, dp(6), 0, 0)
        })
        return c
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

    private fun optionRow(id: Int, title: String, sub: String): RadioButton {
        val ssb = optionSpanned(title, sub)

        val sl = StateListDrawable()
        sl.addState(intArrayOf(android.R.attr.state_checked), round(0x1F2FD7AE.toInt(), 12f, 0x802FD7AE.toInt()))
        sl.addState(intArrayOf(), round(0xFF121B2D.toInt(), 12f, 0xFF26334D.toInt()))

        return RadioButton(this).apply {
            this.id = id
            text = ssb
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(cText)
            setPadding(dp(12), dp(9), dp(12), dp(9))
            background = sl
            buttonTintList = ColorStateList(
                arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
                intArrayOf(cAccent, cMuted)
            )
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = dp(8)
            }
        }
    }

    private fun buildManagerCard(): View {
        val c = card()
        c.addView(sectionTitle("② 管理器"))
        managerGroup = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL }
        managerGroup.addView(optionRow(ID_MANAGER_KSU, "KernelSU 官方 3.3.2", "me.weishu.kernelsu · 32767"))
        managerGroup.addView(optionRow(ID_MANAGER_SUKISU, "SukiSU Nova 3.0.0", "com.sukisu.nova · 35000"))
        managerGroup.check(selManagerId)
        managerGroup.setOnCheckedChangeListener { _, id -> if (id != -1) selManagerId = id }
        c.addView(managerGroup)
        return c
    }

    private fun buildChainCard(): View {
        val c = card()
        c.addView(sectionTitle("③ 提权链"))
        chainGroup = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL }
        for (o in chainOpts) {
            val rb = optionRow(o.id, o.title, o.sub)
            if (o.id == ID_CHAIN_143204) rb143204 = rb
            chainGroup.addView(rb)
        }
        chainGroup.check(selChainId)
        chainGroup.setOnCheckedChangeListener { _, id -> if (id != -1) selChainId = id }
        c.addView(chainGroup)
        c.addView(tv("143466 / 99491 已实测；99233 / 99235 / 99490 为 HWP240yes 的 HyperBreak 链；143204 / 97935 每次开机仅可尝试一次，未命中须重启。", 11f, cMuted).apply {
            setPadding(0, dp(2), 0, 0)
            setLineSpacing(0f, 1.15f)
        })
        return c
    }

    private fun buildAboutCard(): View {
        val c = card()
        c.addView(sectionTitle("来源 / 关于"))
        c.addView(tv("源码（GitHub 开源）", 12f, cMuted).apply { setPadding(0, dp(2), 0, 0) })
        c.addView(tv(REPO_URL, 12.5f, cBlue, true).apply {
            setTextIsSelectable(true)
            setPadding(0, dp(2), 0, dp(4))
            setOnClickListener {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(REPO_URL)))
                } catch (t: Throwable) { toast("打不开链接：${t.message}") }
            }
        })
        c.addView(tv("方案来源 / 致谢", 12f, cMuted))
        c.addView(tv(
            "• 99491（rootd）、143466：HWP240yes（mingyu0401）、hnubl（@hawyn）\n" +
                "• 99233 / 99235 / 99490：HyperBreak（@青木信史）\n" +
                "• 97935：fvhfn-ai（CVE-2026-97935 + CVE-2026-99163）\n" +
                "• hoc（HOneClick 125）：superboyyy/HOneClick（exp125 / 99491-125）\n" +
                "• CVE-2026-143204 / 143466 披露：v4bel / UAR；RebirthRoot 参考\n" +
                "• 143204 就绪判定思路：HonorTempRoot（LJ6776）\n" +
                "• KernelSU / SukiSU Nova / Shizuku / Stellar（通道思路）",
            11f, cMuted
        ).apply { setLineSpacing(0f, 1.2f); setPadding(0, dp(2), 0, 0) })
        return c
    }

    private fun fmtUptime(sec: Long): String {
        val h = sec / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return if (h > 0) "${h} 时 ${m} 分 ${s} 秒" else if (m > 0) "${m} 分 ${s} 秒" else "${s} 秒"
    }

    private fun buildLog(parent: LinearLayout, fill: Boolean) {
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(tv("日志", 13.5f, cAccent, true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        head.addView(tv("清空", 12f, cMuted, true).apply {
            setPadding(dp(10), dp(4), dp(10), dp(4))
            background = rippled(round(0xFF1A2438.toInt(), 8f, cCardStroke), 0x30FFFFFF)
            isClickable = true
            setOnClickListener { logBuf.setLength(0); logView.text = "" }
        })
        parent.addView(head, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(2); bottomMargin = dp(6)
        })

        logView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(Typeface.MONOSPACE)
            setTextColor(cConsoleText)
            setTextIsSelectable(true)
            movementMethod = ScrollingMovementMethod()
            setPadding(dp(10), dp(10), dp(10), dp(10))
            background = round(cConsole, 14f, 0xFF223250.toInt())
            setLineSpacing(0f, 1.18f)
            text = logBuf.toString().ifEmpty { LOG_HINT }
        }
        if (fill) {
            parent.addView(logView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        } else {
            parent.addView(logView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(240)))
        }
    }

    // ---------------------------------------------------------------- 生命周期

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try { ShellChannel.writeStartScript(this) } catch (t: Throwable) { }
        setContentView(buildUi())
        styleWindow()
        cmdView.text = ShellChannel.adbCommand(this)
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
        cmdView.text = ShellChannel.adbCommand(this)
        rootBtn.isEnabled = !busy
        rootBtn.alpha = if (busy) 0.5f else 1f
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
            logBuf.append(now()).append("  ").append(s).append('\n')
            logView.text = logBuf.toString()
        }
    }

    // ---------------------------------------------------------------- 状态 / 通道

    @Volatile private var selText = ""
    @Volatile private var rootText = "未提权"
    private var selTick = 0

    private fun shizukuAlive(): Boolean = try { Shizuku.pingBinder() } catch (t: Throwable) { false }

    private fun shizukuGranted(): Boolean = try {
        Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (t: Throwable) { false }

    private fun hasPkg(pkg: String): Boolean = try {
        packageManager.getPackageInfo(pkg, 0)
        true
    } catch (t: Throwable) { false }

    private fun setChip(v: TextView, text: String, color: Int) {
        v.text = text
        v.setTextColor(color)
        v.background = round((color and 0x00FFFFFF) or 0x24000000, 999f, (color and 0x00FFFFFF) or 0x66000000)
    }

    private fun updateStatus() {
        val adbAlive = try { ShellChannel.daemonAlive(this) } catch (t: Throwable) { false }
        val shAlive = shizukuAlive()
        val shGranted = shAlive && shizukuGranted()

        val channelText: String
        val channelColor: Int
        when {
            shGranted -> { channelText = "Shizuku（已授权）"; channelColor = cBlue }
            adbAlive -> {
                val pid = try { File(ShellChannel.ipcDir(this), "pid").readText().trim() } catch (t: Throwable) { "" }
                channelText = "adb 内置 shell" + (if (pid.isNotEmpty()) " · pid $pid" else "")
                channelColor = cAccent
            }
            shAlive -> { channelText = "Shizuku（未授权）"; channelColor = cWarn }
            else -> { channelText = "无授权"; channelColor = cDanger }
        }

        if (shGranted || adbAlive) {
            selTick++
            if (selTick == 1 || selTick % 3 == 0) {
                Thread {
                    try {
                        val o = sh("getenforce", 8000)
                        selText = when {
                            o.contains("Enforcing") -> "Enforcing"
                            o.contains("Permissive") -> "Permissive"
                            else -> ""
                        }
                    } catch (t: Throwable) { }
                    refreshRoot()
                }.start()
            }
        } else {
            rootText = "未提权"
        }

        val sel = when {
            selText.isNotEmpty() -> selText
            selinuxEnforcing() -> "Enforcing"
            else -> "?"
        }

        setChip(chipChannel, channelText, channelColor)
        setChip(chipRoot, rootText, if (rootText.startsWith("已提权")) cAccent else cMuted)
        setChip(chipSel, sel, if (sel == "Enforcing") cBlue else cWarn)

        // 开机时长 + 143204 的「开机 ≥120 秒」门限（倒计时 / 已满足）
        val upSec = SystemClock.elapsedRealtime() / 1000
        if (::bootValue.isInitialized) {
            bootValue.text = fmtUptime(upSec) + "（" + upSec + " 秒）"
        }
        if (::rb143204.isInitialized) {
            val gate = if (upSec >= GATE_SECONDS) "开机已满足 ✓" else "还需等待 ${GATE_SECONDS - upSec} 秒"
            rb143204.text = optionSpanned(
                "CVE-2026-143204 · 两阶段",
                "P1 Permissive+slide → P2 cap_effective · 单次，未命中须重启 · $gate"
            )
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

    private fun refreshRoot() {
        try {
            val mod = sh("grep -cE '^kernelsu(_lkm)? ' /proc/modules 2>/dev/null", 8000).trim()
            if (mod != "1") { rootText = "未提权"; return }
            // 以 su -c id 实际可用为准（避免「模块加载了但 su 不行」的误报）
            val suid = sh("(/system/bin/su -c id 2>&1; su -c id 2>&1) | grep -m1 uid=0", 8000)
            rootText = if (suid.contains("uid=0")) {
                when {
                    hasPkg("me.weishu.kernelsu") -> "已提权 → KernelSU 官方 3.3.2"
                    hasPkg("com.sukisu.nova") -> "已提权 → SukiSU Nova 3.0.0"
                    else -> "已提权（kernelsu 已加载）"
                }
            } else "KernelSU 已加载，su 未通过（建议重启）"
        } catch (t: Throwable) { }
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
                toast("未安装 Shizuku（moe.shizuku.privileged.api）")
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

    // ---------------------------------------------------------------- 提权流程

    private fun startRoot() {
        if (busy) return
        if (!shizukuGranted() && !ShellChannel.daemonAlive(this)) {
            copyCmd()
            toast("没有可用的 shell 通道：先 adb 跑 start.sh（已复制命令）或授权 Shizuku，再点「一键提权」")
            return
        }
        val flavor = if (selManagerId == ID_MANAGER_SUKISU) 1 else 0
        val opt = chainOpts.firstOrNull { it.id == selChainId } ?: chainOpts[1]

        if (opt.code == "143204" || opt.code == "97935") {
            val bootSec = android.os.SystemClock.elapsedRealtime() / 1000
            val msg = if (opt.code == "143204") {
                "143204 的竞态对时序敏感（开机 120 秒内 / CPU 繁忙时更容易未命中）。当前开机 ${bootSec} 秒" +
                    (if (bootSec < 120) "（⚠ 建议等 ≥120 秒）" else "（已 ≥120 秒）") + "。\n" +
                    "未命中会保留隔离进程 —— 本次开机不能再试，必须手动重启设备；请不要强杀 cve143204 进程。\n\n仍要执行吗？"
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
        rootBtn.isEnabled = false
        rootBtn.alpha = 0.5f
        logBuf.setLength(0)
        logView.text = ""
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
            busy = false
            ui.post { rootBtn.isEnabled = true; rootBtn.alpha = 1f }
            ui.post { updateStatus() }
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
        // 整目录拷贝：winpad-hb = 全部提权链（143466 / 99233 / 99235 / 99490 / 143204 / 97935）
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
