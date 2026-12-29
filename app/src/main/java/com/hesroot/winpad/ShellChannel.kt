// SPDX-License-Identifier: MIT
// Copyright (c) 2026 cardkejm

package com.hesroot.winpad

import android.content.Context
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/**
 * App 侧：与内置 shell 服务（ShellDaemon，uid 2000）通过 files/ipc 目录下的文件通信。
 * 不需要 Stellar / Shizuku —— 服务由用户在电脑上执行一次 adb 命令启动（start.sh）。
 */
object ShellChannel {

    private val seq = AtomicLong(System.currentTimeMillis() % 1_000_000_000L)

    fun ipcDir(ctx: Context): File {
        val base = ctx.getExternalFilesDir(null) ?: File(ctx.filesDir, "ext")
        return File(base, "ipc")
    }

    fun startScript(ctx: Context): File =
        File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "start.sh")

    /** adb 启动命令（在电脑上跑） */
    fun adbCommand(ctx: Context): String {
        val f = startScript(ctx)
        val p = f.absolutePath.replace("/storage/emulated/0", "/sdcard")
        return "adb shell sh $p"
    }

    /** 生成 start.sh（指向当前安装的 base.apk 与 ipc 目录） */
    fun writeStartScript(ctx: Context): File {
        val apk = ctx.packageManager.getApplicationInfo(ctx.packageName, 0).sourceDir
        val ipc = ipcDir(ctx).absolutePath
        val sh = startScript(ctx)
        sh.parentFile?.mkdirs()
        sh.writeText(
            """
            #!/system/bin/sh
            # HesRoot 内置 shell 服务启动脚本（由 App 生成，一次性）
            APK='$apk'
            IPC='$ipc'
            mkdir -p "${'$'}IPC/req" "${'$'}IPC/resp" 2>/dev/null
            NOW=${'$'}(date +%s); HB=0
            [ -f "${'$'}IPC/heartbeat" ] && HB=${'$'}(stat -c %Y "${'$'}IPC/heartbeat" 2>/dev/null || echo 0)
            if [ $((NOW - HB)) -lt 15 ] 2>/dev/null; then echo "hesroot_shell already running"; exit 0; fi
            ( setsid app_process -Djava.class.path="${'$'}APK" /system/bin --nice-name=hesroot_shell com.hesroot.winpad.shell.ShellDaemon --dir="${'$'}IPC" </dev/null >>"${'$'}IPC/daemon.log" 2>&1 & )
            echo "hesroot_shell starting"
            """.trimIndent() + "\n",
            Charsets.UTF_8
        )
        return sh
    }

    fun daemonAlive(ctx: Context): Boolean {
        val hb = File(ipcDir(ctx), "heartbeat")
        return hb.exists() && System.currentTimeMillis() - hb.lastModified() < 15000
    }

    fun lastError(ctx: Context): String {
        val log = File(ipcDir(ctx), "daemon.log")
        if (!log.exists()) return ""
        return try {
            log.readText(Charsets.UTF_8).takeLast(300)
        } catch (t: Throwable) {
            ""
        }
    }

    /** 发一条命令给 shell 服务，等输出（带超时）。 */
    fun run(ctx: Context, cmd: String, timeoutMs: Long = 300_000L): String {
        val ipc = ipcDir(ctx)
        val req = File(ipc, "req").apply { mkdirs() }
        val resp = File(ipc, "resp").apply { mkdirs() }
        val id = seq.incrementAndGet().toString()
        val tmp = File(req, "$id.tmp")
        val f = File(req, "$id.cmd")
        tmp.writeText(cmd, Charsets.UTF_8)
        if (!tmp.renameTo(f)) {
            tmp.copyTo(f, overwrite = true)
            tmp.delete()
        }
        val out = File(resp, "$id.out")
        val deadline = System.currentTimeMillis() + timeoutMs
        var waits = 0
        while (System.currentTimeMillis() < deadline) {
            if (out.exists()) {
                val s = out.readText(Charsets.UTF_8)
                out.delete()
                return s
            }
            if (waits % 40 == 39 && !daemonAlive(ctx)) {
                throw RuntimeException("shell 服务未运行（心跳消失）")
            }
            waits++
            Thread.sleep(50)
        }
        throw RuntimeException("命令超时（${timeoutMs / 1000}s）: ${cmd.take(80)}")
    }
}

