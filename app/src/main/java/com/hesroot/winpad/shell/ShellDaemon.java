// SPDX-License-Identifier: MIT
// Copyright (c) 2026 cardkejm

package com.hesroot.winpad.shell;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Comparator;

/**
 * HesRoot 内置 shell 服务（uid 2000）。
 *
 * 由 adb 用 app_process 启动，原理同 Stellar / Shizuku 的 starter：
 *   app_process -Djava.class.path=<apk> /system/bin --nice-name=hesroot_shell \
 *       com.hesroot.winpad.shell.ShellDaemon --dir=<ipc 目录>
 *
 * 与 App 之间用文件 IPC（App 写 req/<id>.cmd，服务写 resp/<id>.out）：
 *   - App 的外置 files 目录：/storage/emulated/0/Android/data/com.hesroot.winpad/files/ipc
 *   - adb shell (uid 2000) 与 App 都能读写这个目录，不用 Binder / socket 权限
 */
public final class ShellDaemon {

    private static final int MAX_OUT = 8 * 1024 * 1024;

    public static void main(String[] args) {
        String dir = "/storage/emulated/0/Android/data/com.hesroot.winpad/files/ipc";
        for (String a : args) {
            if (a.startsWith("--dir=")) dir = a.substring(6);
        }
        File ipc = new File(dir);
        File req = new File(ipc, "req");
        File resp = new File(ipc, "resp");
        req.mkdirs();
        resp.mkdirs();

        write(new File(ipc, "pid"), pidOfSelf());
        write(new File(ipc, "started"), String.valueOf(System.currentTimeMillis()));
        write(new File(ipc, "heartbeat"), String.valueOf(System.currentTimeMillis()));

        long lastHb = 0;
        while (true) {
            try {
                File[] files = req.listFiles();
                if (files != null) {
                    Arrays.sort(files, Comparator.comparingLong(File::lastModified));
                    for (File f : files) {
                        String n = f.getName();
                        if (!n.endsWith(".cmd")) continue;
                        String id = n.substring(0, n.length() - 4);
                        String cmd = read(f, 2 * 1024 * 1024);
                        String out;
                        try {
                            out = run(cmd);
                        } catch (Throwable t) {
                            out = "ERR " + t + "\n";
                        }
                        writeAtomic(new File(resp, id + ".out"), out);
                        f.delete();
                    }
                }
                long now = System.currentTimeMillis();
                if (now - lastHb > 2000) {
                    write(new File(ipc, "heartbeat"), String.valueOf(now));
                    lastHb = now;
                }
            } catch (Throwable t) {
                // 永远不退出
            }
            try {
                Thread.sleep(60);
            } catch (InterruptedException e) {
                // ignore
            }
        }
    }

    private static String run(String cmd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        InputStream in = p.getInputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            if (bos.size() < MAX_OUT) bos.write(buf, 0, n);
        }
        in.close();
        int rc = p.waitFor();
        return new String(bos.toByteArray(), StandardCharsets.UTF_8) + "\n__exit__=" + rc + "\n";
    }

    private static String pidOfSelf() {
        try {
            return new File("/proc/self").getCanonicalFile().getName();
        } catch (Throwable t) {
            return String.valueOf(-1);
        }
    }

    private static String read(File f, int max) {
        try (FileInputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                bos.write(buf, 0, n);
                if (bos.size() > max) break;
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "";
        }
    }

    private static void write(File f, String s) {
        try (FileOutputStream out = new FileOutputStream(f, false)) {
            out.write(s.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        } catch (Throwable t) {
        }
    }

    private static void writeAtomic(File f, String s) {
        try {
            File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
            try (FileOutputStream out = new FileOutputStream(tmp, false)) {
                out.write(s.getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
            }
            if (!tmp.renameTo(f)) {
                write(f, s);
                tmp.delete();
            }
        } catch (Throwable t) {
            write(f, s);
        }
    }
}

