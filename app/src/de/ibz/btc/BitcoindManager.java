package de.ibz.btc;

import android.content.Context;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Manages the embedded arm64-v8a Bitcoin Core daemon (libbitcoind.so) on Android
 * and performs local JSON-RPC 1.0 calls (getblockchaininfo, scantxoutset,
 * testmempoolaccept, sendrawtransaction) against 127.0.0.1:8332.
 *
 * Data directory: /sdcard/Android/data/de.ibz.btc/files/bitcoin (external, easily
 * populated via `adb push` of blocks/ + chainstate/ from PC!).
 */
public final class BitcoindManager {
    private static final String TAG = "BitcoindManager";
    private static final String RPC_USER = "btcapp";
    private static final int RPC_PORT = 8332;
    private String rpcPass = null;

    private final Context ctx;
    private final File dataDir;
    private final File binPath;
    private Process proc;

    private synchronized String getOrCreateRpcPass() {
        if (rpcPass != null && !rpcPass.isEmpty()) return rpcPass;
        File conf = new File(dataDir, "bitcoin.conf");
        if (conf.exists()) {
            try (BufferedReader br = new BufferedReader(new java.io.FileReader(conf))) {
                String ln;
                while ((ln = br.readLine()) != null) {
                    if (ln.startsWith("rpcpassword=")) {
                        String p = ln.substring("rpcpassword=".length()).trim();
                        if (!p.isEmpty()) { rpcPass = p; return rpcPass; }
                    }
                }
            } catch (Throwable ignored) {}
        }
        byte[] rnd = new byte[24];
        new java.security.SecureRandom().nextBytes(rnd);
        StringBuilder sb = new StringBuilder(48);
        for (byte b : rnd) sb.append(String.format("%02x", b & 0xFF));
        rpcPass = sb.toString();
        return rpcPass;
    }
    public BitcoindManager(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        File ext = this.ctx.getExternalFilesDir(null);
        this.dataDir = new File(ext != null ? ext : this.ctx.getFilesDir(), "bitcoin");
        this.binPath = new File(this.ctx.getApplicationInfo().nativeLibraryDir, "libbitcoind.so");
    }

    public boolean isBinaryPresent() {
        return binPath.exists() && binPath.canExecute();
    }

    public String getDataDirPath() {
        return dataDir.getAbsolutePath();
    }

    public boolean hasChainData() {
        return new File(dataDir, "chainstate").isDirectory() && new File(dataDir, "blocks").isDirectory();
    }

    public synchronized boolean isRunning() {
        if (proc == null) return false;
        try {
            proc.exitValue();
            proc = null;
            return false;
        } catch (IllegalThreadStateException alive) {
            return true;
        }
    }

    public synchronized String startDaemon(boolean offlineMode) {
        if (!isBinaryPresent()) {
            return "bitcoind Binary fehlt (" + binPath.getAbsolutePath() + ")";
        }
        if (isRunning()) {
            return "bitcoind läuft bereits (Port " + RPC_PORT + ")";
        }
        try {
            if (!dataDir.exists()) dataDir.mkdirs();
            new File(dataDir, ".lock").delete();
            new File(new File(dataDir, "blocks"), ".lock").delete();
            new File(new File(dataDir, "chainstate"), "LOCK").delete();
            File conf = new File(dataDir, "bitcoin.conf");
            if (!conf.exists()) {
                try (FileWriter fw = new FileWriter(conf, false)) {
                    fw.write("server=1\n");
                    fw.write("rpcbind=127.0.0.1\n");
                    fw.write("rpcallowip=127.0.0.1\n");
                    fw.write("rpcport=" + RPC_PORT + "\n");
                    fw.write("rpcuser=" + RPC_USER + "\n");
                    fw.write("rpcpassword=" + getOrCreateRpcPass() + "\n");
                    fw.write("prune=550\n");
                    fw.write("dbcache=200\n");
                    fw.write("blocksonly=1\n");
                    fw.write("maxconnections=4\n");
                    fw.write("listen=0\n");
                    fw.write("disablewallet=1\n");
                }
            }
            java.util.List<String> cmd = new java.util.ArrayList<>();
            cmd.add(binPath.getAbsolutePath());
            cmd.add("-datadir=" + dataDir.getAbsolutePath());
            cmd.add("-daemon=0");
            if (offlineMode) cmd.add("-connect=0"); // 100% offline Blackout verification mode!
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            proc = pb.start();
            // Drain stdout/stderr asynchronously so buffer never blocks
            final Process p = proc;
            Thread drain = new Thread(new Runnable() {
                @Override public void run() {
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                        String ln;
                        while ((ln = br.readLine()) != null) {
                            Log.d(TAG, "[bitcoind] " + ln);
                        }
                    } catch (Throwable ignored) {}
                }
            }, "BitcoindLog");
            drain.setDaemon(true);
            drain.start();
            return "bitcoind gestartet (" + (offlineMode ? "Offline-Modus" : "P2P-Pruned") + ", datadir=" + dataDir.getAbsolutePath() + ")";
        } catch (Throwable t) {
            Log.e(TAG, "Failed to start bitcoind", t);
            return "Startfehler: " + t.getMessage();
        }
    }

    public synchronized String stopDaemon() {
        try { rpcCall("stop", "[]"); } catch (Throwable ignored) {}
        if (proc != null) {
            try { proc.destroy(); } catch (Throwable ignored) {}
            proc = null;
        }
        return "bitcoind gestoppt";
    }

    /** Execute a JSON-RPC call against local 127.0.0.1:8332 bitcoind. */
    public String rpcCall(String method, String paramsJsonArray) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL("http://127.0.0.1:" + RPC_PORT + "/");
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(20000);
            conn.setDoOutput(true);
            String auth = Base64.encodeToString((RPC_USER + ":" + getOrCreateRpcPass()).getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
            conn.setRequestProperty("Authorization", "Basic " + auth);
            conn.setRequestProperty("Content-Type", "application/json");
            String body = "{\"jsonrpc\":\"1.0\",\"id\":\"btcapp\",\"method\":\"" + method + "\",\"params\":" + (paramsJsonArray != null ? paramsJsonArray : "[]") + "}";
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
            int code = conn.getResponseCode();
            BufferedReader br = new BufferedReader(new InputStreamReader(
                    code >= 200 && code < 400 ? conn.getInputStream() : conn.getErrorStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String ln;
            while ((ln = br.readLine()) != null) sb.append(ln);
            br.close();
            return sb.toString();
        } catch (Throwable t) {
            String tail = readDebugLogTail(12);
            String msg = (t.getMessage() != null ? t.getMessage() : "bitcoind nicht erreichbar")
                    + (tail.isEmpty() ? "" : "\n--- debug.log ---\n" + tail);
            return "{\"error\":{\"message\":\"" + BtcVault.jEsc(msg) + "\"}}";
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private String readDebugLogTail(int maxLines) {
        File f = new File(dataDir, "debug.log");
        if (!f.exists()) return "";
        try (BufferedReader br = new BufferedReader(new java.io.FileReader(f))) {
            java.util.ArrayDeque<String> q = new java.util.ArrayDeque<>();
            String ln;
            while ((ln = br.readLine()) != null) {
                if (q.size() >= maxLines) q.removeFirst();
                q.addLast(ln);
            }
            StringBuilder sb = new StringBuilder();
            for (String s : q) sb.append(s).append('\n');
            return sb.toString().trim();
        } catch (Throwable ignored) { return ""; }
    }
}
