package de.ibz.btc;

import android.content.Context;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 3-Mode Lock, Hybrid POS Double-Spend Nullifier Guard, Randomized-Time Clearing Scheduler,
 * and AES-256-GCM Encrypted Courier ("Sneakernet") Blob Engine for de.ibz.btc.
 */
public final class ClearingEngine {
    private static final String TAG = "ClearingEngine";

    public static final String MODE_UNSET    = "UNSET";
    public static final String MODE_SIGNER   = "SIGNER";
    public static final String MODE_POS      = "POS";
    public static final String MODE_CLEARING = "CLEARING";

    public static final class QueueItem {
        public String nullifier;
        public String kind;      // "IOU" | "RAW_TX"
        public String wire;
        public double amountEur;
        public boolean zeroTrust;
        public boolean immediate;
        public String status;    // "PENDING" | "CLEARED" | "EXPORTED"
        public long ts;
    }

    private final Context ctx;
    private final File modeFile;
    private final File nullifierFile;
    private final File queueFile;
    private final File courierDir;
    private final SecureRandom rng = new SecureRandom();

    private String lockedMode = MODE_UNSET;
    private double instantThresholdEur = 50.0;
    private long nextBatchMs = 0L;
    private int batchSeq = 1;
    private final Set<String> spentNullifiers = new HashSet<>();
    private final List<QueueItem> queue = new ArrayList<>();

    public ClearingEngine(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        File dir = ctx.getFilesDir();
        this.modeFile = new File(dir, "btc_mode.cfg");
        this.nullifierFile = new File(dir, "btc_nullifiers.txt");
        this.queueFile = new File(dir, "btc_clearing_queue.tsv");
        File ext = ctx.getExternalFilesDir(null);
        this.courierDir = new File(ext != null ? ext : dir, "courier");
        if (!courierDir.exists()) courierDir.mkdirs();
        loadMode();
        loadNullifiers();
        loadQueue();
        if (nextBatchMs <= System.currentTimeMillis()) {
            scheduleNextRandomClearing();
        }
    }

    public synchronized String getMode() { return lockedMode; }

    public synchronized void setMode(String mode) {
        if (MODE_SIGNER.equals(mode) || MODE_POS.equals(mode) || MODE_CLEARING.equals(mode) || MODE_UNSET.equals(mode)) {
            lockedMode = mode;
            saveMode();
        }
    }

    public synchronized double getInstantThresholdEur() { return instantThresholdEur; }

    public synchronized void setInstantThresholdEur(double eur) {
        instantThresholdEur = Math.max(0.0, eur);
        saveMode();
    }

    /**
     * Pick a randomized nightly clearing time between 22:30 and 02:30 (240-minute window)
     * to thwart predictable-midnight timing/traffic-analysis attacks.
     */
    public synchronized long scheduleNextRandomClearing() {
        Calendar cal = Calendar.getInstance();
        // Start from today 22:30; if already past, advance 1 day
        cal.set(Calendar.HOUR_OF_DAY, 22);
        cal.set(Calendar.MINUTE, 30);
        cal.set(Calendar.SECOND, 0);
        cal.set(Calendar.MILLISECOND, 0);
        if (cal.getTimeInMillis() <= System.currentTimeMillis() + 60000L) {
            cal.add(Calendar.DAY_OF_YEAR, 1);
        }
        int offsetMin = rng.nextInt(240); // 0..239 min -> 22:30 .. 02:29
        int offsetSec = rng.nextInt(60);
        cal.add(Calendar.MINUTE, offsetMin);
        cal.add(Calendar.SECOND, offsetSec);
        nextBatchMs = cal.getTimeInMillis();
        saveMode();
        return nextBatchMs;
    }

    public synchronized long getNextBatchMs() { return nextBatchMs; }

    public synchronized boolean isBatchDue() {
        return nextBatchMs > 0L && System.currentTimeMillis() >= nextBatchMs && hasPendingItems();
    }

    public synchronized boolean hasPendingItems() {
        for (QueueItem q : queue) if ("PENDING".equals(q.status)) return true;
        return false;
    }

    /**
     * Hybrid POS payment acceptance:
     *  - Computes SHA-256 nullifier and rejects double-spends immediately.
     *  - High value (>= instantThresholdEur) OR zeroTrust triggers IMMEDIATE clearing flag.
     *  - Small trusted IOU is accepted locally into randomized nightly clearing batch.
     * Returns JSON: {"ok":bool,"code":"OK_BATCH"|"OK_IMMEDIATE"|"DOUBLE_SPEND"|"INVALID","nullifier":"...","immediate":bool}
     */
    public synchronized String acceptPosPayment(String wire, double amountEur, boolean zeroTrust) {
        if (wire == null || wire.trim().isEmpty()) {
            return "{\"ok\":false,\"code\":\"INVALID\",\"msg\":\"Leere Zahlungsdaten\"}";
        }
        String norm = wire.trim();
        String kind = norm.startsWith("IOU1|") ? "IOU"
                : (norm.startsWith("BTX1|") || norm.matches("^[0-9a-fA-F]{40,}$") ? "RAW_TX" : "IOU");
        String nul = sha256Hex(norm.getBytes(StandardCharsets.UTF_8)).substring(0, 20);
        if (spentNullifiers.contains(nul)) {
            return "{\"ok\":false,\"code\":\"DOUBLE_SPEND\",\"nullifier\":\"" + nul + "\",\"msg\":\"DOPPEL-AUSGABE ABGELEHNT\"}";
        }
        boolean immediate = zeroTrust || (amountEur >= instantThresholdEur) || "RAW_TX".equals(kind);
        spentNullifiers.add(nul);
        saveNullifiers();

        QueueItem item = new QueueItem();
        item.nullifier = nul;
        item.kind = kind;
        item.wire = norm;
        item.amountEur = amountEur;
        item.zeroTrust = zeroTrust;
        item.immediate = immediate;
        item.status = "PENDING";
        item.ts = System.currentTimeMillis() / 1000L;
        queue.add(item);
        saveQueue();

        String code = immediate ? "OK_IMMEDIATE" : "OK_BATCH";
        String msg = immediate ? "Sofort-Clearing erforderlich (Hochbetrag/Zero-Trust)" : "Lokal verifiziert & für Zufalls-Clearing vorgemerkt";
        return "{\"ok\":true,\"code\":\"" + code + "\",\"nullifier\":\"" + nul + "\",\"immediate\":" + immediate + ",\"msg\":\"" + BtcVault.jEsc(msg) + "\"}";
    }

    public synchronized List<QueueItem> getPendingItems(boolean onlyImmediate) {
        List<QueueItem> out = new ArrayList<>();
        for (QueueItem q : queue) {
            if (!"PENDING".equals(q.status)) continue;
            if (onlyImmediate && !q.immediate) continue;
            out.add(q);
        }
        return out;
    }

    public synchronized void markCleared(String nullifier, String newStatus) {
        for (QueueItem q : queue) {
            if (q.nullifier.equals(nullifier)) {
                q.status = newStatus;
                break;
            }
        }
        saveQueue();
    }

    /**
     * Export pending clearing items as an AES-256-GCM authenticated encrypted courier blob
     * (BTCBATCH1|<seq>|<ivB64>|<ctB64>) and also persist a .btcbin file in courier/ for physical Sneakernet transport.
     */
    public synchronized String exportCourierBatch(String passphrase) {
        try {
            List<QueueItem> pending = getPendingItems(false);
            if (pending.isEmpty()) {
                return "{\"ok\":false,\"msg\":\"Keine offenen Clearing-Einträge\"}";
            }
            StringBuilder plain = new StringBuilder();
            plain.append("SEQ=").append(batchSeq).append("\n");
            plain.append("TS=").append(System.currentTimeMillis() / 1000L).append("\n");
            for (QueueItem q : pending) {
                plain.append("ITEM\t").append(q.nullifier).append('\t').append(q.kind).append('\t')
                     .append(String.format(Locale.US, "%.2f", q.amountEur)).append('\t')
                     .append(q.zeroTrust ? "1" : "0").append('\t')
                     .append(q.immediate ? "1" : "0").append('\t')
                     .append(q.ts).append('\t').append(q.wire.replace('\n', ' ')).append('\n');
            }
            byte[] key = deriveKey(passphrase);
            byte[] iv = new byte[12];
            rng.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(plain.toString().getBytes(StandardCharsets.UTF_8));
            String blob = "BTCBATCH1|" + batchSeq + "|" + Base64.encodeToString(iv, Base64.NO_WRAP)
                    + "|" + Base64.encodeToString(ct, Base64.NO_WRAP);

            String fname = String.format(Locale.US, "courier_batch_%04d_%d.btcbin", batchSeq, System.currentTimeMillis() / 1000L);
            File outFile = new File(courierDir, fname);
            try (FileWriter fw = new FileWriter(outFile, false)) {
                fw.write(blob + "\n");
            }
            for (QueueItem q : pending) q.status = "EXPORTED";
            batchSeq++;
            saveMode();
            saveQueue();
            return "{\"ok\":true,\"count\":" + pending.size() + ",\"file\":\"" + BtcVault.jEsc(outFile.getAbsolutePath())
                    + "\",\"blob\":\"" + BtcVault.jEsc(blob) + "\"}";
        } catch (Throwable t) {
            Log.e(TAG, "Courier export failed", t);
            return "{\"ok\":false,\"msg\":\"" + BtcVault.jEsc(t.getMessage()) + "\"}";
        }
    }

    /**
     * Decrypt, authenticate (GCM tag), deduplicate (nullifier), and import a courier blob (or latest .btcbin file).
     */
    public synchronized String importCourierBatch(String blobOrEmpty, String passphrase, BtcVault vault) {
        try {
            String blob = blobOrEmpty != null ? blobOrEmpty.trim() : "";
            if (blob.isEmpty()) {
                // Auto-load newest .btcbin from courierDir
                File[] files = courierDir.listFiles();
                File newest = null;
                if (files != null) {
                    for (File f : files) {
                        if (f.getName().endsWith(".btcbin")) {
                            if (newest == null || f.lastModified() > newest.lastModified()) newest = f;
                        }
                    }
                }
                if (newest == null) return "{\"ok\":false,\"msg\":\"Keine .btcbin Kurier-Datei gefunden\"}";
                try (BufferedReader br = new BufferedReader(new FileReader(newest))) {
                    blob = br.readLine();
                }
            }
            if (blob == null || !blob.startsWith("BTCBATCH1|")) {
                return "{\"ok\":false,\"msg\":\"Ungültiges Kurier-Format (erwartet BTCBATCH1|...)\"}";
            }
            String[] p = blob.split("\\|", 4);
            if (p.length < 4) return "{\"ok\":false,\"msg\":\"Unvollständiger Kurier-Blob\"}";
            byte[] key = deriveKey(passphrase);
            byte[] iv = Base64.decode(p[2], Base64.NO_WRAP);
            byte[] ct = Base64.decode(p[3], Base64.NO_WRAP);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            String plain = new String(c.doFinal(ct), StandardCharsets.UTF_8);

            int added = 0, dupes = 0;
            for (String ln : plain.split("\n")) {
                if (!ln.startsWith("ITEM\t")) continue;
                String[] f = ln.split("\t", 8);
                if (f.length < 8) continue;
                String nul = f[1];
                if (spentNullifiers.contains(nul)) { dupes++; continue; }
                spentNullifiers.add(nul);
                QueueItem item = new QueueItem();
                item.nullifier = nul;
                item.kind = f[2];
                try { item.amountEur = Double.parseDouble(f[3]); } catch (Throwable ignored) {}
                item.zeroTrust = "1".equals(f[4]);
                item.immediate = "1".equals(f[5]);
                try { item.ts = Long.parseLong(f[6]); } catch (Throwable ignored) {}
                item.wire = f[7];
                item.status = "PENDING";
                queue.add(item);
                if (vault != null) {
                    if (item.wire.startsWith("IOU1|") || item.wire.startsWith("BTX1|")) {
                        vault.ingestWire(item.wire, "courier", false);
                    } else if (item.wire.matches("^[0-9a-fA-F]{40,}$")) {
                        vault.chunkRawTx(item.wire, "courier");
                    }
                }
                added++;
            }
            saveNullifiers();
            saveQueue();
            return "{\"ok\":true,\"added\":" + added + ",\"dupes\":" + dupes + ",\"seq\":" + p[1] + "}";
        } catch (Throwable t) {
            return "{\"ok\":false,\"msg\":\"Entschlüsselung/Authentifizierung fehlgeschlagen: " + BtcVault.jEsc(t.getMessage()) + "\"}";
        }
    }

    public synchronized String toStateJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"mode\":\"").append(BtcVault.jEsc(lockedMode))
          .append("\",\"thresholdEur\":").append(String.format(Locale.US, "%.2f", instantThresholdEur))
          .append(",\"nextBatchMs\":").append(nextBatchMs)
          .append(",\"batchSeq\":").append(batchSeq)
          .append(",\"nullifierCount\":").append(spentNullifiers.size())
          .append(",\"courierDir\":\"").append(BtcVault.jEsc(courierDir.getAbsolutePath()))
          .append("\",\"queue\":[");
        for (int i = 0; i < queue.size(); i++) {
            QueueItem q = queue.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"nul\":\"").append(BtcVault.jEsc(q.nullifier))
              .append("\",\"kind\":\"").append(BtcVault.jEsc(q.kind))
              .append("\",\"eur\":").append(String.format(Locale.US, "%.2f", q.amountEur))
              .append(",\"zt\":").append(q.zeroTrust)
              .append(",\"imm\":").append(q.immediate)
              .append(",\"status\":\"").append(BtcVault.jEsc(q.status))
              .append("\",\"ts\":").append(q.ts)
              .append(",\"wire\":\"").append(BtcVault.jEsc(q.wire)).append("\"}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private static byte[] deriveKey(String passphrase) throws Exception {
        String pw = (passphrase == null || passphrase.isEmpty()) ? "btc-blackout-default-key" : passphrase;
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] k = md.digest(("BTC_COURIER_V1:" + pw).getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < 4096; i++) k = md.digest(k);
        return k;
    }

    private static String sha256Hex(byte[] b) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(b);
            StringBuilder sb = new StringBuilder(h.length * 2);
            for (byte x : h) sb.append(String.format(Locale.US, "%02x", x & 0xFF));
            return sb.toString();
        } catch (Throwable t) {
            return "00000000000000000000";
        }
    }

    private void loadMode() {
        if (!modeFile.exists()) return;
        try (BufferedReader br = new BufferedReader(new FileReader(modeFile))) {
            String m = br.readLine();
            String th = br.readLine();
            String nb = br.readLine();
            String sq = br.readLine();
            if (m != null && !m.trim().isEmpty()) lockedMode = m.trim();
            if (th != null) instantThresholdEur = Double.parseDouble(th.trim());
            if (nb != null) nextBatchMs = Long.parseLong(nb.trim());
            if (sq != null) batchSeq = Math.max(1, Integer.parseInt(sq.trim()));
        } catch (Throwable ignored) {}
    }

    private void saveMode() {
        try (FileWriter fw = new FileWriter(modeFile, false)) {
            fw.write(lockedMode + "\n"
                    + String.format(Locale.US, "%.2f", instantThresholdEur) + "\n"
                    + nextBatchMs + "\n"
                    + batchSeq + "\n");
        } catch (Throwable ignored) {}
    }

    private void loadNullifiers() {
        if (!nullifierFile.exists()) return;
        try (BufferedReader br = new BufferedReader(new FileReader(nullifierFile))) {
            String ln;
            while ((ln = br.readLine()) != null) {
                if (!ln.trim().isEmpty()) spentNullifiers.add(ln.trim());
            }
        } catch (Throwable ignored) {}
    }

    private void saveNullifiers() {
        try (FileWriter fw = new FileWriter(nullifierFile, false)) {
            for (String n : spentNullifiers) fw.write(n + "\n");
        } catch (Throwable ignored) {}
    }

    private void loadQueue() {
        if (!queueFile.exists()) return;
        try (BufferedReader br = new BufferedReader(new FileReader(queueFile))) {
            String ln;
            while ((ln = br.readLine()) != null) {
                String[] f = ln.split("\t", 8);
                if (f.length < 8) continue;
                QueueItem q = new QueueItem();
                q.nullifier = f[0]; q.kind = f[1];
                try { q.amountEur = Double.parseDouble(f[2]); } catch (Throwable ignored) {}
                q.zeroTrust = "1".equals(f[3]);
                q.immediate = "1".equals(f[4]);
                q.status = f[5];
                try { q.ts = Long.parseLong(f[6]); } catch (Throwable ignored) {}
                q.wire = f[7];
                queue.add(q);
            }
        } catch (Throwable ignored) {}
    }

    private void saveQueue() {
        try (FileWriter fw = new FileWriter(queueFile, false)) {
            for (QueueItem q : queue) {
                fw.write(q.nullifier + "\t" + q.kind + "\t" + String.format(Locale.US, "%.2f", q.amountEur)
                        + "\t" + (q.zeroTrust ? "1" : "0") + "\t" + (q.immediate ? "1" : "0")
                        + "\t" + q.status + "\t" + q.ts + "\t" + q.wire.replace('\n', ' ') + "\n");
            }
        } catch (Throwable ignored) {}
    }
}
