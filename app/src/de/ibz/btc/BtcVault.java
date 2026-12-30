package de.ibz.btc;

import android.content.Context;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Cryptographic vault for offline Blackout payments:
 *  1) Signed Mutual-Credit IOU receipts (ECDSA P-256, ~145 bytes -> fits 1 MeshCore LoRa frame!)
 *     with local net-balance ledger for weekly Sunday BTC on-chain settlement.
 *  2) Chunked raw Bitcoin TX broadcast & local Mesh Mempool reassembly (BTX|id|i/n|b64).
 */
public final class BtcVault {
    private static final String TAG = "BtcVault";
    private final File keyFile;
    private final File iouFile;
    private final File txFile;

    private String alias = "btc-node";
    private KeyPair keyPair;
    private String shortPub;

    public static final class IouRecord {
        public String id, from, to, cur, memo, pubB64, sigB64, via;
        public double amount;
        public long ts;
        public boolean verified;
    }

    public static final class TxRecord {
        public String txKey, from, via, rawHex;
        public int totalChunks, gotChunks;
        public long ts;
        public Map<Integer, String> chunks = new HashMap<>();
    }

    private final List<IouRecord> ious = new ArrayList<>();
    private final LinkedHashMap<String, TxRecord> mempool = new LinkedHashMap<>();

    public BtcVault(Context ctx) {
        File dir = ctx.getFilesDir();
        this.keyFile = new File(dir, "btc_identity.txt");
        this.iouFile = new File(dir, "btc_ious.jsonl");
        this.txFile  = new File(dir, "btc_mempool.jsonl");
        loadOrCreateKey();
        loadIous();
        loadMempool();
    }

    private void loadOrCreateKey() {
        try {
            if (keyFile.exists()) {
                BufferedReader br = new BufferedReader(new FileReader(keyFile));
                String a = br.readLine();
                String privB64 = br.readLine();
                String pubB64 = br.readLine();
                br.close();
                if (a != null && !a.trim().isEmpty()) alias = a.trim();
                if (privB64 != null && pubB64 != null) {
                    KeyFactory kf = KeyFactory.getInstance("EC");
                    PrivateKey pr = kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.decode(privB64, Base64.NO_WRAP)));
                    PublicKey pu = kf.generatePublic(new X509EncodedKeySpec(Base64.decode(pubB64, Base64.NO_WRAP)));
                    keyPair = new KeyPair(pu, pr);
                    shortPub = fingerprint(pu.getEncoded());
                    return;
                }
            }
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            keyPair = kpg.generateKeyPair();
            shortPub = fingerprint(keyPair.getPublic().getEncoded());
            saveKey();
        } catch (Throwable t) {
            Log.e(TAG, "Key init failed", t);
        }
    }

    private void saveKey() {
        if (keyPair == null) return;
        try (FileWriter fw = new FileWriter(keyFile, false)) {
            fw.write(alias.replace("\n", " ") + "\n");
            fw.write(Base64.encodeToString(keyPair.getPrivate().getEncoded(), Base64.NO_WRAP) + "\n");
            fw.write(Base64.encodeToString(keyPair.getPublic().getEncoded(), Base64.NO_WRAP) + "\n");
        } catch (Throwable ignored) {}
    }

    public synchronized void setAlias(String newAlias) {
        if (newAlias != null && !newAlias.trim().isEmpty()) {
            alias = newAlias.trim().replace("|", " ");
            saveKey();
        }
    }

    public synchronized String getAlias() { return alias; }
    public synchronized String getShortPub() { return shortPub != null ? shortPub : "--------"; }

    /**
     * Build a compact signed IOU wire string (~145 bytes) that fits in a single MeshCore LoRa text frame:
     *   IOU1|<from>|<to>|<amt>|<cur>|<ts>|<memo>|<shortPub>|<sigB64>
     */
    public synchronized String createSignedIouWire(String to, double amount, String cur, String memo, String via) {
        String cleanTo = sanitize(to, 20);
        String cleanCur = sanitize(cur == null || cur.isEmpty() ? "EUR" : cur.toUpperCase(), 6);
        String cleanMemo = sanitize(memo, 24);
        long ts = System.currentTimeMillis() / 1000L;
        String amtStr = (amount == Math.floor(amount)) ? String.format(java.util.Locale.US, "%.0f", amount)
                : String.format(java.util.Locale.US, "%.2f", amount);
        String payload = "IOU1|" + sanitize(alias, 18) + "|" + cleanTo + "|" + amtStr + "|" + cleanCur + "|" + ts + "|" + cleanMemo + "|" + shortPub;
        String sigB64 = signPayload(payload);
        String wire = payload + "|" + sigB64;
        ingestWire(wire, via, true);
        return wire;
    }

    /** Chunk a raw hex Bitcoin TX into compact LoRa frames: BTX1|<id6>|<idx>/<tot>|<b64> */
    public synchronized List<String> chunkRawTx(String rawHex, String via) {
        String hex = rawHex == null ? "" : rawHex.replaceAll("[^0-9a-fA-F]", "").toLowerCase();
        List<String> frames = new ArrayList<>();
        if (hex.length() < 20 || (hex.length() % 2) != 0) return frames;
        byte[] raw = hexToBytes(hex);
        String id6 = fingerprint(raw).substring(0, 6);
        String b64 = Base64.encodeToString(raw, Base64.NO_WRAP);
        int chunkSz = 112;
        int total = (b64.length() + chunkSz - 1) / chunkSz;
        for (int i = 0; i < total; i++) {
            int s = i * chunkSz;
            int e = Math.min(b64.length(), s + chunkSz);
            String f = "BTX1|" + id6 + "|" + (i + 1) + "/" + total + "|" + b64.substring(s, e);
            frames.add(f);
            ingestWire(f, via, false);
        }
        return frames;
    }

    /** Parse incoming IOU1 or BTX1 text from MeshCore BLE/USB/UDP. Returns true if recognized. */
    public synchronized boolean ingestWire(String text, String via, boolean localSelfSigned) {
        if (text == null) return false;
        String t = text.trim();
        // MeshCore channel messages may be prefixed with "Sender: IOU1|..."
        int iouPos = t.indexOf("IOU1|");
        if (iouPos >= 0) {
            String sub = t.substring(iouPos);
            String[] p = sub.split("\\|", -1);
            if (p.length >= 9) {
                IouRecord r = new IouRecord();
                r.from = p[1];
                r.to = p[2];
                try { r.amount = Double.parseDouble(p[3]); } catch (Throwable e) { r.amount = 0; }
                r.cur = p[4];
                try { r.ts = Long.parseLong(p[5]); } catch (Throwable e) { r.ts = System.currentTimeMillis() / 1000L; }
                r.memo = p[6];
                r.pubB64 = p[7];
                r.sigB64 = p[8];
                r.via = via != null ? via : "mesh";
                r.id = r.ts + "_" + r.from + "_" + r.to + "_" + p[3];
                String base = String.join("|", p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
                r.verified = localSelfSigned || verifySelfIfMine(base, r.pubB64, r.sigB64);
                for (IouRecord ex : ious) if (ex.id.equals(r.id)) return true;
                ious.add(r);
                saveIous();
                return true;
            }
        }
        int btxPos = t.indexOf("BTX1|");
        if (btxPos >= 0) {
            String sub = t.substring(btxPos);
            String[] p = sub.split("\\|", -1);
            if (p.length >= 4) {
                String id6 = p[1];
                String[] ft = p[2].split("/");
                if (ft.length == 2) {
                    try {
                        int idx = Integer.parseInt(ft[0]);
                        int tot = Integer.parseInt(ft[1]);
                        TxRecord tx = mempool.get(id6);
                        if (tx == null) {
                            tx = new TxRecord();
                            tx.txKey = id6;
                            tx.totalChunks = tot;
                            tx.via = via != null ? via : "mesh";
                            tx.ts = System.currentTimeMillis() / 1000L;
                            mempool.put(id6, tx);
                        }
                        tx.chunks.put(idx, p[3]);
                        tx.gotChunks = tx.chunks.size();
                        if (tx.gotChunks >= tx.totalChunks) {
                            StringBuilder b64 = new StringBuilder();
                            for (int k = 1; k <= tx.totalChunks; k++) {
                                String ck = tx.chunks.get(k);
                                if (ck != null) b64.append(ck);
                            }
                            byte[] raw = Base64.decode(b64.toString(), Base64.NO_WRAP);
                            tx.rawHex = bytesToHex(raw);
                            saveMempool();
                        }
                        return true;
                    } catch (Throwable ignored) {}
                }
            }
        }
        return false;
    }

    private String signPayload(String data) {
        if (keyPair == null) return "";
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(keyPair.getPrivate());
            s.update(data.getBytes(StandardCharsets.UTF_8));
            byte[] der = s.sign();
            return Base64.encodeToString(der, Base64.NO_WRAP);
        } catch (Throwable t) {
            return "";
        }
    }

    private boolean verifySelfIfMine(String data, String pubFp, String sigB64) {
        if (keyPair == null || shortPub == null || !shortPub.equals(pubFp)) return false;
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(keyPair.getPublic());
            s.update(data.getBytes(StandardCharsets.UTF_8));
            return s.verify(Base64.decode(sigB64, Base64.NO_WRAP));
        } catch (Throwable t) {
            return false;
        }
    }

    public synchronized String toStateJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"alias\":\"").append(jEsc(alias)).append("\",\"pub\":\"").append(jEsc(getShortPub())).append("\",\"ious\":[");
        for (int i = 0; i < ious.size(); i++) {
            IouRecord r = ious.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"id\":\"").append(jEsc(r.id)).append("\",\"from\":\"").append(jEsc(r.from))
              .append("\",\"to\":\"").append(jEsc(r.to)).append("\",\"amount\":").append(r.amount)
              .append(",\"cur\":\"").append(jEsc(r.cur)).append("\",\"memo\":\"").append(jEsc(r.memo))
              .append("\",\"pub\":\"").append(jEsc(r.pubB64)).append("\",\"via\":\"").append(jEsc(r.via))
              .append("\",\"ts\":").append(r.ts).append(",\"verified\":").append(r.verified).append("}");
        }
        sb.append("],\"mempool\":[");
        int k = 0;
        for (TxRecord tx : mempool.values()) {
            if (k++ > 0) sb.append(',');
            sb.append("{\"id\":\"").append(jEsc(tx.txKey)).append("\",\"got\":").append(tx.gotChunks)
              .append(",\"tot\":").append(tx.totalChunks).append(",\"via\":\"").append(jEsc(tx.via))
              .append("\",\"ts\":").append(tx.ts).append(",\"hex\":\"").append(jEsc(tx.rawHex != null ? tx.rawHex : "")).append("\"}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private void loadIous() {
        if (!iouFile.exists()) return;
        try (BufferedReader br = new BufferedReader(new FileReader(iouFile))) {
            String ln;
            while ((ln = br.readLine()) != null) {
                String[] p = ln.split("\t", -1);
                if (p.length >= 9) {
                    IouRecord r = new IouRecord();
                    r.id = p[0]; r.from = p[1]; r.to = p[2];
                    r.amount = Double.parseDouble(p[3]); r.cur = p[4];
                    r.ts = Long.parseLong(p[5]); r.memo = p[6];
                    r.pubB64 = p[7]; r.via = p[8];
                    r.verified = p.length > 9 && "1".equals(p[9]);
                    ious.add(r);
                }
            }
        } catch (Throwable ignored) {}
    }

    private void saveIous() {
        try (FileWriter fw = new FileWriter(iouFile, false)) {
            for (IouRecord r : ious) {
                fw.write(r.id + "\t" + r.from + "\t" + r.to + "\t" + r.amount + "\t" + r.cur + "\t" + r.ts + "\t" + r.memo + "\t" + r.pubB64 + "\t" + r.via + "\t" + (r.verified ? "1" : "0") + "\n");
            }
        } catch (Throwable ignored) {}
    }

    private void loadMempool() {
        if (!txFile.exists()) return;
        try (BufferedReader br = new BufferedReader(new FileReader(txFile))) {
            String ln;
            while ((ln = br.readLine()) != null) {
                String[] p = ln.split("\t", -1);
                if (p.length >= 4) {
                    TxRecord tx = new TxRecord();
                    tx.txKey = p[0]; tx.ts = Long.parseLong(p[1]); tx.via = p[2]; tx.rawHex = p[3];
                    tx.totalChunks = 1; tx.gotChunks = 1;
                    mempool.put(tx.txKey, tx);
                }
            }
        } catch (Throwable ignored) {}
    }

    private void saveMempool() {
        try (FileWriter fw = new FileWriter(txFile, false)) {
            for (TxRecord tx : mempool.values()) {
                if (tx.rawHex != null && !tx.rawHex.isEmpty()) {
                    fw.write(tx.txKey + "\t" + tx.ts + "\t" + tx.via + "\t" + tx.rawHex + "\n");
                }
            }
        } catch (Throwable ignored) {}
    }

    private static String sanitize(String s, int max) {
        if (s == null) return "";
        String c = s.replace("|", " ").replace("\t", " ").replace("\n", " ").trim();
        return c.length() > max ? c.substring(0, max) : c;
    }

    private static String fingerprint(byte[] data) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(data);
            return bytesToHex(h).substring(0, 10);
        } catch (Throwable t) { return "0000000000"; }
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String bytesToHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }

    public static String jEsc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c == '\n') sb.append("\\n");
            else if (c >= 0x20) sb.append(c);
        }
        return sb.toString();
    }
}
