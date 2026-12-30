package de.ibz.btc;

import android.content.Context;
import android.provider.Settings;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.BufferedReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Pure-Java, zero-dependency Bitcoin Mainnet secp256k1 + Bech32 (bc1q...) + BIP-143 P2WPKH Signer.
 *
 * Supports two clean security modes:
 *  1) Hot Pocket ("Tages-Portemonnaie"): small disposable spending key (e.g. 50-100 EUR loaded at home)
 *     for 3-second 1-tap market checkout.
 *  2) Air-Gapped Cold Signer (e.g. dedicated Galaxy S8 in permanent airplane mode):
 *     scans unsigned BTCSIGN1|... QR from the online phone, displays amount & recipient for human review,
 *     signs offline using secp256k1 + BIP-143 SegWit v0 + Low-S (BIP-62), and returns signed raw TX hex via QR.
 *
 * Zero external crypto dependencies (uses BigInteger + SHA-256 + built-in RIPEMD-160).
 */
public final class BitcoinSigner {
    // secp256k1 domain parameters
    private static final BigInteger P  = new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16);
    private static final BigInteger N  = new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    private static final BigInteger HALF_N = N.shiftRight(1);
    private static final BigInteger GX = new BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16);
    private static final BigInteger GY = new BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16);
    private static final BigInteger THREE = BigInteger.valueOf(3);

    private static final String BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private static final String BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private final Context ctx;
    private final File privFile;
    private BigInteger privKey;      // 1..N-1 (null if watch-only / not initialized)
    private byte[] pubKey33;         // compressed 33-byte secp256k1 pubkey
    private byte[] pubKeyHash20;     // HASH160(pubKey33)
    private String bech32Addr;       // bc1q...
    private String label = "Uninitialisiert";

    public BitcoinSigner(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        this.privFile = new File(this.ctx.getFilesDir(), "btc_signer_key.dat");
        loadKey();
    }

    public synchronized boolean hasKey() { return privKey != null && pubKey33 != null; }
    public synchronized String getAddress() { return bech32Addr != null ? bech32Addr : ""; }
    public synchronized String getPubKeyHex() { return pubKey33 != null ? toHex(pubKey33) : ""; }
    public synchronized String getLabel() { return label; }

    /** Generate a fresh random secp256k1 key (either for Air-Gapped Signer or disposable Hot Pocket). */
    public synchronized String generateNewKey(String lbl) {
        SecureRandom sr = new SecureRandom();
        BigInteger k;
        do {
            byte[] b = new byte[32];
            sr.nextBytes(b);
            k = new BigInteger(1, b);
        } while (k.signum() <= 0 || k.compareTo(N) >= 0);
        setPrivateKey(k, (lbl == null || lbl.isEmpty()) ? "Hot-Pocket" : lbl);
        return bech32Addr;
    }

    /** Import a Bitcoin WIF private key (compressed mainnet 'K'/'L' or raw 64-hex private key) from QR/text. */
    public synchronized String importKey(String wifOrHex, String lbl) {
        if (wifOrHex == null) throw new IllegalArgumentException("Leerer Schlüssel");
        String s = wifOrHex.trim();
        if (s.startsWith("BTCKEY1|")) s = s.substring(8).trim();
        BigInteger k;
        if (s.matches("^[0-9a-fA-F]{64}$")) {
            k = new BigInteger(s, 16);
        } else {
            byte[] dec = base58CheckDecode(s);
            if (dec == null || (dec.length != 33 && dec.length != 34) || (dec[0] & 0xFF) != 0x80) {
                throw new IllegalArgumentException("Ungültiger WIF/Hex Private Key");
            }
            byte[] raw = Arrays.copyOfRange(dec, 1, 33);
            k = new BigInteger(1, raw);
        }
        if (k.signum() <= 0 || k.compareTo(N) >= 0) throw new IllegalArgumentException("Schlüssel außerhalb secp256k1");
        setPrivateKey(k, (lbl == null || lbl.isEmpty()) ? "Importiert" : lbl);
        return bech32Addr;
    }

    /** Wipe private key from device storage (e.g. after market trip or to switch to watch-only). */
    public synchronized void wipeKey() {
        privKey = null; pubKey33 = null; pubKeyHash20 = null; bech32Addr = null; label = "Gelöscht";
        if (privFile.exists()) privFile.delete();
    }

    /** Export compressed Mainnet WIF (only for user backup on Air-Gapped device!). */
    public synchronized String exportWif() {
        if (privKey == null) return "";
        byte[] payload = new byte[34];
        payload[0] = (byte) 0x80;
        byte[] kb = toFixed32(privKey);
        System.arraycopy(kb, 0, payload, 1, 32);
        payload[33] = 0x01; // compressed flag
        return base58CheckEncode(payload);
    }

    private void setPrivateKey(BigInteger k, String lbl) {
        this.privKey = k;
        this.label = lbl;
        BigInteger[] pub = ecMul(k, GX, GY);
        this.pubKey33 = compressPub(pub[0], pub[1]);
        this.pubKeyHash20 = hash160(this.pubKey33);
        this.bech32Addr = bech32Encode("bc", 0, this.pubKeyHash20);
        try (FileWriter fw = new FileWriter(privFile, false)) {
            fw.write(toHex(toFixed32(k)) + "\n" + lbl + "\n");
        } catch (Throwable ignored) {}
    }

    private void loadKey() {
        if (!privFile.exists()) return;
        try (BufferedReader br = new BufferedReader(new FileReader(privFile))) {
            String hex = br.readLine();
            String lbl = br.readLine();
            if (hex != null && hex.trim().matches("^[0-9a-fA-F]{64}$")) {
                BigInteger k = new BigInteger(hex.trim(), 16);
                if (k.signum() > 0 && k.compareTo(N) < 0) {
                    this.privKey = k;
                    this.label = (lbl != null && !lbl.trim().isEmpty()) ? lbl.trim() : "Hot-Pocket";
                    BigInteger[] pub = ecMul(k, GX, GY);
                    this.pubKey33 = compressPub(pub[0], pub[1]);
                    this.pubKeyHash20 = hash160(this.pubKey33);
                    this.bech32Addr = bech32Encode("bc", 0, this.pubKeyHash20);
                }
            }
        } catch (Throwable ignored) {}
    }

    /** Check whether this Android device is truly air-gapped (Airplane mode ON, Wi-Fi OFF, BT OFF, no active network). */
    public String getAirgapStatusJson() {
        boolean airplane = false, wifiOn = false, btOn = false, netActive = false;
        try {
            airplane = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0) != 0;
        } catch (Throwable ignored) {}
        try {
            WifiManager wm = (WifiManager) ctx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            wifiOn = wm != null && wm.isWifiEnabled();
        } catch (Throwable ignored) {}
        try {
            BluetoothManager bm = (BluetoothManager) ctx.getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter ba = bm != null ? bm.getAdapter() : null;
            btOn = ba != null && ba.isEnabled();
        } catch (Throwable ignored) {}
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null && cm.getActiveNetwork() != null) {
                NetworkCapabilities nc = cm.getNetworkCapabilities(cm.getActiveNetwork());
                netActive = nc != null && (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                        || nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
            }
        } catch (Throwable ignored) {}
        boolean safe = airplane && !wifiOn && !btOn && !netActive;
        return "{\"airgapped\":" + safe
                + ",\"airplane\":" + airplane
                + ",\"wifiOn\":" + wifiOn
                + ",\"btOn\":" + btOn
                + ",\"netActive\":" + netActive
                + ",\"hasKey\":" + hasKey()
                + ",\"addr\":\"" + BtcVault.jEsc(getAddress()) + "\""
                + ",\"pub\":\"" + BtcVault.jEsc(getPubKeyHex()) + "\""
                + ",\"label\":\"" + BtcVault.jEsc(getLabel()) + "\"}";
    }

    /**
     * Sign a 1-input P2WPKH (SegWit v0) Mainnet Bitcoin transaction using BIP-143 + Low-S (BIP-62).
     *
     * @param prevTxidHex 64-hex display-order txid of the UTXO belonging to this signer's bc1q... address
     * @param prevVout    output index of the UTXO
     * @param inputSats   exact value in satoshis of the UTXO
     * @param toAddr      recipient Bitcoin address (bc1q... P2WPKH or 1... P2PKH)
     * @param sendSats    satoshis to send to recipient
     * @param feeSats     miner fee in satoshis (change = inputSats - sendSats - feeSats returns to self if >= 546)
     * @return signed raw SegWit transaction hex (ready for bitcoind testmempoolaccept / sendrawtransaction / MeshCore BTX1)
     */
    public synchronized String signP2wpkhTx(String prevTxidHex, int prevVout, long inputSats,
                                            String toAddr, long sendSats, long feeSats) throws Exception {
        if (!hasKey()) throw new IllegalStateException("Kein Signer-Schlüssel geladen");
        String txidClean = prevTxidHex.trim().replaceAll("[^0-9a-fA-F]", "");
        if (txidClean.length() != 64) throw new IllegalArgumentException("prevTxid muss 64 Hex-Zeichen haben");
        if (sendSats < 546) throw new IllegalArgumentException("Betrag unter Dust-Limit (546 sat)");
        if (feeSats < 110) throw new IllegalArgumentException("Fee zu niedrig (< 110 sat)");
        long changeSats = inputSats - sendSats - feeSats;
        if (changeSats < 0) throw new IllegalArgumentException("UTXO zu klein (" + inputSats + " < " + (sendSats + feeSats) + " sat)");

        byte[] prevTxidLE = reverseBytes(fromHex(txidClean));
        byte[] toScript = addressToScriptPubKey(toAddr.trim());
        byte[] selfScript = p2wpkhScriptPubKey(this.pubKeyHash20);
        boolean hasChange = changeSats >= 546;

        // BIP-143 preimage components (version=2, sequence=0xFFFFFFFD RBF, locktime=0)
        byte[] outpoint = concat(prevTxidLE, u32le(prevVout));
        byte[] hashPrevouts = sha256d(outpoint);
        byte[] hashSequence = sha256d(u32le(0xFFFFFFFDL));

        ByteArrayOutputStream outs = new ByteArrayOutputStream();
        writeOutput(outs, sendSats, toScript);
        if (hasChange) writeOutput(outs, changeSats, selfScript);
        byte[] outsBytes = outs.toByteArray();
        byte[] hashOutputs = sha256d(outsBytes);

        // scriptCode for P2WPKH: 0x19 0x76 0xa9 0x14 <20-byte-hash160> 0x88 0xac
        byte[] scriptCode = new byte[26];
        scriptCode[0] = 0x19; scriptCode[1] = 0x76; scriptCode[2] = (byte) 0xa9; scriptCode[3] = 0x14;
        System.arraycopy(this.pubKeyHash20, 0, scriptCode, 4, 20);
        scriptCode[24] = (byte) 0x88; scriptCode[25] = (byte) 0xac;

        ByteArrayOutputStream preimage = new ByteArrayOutputStream();
        preimage.write(u32le(2));               // nVersion = 2
        preimage.write(hashPrevouts);           // hashPrevouts
        preimage.write(hashSequence);           // hashSequence
        preimage.write(outpoint);               // outpoint
        preimage.write(scriptCode);             // scriptCode
        preimage.write(u64le(inputSats));       // value of input UTXO
        preimage.write(u32le(0xFFFFFFFDL));     // nSequence (RBF enabled)
        preimage.write(hashOutputs);            // hashOutputs
        preimage.write(u32le(0));               // nLockTime
        preimage.write(u32le(1));               // SIGHASH_ALL (0x01)
        byte[] sighash = sha256d(preimage.toByteArray());

        // ECDSA secp256k1 sign (Low-S canonical DER + SIGHASH_ALL)
        byte[] derSig = ecSignDerLowS(sighash, this.privKey);
        byte[] sigWithHashType = new byte[derSig.length + 1];
        System.arraycopy(derSig, 0, sigWithHashType, 0, derSig.length);
        sigWithHashType[derSig.length] = 0x01; // SIGHASH_ALL

        // Assemble BIP-141 SegWit raw transaction
        ByteArrayOutputStream tx = new ByteArrayOutputStream();
        tx.write(u32le(2));                     // nVersion = 2
        tx.write(0x00);                         // SegWit marker
        tx.write(0x01);                         // SegWit flag
        tx.write(0x01);                         // 1 input
        tx.write(outpoint);                     // prevout
        tx.write(0x00);                         // empty scriptSig for native P2WPKH
        tx.write(u32le(0xFFFFFFFDL));           // nSequence
        tx.write(hasChange ? 0x02 : 0x01);      // output count
        tx.write(outsBytes);                    // outputs
        // Witness for input 0: [sig, pubkey33]
        tx.write(0x02);
        tx.write(sigWithHashType.length);
        tx.write(sigWithHashType);
        tx.write(this.pubKey33.length);
        tx.write(this.pubKey33);
        tx.write(u32le(0));                     // nLockTime = 0
        return toHex(tx.toByteArray());
    }

    // ---- secp256k1 EC math (Jacobian/affine, pure BigInteger) ----
    private static BigInteger[] ecAdd(BigInteger[] a, BigInteger[] b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a[0].equals(b[0])) {
            if (a[1].equals(b[1])) return ecDouble(a);
            return null;
        }
        BigInteger lam = b[1].subtract(a[1]).multiply(b[0].subtract(a[0]).modInverse(P)).mod(P);
        BigInteger x3 = lam.multiply(lam).subtract(a[0]).subtract(b[0]).mod(P);
        BigInteger y3 = lam.multiply(a[0].subtract(x3)).subtract(a[1]).mod(P);
        return new BigInteger[]{x3, y3};
    }

    private static BigInteger[] ecDouble(BigInteger[] a) {
        if (a == null || a[1].signum() == 0) return null;
        BigInteger lam = THREE.multiply(a[0]).multiply(a[0]).multiply(a[1].shiftLeft(1).modInverse(P)).mod(P);
        BigInteger x3 = lam.multiply(lam).subtract(a[0].shiftLeft(1)).mod(P);
        BigInteger y3 = lam.multiply(a[0].subtract(x3)).subtract(a[1]).mod(P);
        return new BigInteger[]{x3, y3};
    }

    private static BigInteger[] ecMul(BigInteger k, BigInteger gx, BigInteger gy) {
        BigInteger[] r = null;
        BigInteger[] addend = new BigInteger[]{gx, gy};
        int bits = k.bitLength();
        for (int i = 0; i < bits; i++) {
            if (k.testBit(i)) r = ecAdd(r, addend);
            addend = ecDouble(addend);
        }
        return r;
    }

    private static byte[] compressPub(BigInteger x, BigInteger y) {
        byte[] out = new byte[33];
        out[0] = y.testBit(0) ? (byte) 0x03 : (byte) 0x02;
        byte[] xb = toFixed32(x);
        System.arraycopy(xb, 0, out, 1, 32);
        return out;
    }

    /** ECDSA sign with cryptographically hedged nonce + canonical Low-S (BIP-62). */
    private static byte[] ecSignDerLowS(byte[] hash32, BigInteger d) throws Exception {
        BigInteger z = new BigInteger(1, hash32);
        SecureRandom sr = new SecureRandom();
        while (true) {
            // Hedge random entropy with private key + message hash via SHA-256
            byte[] ent = new byte[32];
            sr.nextBytes(ent);
            byte[] kBytes = sha256(concat(concat(toFixed32(d), hash32), ent));
            BigInteger k = new BigInteger(1, kBytes).mod(N);
            if (k.signum() <= 0) continue;
            BigInteger[] R = ecMul(k, GX, GY);
            BigInteger r = R[0].mod(N);
            if (r.signum() == 0) continue;
            BigInteger s = k.modInverse(N).multiply(z.add(r.multiply(d))).mod(N);
            if (s.signum() == 0) continue;
            if (s.compareTo(HALF_N) > 0) s = N.subtract(s); // BIP-62 Low-S
            return encodeDer(r, s);
        }
    }

    private static byte[] encodeDer(BigInteger r, BigInteger s) {
        byte[] rb = r.toByteArray(); // BigInteger is already minimal signed two's complement (leading 0x00 if MSB set)
        byte[] sb = s.toByteArray();
        byte[] out = new byte[6 + rb.length + sb.length];
        int p = 0;
        out[p++] = 0x30;
        out[p++] = (byte) (4 + rb.length + sb.length);
        out[p++] = 0x02; out[p++] = (byte) rb.length;
        System.arraycopy(rb, 0, out, p, rb.length); p += rb.length;
        out[p++] = 0x02; out[p++] = (byte) sb.length;
        System.arraycopy(sb, 0, out, p, sb.length);
        return out;
    }

    // ---- Bitcoin Scripts & Addresses (Bech32 bc1q + Base58Check 1...) ----
    private static byte[] p2wpkhScriptPubKey(byte[] h20) {
        byte[] s = new byte[22];
        s[0] = 0x00; s[1] = 0x14;
        System.arraycopy(h20, 0, s, 2, 20);
        return s;
    }

    public static byte[] addressToScriptPubKey(String addr) {
        String low = addr.toLowerCase();
        if (low.startsWith("bc1") || low.startsWith("tb1")) {
            byte[] prog = bech32DecodeWitnessProg(low);
            if (prog == null || (prog.length != 20 && prog.length != 32)) {
                throw new IllegalArgumentException("Ungültige Bech32-Adresse: " + addr);
            }
            byte[] s = new byte[2 + prog.length];
            s[0] = 0x00; s[1] = (byte) prog.length;
            System.arraycopy(prog, 0, s, 2, prog.length);
            return s;
        }
        byte[] dec = base58CheckDecode(addr);
        if (dec != null && dec.length == 21 && (dec[0] & 0xFF) == 0x00) {
            // P2PKH: OP_DUP OP_HASH160 0x14 <20> OP_EQUALVERIFY OP_CHECKSIG
            byte[] s = new byte[25];
            s[0] = 0x76; s[1] = (byte) 0xa9; s[2] = 0x14;
            System.arraycopy(dec, 1, s, 3, 20);
            s[23] = (byte) 0x88; s[24] = (byte) 0xac;
            return s;
        }
        if (dec != null && dec.length == 21 && (dec[0] & 0xFF) == 0x05) {
            // P2SH: OP_HASH160 0x14 <20> OP_EQUAL
            byte[] s = new byte[23];
            s[0] = (byte) 0xa9; s[1] = 0x14;
            System.arraycopy(dec, 1, s, 2, 20);
            s[22] = (byte) 0x87;
            return s;
        }
        throw new IllegalArgumentException("Nicht unterstützte Bitcoin-Adresse: " + addr);
    }

    private static void writeOutput(ByteArrayOutputStream os, long sats, byte[] script) throws Exception {
        os.write(u64le(sats));
        os.write(script.length);
        os.write(script);
    }

    // ---- Bech32 (BIP-173, SegWit v0) ----
    private static int bech32Polymod(byte[] values) {
        int chk = 1;
        int[] gen = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        for (byte v : values) {
            int b = chk >>> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ (v & 0xFF);
            for (int i = 0; i < 5; i++) if (((b >>> i) & 1) != 0) chk ^= gen[i];
        }
        return chk;
    }

    private static byte[] hrpExpand(String hrp) {
        byte[] out = new byte[hrp.length() * 2 + 1];
        for (int i = 0; i < hrp.length(); i++) {
            out[i] = (byte) (hrp.charAt(i) >>> 5);
            out[hrp.length() + 1 + i] = (byte) (hrp.charAt(i) & 31);
        }
        return out;
    }

    private static byte[] convertBits(byte[] in, int inOff, int inLen, int fromBits, int toBits, boolean pad) {
        int acc = 0, bits = 0, maxv = (1 << toBits) - 1;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < inLen; i++) {
            int v = in[inOff + i] & 0xFF;
            if ((v >>> fromBits) != 0) return null;
            acc = (acc << fromBits) | v;
            bits += fromBits;
            while (bits >= toBits) {
                bits -= toBits;
                out.write((acc >>> bits) & maxv);
            }
        }
        if (pad) {
            if (bits > 0) out.write((acc << (toBits - bits)) & maxv);
        } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0) {
            return null;
        }
        return out.toByteArray();
    }

    public static String bech32Encode(String hrp, int witVer, byte[] prog) {
        byte[] conv = convertBits(prog, 0, prog.length, 8, 5, true);
        byte[] data = new byte[1 + conv.length];
        data[0] = (byte) witVer;
        System.arraycopy(conv, 0, data, 1, conv.length);
        byte[] exp = hrpExpand(hrp);
        byte[] vals = new byte[exp.length + data.length + 6];
        System.arraycopy(exp, 0, vals, 0, exp.length);
        System.arraycopy(data, 0, vals, exp.length, data.length);
        int pm = bech32Polymod(vals) ^ 1;
        StringBuilder sb = new StringBuilder(hrp).append('1');
        for (byte d : data) sb.append(BECH32_CHARSET.charAt(d & 31));
        for (int i = 0; i < 6; i++) sb.append(BECH32_CHARSET.charAt((pm >>> (5 * (5 - i))) & 31));
        return sb.toString();
    }

    private static byte[] bech32DecodeWitnessProg(String addr) {
        int pos = addr.lastIndexOf('1');
        if (pos < 1 || pos + 7 > addr.length()) return null;
        String hrp = addr.substring(0, pos);
        byte[] data = new byte[addr.length() - pos - 1];
        for (int i = 0; i < data.length; i++) {
            int idx = BECH32_CHARSET.indexOf(addr.charAt(pos + 1 + i));
            if (idx < 0) return null;
            data[i] = (byte) idx;
        }
        byte[] exp = hrpExpand(hrp);
        byte[] vals = concat(exp, data);
        if (bech32Polymod(vals) != 1) return null; // SegWit v0 Bech32 checksum
        if (data[0] != 0) return null; // v0 only
        return convertBits(data, 1, data.length - 7, 5, 8, false);
    }

    // ---- Base58Check ----
    private static String base58CheckEncode(byte[] payload) {
        byte[] chk = sha256d(payload);
        byte[] full = new byte[payload.length + 4];
        System.arraycopy(payload, 0, full, 0, payload.length);
        System.arraycopy(chk, 0, full, payload.length, 4);
        BigInteger bi = new BigInteger(1, full);
        BigInteger b58 = BigInteger.valueOf(58);
        StringBuilder sb = new StringBuilder();
        while (bi.signum() > 0) {
            BigInteger[] dr = bi.divideAndRemainder(b58);
            sb.append(BASE58_ALPHABET.charAt(dr[1].intValue()));
            bi = dr[0];
        }
        for (byte b : full) { if (b == 0) sb.append('1'); else break; }
        return sb.reverse().toString();
    }

    private static byte[] base58CheckDecode(String s) {
        BigInteger bi = BigInteger.ZERO;
        BigInteger b58 = BigInteger.valueOf(58);
        for (int i = 0; i < s.length(); i++) {
            int d = BASE58_ALPHABET.indexOf(s.charAt(i));
            if (d < 0) return null;
            bi = bi.multiply(b58).add(BigInteger.valueOf(d));
        }
        byte[] raw = bi.toByteArray();
        int strip = (raw.length > 1 && raw[0] == 0) ? 1 : 0;
        int zeros = 0;
        while (zeros < s.length() && s.charAt(zeros) == '1') zeros++;
        byte[] full = new byte[zeros + raw.length - strip];
        System.arraycopy(raw, strip, full, zeros, raw.length - strip);
        if (full.length < 5) return null;
        byte[] payload = Arrays.copyOfRange(full, 0, full.length - 4);
        byte[] chk = sha256d(payload);
        for (int i = 0; i < 4; i++) if (full[full.length - 4 + i] != chk[i]) return null;
        return payload;
    }

    // ---- SHA-256 & RIPEMD-160 (zero-dependency) ----
    private static byte[] sha256(byte[] b) {
        try { return MessageDigest.getInstance("SHA-256").digest(b); }
        catch (Exception e) { throw new RuntimeException(e); }
    }

    private static byte[] sha256d(byte[] b) { return sha256(sha256(b)); }
    private static byte[] hash160(byte[] b) { return ripemd160(sha256(b)); }

    private static byte[] ripemd160(byte[] msg) {
        int[] r1 = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8, 3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2, 4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
        int[] r2 = {5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2, 15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14, 12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
        int[] s1 = {11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12, 11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12, 9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
        int[] s2 = {8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11, 9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8, 8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};
        int h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
        long bitLen = (long) msg.length * 8L;
        int padLen = ((msg.length + 8) / 64 + 1) * 64;
        byte[] p = new byte[padLen];
        System.arraycopy(msg, 0, p, 0, msg.length);
        p[msg.length] = (byte) 0x80;
        for (int i = 0; i < 8; i++) p[padLen - 8 + i] = (byte) ((bitLen >>> (8 * i)) & 0xFF);
        int[] x = new int[16];
        for (int off = 0; off < padLen; off += 64) {
            for (int i = 0; i < 16; i++) {
                x[i] = (p[off + i*4] & 0xFF) | ((p[off + i*4 + 1] & 0xFF) << 8)
                     | ((p[off + i*4 + 2] & 0xFF) << 16) | ((p[off + i*4 + 3] & 0xFF) << 24);
            }
            int al = h0, bl = h1, cl = h2, dl = h3, el = h4;
            int ar = h0, br = h1, cr = h2, dr = h3, er = h4;
            for (int j = 0; j < 80; j++) {
                int fl, kl, fr, kr;
                if (j < 16)      { fl = bl ^ cl ^ dl; kl = 0; fr = br ^ (cr | ~dr); kr = 0x50A28BE6; }
                else if (j < 32) { fl = (bl & cl) | (~bl & dl); kl = 0x5A827999; fr = (br & dr) | (cr & ~dr); kr = 0x5C4DD124; }
                else if (j < 48) { fl = (bl | ~cl) ^ dl; kl = 0x6ED9EBA1; fr = (br | ~cr) ^ dr; kr = 0x6D703EF3; }
                else if (j < 64) { fl = (bl & dl) | (cl & ~dl); kl = 0x8F1BBCDC; fr = (br & cr) | (~br & dr); kr = 0x7A6D76E9; }
                else             { fl = bl ^ (cl | ~dl); kl = 0xA953FD4E; fr = br ^ cr ^ dr; kr = 0; }
                int tl = Integer.rotateLeft(al + fl + x[r1[j]] + kl, s1[j]) + el;
                al = el; el = dl; dl = Integer.rotateLeft(cl, 10); cl = bl; bl = tl;
                int tr = Integer.rotateLeft(ar + fr + x[r2[j]] + kr, s2[j]) + er;
                ar = er; er = dr; dr = Integer.rotateLeft(cr, 10); cr = br; br = tr;
            }
            int t = h1 + cl + dr;
            h1 = h2 + dl + er; h2 = h3 + el + ar; h3 = h4 + al + br; h4 = h0 + bl + cr; h0 = t;
        }
        byte[] out = new byte[20];
        int[] hs = {h0, h1, h2, h3, h4};
        for (int i = 0; i < 5; i++) {
            out[i*4] = (byte) (hs[i] & 0xFF); out[i*4+1] = (byte) ((hs[i] >>> 8) & 0xFF);
            out[i*4+2] = (byte) ((hs[i] >>> 16) & 0xFF); out[i*4+3] = (byte) ((hs[i] >>> 24) & 0xFF);
        }
        return out;
    }

    // ---- Helpers ----
    private static byte[] toFixed32(BigInteger v) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[32];
        int srcPos = Math.max(0, raw.length - 32);
        int len = Math.min(32, raw.length);
        System.arraycopy(raw, srcPos, out, 32 - len, len);
        return out;
    }
    private static byte[] u32le(long v) { return new byte[]{(byte)(v&0xFF),(byte)((v>>>8)&0xFF),(byte)((v>>>16)&0xFF),(byte)((v>>>24)&0xFF)}; }
    private static byte[] u64le(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte) ((v >>> (8 * i)) & 0xFF);
        return b;
    }
    private static byte[] concat(byte[] a, byte[] b) {
        byte[] c = new byte[a.length + b.length];
        System.arraycopy(a, 0, c, 0, a.length);
        System.arraycopy(b, 0, c, a.length, b.length);
        return c;
    }
    private static byte[] reverseBytes(byte[] a) {
        byte[] r = new byte[a.length];
        for (int i = 0; i < a.length; i++) r[i] = a[a.length - 1 - i];
        return r;
    }
    private static byte[] fromHex(String h) {
        byte[] out = new byte[h.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(h.substring(i*2, i*2+2), 16);
        return out;
    }
    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }
}
