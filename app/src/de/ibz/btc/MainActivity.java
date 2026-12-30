package de.ibz.btc;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.hardware.usb.UsbManager;
import android.media.AudioManager;
import android.media.ToneGenerator;
import android.nfc.NdefMessage;
import android.nfc.NdefRecord;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.Ndef;
import android.os.Build;
import android.os.Bundle;
import android.view.Window;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Standalone 3-Mode "btc" Android app (de.ibz.btc):
 *   Mode 1: SIGNER   — Air-Gapped QR-only cold signer (no network, no BT, no NFC, no LoRa)
 *   Mode 2: POS      — Point of Sale (QR + NFC reader with acoustic beep; NO Bluetooth / LoRa)
 *   Mode 3: CLEARING — Clearing Node (UDP + MeshCore USB-OTG LoRa + Embedded bitcoind + Randomized Batch + Encrypted Courier)
 */
public class MainActivity extends Activity {
    private WebView webView;
    private BtcVault vault;
    private ClearingEngine clearing;
    private MeshCoreTransport transport;
    private BitcoindManager bitcoind;
    private BitcoinSigner signer;
    private NfcAdapter nfcAdapter;
    private ToneGenerator toneGen;

    private final List<String> feedJson = new ArrayList<>();
    private final java.util.LinkedHashMap<String, Long> seenMsgs = new java.util.LinkedHashMap<String, Long>() {
        @Override protected boolean removeEldestEntry(java.util.Map.Entry<String, Long> e) { return size() > 64; }
    };

    private final Runnable batchWatcher = new Runnable() {
        @Override public void run() {
            if (clearing != null && ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) {
                if (clearing.isBatchDue()) {
                    executeClearingBatch(false, "auto_random");
                    clearing.scheduleNextRandomClearing();
                    pushClearingState();
                }
            }
            if (webView != null) webView.postDelayed(this, 30000L);
        }
    };

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().setStatusBarColor(Color.parseColor("#0B1320"));
        getWindow().setNavigationBarColor(Color.parseColor("#0B1320"));

        vault = new BtcVault(this);
        clearing = new ClearingEngine(this);
        bitcoind = new BitcoindManager(this);
        signer = new BitcoinSigner(this);
        nfcAdapter = NfcAdapter.getDefaultAdapter(this);
        try {
            toneGen = new ToneGenerator(AudioManager.STREAM_NOTIFICATION, 90);
        } catch (Throwable ignored) {}

        // Only instantiate MeshCore/UDP transport when in CLEARING mode (enforced lazily in ensureClearingTransport)
        if (ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) {
            ensureClearingTransport();
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0B1320"));
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(true);
        ws.setAllowFileAccessFromFileURLs(true);
        ws.setAllowUniversalAccessFromFileURLs(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        webView.setWebChromeClient(new WebChromeClient() {
            @Override public void onPermissionRequest(final android.webkit.PermissionRequest request) {
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        try { request.grant(request.getResources()); } catch (Throwable ignored) {}
                    }
                });
            }
        });
        webView.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView view, String url) {
                pushClearingState();
                pushVaultState();
                pushBitcoindStatus();
                pushSignerStatus();
                pushNfcStatus();
            }
        });
        webView.addJavascriptInterface(new BtcBridge(), "BtcNative");
        webView.loadUrl("file:///android_asset/index.html");
        setContentView(webView);
        webView.postDelayed(batchWatcher, 15000L);

        requestPermissionsIfNeeded();
    }

    private synchronized void ensureClearingTransport() {
        if (transport != null) return;
        if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return;
        transport = new MeshCoreTransport(this, new MeshCoreTransport.Listener() {
            @Override public void onStateChanged(String tr, boolean connected, String status) {
                evalJs("window.onRadioState && window.onRadioState(" + q(tr) + "," + connected + "," + q(status) + ");");
            }
            @Override public void onContactsUpdated(List<MeshCoreProtocol.Contact> list) {
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < list.size(); i++) {
                    MeshCoreProtocol.Contact c = list.get(i);
                    if (i > 0) sb.append(',');
                    sb.append("{\"pub\":").append(q(c.pubHex))
                      .append(",\"type\":").append(c.type)
                      .append(",\"name\":").append(q(c.name))
                      .append(",\"lat\":").append(Double.isNaN(c.lat) ? "null" : String.format(java.util.Locale.US, "%.6f", c.lat))
                      .append(",\"lon\":").append(Double.isNaN(c.lon) ? "null" : String.format(java.util.Locale.US, "%.6f", c.lon))
                      .append(",\"ts\":").append(c.lastAdvert).append("}");
                }
                sb.append("]");
                evalJs("window.onContacts && window.onContacts(" + sb + ");");
            }
            @Override public void onMessageReceived(String via, String from, float snr, long ts, String text) {
                long nowMs = System.currentTimeMillis();
                String norm = text != null ? text.trim() : "";
                synchronized (seenMsgs) {
                    Long prev = seenMsgs.get(norm);
                    if (prev != null && (nowMs - prev) < 4000L) return;
                    seenMsgs.put(norm, nowMs);
                }
                boolean wasVault = vault.ingestWire(norm, via, false);
                String entry = "{\"via\":" + q(via) + ",\"from\":" + q(from)
                        + ",\"snr\":" + (Float.isNaN(snr) ? "null" : String.format(java.util.Locale.US, "%.1f", snr))
                        + ",\"ts\":" + ts + ",\"text\":" + q(norm) + ",\"vault\":" + wasVault + "}";
                synchronized (feedJson) {
                    feedJson.add(entry);
                    if (feedJson.size() > 80) feedJson.remove(0);
                }
                evalJs("window.onFeedMsg && window.onFeedMsg(" + entry + ");");
                if (wasVault) pushVaultState();
            }
            @Override public void onSelfInfo(MeshCoreProtocol.SelfInfo s) {
                String js = "{\"name\":" + q(s.name) + ",\"pub\":" + q(s.pubHex)
                        + ",\"tx\":" + s.txPowerDbm
                        + ",\"freq\":" + String.format(java.util.Locale.US, "%.3f", s.freqMhz)
                        + ",\"bw\":" + String.format(java.util.Locale.US, "%.1f", s.bwKhz)
                        + ",\"sf\":" + s.sf + ",\"cr\":" + s.cr + "}";
                evalJs("window.onSelfInfo && window.onSelfInfo(" + js + ");");
            }
            @Override public void onChannelInfo(MeshCoreProtocol.ChannelInfo c) {
                String js = "{\"idx\":" + c.idx + ",\"name\":" + q(c.name) + "}";
                evalJs("window.onChannelInfo && window.onChannelInfo(" + js + ");");
            }
            @Override public void onBleDevicesFound(String jsonArray) {
                evalJs("window.onBleDevices && window.onBleDevices(" + jsonArray + ");");
            }
        });
    }

    private synchronized void teardownClearingTransport() {
        if (transport != null) {
            try { transport.close(); } catch (Throwable ignored) {}
            transport = null;
        }
    }

    private void applyModeHardwarePolicy() {
        String mode = clearing.getMode();
        if (ClearingEngine.MODE_POS.equals(mode)) {
            teardownClearingTransport();
            enableNfcReader(true);
        } else if (ClearingEngine.MODE_CLEARING.equals(mode)) {
            enableNfcReader(false);
            ensureClearingTransport();
        } else {
            // SIGNER or UNSET: ALL radios & NFC strictly disabled!
            teardownClearingTransport();
            enableNfcReader(false);
        }
        pushNfcStatus();
        pushSignerStatus();
    }

    private void enableNfcReader(boolean enable) {
        if (nfcAdapter == null) return;
        try {
            if (enable) {
                int flags = NfcAdapter.FLAG_READER_NFC_A
                        | NfcAdapter.FLAG_READER_NFC_B
                        | NfcAdapter.FLAG_READER_NFC_F
                        | NfcAdapter.FLAG_READER_NFC_V
                        | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK;
                nfcAdapter.enableReaderMode(this, new NfcAdapter.ReaderCallback() {
                    @Override public void onTagDiscovered(Tag tag) {
                        handleNfcTag(tag);
                    }
                }, NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B | NfcAdapter.FLAG_READER_NFC_F | NfcAdapter.FLAG_READER_NFC_V, null);
            } else {
                nfcAdapter.disableReaderMode(this);
            }
        } catch (Throwable ignored) {}
    }

    private void handleNfcTag(Tag tag) {
        if (tag == null) return;
        String payload = null;
        String uidHex = bytesToHex(tag.getId());
        try {
            Ndef ndef = Ndef.get(tag);
            if (ndef != null) {
                ndef.connect();
                NdefMessage msg = ndef.getNdefMessage();
                if (msg != null) {
                    for (NdefRecord rec : msg.getRecords()) {
                        byte[] pl = rec.getPayload();
                        if (pl == null || pl.length == 0) continue;
                        if (rec.getTnf() == NdefRecord.TNF_WELL_KNOWN && Arrays.equals(rec.getType(), NdefRecord.RTD_TEXT)) {
                            int langLen = pl[0] & 0x3F;
                            if (1 + langLen < pl.length) {
                                payload = new String(pl, 1 + langLen, pl.length - 1 - langLen, StandardCharsets.UTF_8);
                                break;
                            }
                        } else {
                            payload = new String(pl, StandardCharsets.UTF_8);
                            break;
                        }
                    }
                }
                ndef.close();
            }
        } catch (Throwable ignored) {}
        if (payload == null || payload.trim().isEmpty()) {
            payload = "NFC_TAG:" + uidHex;
        }
        playBeep(true);
        evalJs("window.onNfcRead && window.onNfcRead(" + q(payload.trim()) + "," + q(uidHex) + ");");
    }

    private void playBeep(boolean ok) {
        if (toneGen == null) return;
        try {
            if (ok) {
                toneGen.startTone(ToneGenerator.TONE_PROP_ACK, 160);
            } else {
                toneGen.startTone(ToneGenerator.TONE_PROP_NACK, 340);
            }
        } catch (Throwable ignored) {}
    }

    private void requestPermissionsIfNeeded() {
        List<String> req = new ArrayList<>();
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            req.add(Manifest.permission.CAMERA);
        }
        if (!req.isEmpty()) requestPermissions(req.toArray(new String[0]), 101);
    }

    @Override
    protected void onResume() {
        super.onResume();
        applyModeHardwarePolicy();
    }

    @Override
    protected void onPause() {
        enableNfcReader(false);
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (intent != null && UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(intent.getAction())) {
            if (ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) {
                ensureClearingTransport();
                webView.postDelayed(new Runnable() {
                    @Override public void run() { if (transport != null) transport.connectUsb(); }
                }, 400);
            }
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) webView.removeCallbacks(batchWatcher);
        enableNfcReader(false);
        if (bitcoind != null) bitcoind.stopDaemon();
        teardownClearingTransport();
        if (toneGen != null) { try { toneGen.release(); } catch (Throwable ignored) {} }
        super.onDestroy();
    }

    private int executeClearingBatch(boolean onlyImmediate, String reason) {
        if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return 0;
        ensureClearingTransport();
        List<ClearingEngine.QueueItem> items = clearing.getPendingItems(onlyImmediate);
        int sent = 0;
        for (ClearingEngine.QueueItem item : items) {
            if ("RAW_TX".equals(item.kind) && item.wire.matches("^[0-9a-fA-F]{40,}$")) {
                // 1. Try local bitcoind broadcast if running
                if (bitcoind != null && bitcoind.isRunning()) {
                    bitcoind.rpcCall("sendrawtransaction", "[\"" + item.wire + "\"]");
                }
                // 2. Also relay chunked via UDP / MeshCore USB LoRa
                if (transport != null) {
                    List<String> frames = vault.chunkRawTx(item.wire, "clearing_" + reason);
                    for (int i = 0; i < frames.size(); i++) {
                        final String f = frames.get(i);
                        webView.postDelayed(new Runnable() {
                            @Override public void run() { if (transport != null) transport.sendTarget("ch:0", f, true); }
                        }, i * 350L);
                    }
                }
            } else if (transport != null) {
                transport.sendTarget("ch:0", item.wire, true);
            }
            clearing.markCleared(item.nullifier, "CLEARED");
            sent++;
        }
        pushClearingState();
        pushVaultState();
        return sent;
    }

    private void pushClearingState() {
        evalJs("window.onClearingState && window.onClearingState(" + clearing.toStateJson() + ");");
    }

    private void pushVaultState() {
        evalJs("window.onVaultState && window.onVaultState(" + vault.toStateJson() + ");");
    }

    private void pushBitcoindStatus() {
        if (bitcoind == null) return;
        String js = "{\"hasBin\":" + bitcoind.isBinaryPresent()
                + ",\"hasChain\":" + bitcoind.hasChainData()
                + ",\"running\":" + bitcoind.isRunning()
                + ",\"dataDir\":" + q(bitcoind.getDataDirPath()) + "}";
        evalJs("window.onBitcoindStatus && window.onBitcoindStatus(" + js + ");");
    }

    private void pushSignerStatus() {
        if (signer == null) return;
        evalJs("window.onSignerStatus && window.onSignerStatus(" + signer.getAirgapStatusJson() + ");");
    }

    private void pushNfcStatus() {
        boolean avail = (nfcAdapter != null);
        boolean on = avail && nfcAdapter.isEnabled();
        evalJs("window.onNfcStatus && window.onNfcStatus(" + avail + "," + on + ");");
    }

    private void evalJs(final String js) {
        if (webView != null) webView.post(new Runnable() { @Override public void run() { webView.evaluateJavascript(js, null); } });
    }

    private static String q(String s) { return "\"" + BtcVault.jEsc(s) + "\""; }

    private static String bytesToHex(byte[] b) {
        if (b == null) return "";
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(java.util.Locale.US, "%02X", x & 0xFF));
        return sb.toString();
    }

    public final class BtcBridge {
        // ===== 3-MODE LOCK API =====
        @JavascriptInterface public String getMode() { return clearing.getMode(); }
        @JavascriptInterface public void setAppMode(final String mode) {
            clearing.setMode(mode);
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    applyModeHardwarePolicy();
                    pushClearingState();
                    pushVaultState();
                    pushBitcoindStatus();
                }
            });
        }
        @JavascriptInterface public void beep(boolean ok) { playBeep(ok); }
        @JavascriptInterface public void setAlias(String a) { vault.setAlias(a); pushVaultState(); }

        // ===== MODE 1: AIR-GAPPED SIGNER (QR ONLY) =====
        @JavascriptInterface public void refreshSignerStatus() { pushSignerStatus(); }
        @JavascriptInterface public String signerGenerateKey(String lbl) {
            String addr = signer.generateNewKey(lbl);
            pushSignerStatus();
            return addr;
        }
        @JavascriptInterface public String signerImportKey(String wifOrHex, String lbl) {
            try { String addr = signer.importKey(wifOrHex, lbl); pushSignerStatus(); return "OK:" + addr; }
            catch (Throwable t) { return "ERR:" + t.getMessage(); }
        }
        @JavascriptInterface public String signerExportWif() { return signer.exportWif(); }
        @JavascriptInterface public void signerWipeKey() { signer.wipeKey(); pushSignerStatus(); }
        @JavascriptInterface public String signerSignP2wpkh(String prevTxid, int prevVout, long inputSats,
                                                            String toAddr, long sendSats, long feeSats) {
            try { return "OK:" + signer.signP2wpkhTx(prevTxid, prevVout, inputSats, toAddr, sendSats, feeSats); }
            catch (Throwable t) { return "ERR:" + t.getMessage(); }
        }
        @JavascriptInterface public String createLocalSignedIou(String to, double amount, String cur, String memo) {
            String wire = vault.createSignedIouWire(to, amount, cur, memo, "qr_local");
            pushVaultState();
            return wire;
        }

        // ===== MODE 2: POS (QR + NFC, HYBRID + INSTANT-CLEAR THRESHOLD) =====
        @JavascriptInterface public void setInstantThreshold(double eur) {
            clearing.setInstantThresholdEur(eur);
            pushClearingState();
        }
        @JavascriptInterface public String posAcceptPayment(String wire, double amountEur, boolean zeroTrust) {
            String res = clearing.acceptPosPayment(wire, amountEur, zeroTrust);
            boolean ok = res.contains("\"ok\":true");
            playBeep(ok);
            if (ok) vault.ingestWire(wire, "pos_qr_nfc", false);
            pushClearingState();
            pushVaultState();
            return res;
        }

        // ===== MODE 3: CLEARING NODE (UDP + MESHCORE USB LORA + BITCOIND + RANDOM BATCH + COURIER) =====
        @JavascriptInterface public void connectUsb() {
            if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return;
            runOnUiThread(new Runnable() {
                @Override public void run() { ensureClearingTransport(); if (transport != null) transport.connectUsb(); }
            });
        }
        @JavascriptInterface public void syncMesh() {
            if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return;
            runOnUiThread(new Runnable() {
                @Override public void run() { ensureClearingTransport(); if (transport != null) transport.syncNow(); }
            });
        }
        @JavascriptInterface public void sendAdvert() {
            if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return;
            runOnUiThread(new Runnable() {
                @Override public void run() { ensureClearingTransport(); if (transport != null) transport.sendAdvert(); }
            });
        }
        @JavascriptInterface public long rerollRandomBatchTime() {
            long ms = clearing.scheduleNextRandomClearing();
            pushClearingState();
            return ms;
        }
        @JavascriptInterface public int runClearingNow(boolean onlyImmediate) {
            int n = executeClearingBatch(onlyImmediate, onlyImmediate ? "immediate" : "manual");
            playBeep(n > 0);
            return n;
        }
        @JavascriptInterface public String exportCourier(String passphrase) {
            String res = clearing.exportCourierBatch(passphrase);
            pushClearingState();
            return res;
        }
        @JavascriptInterface public String importCourier(String blobOrEmpty, String passphrase) {
            String res = clearing.importCourierBatch(blobOrEmpty, passphrase, vault);
            boolean ok = res.contains("\"ok\":true");
            playBeep(ok);
            pushClearingState();
            pushVaultState();
            return res;
        }
        @JavascriptInterface public int broadcastRawTx(final String target, String rawHex, final boolean udp) {
            if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return 0;
            ensureClearingTransport();
            List<String> frames = vault.chunkRawTx(rawHex, "clearing");
            for (int i = 0; i < frames.size(); i++) {
                final String f = frames.get(i);
                webView.postDelayed(new Runnable() {
                    @Override public void run() { if (transport != null) transport.sendTarget(target, f, udp); }
                }, i * 420L);
            }
            pushVaultState();
            return frames.size();
        }
        @JavascriptInterface public void startBitcoind(final boolean offline) {
            if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return;
            new Thread(new Runnable() {
                @Override public void run() {
                    String msg = bitcoind.startDaemon(offline);
                    evalJs("window.onBitcoindRpc && window.onBitcoindRpc(\"start\"," + q(msg) + ");");
                    pushBitcoindStatus();
                }
            }, "BtcDaemonStart").start();
        }
        @JavascriptInterface public void stopBitcoind() {
            new Thread(new Runnable() {
                @Override public void run() {
                    String msg = bitcoind.stopDaemon();
                    evalJs("window.onBitcoindRpc && window.onBitcoindRpc(\"stop\"," + q(msg) + ");");
                    pushBitcoindStatus();
                }
            }, "BtcDaemonStop").start();
        }
        @JavascriptInterface public void bitcoindRpc(final String method, final String paramsJson) {
            if (!ClearingEngine.MODE_CLEARING.equals(clearing.getMode())) return;
            new Thread(new Runnable() {
                @Override public void run() {
                    String res = bitcoind.rpcCall(method, paramsJson);
                    evalJs("window.onBitcoindRpc && window.onBitcoindRpc(" + q(method) + "," + q(res) + ");");
                    pushBitcoindStatus();
                }
            }, "BtcRpc").start();
        }
    }
}
