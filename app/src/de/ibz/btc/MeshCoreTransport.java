package de.ibz.btc;

import android.annotation.SuppressLint;
import android.app.PendingIntent;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCallback;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Unified transport for MeshCore Companion Radio over:
 *  1) Bluetooth LE (Nordic UART Service 6E400001-B5A3-F393-E0A9-E50E24DCCA9E) — e.g. LilyGO T-Beam / Heltec V4
 *  2) USB-OTG Serial (CP210x 0x10C4, CH340/CH9102 0x1A86, ESP32-S3 CDC-ACM 0x303A, FTDI 0x0403) — phone-powered!
 *  3) UDP-LAN Multicast/Broadcast (239.255.42.99:48093) — zero-config local fallback & test bus
 */
public final class MeshCoreTransport {
    private static final String TAG = "MeshCoreTransport";
    private static final String ACTION_USB_PERM = "de.ibz.btc.USB_PERMISSION";

    private static final UUID NUS_SERVICE = UUID.fromString("6e400001-b5a3-f393-e0a9-e50e24dcca9e");
    private static final UUID NUS_TX      = UUID.fromString("6e400002-b5a3-f393-e0a9-e50e24dcca9e"); // Phone -> Radio
    private static final UUID NUS_RX      = UUID.fromString("6e400003-b5a3-f393-e0a9-e50e24dcca9e"); // Radio -> Phone
    private static final UUID CCCD        = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");

    private static final String UDP_GROUP = "239.255.42.99";
    private static final int UDP_PORT = 48093;

    public interface Listener {
        void onStateChanged(String transport, boolean connected, String status);
        void onContactsUpdated(List<MeshCoreProtocol.Contact> contacts);
        void onMessageReceived(String via, String from, float snr, long ts, String text);
        void onSelfInfo(MeshCoreProtocol.SelfInfo info);
        void onChannelInfo(MeshCoreProtocol.ChannelInfo ch);
        void onBleDevicesFound(String jsonArray);
    }

    private final Context ctx;
    private final Listener listener;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Map<String, MeshCoreProtocol.Contact> contacts = new LinkedHashMap<>();

    // BLE state
    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic chTx;
    private BluetoothGattCharacteristic chRx;
    private boolean bleConnected = false;
    private String bleDeviceName = "";

    // USB-OTG state
    private UsbDeviceConnection usbConn;
    private UsbInterface usbIface;
    private UsbEndpoint usbEpIn, usbEpOut;
    private volatile boolean usbConnected = false;
    private String usbDeviceName = "";
    private Thread usbReadThread;

    // UDP state
    private volatile boolean udpRunning = true;
    private MulticastSocket udpSocket;

    private final BroadcastReceiver usbReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (ACTION_USB_PERM.equals(intent.getAction())) {
                UsbDevice dev = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
                if (intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false) && dev != null) {
                    openUsbDevice(dev);
                } else {
                    emitStatus("usb", false, "USB-Berechtigung verweigert");
                }
            }
        }
    };

    public MeshCoreTransport(Context ctx, Listener listener) {
        this.ctx = ctx.getApplicationContext();
        this.listener = listener;
        IntentFilter f = new IntentFilter(ACTION_USB_PERM);
        if (Build.VERSION.SDK_INT >= 33) this.ctx.registerReceiver(usbReceiver, f, Context.RECEIVER_NOT_EXPORTED);
        else this.ctx.registerReceiver(usbReceiver, f);
        startUdpLoop();
    }

    public void close() {
        udpRunning = false;
        try { if (udpSocket != null) udpSocket.close(); } catch (Throwable ignored) {}
        try { ctx.unregisterReceiver(usbReceiver); } catch (Throwable ignored) {}
        disconnectUsb();
        disconnectBle();
    }

    public boolean isRadioConnected() { return usbConnected || bleConnected; }
    public String activeTransportLabel() {
        if (usbConnected) return "USB (" + usbDeviceName + ")";
        if (bleConnected) return "BLE (" + bleDeviceName + ")";
        return "UDP-LAN";
    }

    public void connectUsb() {
        UsbManager um = (UsbManager) ctx.getSystemService(Context.USB_SERVICE);
        if (um == null) { emitStatus("usb", false, "Kein USB-Host verfügbar"); return; }
        StringBuilder foundList = new StringBuilder();
        UsbDevice chosen = null;
        for (UsbDevice d : um.getDeviceList().values()) {
            int vid = d.getVendorId();
            if (foundList.length() > 0) foundList.append(", ");
            foundList.append(String.format("%04x:%04x(%s)", vid, d.getProductId(), d.getProductName() != null ? d.getProductName() : "USB"));
            if (chosen == null && (vid == 0x10C4 || vid == 0x1A86 || vid == 0x303A || vid == 0x0403)) {
                chosen = d;
            }
        }
        if (chosen == null && !um.getDeviceList().isEmpty()) {
            chosen = um.getDeviceList().values().iterator().next();
        }
        if (chosen == null) {
            emitStatus("usb", false, "Kein USB-LoRa-Gerät erkannt — OTG-Kabel anstecken");
            return;
        }
        emitStatus("usb", false, "USB gefunden: " + foundList);
        if (!um.hasPermission(chosen)) {
            int flags = Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0;
            PendingIntent pi = PendingIntent.getBroadcast(ctx, 0, new Intent(ACTION_USB_PERM).setPackage(ctx.getPackageName()), flags);
            um.requestPermission(chosen, pi);
            emitStatus("usb", false, "Frage USB-Freigabe an (" + chosen.getProductName() + ") …");
            return;
        }
        openUsbDevice(chosen);
    }

    private void openUsbDevice(UsbDevice dev) {
        disconnectUsb();
        UsbManager um = (UsbManager) ctx.getSystemService(Context.USB_SERVICE);
        if (um == null) return;
        UsbDeviceConnection conn = um.openDevice(dev);
        if (conn == null) { emitStatus("usb", false, "USB-Gerät konnte nicht geöffnet werden"); return; }

        UsbInterface dataIf = null;
        UsbEndpoint epIn = null, epOut = null;
        for (int i = 0; i < dev.getInterfaceCount(); i++) {
            UsbInterface iface = dev.getInterface(i);
            UsbEndpoint tmpIn = null, tmpOut = null;
            for (int e = 0; e < iface.getEndpointCount(); e++) {
                UsbEndpoint ep = iface.getEndpoint(e);
                if (ep.getType() == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.getDirection() == UsbConstants.USB_DIR_IN) tmpIn = ep;
                    else tmpOut = ep;
                }
            }
            if (tmpIn != null && tmpOut != null) {
                dataIf = iface; epIn = tmpIn; epOut = tmpOut;
                break;
            }
        }
        if (dataIf == null || !conn.claimInterface(dataIf, true)) {
            conn.close();
            emitStatus("usb", false, "Kein serielles USB-Bulk-Interface gefunden");
            return;
        }
        // Configure 115200 8N1 for CP210x, CH340, CDC-ACM (ESP32-S3), or FTDI
        configureSerialBridge(conn, dev.getVendorId(), dataIf.getId(), 115200);

        usbConn = conn;
        usbIface = dataIf;
        usbEpIn = epIn;
        usbEpOut = epOut;
        usbConnected = true;
        usbDeviceName = (dev.getProductName() != null && !dev.getProductName().isEmpty())
                ? dev.getProductName() : String.format("USB %04x:%04x", dev.getVendorId(), dev.getProductId());
        emitStatus("usb", true, "USB-OTG verbunden: " + usbDeviceName);

        usbReadThread = new Thread(new Runnable() { @Override public void run() { usbReadLoop(); } }, "MeshCoreUsbRx");
        usbReadThread.setDaemon(true);
        usbReadThread.start();

        // Handshake: APP_START + GET_CONTACTS + SYNC_NEXT_MESSAGE
        main.postDelayed(new Runnable() {
            @Override public void run() {
                sendRawFrame(MeshCoreProtocol.buildAppStart("btc"));
                main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildGetContacts()); } }, 280);
                main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildSyncNextMessage()); } }, 620);
                for (int ch = 0; ch < 5; ch++) {
                    final int cIdx = ch;
                    main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildGetChannel(cIdx)); } }, 900 + ch * 160);
                }
            }
        }, 250);
    }

    private void configureSerialBridge(UsbDeviceConnection c, int vid, int ifaceId, int baud) {
        try {
            if (vid == 0x10C4) {
                // Silicon Labs CP2102 / CP2104 (Heltec V4 / T-Beam)
                c.controlTransfer(0x41, 0x00, 0x0001, ifaceId, null, 0, 500); // IFC_ENABLE
                byte[] b = new byte[]{ (byte)(baud & 0xFF), (byte)((baud >> 8) & 0xFF), (byte)((baud >> 16) & 0xFF), (byte)((baud >> 24) & 0xFF) };
                c.controlTransfer(0x41, 0x1E, 0x0000, ifaceId, b, 4, 500); // SET_BAUDRATE
                c.controlTransfer(0x41, 0x03, 0x0800, ifaceId, null, 0, 500); // 8N1
                c.controlTransfer(0x41, 0x07, 0x0303, ifaceId, null, 0, 500); // DTR+RTS on
            } else if (vid == 0x1A86) {
                // WCH CH340 / CH9102
                c.controlTransfer(0x40, 0xA1, 0x0000, 0x0000, null, 0, 500);
                c.controlTransfer(0x40, 0x9A, 0x1312, 0xCC03, null, 0, 500); // 115200
                c.controlTransfer(0x40, 0x9A, 0x0F2C, 0x0008, null, 0, 500);
                c.controlTransfer(0x40, 0xA4, 0x009F, 0x0000, null, 0, 500);
            } else if (vid == 0x0403) {
                // FTDI FT232
                c.controlTransfer(0x40, 0x00, 0x0000, 0, null, 0, 500);
                c.controlTransfer(0x40, 0x03, 0x001A, 0, null, 0, 500); // 115200
                c.controlTransfer(0x40, 0x04, 0x0008, 0, null, 0, 500); // 8N1
            } else {
                // Standard USB CDC-ACM (ESP32-S3 native USB!)
                byte[] lineCoding = new byte[]{
                    (byte)(baud & 0xFF), (byte)((baud >> 8) & 0xFF), (byte)((baud >> 16) & 0xFF), (byte)((baud >> 24) & 0xFF),
                    0x00, 0x00, 0x08
                };
                c.controlTransfer(0x21, 0x20, 0, 0, lineCoding, 7, 500); // SET_LINE_CODING
                c.controlTransfer(0x21, 0x22, 0x0003, 0, null, 0, 500);  // SET_CONTROL_LINE_STATE DTR|RTS
            }
        } catch (Throwable t) {
            Log.w(TAG, "Serial bridge config warning", t);
        }
    }

    private void usbReadLoop() {
        byte[] buf = new byte[512];
        MeshCoreProtocol.UsbFramer framer = new MeshCoreProtocol.UsbFramer();
        while (usbConnected && usbConn != null && usbEpIn != null) {
            int n = usbConn.bulkTransfer(usbEpIn, buf, buf.length, 400);
            if (n > 0) {
                framer.feed(buf, n, new MeshCoreProtocol.UsbFramer.OnFrame() {
                    @Override public void onFrame(byte[] f) { handleProtocolFrame(f, "usb"); }
                });
            }
        }
    }

    public void disconnectUsb() {
        usbConnected = false;
        try { if (usbConn != null && usbIface != null) usbConn.releaseInterface(usbIface); } catch (Throwable ignored) {}
        try { if (usbConn != null) usbConn.close(); } catch (Throwable ignored) {}
        usbConn = null; usbIface = null; usbEpIn = null; usbEpOut = null;
    }

    // ==================== 2. BLE NUS (T-Beam / Heltec V4 Companion Radio) ====================

    public boolean hasBlePermission() {
        if (Build.VERSION.SDK_INT >= 31) {
            return ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED
                && ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED;
        }
        return ctx.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    @SuppressLint("MissingPermission")
    public void connectBle() {
        connectBleByAddress(null);
    }

    @SuppressLint("MissingPermission")
    public void connectBleByAddress(final String targetAddr) {
        if (!hasBlePermission()) { emitStatus("ble", false, "Bluetooth-Berechtigung fehlt"); return; }
        BluetoothManager bm = (BluetoothManager) ctx.getSystemService(Context.BLUETOOTH_SERVICE);
        final BluetoothAdapter ad = bm != null ? bm.getAdapter() : null;
        if (ad == null || !ad.isEnabled()) { emitStatus("ble", false, "Bluetooth ist aus"); return; }

        if (targetAddr != null && !targetAddr.isEmpty()) {
            try {
                BluetoothDevice d = ad.getRemoteDevice(targetAddr);
                emitStatus("ble", false, "Verbinde gewähltes BLE: " + (d.getName() != null ? d.getName() : targetAddr));
                connectBleDevice(d);
                return;
            } catch (Throwable t) {
                emitStatus("ble", false, "BLE-Adresse ungültig: " + targetAddr);
                return;
            }
        }

        // Collect all bonded MeshCore-like devices so user can ALWAYS pick (e.g. crlgilibn vs CRL,mnt)
        final java.util.LinkedHashMap<String, String> foundDevs = new java.util.LinkedHashMap<>();
        final java.util.List<BluetoothDevice> bondedCandidates = new java.util.ArrayList<>();
        for (BluetoothDevice d : ad.getBondedDevices()) {
            String nm = d.getName();
            if (nm == null) continue;
            String nl = nm.toLowerCase();
            if (nl.contains("meshcore") || nl.contains("t-beam") || nl.contains("heltec")
                    || nl.contains("xiao") || nl.contains("seeed") || nl.contains("lora") || nl.contains("crl")) {
                foundDevs.put(d.getAddress(), nm + " (gekoppelt)");
                bondedCandidates.add(d);
            }
        }
        emitBleDevices(foundDevs);

        // 1) Live 4-second BLE scan FIRST so we connect to an actually ONLINE advertising radio
        //    (e.g. crlgilibn T-Beam) instead of getting stuck on an offline bonded radio like CRL,mnt!
        final BluetoothLeScanner scanner = ad.getBluetoothLeScanner();
        if (scanner != null) {
            emitStatus("ble", false, "Scanne aktive MeshCore BLE-Radios (4 s) …");
            final boolean[] connectedLive = { false };
            final ScanCallback cb = new ScanCallback() {
                @Override public void onScanResult(int callbackType, ScanResult res) {
                    if (res == null || res.getDevice() == null) return;
                    BluetoothDevice dev = res.getDevice();
                    String nm = dev.getName();
                    boolean hasNus = res.getScanRecord() != null && res.getScanRecord().getServiceUuids() != null
                            && res.getScanRecord().getServiceUuids().toString().toLowerCase().contains("6e400001");
                    String nl = nm != null ? nm.toLowerCase() : "";
                    boolean nameHit = nl.contains("meshcore") || nl.contains("crlgilibn") || nl.contains("t-beam")
                            || nl.contains("heltec") || nl.contains("xiao") || nl.contains("crl");
                    if (hasNus || nameHit) {
                        foundDevs.put(dev.getAddress(), (nm != null ? nm : dev.getAddress()) + " (aktiv " + res.getRssi() + " dBm)");
                        emitBleDevices(foundDevs);
                        if (!connectedLive[0] && (nl.contains("crlgilibn") || nl.contains("t-beam") || hasNus || nameHit)) {
                            connectedLive[0] = true;
                            try { scanner.stopScan(this); } catch (Throwable ignored) {}
                            connectBleDevice(dev);
                        }
                    }
                }
            };
            scanner.startScan(cb);
            main.postDelayed(new Runnable() {
                @Override public void run() {
                    try { scanner.stopScan(cb); } catch (Throwable ignored) {}
                    if (!connectedLive[0]) {
                        BluetoothDevice best = null;
                        for (BluetoothDevice d : bondedCandidates) {
                            String nl = d.getName() != null ? d.getName().toLowerCase() : "";
                            if (nl.contains("crlgilibn") || nl.contains("t-beam")) { best = d; break; }
                        }
                        if (best == null && !bondedCandidates.isEmpty()) best = bondedCandidates.get(0);
                        if (best != null) {
                            emitStatus("ble", false, "Kein Live-Scan — versuche " + best.getName() + " …");
                            connectBleDevice(best);
                        } else {
                            emitStatus("ble", false, "Kein BLE-Radio gefunden (Gerät oben antippen oder USB-OTG nutzen)");
                        }
                    }
                }
            }, 4000);
        }
    }

    private void emitBleDevices(java.util.Map<String, String> devs) {
        StringBuilder sb = new StringBuilder("[");
        int i = 0;
        for (java.util.Map.Entry<String, String> e : devs.entrySet()) {
            if (i++ > 0) sb.append(',');
            sb.append("{\"addr\":\"").append(BtcVault.jEsc(e.getKey()))
              .append("\",\"label\":\"").append(BtcVault.jEsc(e.getValue())).append("\"}");
        }
        sb.append("]");
        final String json = sb.toString();
        main.post(new Runnable() { @Override public void run() { listener.onBleDevicesFound(json); } });
    }

    @SuppressLint("MissingPermission")
    private void connectBleDevice(BluetoothDevice dev) {
        disconnectBle();
        bleDeviceName = dev.getName() != null ? dev.getName() : dev.getAddress();
        emitStatus("ble", false, "Verbinde BLE: " + bleDeviceName + " …");
        gatt = dev.connectGatt(ctx, false, new BluetoothGattCallback() {
            @Override public void onConnectionStateChange(BluetoothGatt g, int status, int newState) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    emitStatus("ble", false, "GATT verbunden, suche MeshCore NUS …");
                    g.requestMtu(247);
                } else {
                    bleConnected = false;
                    chTx = null; chRx = null;
                    emitStatus("ble", false, "BLE getrennt (" + bleDeviceName + ")");
                }
            }
            @Override public void onMtuChanged(BluetoothGatt g, int mtu, int status) {
                g.discoverServices();
            }
            @Override public void onServicesDiscovered(BluetoothGatt g, int status) {
                BluetoothGattService svc = g.getService(NUS_SERVICE);
                if (svc == null) { emitStatus("ble", false, "Kein MeshCore NUS-Service auf " + bleDeviceName); return; }
                chTx = svc.getCharacteristic(NUS_TX);
                chRx = svc.getCharacteristic(NUS_RX);
                if (chTx == null || chRx == null) { emitStatus("ble", false, "NUS TX/RX fehlt"); return; }
                g.setCharacteristicNotification(chRx, true);
                BluetoothGattDescriptor d = chRx.getDescriptor(CCCD);
                if (d != null) {
                    d.setValue(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);
                    g.writeDescriptor(d);
                } else {
                    startBleHandshake();
                }
            }
            @Override public void onDescriptorWrite(BluetoothGatt g, BluetoothGattDescriptor d, int status) {
                startBleHandshake();
            }
            @Override public void onCharacteristicChanged(BluetoothGatt g, BluetoothGattCharacteristic c) {
                if (NUS_RX.equals(c.getUuid())) {
                    byte[] val = c.getValue();
                    if (val != null && val.length > 0) handleProtocolFrame(val, "ble");
                }
            }
        }, BluetoothDevice.TRANSPORT_LE);
    }

    private final Runnable blePollTask = new Runnable() {
        @Override public void run() {
            if (!bleConnected) return;
            sendRawFrame(MeshCoreProtocol.buildSyncNextMessage());
            main.postDelayed(this, 4000);
        }
    };

    private void startBleHandshake() {
        if (bleConnected) return;
        bleConnected = true;
        emitStatus("ble", true, "MeshCore BLE aktiv: " + bleDeviceName);
        main.postDelayed(new Runnable() {
            @Override public void run() {
                sendRawFrame(MeshCoreProtocol.buildAppStart("btc"));
                main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildGetContacts()); } }, 350);
                main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildSyncNextMessage()); } }, 750);
                for (int ch = 0; ch < 5; ch++) {
                    final int cIdx = ch;
                    main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildGetChannel(cIdx)); } }, 1100 + ch * 180);
                }
                main.removeCallbacks(blePollTask);
                main.postDelayed(blePollTask, 4000);
            }
        }, 180);
    }

    @SuppressLint("MissingPermission")
    public void disconnectBle() {
        bleConnected = false; chTx = null; chRx = null;
        main.removeCallbacks(blePollTask);
        try { if (gatt != null) { gatt.disconnect(); gatt.close(); } } catch (Throwable ignored) {}
        gatt = null;
    }
    // ==================== 3. SHARED FRAME DISPATCH & TX (USB / BLE / UDP) ====================

    private void handleProtocolFrame(byte[] f, String via) {
        if (f == null || f.length == 0) return;
        int code = f[0] & 0xFF;
        if (code == MeshCoreProtocol.RESP_SELF_INFO) {
            final MeshCoreProtocol.SelfInfo si = MeshCoreProtocol.parseSelfInfo(f);
            if (si != null) {
                main.post(new Runnable() { @Override public void run() { listener.onSelfInfo(si); } });
            }
        } else if (code == MeshCoreProtocol.RESP_CHANNEL_INFO) {
            final MeshCoreProtocol.ChannelInfo ci = MeshCoreProtocol.parseChannelInfo(f);
            if (ci != null) {
                main.post(new Runnable() { @Override public void run() { listener.onChannelInfo(ci); } });
            }
        } else if (code == MeshCoreProtocol.RESP_CONTACT || code == MeshCoreProtocol.PUSH_NEW_ADVERT) {
            MeshCoreProtocol.Contact c = MeshCoreProtocol.parseContact(f);
            if (c != null) {
                synchronized (contacts) { contacts.put(c.pubHex, c); }
                notifyContacts();
            }
        } else if (code == MeshCoreProtocol.PUSH_MSG_WAITING) {
            sendRawFrame(MeshCoreProtocol.buildSyncNextMessage());
        } else if (code == MeshCoreProtocol.RESP_CHANNEL_MSG_RECV || code == MeshCoreProtocol.RESP_CHANNEL_MSG_RECV_V3
                || code == MeshCoreProtocol.RESP_CONTACT_MSG_RECV || code == MeshCoreProtocol.RESP_CONTACT_MSG_RECV_V3) {
            MeshCoreProtocol.RxMessage m = MeshCoreProtocol.parseMessage(f);
            if (m != null && m.text != null && !m.text.isEmpty()) {
                final MeshCoreProtocol.RxMessage fm = m;
                final String fvia = via;
                main.post(new Runnable() { @Override public void run() { listener.onMessageReceived(fvia, fm.fromPrefix, fm.snr, fm.ts, fm.text); } });
            }
            // Pull next queued message until RESP_NO_MORE_MESSAGES
            sendRawFrame(MeshCoreProtocol.buildSyncNextMessage());
        }
    }

    @SuppressLint("MissingPermission")
    public boolean sendRawFrame(byte[] payload) {
        if (payload == null || payload.length == 0) return false;
        if (usbConnected && usbConn != null && usbEpOut != null) {
            byte[] wrapped = MeshCoreProtocol.wrapUsbFrame(payload);
            int w = usbConn.bulkTransfer(usbEpOut, wrapped, wrapped.length, 600);
            return w > 0;
        }
        if (bleConnected && gatt != null && chTx != null) {
            chTx.setWriteType(BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT);
            chTx.setValue(payload);
            return gatt.writeCharacteristic(chTx);
        }
        return false;
    }

    public void syncNow() {
        if (usbConnected || bleConnected) {
            sendRawFrame(MeshCoreProtocol.buildGetContacts());
            main.postDelayed(new Runnable() { @Override public void run() { sendRawFrame(MeshCoreProtocol.buildSyncNextMessage()); } }, 250);
        }
    }

    public void sendAdvert() {
        if (usbConnected || bleConnected) {
            sendRawFrame(MeshCoreProtocol.buildSelfAdvert());
        }
    }

    /** Send a text / IOU / BTX payload either E2E direct ("dm:<pubHex12>") or to a channel ("ch:<idx>"). */
    public String sendTarget(String target, String text, boolean alsoUdp) {
        boolean sentRadio = false;
        if (usbConnected || bleConnected) {
            if (target != null && target.startsWith("dm:")) {
                byte[] frame = MeshCoreProtocol.buildSendDirectText(target.substring(3), text);
                if (frame != null) sentRadio = sendRawFrame(frame);
            } else {
                int chIdx = 0;
                try {
                    String s = (target != null && target.startsWith("ch:")) ? target.substring(3) : target;
                    chIdx = Integer.parseInt(s != null ? s : "0");
                } catch (Throwable ignored) {}
                sentRadio = sendRawFrame(MeshCoreProtocol.buildSendChannelText(chIdx, text));
            }
        }
        if (alsoUdp) sendUdp(text);
        return sentRadio ? (usbConnected ? "usb" : "ble") : "udp";
    }

    private void startUdpLoop() {
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    MulticastSocket ms = new MulticastSocket(UDP_PORT);
                    ms.setReuseAddress(true);
                    try { ms.joinGroup(InetAddress.getByName(UDP_GROUP)); } catch (Throwable ignored) {}
                    udpSocket = ms;
                    byte[] buf = new byte[1500];
                    while (udpRunning) {
                        DatagramPacket p = new DatagramPacket(buf, buf.length);
                        ms.receive(p);
                        final String txt = new String(p.getData(), p.getOffset(), p.getLength(), StandardCharsets.UTF_8).trim();
                        if (!txt.isEmpty()) {
                            final String from = p.getAddress() != null ? p.getAddress().getHostAddress() : "lan";
                            final long ts = System.currentTimeMillis() / 1000L;
                            main.post(new Runnable() { @Override public void run() { listener.onMessageReceived("udp", from, Float.NaN, ts, txt); } });
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }, "BtcUdpRx");
        t.setDaemon(true);
        t.start();
    }

    private void sendUdp(final String text) {
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    byte[] b = text.getBytes(StandardCharsets.UTF_8);
                    DatagramSocket s = new DatagramSocket();
                    s.setBroadcast(true);
                    try { s.send(new DatagramPacket(b, b.length, InetAddress.getByName(UDP_GROUP), UDP_PORT)); } catch (Throwable ignored) {}
                    try { s.send(new DatagramPacket(b, b.length, InetAddress.getByName("255.255.255.255"), UDP_PORT)); } catch (Throwable ignored) {}
                    s.close();
                } catch (Throwable ignored) {}
            }
        }, "BtcUdpTx").start();
    }

    private void emitStatus(final String tr, final boolean ok, final String msg) {
        main.post(new Runnable() { @Override public void run() { listener.onStateChanged(tr, ok, msg); } });
    }

    private void notifyContacts() {
        final List<MeshCoreProtocol.Contact> snap;
        synchronized (contacts) { snap = new ArrayList<>(contacts.values()); }
        main.post(new Runnable() { @Override public void run() { listener.onContactsUpdated(snap); } });
    }
}
