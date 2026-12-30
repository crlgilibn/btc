package de.ibz.btc;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * MeshCore Companion Radio binary protocol encoder/decoder (shared by BLE NUS and USB-OTG Serial).
 * Spec matches MeshCore companion_radio/MyMesh.cpp.
 */
public final class MeshCoreProtocol {
    public static final int CMD_APP_START            = 1;
    public static final int CMD_SEND_TXT_MSG         = 2;
    public static final int CMD_SEND_CHANNEL_TXT_MSG = 3;
    public static final int CMD_GET_CONTACTS         = 4;
    public static final int CMD_SEND_SELF_ADVERT     = 7;
    public static final int CMD_SYNC_NEXT_MESSAGE    = 10;
    public static final int CMD_GET_CHANNEL          = 31;

    public static final int RESP_OK                   = 0;
    public static final int RESP_ERR                  = 1;
    public static final int RESP_CONTACTS_START       = 2;
    public static final int RESP_CONTACT              = 3;
    public static final int RESP_END_OF_CONTACTS      = 4;
    public static final int RESP_SELF_INFO            = 5;
    public static final int RESP_SENT                 = 6;
    public static final int RESP_CONTACT_MSG_RECV     = 7;
    public static final int RESP_CHANNEL_MSG_RECV     = 8;
    public static final int RESP_NO_MORE_MESSAGES     = 10;
    public static final int RESP_CONTACT_MSG_RECV_V3  = 16;
    public static final int RESP_CHANNEL_MSG_RECV_V3  = 17;
    public static final int RESP_CHANNEL_INFO         = 18;
    public static final int PUSH_ADVERT               = 0x80;
    public static final int PUSH_MSG_WAITING          = 0x83;
    public static final int PUSH_NEW_ADVERT           = 0x8A;

    public static final int PUB_KEY_SIZE  = 32;
    public static final int MAX_PATH_SIZE = 64;

    public static final class Contact {
        public String pubHex;
        public int type; // 1=Chat, 2=Repeater, 3=Room
        public String name;
        public double lat = Double.NaN;
        public double lon = Double.NaN;
        public long lastAdvert;
    }

    public static final class RxMessage {
        public boolean isChannel;
        public int channelIdx;
        public String fromPrefix;
        public float snr = Float.NaN;
        public long ts;
        public String text;
    }

    public static final class SelfInfo {
        public String name;
        public String pubHex;
        public int txPowerDbm;
        public double freqMhz;
        public double bwKhz;
        public int sf;
        public int cr;
    }

    public static final class ChannelInfo {
        public int idx;
        public String name;
    }

    public static byte[] buildGetChannel(int idx) {
        return new byte[]{ (byte) CMD_GET_CHANNEL, (byte) (idx & 0xFF) };
    }

    public static SelfInfo parseSelfInfo(byte[] f) {
        if (f == null || f.length < 58 || (f[0] & 0xFF) != RESP_SELF_INFO) return null;
        SelfInfo s = new SelfInfo();
        s.txPowerDbm = f[2] & 0xFF;
        s.pubHex = hexPrefix(f, 4, PUB_KEY_SIZE);
        int i = 4 + PUB_KEY_SIZE + 8 + 4; // 48
        s.freqMhz = u32le(f, i) / 1000.0; i += 4;
        s.bwKhz   = u32le(f, i) / 1000.0; i += 4;
        s.sf = f[i++] & 0xFF;
        s.cr = f[i++] & 0xFF;
        s.name = new String(f, i, f.length - i, StandardCharsets.UTF_8).replace("\0", "").trim();
        if (s.name.isEmpty()) s.name = s.pubHex.substring(0, Math.min(12, s.pubHex.length()));
        return s;
    }

    public static ChannelInfo parseChannelInfo(byte[] f) {
        if (f == null || f.length < 34 || (f[0] & 0xFF) != RESP_CHANNEL_INFO) return null;
        ChannelInfo c = new ChannelInfo();
        c.idx = f[1] & 0xFF;
        c.name = cstr(f, 2, 32);
        return c;
    }

    public static byte[] buildAppStart(String appName) {
        byte[] nm = (appName != null ? appName : "btc").getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[8 + nm.length];
        out[0] = (byte) CMD_APP_START;
        out[1] = 3; // app_target_ver = 3
        System.arraycopy(nm, 0, out, 8, nm.length);
        return out;
    }

    public static byte[] buildGetContacts() {
        return new byte[]{ (byte) CMD_GET_CONTACTS };
    }

    public static byte[] buildSyncNextMessage() {
        return new byte[]{ (byte) CMD_SYNC_NEXT_MESSAGE };
    }

    public static byte[] buildSelfAdvert() {
        return new byte[]{ (byte) CMD_SEND_SELF_ADVERT, 1 }; // flood advert
    }

    public static byte[] buildSendChannelText(int channelIdx, String text) {
        byte[] utf8 = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        if (utf8.length > 156) {
            byte[] cut = new byte[156];
            System.arraycopy(utf8, 0, cut, 0, 156);
            utf8 = cut;
        }
        long ts = System.currentTimeMillis() / 1000L;
        byte[] out = new byte[7 + utf8.length];
        out[0] = (byte) CMD_SEND_CHANNEL_TXT_MSG;
        out[1] = 0; // TXT_TYPE_PLAIN
        out[2] = (byte) (channelIdx & 0xFF);
        out[3] = (byte) (ts & 0xFF);
        out[4] = (byte) ((ts >> 8) & 0xFF);
        out[5] = (byte) ((ts >> 16) & 0xFF);
        out[6] = (byte) ((ts >> 24) & 0xFF);
        System.arraycopy(utf8, 0, out, 7, utf8.length);
        return out;
    }

    /** Wrap frame for USB serial transport: '<' (0x3C) + uint16 LE length + payload. */
    public static byte[] wrapUsbFrame(byte[] payload) {
        byte[] out = new byte[3 + payload.length];
        out[0] = 0x3C; // '<'
        out[1] = (byte) (payload.length & 0xFF);
        out[2] = (byte) ((payload.length >> 8) & 0xFF);
        System.arraycopy(payload, 0, out, 3, payload.length);
        return out;
    }

    /** Build E2E-encrypted direct P2P text frame (CMD_SEND_TXT_MSG=2) to 6-byte pubkey prefix (12 hex chars). */
    public static byte[] buildSendDirectText(String pubHex12, String text) {
        if (pubHex12 == null) return null;
        String h = pubHex12.replaceAll("[^0-9a-fA-F]", "");
        if (h.length() < 12) return null;
        byte[] utf8 = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        if (utf8.length > 148) {
            byte[] cut = new byte[148];
            System.arraycopy(utf8, 0, cut, 0, 148);
            utf8 = cut;
        }
        long ts = System.currentTimeMillis() / 1000L;
        byte[] out = new byte[13 + utf8.length];
        out[0] = (byte) CMD_SEND_TXT_MSG;
        out[1] = 0; // TXT_TYPE_PLAIN
        out[2] = 0; // attempt 0
        out[3] = (byte) (ts & 0xFF);
        out[4] = (byte) ((ts >> 8) & 0xFF);
        out[5] = (byte) ((ts >> 16) & 0xFF);
        out[6] = (byte) ((ts >> 24) & 0xFF);
        for (int i = 0; i < 6; i++) {
            out[7 + i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        }
        System.arraycopy(utf8, 0, out, 13, utf8.length);
        return out;
    }

    public static Contact parseContact(byte[] f) {
        // code(1) + pub(32) + type(1) + flags(1) + pathLen(1) + path(64) + name(32) + advertTs(4) + lat(4) + lon(4)
        if (f == null || f.length < 1 + PUB_KEY_SIZE + 3 + MAX_PATH_SIZE + 32 + 12) return null;
        Contact c = new Contact();
        int i = 1;
        c.pubHex = hexPrefix(f, i, 8);
        i += PUB_KEY_SIZE;
        c.type = f[i++] & 0xFF;
        i++; // flags
        i++; // out_path_len
        i += MAX_PATH_SIZE;
        c.name = cstr(f, i, 32);
        i += 32;
        c.lastAdvert = u32le(f, i);
        i += 4;
        int latE6 = i32le(f, i); i += 4;
        int lonE6 = i32le(f, i);
        if (latE6 != 0 || lonE6 != 0) {
            double la = latE6 / 1e6;
            double lo = lonE6 / 1e6;
            if (la >= -90 && la <= 90 && lo >= -180 && lo <= 180) {
                c.lat = la;
                c.lon = lo;
            }
        }
        if (c.name.isEmpty()) c.name = c.pubHex;
        return c;
    }

    public static RxMessage parseMessage(byte[] f) {
        if (f == null || f.length < 8) return null;
        int code = f[0] & 0xFF;
        RxMessage m = new RxMessage();
        int i = 1;
        if (code == RESP_CHANNEL_MSG_RECV_V3 || code == RESP_CONTACT_MSG_RECV_V3) {
            m.snr = ((byte) f[i]) / 4.0f;
            i += 3; // snr + 2 reserved
        }
        if (code == RESP_CHANNEL_MSG_RECV || code == RESP_CHANNEL_MSG_RECV_V3) {
            m.isChannel = true;
            if (i + 7 > f.length) return null;
            m.channelIdx = f[i++] & 0xFF;
            i++; // path_len
            i++; // txt_type
            m.ts = u32le(f, i);
            i += 4;
            m.fromPrefix = "CH" + m.channelIdx;
            m.text = new String(f, i, f.length - i, StandardCharsets.UTF_8).trim();
            return m;
        }
        if (code == RESP_CONTACT_MSG_RECV || code == RESP_CONTACT_MSG_RECV_V3) {
            m.isChannel = false;
            if (i + 12 > f.length) return null;
            m.fromPrefix = hexPrefix(f, i, 6);
            i += 6;
            i++; // path_len
            i++; // txt_type
            m.ts = u32le(f, i);
            i += 4;
            m.text = new String(f, i, f.length - i, StandardCharsets.UTF_8).trim();
            return m;
        }
        return null;
    }

    /** Stateful USB serial frame parser for '>' (0x3E) + uint16 LE length + payload. */
    public static final class UsbFramer {
        private int state = 0; // 0=wait '>', 1=len_lo, 2=len_hi, 3=payload
        private int expectLen = 0;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream(256);

        public interface OnFrame { void onFrame(byte[] frame); }

        public void feed(byte[] data, int n, OnFrame cb) {
            for (int i = 0; i < n; i++) {
                int b = data[i] & 0xFF;
                if (state == 0) {
                    if (b == 0x3E) state = 1; // '>'
                } else if (state == 1) {
                    expectLen = b;
                    state = 2;
                } else if (state == 2) {
                    expectLen |= (b << 8);
                    buf.reset();
                    if (expectLen <= 0 || expectLen > 512) { state = 0; }
                    else { state = 3; }
                } else {
                    buf.write(b);
                    if (buf.size() >= expectLen) {
                        byte[] frame = buf.toByteArray();
                        state = 0;
                        cb.onFrame(frame);
                    }
                }
            }
        }
    }

    private static int i32le(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8) | ((b[o + 2] & 0xFF) << 16) | ((b[o + 3] & 0xFF) << 24);
    }
    private static long u32le(byte[] b, int o) { return i32le(b, o) & 0xFFFFFFFFL; }
    private static String cstr(byte[] b, int o, int max) {
        int end = o;
        while (end < o + max && end < b.length && b[end] != 0) end++;
        return new String(b, o, end - o, StandardCharsets.UTF_8).trim();
    }
    private static String hexPrefix(byte[] b, int o, int len) {
        StringBuilder sb = new StringBuilder(len * 2);
        for (int i = 0; i < len && o + i < b.length; i++) {
            sb.append(String.format("%02x", b[o + i] & 0xFF));
        }
        return sb.toString();
    }
}
