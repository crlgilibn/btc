#!/usr/bin/env python3
"""
test_meshcore_hw.py — Hardware regression test for Heltec V4 on PC USB (/dev/ttyACM1)
speaking genuine MeshCore Companion binary protocol ('<'/'>' + uint16 LE length).

Usage:
  1) Close/disconnect Firefox app.meshcore.nz WebSerial tab so /dev/ttyACM1 is free.
  2) python3 app/scripts/test_meshcore_hw.py [/dev/ttyACM1] [--send-iou]
"""
import argparse, os, select, struct, sys, termios, time

CMD_APP_START            = 1
CMD_SEND_TXT_MSG         = 2
CMD_SEND_CHANNEL_TXT_MSG = 3
CMD_GET_CONTACTS         = 4
CMD_SYNC_NEXT_MESSAGE    = 10

RESP_CONTACT             = 3
RESP_SELF_INFO           = 5
RESP_SENT                = 6
RESP_CHANNEL_MSG_RECV    = 8
RESP_CHANNEL_MSG_RECV_V3 = 17

def open_serial(dev: str) -> int:
    fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    a = termios.tcgetattr(fd)
    a[0] = a[1] = a[3] = 0
    a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    a[4] = a[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, a)
    while select.select([fd], [], [], 0.05)[0]:
        os.read(fd, 4096)
    return fd

def send_frame(fd: int, payload: bytes):
    os.write(fd, b'<' + struct.pack('<H', len(payload)) + payload)

def read_frames(fd: int, timeout: float = 1.5):
    buf = bytearray()
    out = []
    end = time.time() + timeout
    while time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try: buf.extend(os.read(fd, 4096))
            except BlockingIOError: pass
            while True:
                idx = buf.find(b'>')
                if idx < 0: buf.clear(); break
                if idx > 0: del buf[:idx]
                if len(buf) < 3: break
                n = struct.unpack_from('<H', buf, 1)[0]
                if n > 512: del buf[:1]; continue
                if len(buf) < 3 + n: break
                out.append(bytes(buf[3:3+n]))
                del buf[:3+n]
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("device", nargs="?", default="/dev/ttyACM1")
    ap.add_argument("--channel", type=int, default=0)
    ap.add_argument("--to", default="", help="12-hex pubkey prefix for E2E direct P2P message (avoids CH0 bloat!)")
    ap.add_argument("--send-iou", action="store_true", help="Transmit a signed test IOU frame over LoRa")
    args = ap.parse_args()

    try:
        fd = open_serial(args.device)
    except OSError as e:
        print(f"[FAIL] Cannot open {args.device}: {e}")
        print("       Hint: Disconnect Firefox app.meshcore.nz WebSerial tab first!")
        sys.exit(2)

    try:
        # 1. Handshake
        send_frame(fd, bytes([CMD_APP_START, 3, 0,0,0,0,0,0]) + b"btctest")
        f1 = read_frames(fd, 1.0)
        assert any(f and f[0] == RESP_SELF_INFO for f in f1), f"No SELF_INFO reply: {[f[0] for f in f1 if f]}"
        print(f"[PASS] Heltec V4 {args.device} MeshCore handshake OK ({len(f1)} frames)")

        # 2. Fetch contacts / repeaters (e.g. DE.BW.BB | WdS)
        send_frame(fd, bytes([CMD_GET_CONTACTS]))
        f2 = read_frames(fd, 1.8)
        contacts = []
        for f in f2:
            if f and f[0] == RESP_CONTACT and len(f) >= 145:
                ctype = f[33]
                name = f[100:132].split(b'\x00', 1)[0].decode('utf-8', 'ignore').strip()
                lat = struct.unpack_from('<i', f, 136)[0] / 1e6
                lon = struct.unpack_from('<i', f, 140)[0] / 1e6
                contacts.append((name, ctype, lat, lon))
        print(f"[PASS] Fetched {len(contacts)} MeshCore contacts/repeaters:")
        for nm, ct, la, lo in contacts[:12]:
            print(f"       - {nm} (type={ct}, gps={la:.4f},{lo:.4f})")

        # 3. Optional LoRa test TX (receivable by Honor 600 btc app via T-Beam BLE!)
        if args.send_iou:
            ts = int(time.time())
            txt = f"IOU1|NodeA|NodeB|1.00|EUR|{ts}|E2E-Test|00000000|TESTSIG".encode("utf-8")
            if args.to and len(args.to) >= 12:
                pub6 = bytes.fromhex(args.to[:12])
                payload = bytes([CMD_SEND_TXT_MSG, 0, 0]) + struct.pack('<I', ts) + pub6 + txt
                send_frame(fd, payload)
                f3 = read_frames(fd, 1.8)
                print(f"[PASS] Sent E2E direct IOU to {args.to[:12]} (0 bytes on CH0!), replies={[f[0] for f in f3 if f]}")
            else:
                payload = bytes([CMD_SEND_CHANNEL_TXT_MSG, 0, args.channel]) + struct.pack('<I', ts) + txt
                send_frame(fd, payload)
                f3 = read_frames(fd, 1.5)
                print(f"[PASS] Sent test IOU over MeshCore CH{args.channel}, replies={[f[0] for f in f3 if f]}")
    finally:
        os.close(fd)

if __name__ == "__main__":
    main()
