#!/usr/bin/env python3
"""
btc_clearing_relay.py — Lightweight 24/7 Clearing-Node Relay for Raspberry Pi (Mode 3)
Compatible with Android btc.apk (ClearingEngine.java + MeshCoreProtocol.java).

Features:
  - UDP Clearing Listener (port 42420) for IOU1|..., BTX1|..., BTCBATCH1|..., raw TX hex
  - MeshCore USB-OTG LoRa Serial Bridge (/dev/ttyACM0, 115200 baud, auto-reconnect)
  - SHA-256 Spent-Nullifier Double-Spend Guard (persistent)
  - Randomized Nightly Batch Scheduler (22:30..02:30, cryptographically random)
  - Immediate High-Value / Zero-Trust Clearing Override
  - AES-256-GCM Encrypted Courier Blobs (BTCBATCH1|..., 100% compatible with ClearingEngine.java)
  - HTTP Status & Control API (default :8095)
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import secrets
import socket
import struct
import threading
import time
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import serial
except ImportError:
    serial = None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def nullifier_for(wire: str) -> str:
    return sha256_hex(wire.strip().encode("utf-8"))[:32]


def derive_courier_key(passphrase: str) -> bytes:
    # Exact match with ClearingEngine.java: SHA-256("zap-btc-courier-v1:" + passphrase)
    return hashlib.sha256(("zap-btc-courier-v1:" + passphrase).encode("utf-8")).digest()


def encrypt_courier_blob(payload_dict: dict, passphrase: str) -> str:
    key = derive_courier_key(passphrase)
    iv = secrets.token_bytes(12)
    pt = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, pt, None)
    return "BTCBATCH1|" + base64.b64encode(iv + ct).decode("ascii")


def decrypt_courier_blob(blob: str, passphrase: str) -> dict:
    s = blob.strip()
    if s.startswith("BTCBATCH1|"):
        s = s[len("BTCBATCH1|"):]
    raw = base64.b64decode(s)
    if len(raw) < 28:
        raise ValueError("Courier blob too short")
    iv, ct = raw[:12], raw[12:]
    pt = AESGCM(derive_courier_key(passphrase)).decrypt(iv, ct, None)
    return json.loads(pt.decode("utf-8"))


class ClearingRelay:
    def __init__(self, data_dir: Path, udp_port: int = 42420, serial_dev: str = "/dev/ttyACM0",
                 esplora_url: str = ""):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.courier_dir = self.data_dir / "courier"
        self.courier_dir.mkdir(parents=True, exist_ok=True)
        self.nullifier_file = self.data_dir / "spent_nullifiers.txt"
        self.queue_file = self.data_dir / "clearing_queue.jsonl"
        self.state_file = self.data_dir / "relay_state.json"

        self.udp_port = udp_port
        self.serial_dev = serial_dev
        self.esplora_url = esplora_url.rstrip("/")

        self.lock = threading.Lock()
        self.spent = set()
        self.queue = []
        self.batch_seq = 0
        self.next_clear_ts = 0
        self.lora_connected = False
        self.lora_rx_count = 0
        self.udp_rx_count = 0
        self.start_ts = time.time()
        self._load()

    def _load(self):
        if self.nullifier_file.exists():
            for ln in self.nullifier_file.read_text(encoding="utf-8").splitlines():
                t = ln.strip()
                if t:
                    self.spent.add(t)
        if self.queue_file.exists():
            for ln in self.queue_file.read_text(encoding="utf-8").splitlines():
                t = ln.strip()
                if t.startswith("{"):
                    try:
                        self.queue.append(json.loads(t))
                    except Exception:
                        pass
        if self.state_file.exists():
            try:
                st = json.loads(self.state_file.read_text(encoding="utf-8"))
                self.batch_seq = int(st.get("batch_seq", 0))
                self.next_clear_ts = float(st.get("next_clear_ts", 0))
            except Exception:
                pass
        if self.next_clear_ts <= time.time():
            self.schedule_random_clearing()

    def _save_state(self):
        self.state_file.write_text(json.dumps({
            "batch_seq": self.batch_seq,
            "next_clear_ts": self.next_clear_ts,
        }, indent=2), encoding="utf-8")

    def _save_queue(self):
        tmp = self.queue_file.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            for item in self.queue:
                f.write(json.dumps(item, separators=(",", ":")) + "\n")
        tmp.replace(self.queue_file)

    def _append_nullifier(self, nul: str):
        with self.nullifier_file.open("a", encoding="utf-8") as f:
            f.write(nul + "\n")

    def schedule_random_clearing(self) -> float:
        # Cryptographically random minute in [22:30 .. 02:30] (240-minute window)
        now = datetime.now()
        base = now.replace(hour=22, minute=30, second=0, microsecond=0)
        offset_min = secrets.randbelow(240)
        target = base + timedelta(minutes=offset_min)
        if target <= now + timedelta(minutes=5):
            target += timedelta(days=1)
        self.next_clear_ts = target.timestamp()
        self._save_state()
        return self.next_clear_ts

    def ingest(self, wire: str, amount_eur: float = 0.0, immediate: bool = False,
               source: str = "api") -> dict:
        w = (wire or "").strip()
        if not w:
            return {"ok": False, "error": "EMPTY_PAYLOAD"}
        # If encrypted courier batch arrived over UDP/LoRa, queue as raw courier blob if no passphrase
        nul = nullifier_for(w)
        with self.lock:
            if nul in self.spent:
                return {"ok": False, "error": "DOUBLE_SPEND", "nullifier": nul}
            self.spent.add(nul)
            self._append_nullifier(nul)
            rec = {
                "id": nul[:12],
                "nul": nul,
                "ts": int(time.time() * 1000),
                "eur": round(float(amount_eur), 2),
                "immediate": bool(immediate),
                "status": "IMMEDIATE" if immediate else "QUEUED",
                "source": source,
                "wire": w,
            }
            self.queue.append(rec)
            self._save_queue()
        if immediate and self.esplora_url:
            threading.Thread(target=self.clear_pending, args=(True,), daemon=True).start()
        return {"ok": True, "id": rec["id"], "status": rec["status"], "nullifier": nul}

    def export_courier(self, passphrase: str, only_pending: bool = True) -> dict:
        if not passphrase or len(passphrase) < 4:
            return {"ok": False, "error": "PASSPHRASE_TOO_SHORT"}
        with self.lock:
            items = [it for it in self.queue if (not only_pending or it.get("status") != "CLEARED")]
            if not items:
                return {"ok": False, "error": "NOTHING_TO_EXPORT"}
            self.batch_seq += 1
            seq = self.batch_seq
            self._save_state()
            payload = {
                "v": 1,
                "seq": seq,
                "ts": int(time.time() * 1000),
                "count": len(items),
                "items": items,
            }
        blob = encrypt_courier_blob(payload, passphrase)
        fname = f"courier_batch_{seq}_{int(time.time())}.btcbin"
        fpath = self.courier_dir / fname
        fpath.write_text(blob, encoding="utf-8")
        return {"ok": True, "seq": seq, "count": len(items), "file": str(fpath), "blob": blob}

    def import_courier(self, blob: str, passphrase: str) -> dict:
        if not passphrase or len(passphrase) < 4:
            return {"ok": False, "error": "PASSPHRASE_TOO_SHORT"}
        try:
            payload = decrypt_courier_blob(blob, passphrase)
        except Exception as e:
            return {"ok": False, "error": f"DECRYPT_FAILED: {e}"}
        imported, dupes = 0, 0
        for it in payload.get("items", []):
            wire = it.get("wire", "")
            if not wire:
                continue
            r = self.ingest(wire, amount_eur=float(it.get("eur", 0.0)),
                            immediate=bool(it.get("immediate", False)), source="courier")
            if r.get("ok"):
                imported += 1
            else:
                dupes += 1
        return {"ok": True, "seq": payload.get("seq", 0), "imported": imported, "duplicates": dupes}

    def _try_broadcast_raw_tx(self, raw_hex: str) -> tuple[bool, str]:
        if not self.esplora_url:
            return False, "OFFLINE_NO_UPSTREAM"
        try:
            req = urllib.request.Request(
                f"{self.esplora_url}/tx",
                data=raw_hex.strip().encode("ascii"),
                headers={"Content-Type": "text/plain"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return True, resp.read().decode("utf-8", errors="ignore").strip()
        except Exception as e:
            return False, str(e)

    def clear_pending(self, only_immediate: bool = False) -> dict:
        cleared, failed = 0, 0
        with self.lock:
            targets = [it for it in self.queue if it.get("status") != "CLEARED"
                       and (not only_immediate or it.get("immediate"))]
        for it in targets:
            w = it.get("wire", "")
            is_raw_tx = len(w) >= 120 and all(c in "0123456789abcdefABCDEF" for c in w)
            if is_raw_tx and self.esplora_url:
                ok_tx, msg = self._try_broadcast_raw_tx(w)
                if ok_tx:
                    it["status"] = "CLEARED"
                    it["txid"] = msg
                    cleared += 1
                else:
                    it["last_err"] = msg
                    failed += 1
            else:
                # Offline IOU or no upstream configured yet: mark ready for courier/upstream
                it["status"] = "CLEARED" if not is_raw_tx else "PENDING_UPSTREAM"
                cleared += 1 if not is_raw_tx else 0
        with self.lock:
            self._save_queue()
        return {"ok": True, "cleared": cleared, "failed": failed}

    def status(self) -> dict:
        with self.lock:
            pending = sum(1 for it in self.queue if it.get("status") != "CLEARED")
            imm = sum(1 for it in self.queue if it.get("status") == "IMMEDIATE")
            cleared = sum(1 for it in self.queue if it.get("status") == "CLEARED")
        return {
            "ok": True,
            "role": "PI_CLEARING_RELAY",
            "uptime_s": int(time.time() - self.start_ts),
            "udp_port": self.udp_port,
            "udp_rx": self.udp_rx_count,
            "lora_dev": self.serial_dev,
            "lora_connected": self.lora_connected,
            "lora_rx": self.lora_rx_count,
            "spent_nullifiers": len(self.spent),
            "queue_total": len(self.queue),
            "queue_pending": pending,
            "queue_immediate": imm,
            "queue_cleared": cleared,
            "batch_seq": self.batch_seq,
            "next_clear_ts": int(self.next_clear_ts),
            "next_clear_local": datetime.fromtimestamp(self.next_clear_ts).strftime("%Y-%m-%d %H:%M"),
        }

    def start_udp_loop(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.udp_port))

        def loop():
            while True:
                try:
                    data, addr = sock.recvfrom(4096)
                    txt = data.decode("utf-8", errors="ignore").strip()
                    if not txt:
                        continue
                    self.udp_rx_count += 1
                    imm = txt.startswith("BTX1|") or (len(txt) >= 120 and all(c in "0123456789abcdefABCDEF" for c in txt))
                    res = self.ingest(txt, immediate=imm, source=f"udp:{addr[0]}")
                    sock.sendto(json.dumps(res).encode("utf-8"), addr)
                except Exception:
                    time.sleep(0.2)

        threading.Thread(target=loop, daemon=True, name="udp-rx").start()

    def start_lora_loop(self):
        if serial is None:
            return

        def send_mc_frame(ser, payload: bytes):
            hdr = struct.pack("<BH", 0x3C, len(payload))
            ser.write(hdr + payload)

        def loop():
            while True:
                if not os.path.exists(self.serial_dev):
                    self.lora_connected = False
                    time.sleep(5)
                    continue
                try:
                    with serial.Serial(self.serial_dev, 115200, timeout=0.5) as ser:
                        self.lora_connected = True
                        # MeshCore CMD_APP_START (0x01) + version 3 + "btc-pi"
                        send_mc_frame(ser, b"\x01\x03      btc-pi")
                        last_poll = 0.0
                        buf = bytearray()
                        while True:
                            now = time.time()
                            if now - last_poll >= 4.0:
                                send_mc_frame(ser, b"\x0A")  # CMD_SYNC_NEXT_MSG
                                last_poll = now
                            chunk = ser.read(256)
                            if chunk:
                                buf.extend(chunk)
                                while len(buf) >= 3:
                                    idx = buf.find(0x3E)
                                    if idx < 0:
                                        buf.clear()
                                        break
                                    if idx > 0:
                                        del buf[:idx]
                                    if len(buf) < 3:
                                        break
                                    flen = buf[1] | (buf[2] << 8)
                                    if flen > 512:
                                        del buf[:1]
                                        continue
                                    if len(buf) < 3 + flen:
                                        break
                                    frame = bytes(buf[3:3 + flen])
                                    del buf[:3 + flen]
                                    # Extract any embedded IOU1| / BTX1| / BTCBATCH1| text
                                    s = frame.decode("utf-8", errors="ignore")
                                    for prefix in ("IOU1|", "BTX1|", "BTCBATCH1|"):
                                        p = s.find(prefix)
                                        if p >= 0:
                                            self.lora_rx_count += 1
                                            wire = s[p:].strip("\x00\r\n ")
                                            self.ingest(wire, immediate=(prefix == "BTX1|"), source="lora:meshcore")
                                            break
                except Exception:
                    self.lora_connected = False
                    time.sleep(5)

        threading.Thread(target=loop, daemon=True, name="lora-rx").start()

    def start_scheduler_loop(self):
        def loop():
            while True:
                if time.time() >= self.next_clear_ts:
                    self.clear_pending(only_immediate=False)
                    self.schedule_random_clearing()
                time.sleep(15)

        threading.Thread(target=loop, daemon=True, name="sched").start()


def run_http(relay: ClearingRelay, host: str, port: int):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, code: int, obj: dict):
            body = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path in ("/", "/status", "/health"):
                self._send(200, relay.status())
            elif self.path == "/queue":
                with relay.lock:
                    self._send(200, {"ok": True, "items": relay.queue[-100:]})
            else:
                self._send(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(ln, 262144)) if ln > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                body = {}
            if self.path == "/ingest":
                self._send(200, relay.ingest(
                    body.get("wire", ""),
                    amount_eur=float(body.get("eur", 0.0)),
                    immediate=bool(body.get("immediate", False)),
                    source="http",
                ))
            elif self.path == "/courier/export":
                self._send(200, relay.export_courier(body.get("passphrase", ""), bool(body.get("only_pending", True))))
            elif self.path == "/courier/import":
                self._send(200, relay.import_courier(body.get("blob", ""), body.get("passphrase", "")))
            elif self.path == "/clear/now":
                self._send(200, relay.clear_pending(bool(body.get("only_immediate", False))))
            elif self.path == "/schedule/reroll":
                ts = relay.schedule_random_clearing()
                self._send(200, {"ok": True, "next_clear_ts": int(ts),
                                 "next_clear_local": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")})
            else:
                self._send(404, {"ok": False, "error": "NOT_FOUND"})

    srv = http.server.ThreadingHTTPServer((host, port), Handler)
    srv.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="BTC 24/7 Clearing Relay Daemon for Raspberry Pi")
    ap.add_argument("--data-dir", default="/var/lib/btc-clearing")
    ap.add_argument("--udp-port", type=int, default=42420)
    ap.add_argument("--http-port", type=int, default=8095)
    ap.add_argument("--serial-dev", default="/dev/ttyACM0")
    ap.add_argument("--esplora-url", default="", help="Optional Esplora API base URL for raw TX broadcast")
    args = ap.parse_args()

    relay = ClearingRelay(Path(args.data_dir), args.udp_port, args.serial_dev, args.esplora_url)
    relay.start_udp_loop()
    relay.start_lora_loop()
    relay.start_scheduler_loop()
    run_http(relay, "0.0.0.0", args.http_port)


if __name__ == "__main__":
    main()
