# btc — Offline 3-Mode Bitcoin Payment & Clearing Architecture

Zero-Gradle Android app + 24/7 Raspberry Pi Clearing-Relay designed for offline, low-connectivity, and blackout operation.

<p align="center">
  <img src="doc/screenshot_s8_3modes.png" alt="btc 3-Mode Architecture on Android" width="320" />
</p>

## 3-Device Security Architecture

One app, locked into one of three strictly separated roles:

1. **Air-Gapped Signer (QR-only)**
   - No network, Bluetooth, NFC, or LoRa active; live airplane-mode check.
   - Zero-dependency Mainnet `secp256k1` + Bech32 (`bc1q…`) + BIP-143 P2WPKH + signed offline `IOU1|…` vouchers.
   - Signs strictly via QR code after explicit human review.
2. **Point of Sale / POS (QR + NFC with acoustic beep)**
   - No Bluetooth or LoRa (near-field only).
   - **Hybrid model:** Small trusted payments are verified locally with a persistent SHA-256 spent-nullifier double-spend guard and confirmed with an immediate acoustic beep; high-value payments (configurable threshold) or zero-trust customers trigger **immediate clearing**.
3. **Clearing Node (Android or 24/7 Raspberry Pi)**
   - **Transport:** UDP-LAN, MeshCore LoRa (USB-OTG serial), optional embedded `bitcoind`, and **AES-256-GCM encrypted courier blobs (`BTCBATCH1|…`)** for physical Sneakernet transport to the nearest GSM/Internet uplink.
   - **Randomized nightly batching** (`22:30–02:30`) to mitigate traffic/timing analysis, plus instant override for high-value/zero-trust payments.

## Repository Layout

- `app/` — Zero-Gradle Android app (`AndroidManifest.xml`, `src/de/ibz/btc/`, `assets/`, `scripts/build_btc_apk.sh`)
- `pi/` — Lightweight 24/7 Raspberry Pi Clearing-Relay (`btc_clearing_relay.py` + `btc-clearing-relay.service`, ~25 MB RAM)
- `doc/` — Screenshots

## Quick Start

### Android APK
```bash
cd app
./scripts/build_btc_apk.sh
adb install -r build/btc.apk
```

### Raspberry Pi Clearing-Relay
```bash
python3 pi/btc_clearing_relay.py --data-dir /var/lib/btc-clearing --udp-port 42420 --http-port 8095 --serial-dev /dev/ttyACM0
```
