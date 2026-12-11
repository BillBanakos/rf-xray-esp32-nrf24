# RF X-ray: 2.4 GHz Physical-Layer Analyzer & Wi-Fi CSI Radar

**What can you do with two €5 boards (an ESP32 DevKit + an nRF24L01+PA+LNA) that a €1,000 smartphone physically cannot?**

**Receive-only by default** (optional manual CW carrier TX in `[5] CW Lab` for PA+LNA link-budget demos).

![RF X-ray Live View](RF_X-ray_v4.png)

Smartphones lock their radios inside closed-source baseband firmware that only exposes high-level Wi-Fi SSIDs and BLE advertisements. **RF X-ray** strips away the black box and exploits the full hardware capabilities of both chips simultaneously across both ESP32 CPU cores:

### 10 Things This €10 Box Does That a Smartphone Cannot
1. **Live 2.4 GHz Spectrum & Waterfall (2400–2525 MHz):** Sees raw RF energy every 1 MHz via the nRF24 + 20 dB LNA—including non-Wi-Fi sources (microwave ovens, Zigbee, RC drones, analog video, RF jammers).
2. **41.5 MHz Beyond the Legal Band Edge (`2484–2525 MHz`):** Smartphones stop at 2483.5 MHz; the nRF24 watches above the ISM band for microwave splatter, Ch 14, and non-compliant gear.
3. **Wi-Fi CSI Motion, Breathing & Multipath Radar (`[3]`):** Passively extracts all **52 OFDM subcarriers** (`esp_wifi_set_csi`) from the room's own Wi-Fi router to detect hand waves, human motion, **contactless breathing rate (BPM)**, and **IFFT wall-bounce multipath delays (ns)**—with zero transmissions.
4. **"Dark RF" Fusion (ESP32 + nRF24):** Compares nRF24 total RF busy % against ESP32 decoded Wi-Fi airtime per channel to highlight non-Wi-Fi transmitters directly on the spectrum.
5. **True Wi-Fi Monitor Mode X-Ray:** Captures hardware **noise floor / SNR**, live **Mbps & 802.11b legacy tax**, **deauth attacks**, **EAPOL 4-way Wi-Fi joins**, **MAC randomization %**, **WPS / country codes**, plus on-air Beacon IE parsing for **connected client counts (`BSS Load`)** and **802.11w PMF (deauth immunity)**.
6. **40 µs RF Oscilloscope (`25 kHz`):** Resolves the **50 Hz AC mains pulse of a microwave oven (20 ms)**, **102.4 ms Wi-Fi beacons**, **625 µs Classic Bluetooth audio slots**, and BLE bursts.
7. **2 Mbps Promiscuous GFSK Mouse & Clicker Sniffer:** Uses the nRF24's undocumented 2-byte address preamble trick (`SETUP_AW = 0x00`) to detect **Logitech Unifying wireless mice, keyboards, presentation clickers, and drones**.
8. **BLE `SCAN_REQ`, `CONNECT_IND`, IoT Sensors & Spam Detector:** The €2 nRF24 catches phones actively scanning Bluetooth (`SCAN_REQ`, CRC-24 verified) and live pairing channel maps (`CONNECT_IND`), while the ESP32 decodes AirPods batteries, AirTags, Google Fast Pair models, **live temperature/humidity sensors (RuuviTag, BTHome, Xiaomi, Govee)**, and **Flipper Zero / BLE spam floods**.
9. **RF Foxhunt / Direction Finder (`[4]`):** Locks onto any AirTag, BLE device, or Wi-Fi AP with a full-screen live RSSI meter, peak hold, and 20 s sparkline—rotate the external SMA antenna (or shield it with your hand) to locate it in the room.
10. **Hear 2.4 GHz (`s` key):** Plays the actual 25 kHz RF oscilloscope wave as audio (hear Wi-Fi beacons tick at 9.8 Hz and microwaves buzz at 50 Hz!) plus a live **Geiger-counter pitch** in Foxhunt mode.
11. **CW / PA+LNA Link-Budget & Radiation Lab (`[5]`):** Dedicated lab view with 3 big readout cards, polar radiation pattern (**WITH vs WITHOUT PA+LNA**), zoomed narrowband CW spectrum (`fc ± 12 MHz`), walk-around power history (`±1σ`), live **Friis Link Budget** (margin & max range), **ESP32 live RSSI/SNR**, optional hardware CW carrier TX (`CONT_WAVE`, 4 PA steps up to `+20 dBm`), and PNG + CSV export.

---

## Repository Layout

```text
pa_lna_module/
├─ Dockerfile                     Single-container Docker image (Web GUI on :8988)
├─ docker-compose.yml             One-command Docker launch
├─ flash_esp32.py                 Auto-detects ESP32 COM port & flashes firmware
├─ bridge.py                      Zero-config USB-Serial -> TCP bridge (for Docker on Windows/macOS)
├─ launcher.py                    Optional Tkinter helper (auto-selects ESP32 COM port)
├─ firmware/
│  ├─ rx_esp32/                   ESP32 + nRF24 dual-core receive-only firmware (PlatformIO)
│  └─ tx_nano/                    Optional Arduino Nano demo transmitter (not needed for RF X-ray)
└─ app/
   ├─ show.py                     4-view RF X-ray GUI (native desktop + Docker WebAgg)
   ├─ rfdecode.py                 BLE, GFSK mouse, IoT sensor & 40 us scope decoders
   ├─ esp_detect.py               Automatic ESP32 COM / ttyUSB port discovery
   ├─ oui_cache.txt               Offline 31k MAC vendor database (Wireshark manuf)
   └─ requirements.txt            Python dependencies
```

---

## Hardware Wiring (nRF24L01+PA+LNA → ESP32 DevKit)

| nRF24 Pin | ESP32 DevKit Pin | Notes |
|---|---|---|
| `1 GND` | `GND` | |
| `2 VCC` | `3V3` | **Solder/add a 10–100 µF capacitor across VCC/GND at the nRF24 module** |
| `3 CE` | `D4` (GPIO4) | |
| `4 CSN` | `D5` (GPIO5) | |
| `5 SCK` | `D18` (GPIO18) | |
| `6 MOSI` | `D23` (GPIO23) | |
| `7 MISO` | `D19` (GPIO19) | |
| `8 IRQ` | *(not connected)* | |

---

## Step 1: Load Firmware Onto the ESP32 (Auto-COM Detection)

Only the firmware needs to be uploaded once to the ESP32. The flasher **automatically detects which COM / `/dev/ttyUSB*` port has the ESP32** (matching CP210x / CH340 / CH9102 / FTDI / Espressif USB-UART bridges and skipping virtual Bluetooth COM ports):

```bash
pip install platformio pyserial
python flash_esp32.py
```

- If upload pauses at `Connecting...`, hold the **BOOT** button on the ESP32 for 2 seconds.
- To override the port manually: `python flash_esp32.py COM10` (or `/dev/ttyUSB0`).
- You can also use the desktop helper `python launcher.py`, which automatically selects the ESP32 COM port in the dropdown.

---

## Step 2: Run RF X-ray

### Option A — Single Docker Container (Recommended, Zero Python Setup)

The entire app runs inside one Docker container and serves the interactive GUI in your browser at **`http://localhost:8988`**.

1. **On Windows / macOS with your ESP32 plugged in:**
   Start the auto-detecting serial bridge once on your host (finds the ESP32 COM port automatically):
   ```bash
   python bridge.py
   ```
   Then start the single Docker container in another terminal:
   ```bash
   docker compose up --build
   ```
   Open **`http://localhost:8988`** — the container automatically connects to `bridge.py` (`host.docker.internal:7777`).

2. **On Linux with your ESP32 plugged in:**
   Uncomment the `devices:` block in `docker-compose.yml` (`/dev/ttyUSB0:/dev/ttyUSB0`), then run:
   ```bash
   docker compose up --build
   ```
   Open **`http://localhost:8988`** — the container auto-detects the ESP32 directly.

3. **No hardware plugged in (Simulation / Rehearsal Mode):**
   Just run:
   ```bash
   docker compose up --build
   ```
   If no ESP32 or bridge is detected, the container automatically starts in **`--sim` rehearsal mode** at **`http://localhost:8988`**.

---

### Option B — Run Natively on Windows (Auto-COM + Live "Hear 2.4 GHz" Audio!)

Running natively enables **live Windows speaker audio (`s` key)** in addition to **automatic ESP32 COM port detection**:

```bash
pip install -r app/requirements.txt
python app/show.py
```

Other handy flags:
- `python app/show.py --sim` — rehearse all 4 views without hardware
- `python app/show.py --port COM10` — force a specific port
- `python app/show.py --replay app/recordings/<file>.log --speed 2` — replay a recording

---

## Controls (Keyboard & Clickable Top Tabs)

| Key | Action |
|---|---|
| `1` | **Live RF X-ray** (spectrum, waterfall, Dark RF, 40 µs scope, BLE/GFSK, Wi-Fi X-ray) |
| `2` | **10-Minute Spectrum History** |
| `3` / `m` | **Wi-Fi CSI Radar** (52 subcarriers, motion detector, breathing BPM, IFFT wall reflections) |
| `4` | **RF Foxhunt / Direction Finder** (`↑`/`↓` or `[`/`]` to switch target) |
| `5` | **CW / PA+LNA Link-Budget Lab** (`c` Calibrate · `w` Log WITH · `u` Log WITHOUT · `a` Angle +30° · `←`/`→` CW Freq · `t` Hardware CW TX · `↑`/`↓` Power/Distance · `e` Export PNG+CSV) |
| `s` | Toggle **Hear 2.4 GHz** audio (25 kHz oscilloscope sound + Foxhunt Geiger pitch; native Windows) |
| `b` | Cycle nRF24 RX bandwidth (`250K` max sensitivity · `1M` standard · `2M` wideband) |
| `o` | Trigger 40 µs oscilloscope capture now |
| `h` | Clear peak hold (spectrum & foxhunt) |
| `r` | Start / stop recording to `app/recordings/` |
| `p` | Save screenshot to `app/screenshots/` |
| `f` | Fullscreen |
| `q` | Quit |

---

## Privacy & Ethics

- **Strictly receive-only:** Neither radio ever transmits Wi-Fi, BLE, or GFSK packets.
- **Privacy-preserving:** Device MAC addresses and Bluetooth personal device names are never displayed; Wi-Fi frame talker/prober MACs are hashed on the ESP32 before counting.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ERR nrf24 not responding` | Check wiring and add a 10–100 µF capacitor across nRF24 `VCC`/`GND`. Send `DIAG` at 921600 baud (expected `STATUS=0E SETUP_AW=03`). |
| `No ESP32 serial port detected` | Use a data USB cable (not charge-only) and install the CP210x or CH340 driver. |
| Upload stalls at `Connecting...` | Hold the ESP32 **BOOT** button for 2 seconds when flashing starts. |
| Docker starts in `--sim` on Windows | Start `python bridge.py` on Windows first, then restart `docker compose up`. |
