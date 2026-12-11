#!/usr/bin/env python3
"""
RF X-ray v4 - Projector app for ESP32 + nRF24L01+PA+LNA. Strictly receive-only.

    python show.py                               auto-detect ESP32 COM port!
    python show.py --port COM10                  explicit serial port
    python show.py --tcp host:7777               connect via bridge.py (Docker on Windows/macOS)
    python show.py --web                         browser GUI on http://localhost:8988 (Docker)
    python show.py --sim                         rehearse all features without hardware
    python show.py --replay recordings/x.log     replay a recording (--speed 2 for 2x)

Keys:
    1 Live X-ray    2 10-min history    3 Wi-Fi CSI Radar    4 RF Foxhunt
    s toggle Hear 2.4 GHz audio    Up/Down pick foxhunt target    b nRF24 rate (250k/1M/2M)
    o oscilloscope now    h clear peak    r record    p screenshot    f fullscreen    q quit
"""
import argparse
import collections
import csv
import io
import math
import os
import queue
import random
import socket
import sys
import threading
import time
import urllib.request
import wave

import numpy as np
import matplotlib

# Enable WebAgg browser UI when --web or RFXRAY_WEB=1 (used inside single Docker container)
_WEB_MODE = ('--web' in sys.argv) or (os.environ.get('RFXRAY_WEB') == '1')
if _WEB_MODE:
    matplotlib.use('WebAgg')

import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation

if _WEB_MODE:
    plt.rcParams['webagg.address'] = '0.0.0.0'
    plt.rcParams['webagg.port'] = int(os.environ.get('RFXRAY_WEB_PORT', '8988'))
    plt.rcParams['webagg.open_in_browser'] = False

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from rfdecode import (
    decode_adv, encode_adv, decode_gfsk, describe_adv, is_ble_spam_pkt,
    distance_m, analyze_scope, WIFI_AUTH, WIFI_CIPHER,
)
from esp_detect import find_esp32_port

try:
    import winsound as _winsound
except ImportError:
    _winsound = None

NCH, F0 = 126, 2400
FREQS = F0 + np.arange(NCH)
HIST = 150
LT_ROW_S = 4.0
WIFI_CH = np.arange(1, 14)
BLE_KEEP_S = 30
SCOPE_EVERY_S = 14
MONO = 'monospace'
C_NRF, C_ESP, C_MIX, C_RAD = '#ff9f1c', '#4ea8ff', '#c77dff', '#00f5d4'
C_WARN, C_BG = '#ff4d6d', '#0b0b12'

for _k in list(plt.rcParams):
    if _k.startswith('keymap.') and _k not in ('keymap.fullscreen', 'keymap.quit'):
        plt.rcParams[_k] = []
plt.style.use('dark_background')


def wifi_idx(n):
    c = 7 + 5 * n
    return max(0, c - 10), min(NCH, c + 11)


# ====================================================================== Hear 2.4 GHz (RF Audio)
class RfAudio:
    """Zero-dependency RF sonification: plays 25 kHz RF oscilloscope & Foxhunt Geiger pings."""
    def __init__(self):
        self.enabled = False
        self.supported = _winsound is not None
        self._last_ping = 0.0

    @staticmethod
    def _wav_bytes(samples_f32, sr):
        pcm = np.clip(samples_f32 * 22000.0, -32767, 32767).astype('<i2').tobytes()
        buf = io.BytesIO()
        with wave.open(buf, 'wb') as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(int(sr))
            w.writeframes(pcm)
        return buf.getvalue()

    def play_scope(self, bits, dt_s):
        """Play the raw RF oscilloscope waveform directly as audio (25 kHz -> real radio sound!)."""
        if not self.enabled or not self.supported or len(bits) < 200:
            return
        sr = int(round(1.0 / max(dt_s, 1e-5)))
        sr = max(8000, min(48000, sr))
        x = np.asarray(bits, dtype=np.float32)
        x = x - float(x.mean())
        # Gentle 5-tap low-pass makes 50 Hz microwave hum & 9.8 Hz Wi-Fi ticks crisp & pleasant
        x = np.convolve(x, np.ones(5, dtype=np.float32) / 5.0, mode='same')
        # Fade in/out 10 ms to prevent speaker click
        fade = min(len(x) // 4, max(1, sr // 100))
        x[:fade] *= np.linspace(0, 1, fade, dtype=np.float32)
        x[-fade:] *= np.linspace(1, 0, fade, dtype=np.float32)
        try:
            _winsound.PlaySound(self._wav_bytes(x, sr), _winsound.SND_MEMORY | _winsound.SND_ASYNC)
        except Exception:
            pass

    def play_foxhunt(self, rssi):
        """Non-blocking Geiger-counter ping: stronger RSSI -> higher pitch & faster clicks."""
        if not self.enabled or not self.supported:
            return
        now = time.time()
        norm = max(0.0, min(1.0, (rssi + 92.0) / 55.0))
        interval = 0.65 - 0.52 * norm           # 650 ms far -> 130 ms close
        if now - self._last_ping < interval:
            return
        self._last_ping = now
        freq = 360.0 + 1350.0 * norm            # 360 Hz far -> 1710 Hz right on top of target
        sr = 22050
        n = int(sr * 0.042)                     # 42 ms crisp sonar ping
        t = np.arange(n, dtype=np.float32) / sr
        env = np.sin(np.pi * np.linspace(0, 1, n, dtype=np.float32))
        sig = 0.65 * env * np.sin(2.0 * np.pi * freq * t)
        try:
            _winsound.PlaySound(self._wav_bytes(sig, sr), _winsound.SND_MEMORY | _winsound.SND_ASYNC)
        except Exception:
            pass

    def stop(self):
        if self.supported:
            try:
                _winsound.PlaySound(None, _winsound.SND_PURGE)
            except Exception:
                pass


# ====================================================================== OUI maker lookup
class Oui:
    CACHE = os.path.join(HERE, 'oui_cache.txt')
    URLS = ['https://www.wireshark.org/download/automated/data/manuf',
            'https://standards-oui.ieee.org/oui/oui.csv']

    def __init__(self):
        self.table, self.state, self.err = {}, 'loading', 'no data'
        threading.Thread(target=self._load, daemon=True).start()

    def _load(self):
        try:
            if os.path.exists(self.CACHE):
                with open(self.CACHE, encoding='utf-8') as f:
                    self.table = dict(l.rstrip('\n').split('\t', 1) for l in f if '\t' in l)
            if not self.table:
                for url in self.URLS:
                    try:
                        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                        txt = urllib.request.urlopen(req, timeout=20).read().decode('utf-8', 'replace')
                    except Exception as e:
                        self.err = f'{type(e).__name__}'
                        continue
                    self.table = self._parse(txt, url.endswith('.csv'))
                    if self.table:
                        with open(self.CACHE, 'w', encoding='utf-8') as f:
                            f.writelines(f'{k}\t{v}\n' for k, v in self.table.items())
                        break
            self.state = f'{len(self.table)//1000}k OUIs' if self.table else f'offline'
        except Exception:
            self.state = 'offline'

    @staticmethod
    def _short(name):
        for cut in (',', ' Co.', ' Inc', ' Ltd', ' LLC', ' GmbH', ' Corporation', ' Technologies', ' Technology'):
            name = name.split(cut)[0]
        return name.strip()[:14]

    def _parse(self, txt, is_csv):
        t = {}
        if is_csv:
            for row in csv.reader(io.StringIO(txt)):
                if len(row) >= 3 and len(row[1]) == 6:
                    t[row[1].upper()] = self._short(row[2])
        else:
            for line in txt.splitlines():
                p = line.split('\t')
                if len(p) >= 2 and not line.startswith('#') and '/' not in p[0] and len(p[0]) == 8:
                    t[p[0].replace(':', '').upper()] = self._short(p[2] if len(p) > 2 else p[1])
        return t

    def lookup(self, bssid):
        b = bssid.replace(':', '').upper()
        if len(b) < 6:
            return ''
        if int(b[:2], 16) & 0x02:
            return '(virtual)'
        return self.table.get(b[:6], '')


# ====================================================================== Data sources
class SerialRadio:
    live = True

    def __init__(self, port, baud):
        import serial
        self.ser = serial.Serial()
        self.ser.port, self.ser.baudrate, self.ser.timeout, self.ser.write_timeout = port, baud, 0.2, 0.5
        self.ser.dtr = self.ser.rts = False
        self.ser.open()
        time.sleep(1.0)
        self.ser.reset_input_buffer()
        self.q = queue.Queue()
        self.tx_q = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._writer, daemon=True).start()

    def send(self, cmd):
        self.tx_q.put(cmd)

    def _writer(self):
        while True:
            cmd = self.tx_q.get()
            try:
                self.ser.write((cmd + '\n').encode())
            except Exception:
                pass

    def _reader(self):
        while True:
            try:
                line = self.ser.readline()
            except Exception as e:
                self.q.put(f'ERR serial: {e}')
                return
            if line:
                self.q.put(line.decode(errors='ignore').strip())


class TcpRadio:
    """Connects to bridge.py over TCP (for running inside Docker on Windows/macOS)."""
    live = True

    def __init__(self, host, port):
        self.host, self.port = host, int(port)
        self.q = queue.Queue()
        self.tx_q = queue.Queue()
        self._sock = None
        self._lock = threading.Lock()
        threading.Thread(target=self._run, daemon=True).start()
        threading.Thread(target=self._writer, daemon=True).start()

    def send(self, cmd):
        self.tx_q.put(cmd)

    def _writer(self):
        while True:
            cmd = self.tx_q.get()
            with self._lock:
                s = self._sock
            if s:
                try:
                    s.sendall((cmd + '\n').encode())
                except Exception:
                    pass

    def _run(self):
        while True:
            try:
                s = socket.create_connection((self.host, self.port), timeout=4.0)
                s.settimeout(None)
                with self._lock:
                    self._sock = s
                self.q.put(f'INFO tcp connected {self.host}:{self.port}')
                f = s.makefile('r', encoding='utf-8', errors='ignore')
                for line in f:
                    line = line.strip()
                    if line:
                        self.q.put(line)
            except Exception as e:
                self.q.put(f'ERR tcp {self.host}:{self.port} ({e}) — retrying...')
            finally:
                with self._lock:
                    if self._sock:
                        try:
                            self._sock.close()
                        except Exception:
                            pass
                        self._sock = None
                time.sleep(2.0)


class ReplayRadio:
    live = False

    def __init__(self, path, speed=1.0):
        self.q, self.path, self.speed = queue.Queue(), path, speed
        threading.Thread(target=self._run, daemon=True).start()

    def send(self, cmd):
        pass

    def _run(self):
        t_prev = None
        with open(self.path, encoding='utf-8') as f:
            for row in f:
                if '\t' not in row:
                    continue
                t, line = row.rstrip('\n').split('\t', 1)
                t = float(t)
                if t_prev is not None:
                    time.sleep(max(0.0, (t - t_prev) / self.speed))
                t_prev = t
                self.q.put(line)
        self.q.put('INFO replay finished')


class SimRadio:
    """Realistic simulator exercising all v4 hardware attributes (CSI, GFSK, BSS Load, Foxhunt, etc.)."""
    live = True
    # (rssi, ch, auth, bssid, sec, bw, phy, flags, cc, ssid, sta_cnt, pmf)
    NETS = [
        (-44, 6, 3, 'f4:92:bf:11:22:33', 0, 1, 15, (4 << 4) | 2, 'GR', 'UPatras', 42, 2),
        (-54, 6, 5, 'f4:92:bf:11:22:34', 0, 1, 15, (4 << 4), 'GR', 'eduroam', 68, 2),
        (-61, 1, 7, '00:1a:2b:3c:4d:5e', 1, 2, 15, (4 << 4), 'GR', 'IEEE-SB', 11, 1),
        (-69, 11, 3, '60:45:cb:aa:bb:cc', 0, 1, 7, (4 << 4) | 1, 'GR', 'COSMOTE-9F21', 4, 0),
        (-79, 11, 0, '62:45:cb:aa:bb:cd', 0, 1, 3, 0, '--', '', -1, 0),
        (-75, 13, 6, '3c:84:6a:01:02:03', 2, 2, 15, (8 << 4), 'EU', 'Lab-WiFi6', 7, 2),
    ]

    def __init__(self):
        self.q, self.mode = queue.Queue(), 'IDLE'
        self.esp_mode = 'NORMAL'
        self.radar_ch = 6
        self.rate = 1
        self.cw_ch = 24
        self.cw_pwr = 3
        self.sim_pa_on = True                  # toggle WITH vs WITHOUT PA+LNA in sim with 'v'
        self.q.put('INFO sim nrf24=ok ble=ok csi=ok')
        self.devs = {f'{random.getrandbits(48):012x}': self._payload(i) for i in range(38)}
        self.pending_scope = None
        threading.Thread(target=self._run, daemon=True).start()

    @staticmethod
    def _payload(i):
        if i == 0:  # RuuviTag live temperature/humidity/pressure!
            t = int(23.6 / 0.005)
            h = int(48.0 / 0.0025)
            p = int(1013.2 * 100 - 50000)
            bat = ((3020 - 1600) << 5)
            rv = bytes([5]) + t.to_bytes(2, 'big', signed=True) + h.to_bytes(2, 'big') + p.to_bytes(2, 'big') + bytes(6) + bat.to_bytes(2, 'big') + bytes(9)
            return bytes([len(rv) + 3, 0xFF, 0x99, 0x04]) + rv
        if i == 1:  # Google Fast Pair Sony WH-1000XM5
            return bytes([6, 0x16, 0x2C, 0xFE, 0x2D, 0x7A, 0x23])
        if i == 2:  # BTHome v2 Temp/Humidity sensor
            return bytes([11, 0x16, 0xD2, 0xFC, 0x40, 0x01, 88, 0x02, 0xD0, 0x08, 0x03, 0xC4, 0x12])
        k = random.random()
        if k < 0.16:
            ap = bytes([0x07, 0x19, 0x01, random.choice([0x0E, 0x14, 0x0F]), 0x20, random.choice([0x55, 0x2B, 0x03]),
                        random.randint(3, 10) << 4 | random.randint(3, 10), 0x30 | random.randint(5, 10), 0x39, 0, 0]) + bytes(16)
            return bytes([len(ap) + 3, 0xFF, 0x4C, 0x00]) + ap
        if k < 0.48:
            ni = bytes([0x10, 0x05, random.choice([0x13, 0x1B, 0x1E, 0x03]), 0x1C, 1, 2, 3])
            return bytes([2, 1, 0x1A, len(ni) + 3, 0xFF, 0x4C, 0x00]) + ni
        if k < 0.58:
            fm = bytes([0x12, 0x19, 0x00]) + bytes(24)
            return bytes([len(fm) + 3, 0xFF, 0x4C, 0x00]) + fm
        if k < 0.72:
            ms = bytes([0x06, 0x00, 0x01, random.choice([0x09, 0x0F]), 0x20, 0x02]) + bytes(20)
            return bytes([len(ms) + 1, 0xFF]) + ms
        if k < 0.85:
            return bytes([2, 1, 6, 5, 0xFF, 0x75, 0x00, 0x42, 0x09])
        return bytes([2, 1, 6])

    def send(self, cmd):
        c = cmd.strip().upper()
        if c in ('SCAN', 'IDLE'):
            self.mode = c
        elif c.startswith('CWRX '):
            self.cw_ch = int(c.split()[1])
            self.mode = 'CWRX'
            self.q.put(f'INFO mode=CWRX ch={self.cw_ch} rate=1M')
        elif c.startswith('CWTX '):
            p = c.split()
            self.cw_ch = int(p[1])
            self.cw_pwr = int(p[2]) if len(p) > 2 else 0
            self.mode = 'CWTX'
            self.q.put(f'INFO mode=CWTX ch={self.cw_ch} pwr={self.cw_pwr}')
        elif c == 'CW OFF':
            self.mode = 'SCAN'
            self.q.put('INFO mode=SCAN reps=4 sniff=35 rate=1M')
        elif c.startswith('SCOPE'):
            self.pending_scope = int(c.split()[1])
        elif c.startswith('RATE '):
            self.rate = {'250K': 0, '1M': 1, '2M': 2}.get(c.split()[1], 1)
            self.q.put(f'INFO mode={self.mode} reps=4 sniff=35 rate={c.split()[1]}')
        elif c == 'RADAR OFF' or c == 'HUNT OFF':
            self.esp_mode = 'NORMAL'
            self.q.put('INFO mode_esp=normal')
        elif c.startswith('RADAR '):
            self.esp_mode = 'RADAR'
            self.radar_ch = int(c.split()[1])
            self.q.put(f'INFO radar=csi ch={self.radar_ch}')
        elif c.startswith('HUNT '):
            self.esp_mode = 'HUNT'
            self.q.put('INFO hunt=sim')

    def _scope(self, idx):
        dt, n = 4e-5, 25000
        t = np.arange(n) * dt
        if 40 <= idx <= 60 and random.random() < 0.45:
            b = (t % 0.02) < 0.009
        elif random.random() < 0.25:
            b = (t % 0.00125) < 0.000625                 # 625 us Bluetooth audio slots
        else:
            b = ((t % 0.1024) < 0.0012) | ((t % 0.1024 - 0.031) % 0.1024 < 0.0012) | (np.random.rand(n) < 0.008)
        return f'o:{idx},{n},{int(n * 40)},' + np.packbits(b.astype(np.uint8), bitorder='little').tobytes().hex()

    @staticmethod
    def _fake_logitech_gfsk():
        # Valid Logitech Unifying 2Mbps mouse packet (5-byte addr + 9-bit PCF len=10 + 10-byte payload w/ checksum 0)
        pl = bytearray([0x00, 0xC2, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        pl[-1] = (-sum(pl[:-1])) & 0xFF
        raw = bytearray([0xAA, 0x11, 0x22, 0x33, 0x44, 0x55, (10 << 2)])
        # Pack shifted right by 1 bit to mimic 9-bit PCF alignment
        prev = 0
        for b in pl:
            raw.append(((prev & 1) << 7) | (b >> 1))
            prev = b
        raw.append((prev & 1) << 7)
        raw.extend(bytes(32 - len(raw)))
        return bytes(raw[:32])

    def _run(self):
        t0, last_w, last_b, last_t = time.time(), -10, 0, -5
        base_csi = 100 + 30 * np.sin(np.linspace(0, 3.2 * np.pi, 52))
        while True:
            t = time.time() - t0
            if self.pending_scope is not None:
                time.sleep(0.9)
                self.q.put(self._scope(self.pending_scope))
                self.pending_scope = None

            if self.mode == 'CWRX':
                # Simulate narrowband CW tone @ cw_ch with realistic PA+LNA gain & walking ripple
                pa_boost = 1.0 if self.sim_pa_on else 0.36
                walk = 0.85 + 0.14 * math.sin(t * 0.9)
                bins = np.zeros(25, dtype=np.uint8)
                for i in range(25):
                    dist = abs(i - 12)
                    p = (0.98 * pa_boost * walk) * math.exp(-(dist ** 2) / (3.2 if self.sim_pa_on else 1.4)) + 0.03
                    bins[i] = int(np.random.binomial(16, min(1.0, max(0.0, p))))
                pk = int(max(int(bins[11]), int(bins[12]), int(bins[13]))) * 100 // 16
                fl = int((int(bins[:3].sum()) + int(bins[-3:].sum())) * 100 // (6 * 16))
                bw = int((bins >= 4).sum())
                esp_rssi = int((-44 if self.sim_pa_on else -63) + 3 * math.sin(t * 0.9) + random.randint(-1, 1))
                self.q.put(f'k:{self.cw_ch},{pk},{fl},{bw},{esp_rssi},-95,{bins.tobytes().hex()}')
                time.sleep(0.08)
                continue
            elif self.mode == 'CWTX':
                tx_near = -26 - (3 - self.cw_pwr) * 6 + random.randint(-1, 1)
                self.q.put(f'K:{self.cw_ch},{self.cw_pwr},{tx_near},-95')
                time.sleep(0.10)
                continue

            if self.mode == 'SCAN':
                p = np.full(NCH, 0.01)
                for ch, a in ((1, .35), (6, .80), (11, .28)):
                    lo, hi = wifi_idx(ch)
                    p[lo:hi] += a * random.random()
                # Simulate a "Dark RF" non-Wi-Fi interferer around ch 9 (2452 MHz)
                if 12 < (t % 35) < 24:
                    p[48:56] += 0.72
                # Simulate occasional microwave oven burst
                if t % 50 > 38:
                    p[38:70] += 0.80
                # Occasional out-of-ISM energy spike above 2483.5 MHz
                if 20 < (t % 45) < 25:
                    p[92:96] += 0.65
                for _ in range(3):
                    p[random.randrange(2, 81)] += 0.85
                self.q.put('S:' + ''.join(map(str, np.random.binomial(4, np.clip(p, 0, 1)))))

                # nRF24 BLE sniffer: adverts + SCAN_REQ + CONNECT_IND
                r = random.random()
                if r < 0.45:
                    pl = random.choice(list(self.devs.values()))
                    pdu = bytes([0x40, 6 + len(pl)]) + random.getrandbits(48).to_bytes(6, 'little') + pl
                    ch = random.choice((37, 38, 39))
                    self.q.put(f'a:{ch},' + (encode_adv(pdu, ch) + bytes(32))[:32].hex())
                elif r < 0.55:
                    # Active phone SCAN_REQ (12B -> CRC-24 verified!)
                    pdu = bytes([0x43, 12]) + random.getrandbits(96).to_bytes(12, 'little')
                    ch = random.choice((37, 38, 39))
                    self.q.put(f'a:{ch},' + (encode_adv(pdu, ch) + bytes(32))[:32].hex())
                elif r < 0.60:
                    # CONNECT_IND with AFH channel map
                    pdu = (bytes([0x45, 34]) + random.getrandbits(96).to_bytes(12, 'little') +
                           bytes([0x12, 0x34, 0x56, 0x78, 0x55, 0x55, 0x55, 2, 0, 0, 12, 0, 0, 0, 200, 0, 0xF7, 0xDE, 0xFF, 0xFF, 0x1F, 0x07]))
                    ch = random.choice((37, 38, 39))
                    self.q.put(f'a:{ch},' + (encode_adv(pdu, ch) + bytes(32))[:32].hex())
                elif r < 0.68:
                    # Promiscuous Logitech Unifying wireless mouse burst!
                    self.q.put(f'g:{random.choice((11, 23, 41, 62))},2,' + self._fake_logitech_gfsk().hex())

            # ESP32 Special modes: CSI Radar or Foxhunt
            if self.esp_mode == 'RADAR':
                wave_motion = (math.sin(t * 0.55) > 0.65)
                breath = 8.0 * math.sin(2.0 * math.pi * 0.27 * t)  # 16.2 BPM contactless breathing!
                amp_jitter = 32.0 if wave_motion else 2.2
                amps = np.clip(base_csi + breath + amp_jitter * np.sin(np.linspace(0, 5, 52) + t * 6) +
                               np.random.normal(0, 2.0 if not wave_motion else 10.0, 52), 5, 250).astype(np.uint8)
                mot = int(random.uniform(28, 65) if wave_motion else random.uniform(2, 7))
                self.q.put(f'c:{self.radar_ch},{-46 + random.randint(-2, 2)},-94,{mot},{amps.tobytes().hex()}')
                time.sleep(0.08)
                continue
            elif self.esp_mode == 'HUNT':
                rssi = int(-55 + 16 * math.sin(t * 0.9) + random.randint(-2, 2))
                self.q.put(f'f:{rssi},-95')
                time.sleep(0.09)
                continue

            time.sleep(0.11)
            if t - last_t > 4.0:
                last_t = t
                self.q.put(f't:{int(425 + 8 * math.sin(t / 10))},{random.randint(138, 146)},{random.getrandbits(32):08X},1,{self.rate}')

            if t - last_b > 1.8:
                last_b = t
                for a, pl in random.sample(sorted(self.devs.items()), 26):
                    self.q.put(f'b:{a},1,{random.randint(-92, -38)},{random.randint(1, 18)},{pl.hex()}')
                # Brief simulated Flipper Zero BLE spam burst around t=55..62s
                if 55 < (t % 90) < 62:
                    spam_pl = bytes([7, 0xFF, 0x4C, 0x00, 0x0F, 0x02, 0xC0, 0x09])
                    for _ in range(14):
                        self.q.put(f'b:{random.getrandbits(48):012x},1,-48,1,{spam_pl.hex()}')
                self.q.put('B:end,26')

            if t - last_w > 9.5:
                last_w = t
                nets = list(self.NETS)
                if t > 30:
                    nets.append((-49, 6, 7, '7a:11:22:33:44:55', 0, 1, 15, (4 << 4), 'GR', "Bill's Hotspot", 1, 2))
                for r, c, a, b, sec, bw, phy, flg, cc, s, sta, pmf in nets:
                    self.q.put(f'w:{r + random.randint(-2, 2)},{c},{a},{b},{sec},{bw},{phy},{flg},{cc},{s}')
                    if sta >= 0 or pmf > 0:
                        self.q.put(f'l:{b},{sta},{min(255, sta * 3)},{pmf}')
                self.q.put(f'W:end,{len(nets)}')
                for c in range(1, 14):
                    busy = {1: 55, 6: 135, 11: 45}.get(c, random.randint(0, 6))
                    deauth = 10 if (c == 6 and 45 < (t % 90) < 53) else 0
                    eapol = 2 if (c == 6 and 20 < (t % 45) < 30) else 0
                    air_us = int(busy * 480)
                    tot_b = busy * 420
                    prb_u = random.randint(1, 4) if c in (1, 6, 11) else 0
                    rand_p = max(0, prb_u - random.randint(0, 1))
                    self.q.put(f'p:{c},160,{busy},{busy // 6},{random.randint(0, 4)},{busy // 2},{deauth},'
                               f'{busy // 10},{random.randint(-78, -48)},{busy // 12},{prb_u},{-94 + random.randint(-2, 2)},'
                               f'{tot_b},{air_us},{busy // 4},{busy // 5},{rand_p},{eapol}')
                self.q.put('P:end')


# ====================================================================== State & Detectors
class State:
    def __init__(self, oui):
        self.oui = oui
        self.status, self.reps = 'connecting...', 4
        self.nrf_rate = '1M'
        self.temp_c, self.heap_kb, self.trng, self.csi_ok = 0.0, 0, '--------', True
        self.wf = np.zeros((HIST, NCH))
        self.lt = np.zeros((HIST, NCH))
        self._lt_acc, self._lt_n, self._lt_t = np.zeros(NCH), 0, time.time()
        self.peak = np.zeros(NCH)
        self.base = None
        self.row_t = collections.deque(maxlen=60)
        self.hops, self.mw_rows, self.t_mw = 0.0, 0, 0.0
        self.out_of_ism = 0.0
        self.dark_ch = set()

        self.wifi, self._wbuf, self.wifi_ver = [], [], 0
        self.ap_intel = {}                     # bssid -> {sta, util, pmf}
        self.seen_bssid, self.ssid_map = None, {}
        self.frames, self._pbuf, self.frames_ver = {}, {}, 0
        self.devs = {}
        self.occupancy = collections.deque(maxlen=900)
        self.seen_kinds = set()
        self.spam_win = collections.deque()    # (ts, addr, family)

        self.air_feed = collections.deque(maxlen=7)   # unified nRF24 BLE + SCAN_REQ + CONNECT_IND + GFSK
        self.sniff_t, self.sniff_crc, self.gfsk_cnt = collections.deque(), collections.deque(), 0
        self.scope = None

        # CSI Radar state (52 subcarriers + contactless breathing BPM + IFFT multipath reflections)
        self.csi_hist = np.zeros((100, 52))
        self.csi_latest = np.zeros(52)
        self.csi_base = None
        self.csi_mot_hist = collections.deque(maxlen=150)
        self.csi_breath_hist = collections.deque(maxlen=220)   # (ts, scalar_wave) for 0.15-0.55 Hz BPM
        self.csi_cir = np.zeros(26)                            # IFFT multipath delay profile (0..1250 ns)
        self.csi_bpm = None
        self.csi_meta = dict(ch=6, rssi=-90, nf=-95, mot=0, mode='CSI')

        # Foxhunt state
        self.hunt_hist = collections.deque(maxlen=180)
        self.hunt_rssi, self.hunt_peak, self.hunt_nf = -95, -95, -95

        # CW / PA+LNA Link-Budget Lab state (View 5)
        self.cw_ch = 24                        # 2424 MHz default
        self.cw_tx = False
        self.cw_tx_pwr = 3                     # 0..3 -> -18,-12,-6,0 dBm chip (+2,+8,+14,+20 dBm PA)
        self.cw_bins = np.zeros(25)            # 0..100% RPD over [cw_ch-12 .. cw_ch+12]
        self.cw_peak_bins = np.zeros(25)
        self.cw_ref_bins = None                # saved WITHOUT PA+LNA narrowband spectrum
        self.cw_pk_pct, self.cw_fl_pct, self.cw_bw = 0, 0, 0
        self.cw_esp_rssi, self.cw_esp_nf = -90, -95
        self.cw_dbm = -88.0                    # EWMA estimated received power (dBm)
        self.cw_cal_dbm = -68.0                # calibrated 0.0 dB reference
        self.cw_calibrated = False
        self.cw_hist = np.full(160, np.nan)    # calibrated dB history
        self.cw_logged_with = None             # logged WITH PA+LNA (dB rel cal)
        self.cw_logged_without = None          # logged WITHOUT PA+LNA (dB rel cal)
        self.cw_angle_deg = 0                  # current polar step (0..330 deg, step 30)
        self.cw_polar_with = {}                # deg -> dB rel cal
        self.cw_polar_without = {}             # deg -> dB rel cal
        self.cw_dist_m = 10.0                  # user-adjustable link-budget demo distance (m)

        self.events = collections.deque(maxlen=8)     # (ts, text, is_alert)
        self.cool = {}

    @property
    def row_rate(self):
        if len(self.row_t) < 5:
            return 7.0
        return (len(self.row_t) - 1) / max(1e-3, self.row_t[-1] - self.row_t[0])

    def event(self, key, text, cooldown=20, alert=False):
        now = time.time()
        if now - self.cool.get(key, 0) > cooldown:
            self.cool[key] = now
            self.events.appendleft((now, text, alert))

    def process(self, line):
        tag = line[:2]
        try:
            if tag == 'S:':
                d = line[2:]
                if len(d) == NCH and d.isdigit():
                    self.on_row((np.frombuffer(d.encode(), np.uint8) - 48) / self.reps)
            elif tag == 'a:':
                ch, hx = line[2:].split(',')
                self.on_sniff(int(ch), bytes.fromhex(hx))
            elif tag == 'g:':
                ch, rt, hx = line[2:].split(',')
                self.on_gfsk(int(ch), int(rt), bytes.fromhex(hx))
            elif tag == 'o:':
                idx, n, us, hx = line[2:].split(',')
                self.on_scope(int(idx), int(n), int(us), hx)
            elif tag == 'w:':
                parts = line[2:].split(',', 9)
                if len(parts) == 10:
                    rssi, ch, auth, bssid, sec, bw, phy, flg, cc, ssid = parts
                    self._wbuf.append(dict(rssi=int(rssi), ch=int(ch), auth=int(auth), bssid=bssid.lower(),
                                           second=int(sec), bw=int(bw), phy=int(phy), flags=int(flg), cc=cc, ssid=ssid))
                elif len(parts) >= 8:  # backward compat with v3 recordings
                    rssi, ch, auth, bssid, sec, bw, phy, ssid = line[2:].split(',', 7)
                    self._wbuf.append(dict(rssi=int(rssi), ch=int(ch), auth=int(auth), bssid=bssid.lower(),
                                           second=int(sec), bw=int(bw), phy=int(phy), flags=0, cc='--', ssid=ssid))
            elif tag == 'l:':
                bssid, sta, util, pmf = line[2:].split(',')
                self.ap_intel[bssid.lower()] = dict(sta=int(sta), util=int(util), pmf=int(pmf))
            elif line.startswith('W:end'):
                self.on_wifi_scan()
            elif tag == 'p:':
                v = list(map(int, line[2:].split(',')))
                keys = ('ch', 'ms', 'total', 'beacon', 'probe', 'data', 'deauth', 'other', 'rssi',
                        'talkers', 'probers', 'nf', 'bytes', 'air_us', 'ctrl', 'leg_b', 'rand_p', 'eapol')
                d = dict(zip(keys, v + [0] * max(0, len(keys) - len(v))))
                if len(v) < 12:
                    d['nf'] = -95
                self._pbuf[v[0]] = d
            elif line.startswith('P:end'):
                self.on_frames()
            elif tag == 'b:':
                a, at, rssi, hits, hx = (line[2:].split(',') + [''])[:5]
                now = time.time()
                d = self.devs.setdefault(a, {})
                d.update(addr=a, t=now, rssi=int(rssi))
                if hx:
                    pl = bytes.fromhex(hx)
                    d['payload'] = pl
                    d['desc'] = describe_adv(pl)
                    sp = is_ble_spam_pkt(pl)
                    if sp:
                        self.spam_win.append((now, a, sp))
            elif line.startswith('B:end'):
                self.on_census()
            elif tag == 'c:':
                ch, rssi, nf, mot, hx = line[2:].split(',')
                self.on_csi(int(ch), int(rssi), int(nf), int(mot), bytes.fromhex(hx))
            elif tag == 'f:':
                rssi, nf = map(int, line[2:].split(','))
                self.on_hunt(rssi, nf)
            elif tag == 'k:':
                ch, pk, fl, bw, er, enf, hx = line[2:].split(',')
                self.on_cw_rx(int(ch), int(pk), int(fl), int(bw), int(er), int(enf), bytes.fromhex(hx))
            elif tag == 'K:':
                ch, pwr, er, enf = map(int, line[2:].split(','))
                self.on_cw_tx(ch, pwr, er, enf)
            elif tag == 't:':
                t10, heap, rng, csi, rt = line[2:].split(',')
                self.temp_c = int(t10) / 10.0
                self.heap_kb = int(heap)
                self.trng = rng
                self.csi_ok = (csi == '1')
                self.nrf_rate = {'0': '250K', '1': '1M', '2': '2M'}.get(rt, '1M')
            elif line.startswith(('INFO', 'ERR', 'DIAG')):
                self.status = line
                for tok in line.split():
                    if tok.startswith('reps='):
                        self.reps = max(1, int(tok[5:]))
                    elif tok.startswith('rate='):
                        self.nrf_rate = tok[5:]
                    elif tok.startswith('radar='):
                        self.csi_meta['mode'] = tok[6:].upper()
        except (ValueError, IndexError):
            pass

    # ---------------- nRF24 sweep + detectors
    def on_row(self, row):
        now = time.time()
        self.row_t.append(now)
        self.wf = np.roll(self.wf, 1, axis=0)
        self.wf[0] = row
        self.peak = np.maximum(self.peak * 0.997, row)
        self._lt_acc += row
        self._lt_n += 1
        if now - self._lt_t >= LT_ROW_S:
            self.lt = np.roll(self.lt, 1, axis=0)
            self.lt[0] = self._lt_acc / self._lt_n
            self._lt_acc[:], self._lt_n, self._lt_t = 0, 0, now

        rate = self.row_rate
        a = 1.0 / (60 * rate)
        self.base = row.copy() if self.base is None else (1 - a) * self.base + a * row
        hit = row > 0
        nb = np.convolve(hit.astype(float), np.ones(5), 'same')
        dense = np.convolve(self.wf[:20].mean(0), np.ones(9) / 9, 'same') > 0.2
        self.hops = 0.8 * self.hops + 0.2 * (hit & (nb <= 1) & ~dense).sum() * rate

        # Out-of-ISM band watchdog (> 2483.5 MHz, idx 84..125)
        oob = float(self.wf[:max(3, int(rate)), 84:].max())
        self.out_of_ism = 0.7 * self.out_of_ism + 0.3 * oob
        if self.out_of_ism > 0.35:
            pk_f = F0 + 84 + int(np.argmax(self.wf[:5, 84:].mean(0)))
            self.event('oob', f'OUT-OF-ISM RF @ {pk_f} MHz (above 2483.5 MHz legal limit!)', 25, alert=True)

        # Microwave oven wide-band burst detector
        n = max(3, int(rate))
        exc = np.convolve(self.wf[:n].mean(0) - self.base, np.ones(3) / 3, 'same')
        run = best = hi_i = 0
        for i in range(30, 86):
            run = run + 1 if exc[i] > 0.3 else 0
            if run > best:
                best, hi_i = run, i
        self.mw_rows = self.mw_rows + 1 if best >= 15 else 0
        if self.mw_rows >= rate:
            self.t_mw = now
            self.event('mw', f'Wide burst {F0 + hi_i - best + 1}-{F0 + hi_i} MHz: Microwave oven?', 20, alert=True)

    def channel_busy(self):
        k = max(5, int(8 * self.row_rate))
        return np.array([self.wf[:k, slice(*wifi_idx(c))].mean() for c in WIFI_CH])

    # ---------------- nRF24 oscilloscope
    def on_scope(self, idx, n, us, hx):
        raw = np.frombuffer(bytes.fromhex(hx), np.uint8)
        bits = np.unpackbits(raw, bitorder='little')[:n]
        dt = us / 1e6 / max(1, n)
        duty, peaks, verdict, pinfo = analyze_scope(bits, dt)
        self.scope = dict(t=time.time(), idx=idx, bits=bits, dt=dt, duty=duty,
                          peaks=peaks, verdict=verdict, pinfo=pinfo)
        if 'MICROWAVE' in verdict or 'jammer' in verdict:
            self.event('scope' + verdict[:8], f'Oscilloscope @ {F0 + idx} MHz: {verdict}', 25, alert=True)
        elif 'beacon' in verdict or 'Bluetooth' in verdict:
            self.event('scope' + verdict[:8], f'Oscilloscope @ {F0 + idx} MHz: {verdict}', 35)

    # ---------------- Wi-Fi scan + Evil Twin detector
    def on_wifi_scan(self):
        nets = sorted(self._wbuf, key=lambda n: -n['rssi'])
        self._wbuf = []
        for n in nets:
            n['name'] = n['ssid'] if n['ssid'] else '(hidden)'
            n['sec'] = WIFI_AUTH.get(n['auth'], '?')
            n['vendor'] = self.oui.lookup(n['bssid'])
            n['std'] = 'WiFi6' if n['phy'] & 8 else 'WiFi4' if n['phy'] & 4 else '11g' if n['phy'] & 2 else '11b'
            n['width'] = 40 if (n['bw'] == 2 or n['second'] in (1, 2)) else 20
            off = {1: 2, 2: -2}.get(n['second'], 0)
            n['centre'] = 2407 + 5 * (n['ch'] + off)
            n['wps'] = bool(n['flags'] & 1)
            n['ftm'] = bool(n['flags'] & 2)
            n['cipher'] = WIFI_CIPHER.get((n['flags'] >> 4) & 0x0F, '')
            intel = self.ap_intel.get(n['bssid'], {})
            n['sta'] = intel.get('sta', -1)
            n['pmf'] = intel.get('pmf', 0)

        if self.seen_bssid is not None:
            for n in nets:
                if n['bssid'] not in self.seen_bssid and n['ssid']:
                    prev = self.ssid_map.get(n['ssid'])
                    # Evil Twin check: same SSID suddenly appearing with OPEN security when previously WPA2/3!
                    if prev and prev['auth'] >= 3 and n['auth'] == 0 and n['rssi'] > -75:
                        self.event('evil' + n['bssid'],
                                   f"EVIL TWIN?! '{n['name'][:18]}' appeared OPEN on ch {n['ch']}!", 60, alert=True)
                    elif n['rssi'] > -72:
                        self.event('new' + n['bssid'],
                                   f"New Wi-Fi: '{n['name'][:18]}' ch {n['ch']} ({n['rssi']} dBm)", 180)
            self.seen_bssid |= {n['bssid'] for n in nets}
        else:
            self.seen_bssid = {n['bssid'] for n in nets}
        for n in nets:
            if n['ssid'] and n['ssid'] not in self.ssid_map:
                self.ssid_map[n['ssid']] = n
        self.wifi = nets
        self.wifi_ver += 1

    # ---------------- Wi-Fi frame X-ray + Dark RF fusion
    def on_frames(self):
        self.frames, self._pbuf = self._pbuf, {}
        self.frames_ver += 1
        busy = self.channel_busy()
        dark = set()
        for c in WIFI_CH:
            f = self.frames.get(int(c))
            if not f:
                continue
            if f['deauth'] >= 5:
                self.event(f'deauth{c}', f"DEAUTH ATTACK: {f['deauth']} frames on ch {c}!", 20, alert=True)
            if f['eapol'] >= 1:
                self.event(f'eapol{c}', f"Wi-Fi Join! EAPOL 4-way handshake caught on ch {c}", 25)
            # Dark RF fusion: nRF24 sees >26% busy while ESP32 decodes <6% Wi-Fi airtime
            wifi_air = f['air_us'] / max(1.0, f['ms'] * 1000.0)
            if busy[int(c) - 1] > 0.26 and wifi_air < 0.06 and f['total'] < 25:
                dark.add(int(c))
        self.dark_ch = dark
        if dark:
            chs = ','.join(str(c) for c in sorted(dark))
            self.event('darkrf', f'DARK RF (non-Wi-Fi energy) on ch {chs} — BT audio / Zigbee / interferer!', 30, alert=True)

    # ---------------- BLE census + BLE Spam detector
    def on_census(self):
        now = time.time()
        self.devs = {k: v for k, v in self.devs.items() if now - v['t'] < BLE_KEEP_S}
        self.occupancy.append((now, len(self.devs)))

        # BLE Spam / Flipper Zero flood detector (5 s window of distinct random MACs)
        while self.spam_win and now - self.spam_win[0][0] > 5.0:
            self.spam_win.popleft()
        by_fam = collections.defaultdict(set)
        for _, addr, fam in self.spam_win:
            by_fam[fam].add(addr)
        for fam, addrs in by_fam.items():
            if len(addrs) >= 10:
                self.event('blespam' + fam,
                           f'BLE SPAM ATTACK ({fam})! {len(addrs)} spoofed MACs in 5s (Flipper Zero?)', 15, alert=True)

        for d in self.devs.values():
            brand, kind, det, _ = d.get('desc', ('', '', '', None))
            if any(w in kind for w in ('AirPods', 'Beats', 'Powerbeats')):
                key = kind + det[:16]
                if key not in self.seen_kinds:
                    self.seen_kinds.add(key)
                    self.event('ap' + key, f"{kind.rstrip('*')} nearby: {det.split(' (')[0]}", 120)
            elif 'hotspot' in kind and kind not in self.seen_kinds:
                self.seen_kinds.add(kind)
                self.event('hs', f'iPhone Hotspot: {det}', 120)
            elif 'AirTag' in kind and kind not in self.seen_kinds:
                self.seen_kinds.add(kind)
                self.event('fm', 'AirTag / Find My separated beacon in range!', 120)
            elif 'Sensor' in kind and kind not in self.seen_kinds:
                self.seen_kinds.add(kind)
                self.event('iot' + kind, f'Live IoT Sensor decoded: {kind} ({det})', 120)

    def census(self):
        live = list(self.devs.values())
        brands = collections.Counter(d['desc'][0] for d in live if 'desc' in d)
        return len(live), brands

    # ---------------- nRF24 BLE + GFSK decoders
    def on_sniff(self, ch, raw):
        info = decode_adv(raw, ch)
        if not info:
            return
        now = time.time()
        self.sniff_t.append(now)
        if info['crc']:
            self.sniff_crc.append(now)
        if info['ptype'] == 3:
            self.air_feed.appendleft((now, f"ch{ch} SCAN_REQ Active phone scanning BLE      CRC✓", C_RAD))
            self.event('scanreq', f'Phone actively scanning Bluetooth caught by €2 nRF24 (ch {ch})!', 35)
        elif info['ptype'] == 5:
            self.air_feed.appendleft((now, f"ch{ch} CONNECT  {info['special']:<31} cut ", C_RAD))
            self.event('connind', f"BLE connection caught by nRF24: {info['special']}", 25)
        else:
            brand, kind, det, _ = describe_adv(info['ad'])
            what = (kind.rstrip('*') + (' ' + det.split(' (')[0] if 'AirPods' in kind or 'Beats' in kind else '')) or brand
            crc = 'CRC✓' if info['crc'] else 'cut '
            self.air_feed.appendleft((now, f"ch{ch} {info['type'][:7]:<7} {what[:31]:<31} {crc}", '#ffffff'))

    def on_gfsk(self, rf_ch, rate_code, raw):
        res = decode_gfsk(raw, rf_ch, rate_code)
        if not res:
            return
        now = time.time()
        self.gfsk_cnt += 1
        line = f"{res['freq']}MHz [{res['rate']}] {res['family']}: {res['detail']}"
        self.air_feed.appendleft((now, line[:48], C_NRF))
        if res['conf'] == 'high':
            self.event('gfsk' + res['family'],
                       f"2.4 GHz GFSK ({res['freq']} MHz): {res['family']} — {res['detail']}!", 25)

    def sniff_rate(self):
        cut = time.time() - 60
        for dq in (self.sniff_t, self.sniff_crc):
            while dq and dq[0] < cut:
                dq.popleft()
        return len(self.sniff_t), len(self.sniff_crc)

    # ---------------- CSI Radar & Foxhunt
    def on_csi(self, ch, rssi, nf, mot, amp_bytes):
        if len(amp_bytes) != 52:
            return
        now = time.time()
        a = np.frombuffer(amp_bytes, dtype=np.uint8).astype(float)
        self.csi_latest = a
        self.csi_base = a.copy() if self.csi_base is None else 0.94 * self.csi_base + 0.06 * a
        self.csi_hist = np.roll(self.csi_hist, 1, axis=0)
        self.csi_hist[0] = a
        self.csi_mot_hist.append((now, mot))
        self.csi_meta.update(ch=ch, rssi=rssi, nf=nf, mot=mot)

        # 1. Multipath Delay Profile (IFFT of centered 52-subcarrier profile -> direct vs wall bounce!)
        win = np.hanning(52)
        cir = np.abs(np.fft.ifft((a - a.mean()) * win, n=64))[:26]
        mx = float(cir.max()) or 1.0
        self.csi_cir = 0.6 * self.csi_cir + 0.4 * (cir / mx)

        # 2. Contactless Breathing Wave (0.15-0.55 Hz = 9-33 BPM) from mid-band subcarrier trend
        self.csi_breath_hist.append((now, float(a[10:42].mean())))
        if len(self.csi_breath_hist) >= 40 and mot < 16:
            ts = np.array([x[0] for x in self.csi_breath_hist])
            ys = np.array([x[1] for x in self.csi_breath_hist])
            span = ts[-1] - ts[0]
            if span >= 5.0:
                dt = span / (len(ts) - 1)
                y0 = ys - ys.mean()
                spec = np.abs(np.fft.rfft(y0 * np.hanning(len(y0))))
                freqs = np.fft.rfftfreq(len(y0), d=dt)
                band = (freqs >= 0.15) & (freqs <= 0.55)
                if np.any(band):
                    b_spec = spec[band]
                    b_freq = freqs[band]
                    pk = int(np.argmax(b_spec))
                    if b_spec[pk] > 1.8 * float(np.median(b_spec) + 1e-6):
                        self.csi_bpm = float(b_freq[pk] * 60.0)
        elif mot >= 20:
            self.csi_bpm = None

    def on_hunt(self, rssi, nf):
        self.hunt_rssi, self.hunt_nf = rssi, nf
        self.hunt_peak = max(self.hunt_peak, rssi)
        self.hunt_hist.append((time.time(), rssi))

    def on_cw_rx(self, ch, pk, fl, bw, esp_rssi, esp_nf, raw_bins):
        if len(raw_bins) != 25:
            return
        self.cw_ch = ch
        self.cw_pk_pct, self.cw_fl_pct, self.cw_bw = pk, fl, bw
        self.cw_esp_rssi, self.cw_esp_nf = esp_rssi, esp_nf
        arr = np.frombuffer(raw_bins, dtype=np.uint8).astype(float) * (100.0 / 16.0)
        self.cw_bins = arr
        self.cw_peak_bins = np.maximum(self.cw_peak_bins * 0.992, arr)
        # Estimate continuous dBm metric: blend nRF24 RPD occupancy + occupied BW + ESP32 RSSI
        nrf_est = -88.0 + 0.34 * pk + min(14.0, bw * 1.4)
        est = 0.65 * nrf_est + 0.35 * float(esp_rssi) if esp_rssi > -92 else nrf_est
        self.cw_dbm = 0.30 * est + 0.70 * self.cw_dbm
        rel = self.cw_dbm - self.cw_cal_dbm
        self.cw_hist[:-1] = self.cw_hist[1:]
        self.cw_hist[-1] = rel

    def on_cw_tx(self, ch, pwr, esp_rssi, esp_nf):
        self.cw_ch, self.cw_tx_pwr = ch, pwr
        self.cw_esp_rssi, self.cw_esp_nf = esp_rssi, esp_nf
        pa_dbm = (-18, -12, -6, 0)[pwr & 3] + 20.0
        self.cw_dbm = pa_dbm
        self.cw_hist[:-1] = self.cw_hist[1:]
        self.cw_hist[-1] = pa_dbm - 0.0        # show PA gain directly above 0 dBm bare chip!


# ====================================================================== Focused Projector GUI
class Show:
    RATES = ('250K', '1M', '2M')

    def __init__(self, radio, oui):
        self.radio, self.oui = radio, oui
        self.st = State(oui)
        self.audio = RfAudio()
        self._last_scope_t = 0.0
        self.view = 'live'                     # 'live' | 'long' | 'radar' | 'hunt'
        self.rec = None
        self.flash = ''
        self.rate_i = 1
        self.t_scope_req, self.scope_flip = time.time() - SCOPE_EVERY_S + 4, False
        self.hunt_targets = []
        self.hunt_idx = 0
        self.hunt_locked = None

        self.fig = plt.figure('RF X-ray v4', figsize=(16, 9), facecolor='#05050a')
        self.fig._rfxray_app = self          # prevent Python GC from collecting Show + FuncAnimation!
        self.fig.canvas.mpl_connect('key_press_event', self.on_key)
        self.fig.canvas.mpl_connect('button_press_event', self.on_click)
        self.fig.canvas.mpl_connect('close_event', self.on_close)
        radio.send('RADAR OFF')
        radio.send('STATUS')
        radio.send('SCAN')
        self.build()
        self.set_view('live')
        self.anim = FuncAnimation(self.fig, self.update, interval=100, cache_frame_data=False)

    def on_click(self, e):
        # Allow clicking the top tab pills directly with the mouse
        if e.y is None or e.x is None:
            return
        fx, fy = self.fig.transFigure.inverted().transform((e.x, e.y))
        if fy > 0.94:
            if 0.11 <= fx < 0.19:
                self.set_view('live')
            elif 0.19 <= fx < 0.28:
                self.set_view('long')
            elif 0.28 <= fx < 0.40:
                self.set_view('radar')
            elif 0.40 <= fx < 0.50:
                self.set_view('hunt')
            elif 0.50 <= fx < 0.61:
                self.set_view('cw')

    def on_close(self, _):
        self.audio.stop()
        try:
            self.radio.send('CW OFF')
            self.radio.send('RADAR OFF')
            self.radio.send('IDLE')
        except Exception:
            pass

    # ---------------- Keyboard controls
    def on_key(self, e):
        k = e.key
        if k == '1':
            self.set_view('live')
        elif k == '2':
            self.set_view('long')
        elif k == '3' or k == 'm':
            self.set_view('radar')
        elif k == '4':
            self.set_view('hunt')
        elif k == '5':
            self.set_view('cw')
        elif k == 's':
            if not self.audio.supported:
                self.flash = 'audio only on native Windows host'
            else:
                self.audio.enabled = not self.audio.enabled
                if not self.audio.enabled:
                    self.audio.stop()
                self.flash = 'Hear 2.4 GHz audio: ON' if self.audio.enabled else 'Hear 2.4 GHz audio: OFF'
                if self.audio.enabled and self.st.scope and self.view in ('live', 'long'):
                    self.audio.play_scope(self.st.scope['bits'], self.st.scope['dt'])
        elif self.view == 'cw' and k in ('c', 'w', 'u', 'a', 't', 'e', 'v', 'left', 'right', 'up', 'down'):
            self.on_cw_key(k)
        elif k in ('up', '['):
            if self.view == 'hunt':
                self.shift_hunt(-1)
        elif k in ('down', ']'):
            if self.view == 'hunt':
                self.shift_hunt(1)
        elif k == 'b':
            self.rate_i = (self.rate_i + 1) % 3
            r = self.RATES[self.rate_i]
            self.radio.send(f'RATE {r}')
            self.flash = f'nRF24 RX rate -> {r}'
        elif k == 'h':
            self.st.peak[:] = 0
            self.st.hunt_peak = -95
            self.st.cw_peak_bins[:] = 0
            self.flash = 'peaks cleared'
        elif k == 'o':
            self.request_scope(force=True)
        elif k == 'r':
            self.toggle_rec()
        elif k == 'p':
            os.makedirs(os.path.join(HERE, 'screenshots'), exist_ok=True)
            path = os.path.join(HERE, 'screenshots', time.strftime('rfxray_%Y%m%d_%H%M%S.png'))
            self.fig.savefig(path, dpi=120, facecolor='#05050a')
            self.flash = f'saved {os.path.relpath(path, HERE)}'

    def toggle_rec(self):
        if self.rec:
            self.rec.close()
            self.rec = None
            self.flash = 'recording stopped'
        else:
            os.makedirs(os.path.join(HERE, 'recordings'), exist_ok=True)
            path = os.path.join(HERE, 'recordings', time.strftime('rf_%Y%m%d_%H%M%S.log'))
            self.rec = open(path, 'w', encoding='utf-8')
            self.flash = f'recording -> {os.path.relpath(path, HERE)}'

    def pump(self):
        q = self.radio.q
        for _ in range(5000):
            try:
                line = q.get_nowait()
            except queue.Empty:
                break
            if self.rec:
                self.rec.write(f'{time.time():.3f}\t{line}\n')
            self.st.process(line)

    def request_scope(self, force=False):
        if not self.radio.live or self.view not in ('live', 'long'):
            return
        now = time.time()
        if not force and now - self.t_scope_req < SCOPE_EVERY_S:
            return
        self.t_scope_req = now
        st = self.st
        if (now - st.t_mw < 60 and self.scope_flip) or not st.wifi:
            idx = 50
        else:
            idx = 7 + 5 * st.wifi[0]['ch']
        self.scope_flip = not self.scope_flip
        self.radio.send(f'SCOPE {idx} 1000 40')

    def on_cw_key(self, k):
        st = self.st
        if k == 'c':
            st.cw_cal_dbm = st.cw_dbm
            st.cw_calibrated = True
            st.cw_hist[:] = np.nan
            self.flash = f'CW Calibrated: 0.0 dB = {st.cw_cal_dbm:.1f} dBm'
        elif k == 'w':
            rel = st.cw_dbm - st.cw_cal_dbm
            st.cw_logged_with = rel
            st.cw_polar_with[st.cw_angle_deg] = rel
            self.flash = f'Logged WITH PA+LNA @ {st.cw_angle_deg}°: {rel:+.1f} dB'
        elif k == 'u':
            rel = st.cw_dbm - st.cw_cal_dbm
            st.cw_logged_without = rel
            st.cw_ref_bins = st.cw_bins.copy()
            st.cw_polar_without[st.cw_angle_deg] = rel
            self.flash = f'Logged WITHOUT PA+LNA @ {st.cw_angle_deg}°: {rel:+.1f} dB'
        elif k == 'a':
            st.cw_angle_deg = (st.cw_angle_deg + 30) % 360
            self.flash = f'Polar angle -> {st.cw_angle_deg}° (press w=WITH or u=WITHOUT)'
        elif k == 'left':
            st.cw_ch = max(12, st.cw_ch - 1)
            st.cw_peak_bins[:] = 0
            self.radio.send(f'CWTX {st.cw_ch} {st.cw_tx_pwr}' if st.cw_tx else f'CWRX {st.cw_ch}')
            self.flash = f'CW freq -> {F0 + st.cw_ch} MHz'
        elif k == 'right':
            st.cw_ch = min(NCH - 13, st.cw_ch + 1)
            st.cw_peak_bins[:] = 0
            self.radio.send(f'CWTX {st.cw_ch} {st.cw_tx_pwr}' if st.cw_tx else f'CWRX {st.cw_ch}')
            self.flash = f'CW freq -> {F0 + st.cw_ch} MHz'
        elif k == 't':
            st.cw_tx = not st.cw_tx
            st.cw_hist[:] = np.nan
            if st.cw_tx:
                self.radio.send(f'CWTX {st.cw_ch} {st.cw_tx_pwr}')
                pa_dbm = (-18, -12, -6, 0)[st.cw_tx_pwr] + 20
                self.flash = f'CW TX ON @ {F0 + st.cw_ch} MHz ({pa_dbm:+d} dBm PA!)'
            else:
                self.radio.send(f'CWRX {st.cw_ch}')
                self.flash = f'CW TX OFF -> RX mode @ {F0 + st.cw_ch} MHz'
        elif k in ('up', 'down'):
            if st.cw_tx:
                st.cw_tx_pwr = max(0, min(3, st.cw_tx_pwr + (1 if k == 'up' else -1)))
                self.radio.send(f'CWTX {st.cw_ch} {st.cw_tx_pwr}')
                chip = (-18, -12, -6, 0)[st.cw_tx_pwr]
                self.flash = f'CW TX power -> {chip} dBm chip ({chip + 20:+d} dBm with PA)'
            else:
                dists = (1.0, 3.0, 10.0, 30.0, 100.0, 300.0, 1000.0)
                idx = min(range(len(dists)), key=lambda i: abs(dists[i] - st.cw_dist_m))
                idx = max(0, min(len(dists) - 1, idx + (1 if k == 'up' else -1)))
                st.cw_dist_m = dists[idx]
                self.flash = f'Link budget distance -> {st.cw_dist_m:.0f} m'
        elif k == 'v' and isinstance(self.radio, SimRadio):
            self.radio.sim_pa_on = not self.radio.sim_pa_on
            self.flash = 'Sim: WITH PA+LNA (+20 dB)' if self.radio.sim_pa_on else 'Sim: WITHOUT PA+LNA (bare)'
        elif k == 'e':
            os.makedirs(os.path.join(HERE, 'recordings'), exist_ok=True)
            ts = time.strftime('%Y%m%d_%H%M%S')
            png = os.path.join(HERE, 'recordings', f'cw_lab_{ts}.png')
            csvp = os.path.join(HERE, 'recordings', f'cw_lab_{ts}.csv')
            self.fig.savefig(png, dpi=120, facecolor='#05050a')
            with open(csvp, 'w', newline='', encoding='utf-8') as fh:
                w = csv.writer(fh)
                w.writerow(['cw_freq_MHz', F0 + st.cw_ch, 'cal_ref_dBm', f'{st.cw_cal_dbm:.2f}'])
                w.writerow(['angle_deg', 'with_PA_LNA_dB', 'without_PA_LNA_dB'])
                for deg in range(0, 360, 30):
                    wv = st.cw_polar_with.get(deg, '')
                    uv = st.cw_polar_without.get(deg, '')
                    if wv != '' or uv != '':
                        w.writerow([deg, f'{wv:.2f}' if wv != '' else '', f'{uv:.2f}' if uv != '' else ''])
            self.flash = f'Exported cw_lab_{ts}.png + .csv'

    # ---------------- View switching (keeps GUI razor-sharp!)
    def set_view(self, v):
        prev = self.view
        self.view = v
        # Toggle ESP32/nRF24 special radio modes cleanly
        if prev == 'radar' and v != 'radar':
            self.radio.send('RADAR OFF')
        elif prev == 'hunt' and v != 'hunt':
            self.radio.send('HUNT OFF')
        elif prev == 'cw' and v != 'cw':
            self.st.cw_tx = False
            self.radio.send('CW OFF')

        is_main = v in ('live', 'long')
        for ax in self.main_axes:
            ax.set_visible(is_main)
        for ax in self.radar_axes:
            ax.set_visible(v == 'radar')
        for ax in self.hunt_axes:
            ax.set_visible(v == 'hunt')
        for ax in self.cw_axes:
            ax.set_visible(v == 'cw')

        if is_main:
            if v == 'live':
                self.im.set_extent((F0 - 0.5, F0 + NCH - 0.5, HIST, 0))
                self.a_wf.set_ylabel('sweeps ago', fontsize=9)
            else:
                self.im.set_extent((F0 - 0.5, F0 + NCH - 0.5, HIST * LT_ROW_S / 60, 0))
                self.a_wf.set_ylabel('minutes ago', fontsize=9)
            self.a_wf.set_ylim(*self.im.get_extent()[2:])
        elif v == 'radar':
            ch = self.st.wifi[0]['ch'] if self.st.wifi else 6
            self.st.csi_base = None
            self.st.csi_hist[:] = 0
            self.st.csi_latest[:] = 0
            self.st.csi_mot_hist.clear()
            self.st.csi_breath_hist.clear()
            self.st.csi_bpm = None
            self.st.csi_meta.update(ch=ch, mot=0)
            self.radio.send(f'RADAR {ch}')
            self.flash = f'Wi-Fi CSI Radar locked on ch {ch}'
        elif v == 'hunt':
            self.refresh_hunt_targets()
            self.lock_hunt_target()
        elif v == 'cw':
            self.st.cw_tx = False
            self.st.cw_peak_bins[:] = 0
            self.radio.send(f'CWRX {self.st.cw_ch}')
            self.flash = f'CW Lab @ {F0 + self.st.cw_ch} MHz · c=Cal w=WITH u=WITHOUT a=Angle t=TX'

        # Highlight active tab
        tabs = [('live', '[1] LIVE'), ('long', '[2] 10-MIN'), ('radar', '[3] Wi-Fi RADAR'),
                ('hunt', '[4] FOXHUNT'), ('cw', '[5] CW LAB')]
        for (tv, _), txt in zip(tabs, self.tab_texts):
            active = (tv == v)
            col_active = ('#46c26a' if tv == 'cw' else C_RAD if tv == 'radar'
                          else C_NRF if tv in ('live', 'long') else C_MIX)
            txt.set_color('#05050a' if active else '#9aa0b4')
            txt.set_bbox(dict(boxstyle='round,pad=0.28',
                              fc=col_active if active else '#151524',
                              ec='none' if active else '#2a2a40'))
        self.fig.canvas.draw_idle()

    def refresh_hunt_targets(self):
        t = []
        for d in sorted(self.st.devs.values(), key=lambda x: -x['rssi']):
            brand, kind, det, tx = d.get('desc', ('BLE', '', '', None))
            name = (kind.rstrip('*') or brand)
            short_det = det[:12].rstrip(' (') if det else ''
            label = f"{name} · {short_det}" if short_det else name
            t.append(dict(kind='BLE', id=d['addr'], rssi=d['rssi'], tx=tx, label=f"BLE  {label[:25]}"))
        for w in self.st.wifi[:6]:
            t.append(dict(kind='WIFI', id=w['bssid'], ch=w['ch'], rssi=w['rssi'], tx=None,
                          label=f"WiFi ch{w['ch']:<2} {w['name'][:20]}"))
        self.hunt_targets = t[:12]
        if self.hunt_targets:
            self.hunt_idx = min(self.hunt_idx, len(self.hunt_targets) - 1)

    def shift_hunt(self, delta):
        if not self.hunt_targets:
            self.refresh_hunt_targets()
        if not self.hunt_targets:
            return
        self.hunt_idx = (self.hunt_idx + delta) % len(self.hunt_targets)
        self.lock_hunt_target()

    def lock_hunt_target(self):
        if not self.hunt_targets:
            self.hunt_locked = None
            return
        t = self.hunt_targets[self.hunt_idx]
        self.hunt_locked = t
        self.st.hunt_hist.clear()
        self.st.hunt_rssi = self.st.hunt_peak = t['rssi']
        if t['kind'] == 'BLE':
            self.radio.send(f"HUNT BLE {t['id']}")
        else:
            self.radio.send(f"HUNT WIFI {t['ch']} {t['id']}")

    # ---------------- Layout builders
    @staticmethod
    def panel(fig, rect, title, col):
        ax = fig.add_axes(rect)
        ax.set_xticks([]); ax.set_yticks([])
        for s in ax.spines.values():
            s.set_color(col); s.set_linewidth(1.5)
        ax.set_facecolor(C_BG)
        ax.text(0.015, 0.965, title, transform=ax.transAxes, va='top', fontsize=11, weight='bold', color=col)
        return ax

    def build(self):
        f, st = self.fig, self.st

        # Persistent Header + Tabs + Telemetry + Ticker
        f.text(0.015, 0.968, 'RF X-RAY', fontsize=19, weight='bold', color='white', va='center')
        self.tab_texts = []
        tab_specs = [(0.118, '[1] LIVE'), (0.195, '[2] 10-MIN'), (0.285, '[3] Wi-Fi RADAR'),
                     (0.405, '[4] FOXHUNT'), (0.508, '[5] CW LAB')]
        for tx, label in tab_specs:
            t = f.text(tx, 0.968, label, fontsize=9.8, weight='bold', va='center')
            self.tab_texts.append(t)

        self.t_telem = f.text(0.985, 0.968, '', ha='right', va='center', fontsize=9.5, family=MONO, color='#8ecae6')
        self.t_ticker = f.text(0.50, 0.922, '', ha='center', va='center', fontsize=11.5, weight='bold', color='gold')

        # ======================== VIEW 1 & 2: MAIN LIVE / 10-MIN ========================
        self.main_axes = []
        a1 = f.add_axes([0.050, 0.700, 0.553, 0.180])
        a2 = f.add_axes([0.050, 0.395, 0.553, 0.300], sharex=a1)
        self.main_axes += [a1, a2]
        for s in list(a1.spines.values()) + list(a2.spines.values()):
            s.set_color(C_NRF); s.set_linewidth(1.4)
        a1.set_facecolor(C_BG); a2.set_facecolor(C_BG)
        a1.axvline(2483.5, color=C_WARN, lw=1.5)
        self.t_oob = a1.text(2485, 1.42, 'ISM edge\n2483.5', fontsize=8, color=C_WARN, va='top', weight='bold')
        for fr in (2402, 2426, 2480):
            a1.axvline(fr, color='#2ec4b6', ls=':', lw=0.9, alpha=0.8)
        self.l_peak, = a1.plot(FREQS, st.peak, color=C_NRF, lw=1.0, alpha=0.65, drawstyle='steps-mid')
        self.l_live, = a1.plot(FREQS, st.peak * 0, color='white', lw=1.8, drawstyle='steps-mid')
        a1.set_ylim(0, 1.52)
        a1.set_yticks([0, 0.5, 1]); a1.set_yticklabels(['0', '50%', '100%'], fontsize=8)
        a1.tick_params(labelbottom=False)
        self.a_spec, self.wifi_artists, self.dark_artists, self.wifi_drawn = a1, [], [], -1
        self.im = a2.imshow(st.wf, aspect='auto', cmap='inferno', vmin=0, vmax=1, interpolation='nearest',
                            extent=(F0 - 0.5, F0 + NCH - 0.5, HIST, 0))
        a2.set_xlim(F0 - 0.5, F0 + NCH - 0.5)
        a2.set_xlabel('Frequency (MHz)  ·  teal = BLE adv ch  ·  red band = Dark RF (non-Wi-Fi)', fontsize=9)
        self.a_wf = a2

        # Bottom-Left: 40us Oscilloscope
        po = self.panel(f, [0.050, 0.048, 0.270, 0.295], 'RF Oscilloscope (40us · nRF24)', C_NRF)
        self.ax_sc = po.inset_axes([0.07, 0.17, 0.90, 0.48])
        self.ax_sc.set_facecolor('#07070c')
        self.ax_sc.set_ylim(-0.1, 1.15); self.ax_sc.set_yticks([])
        self.ax_sc.set_xlim(0, 320); self.ax_sc.tick_params(labelsize=7)
        self.ax_sc.set_xlabel('ms', fontsize=7.5, labelpad=1)
        self.l_sc, = self.ax_sc.plot([], [], color=C_NRF, lw=0.8, drawstyle='steps-post')
        self.t_sc = po.text(0.02, 0.85, 'capturing... (press o)', transform=po.transAxes, va='top', fontsize=9)
        self.main_axes += [po, self.ax_sc]

        # Bottom-Center: Unified nRF24 Decoder (BLE + SCAN_REQ + CONNECT_IND + 2.4G GFSK Mice!)
        pd = self.panel(f, [0.332, 0.048, 0.271, 0.295], '€2 Chip Raw Air (BLE + GFSK Mice)', C_NRF)
        self.t_dec_hdr = pd.text(0.02, 0.86, '', transform=pd.transAxes, va='top', fontsize=8.5, family=MONO, color='#ffd166')
        self.t_dec_rows = [
            pd.text(0.02, 0.74 - i * 0.105, '', transform=pd.transAxes, va='top', fontsize=8.0, family=MONO)
            for i in range(7)
        ]
        self.main_axes += [pd]

        # Top-Right: Deep Wi-Fi X-Ray
        pw = self.panel(f, [0.622, 0.665, 0.365, 0.230], 'Wi-Fi X-Ray (ESP32 · PMF/WPS/Users)', C_ESP)
        self.t_wifi = pw.text(0.015, 0.855, 'scanning...', transform=pw.transAxes, va='top', fontsize=8.0, family=MONO)
        self.main_axes += [pw]

        # Mid-Right: Channel Airtime & Dark RF Fusion
        pc = self.panel(f, [0.622, 0.432, 0.365, 0.218], 'Channels: Frames/s (ESP32) · Busy % (nRF24)', C_MIX)
        self.ax_fr = pc.inset_axes([0.11, 0.15, 0.81, 0.53])
        self.ax_fr.set_facecolor('#07070c')
        z = np.zeros(13)
        self.b_data = self.ax_fr.bar(WIFI_CH, z, color=C_ESP, label='data')
        self.b_bcn = self.ax_fr.bar(WIFI_CH, z, color='#9ad1ff', label='bcn')
        self.b_oth = self.ax_fr.bar(WIFI_CH, z, color='#495867', label='ctrl/m')
        self.ax_fr.set_xticks(WIFI_CH); self.ax_fr.tick_params(labelsize=7)
        self.ax_fr.set_ylabel('fps', fontsize=7)
        self.ax_fr.legend(fontsize=6.5, loc='upper right', framealpha=0.25, ncol=3)
        self.ax_busy = self.ax_fr.twinx()
        self.ax_busy.patch.set_visible(False)
        self.l_busy, = self.ax_busy.plot(WIFI_CH, z, color=C_NRF, marker='o', ms=3, lw=1.4)
        self.l_dark, = self.ax_busy.plot([], [], color=C_WARN, marker='X', ms=8, ls='none')
        self.ax_busy.set_ylim(0, 100); self.ax_busy.tick_params(labelsize=7, colors=C_NRF)
        self.t_fr = pc.text(0.015, 0.855, 'collecting 13-channel airtime...', transform=pc.transAxes, va='top', fontsize=8.4)
        self.main_axes += [pc, self.ax_fr, self.ax_busy]

        # Lower-Mid-Right: BLE Census
        pb = self.panel(f, [0.622, 0.270, 0.365, 0.148], 'Bluetooth Census (ESP32 Passive)', C_ESP)
        self.t_bcount = pb.text(0.025, 0.30, '--', transform=pb.transAxes, fontsize=28, weight='bold', color='white')
        pb.text(0.025, 0.11, 'devices', transform=pb.transAxes, fontsize=8, color='gray')
        self.t_brands = pb.text(0.19, 0.79, '', transform=pb.transAxes, va='top', fontsize=8.3, family=MONO)
        self.ax_occ = pb.inset_axes([0.62, 0.16, 0.35, 0.56])
        self.ax_occ.set_facecolor('#07070c'); self.ax_occ.tick_params(labelsize=6)
        self.l_occ, = self.ax_occ.plot([], [], color=C_ESP, lw=1.5)
        self.ax_occ.set_title('last 30 min', fontsize=7, pad=2)
        self.main_axes += [pb, self.ax_occ]

        # Bottom-Right: Decoded BLE & Live IoT Sensors
        pdv = self.panel(f, [0.622, 0.048, 0.365, 0.208], 'Decoded BLE & IoT Sensors (ESP32)', C_ESP)
        self.t_devs = pdv.text(0.015, 0.835, 'listening...', transform=pdv.transAxes, va='top', fontsize=8.1, family=MONO)
        self.main_axes += [pdv]

        # ======================== VIEW 3: WI-FI CSI RADAR ========================
        self.radar_axes = []
        pr1 = self.panel(f, [0.038, 0.495, 0.615, 0.390], 'Wi-Fi CSI: Live 52 OFDM Subcarriers (Passive Multipath Fingerprint)', C_RAD)
        self.ax_csi_line = pr1.inset_axes([0.07, 0.14, 0.90, 0.72])
        self.ax_csi_line.set_facecolor('#07070c')
        sc_x = np.arange(-26, 26)
        self.l_csi_base, = self.ax_csi_line.plot(sc_x, np.zeros(52), color='#3a4f66', lw=1.5, ls='--', label='still baseline')
        self.l_csi_now, = self.ax_csi_line.plot(sc_x, np.zeros(52), color=C_RAD, lw=2.2, label='live wave')
        self.ax_csi_line.set_xlim(-26, 25); self.ax_csi_line.set_ylim(0, 260)
        self.ax_csi_line.set_xlabel('OFDM Subcarrier Index (20 MHz Wi-Fi channel)', fontsize=9)
        self.ax_csi_line.set_ylabel('Norm. Amplitude', fontsize=9)
        self.ax_csi_line.legend(loc='upper right', fontsize=8, framealpha=0.3)

        pr2 = self.panel(f, [0.038, 0.055, 0.615, 0.420], 'CSI Subcarrier Waterfall (Wave your hand to bend the Wi-Fi field!)', C_RAD)
        self.ax_csi_wf = pr2.inset_axes([0.07, 0.14, 0.90, 0.73])
        self.im_csi = self.ax_csi_wf.imshow(st.csi_hist, aspect='auto', cmap='magma', vmin=20, vmax=210,
                                            interpolation='nearest', extent=(-26, 25, 100, 0))
        self.ax_csi_wf.set_xlabel('OFDM Subcarrier Index', fontsize=9)
        self.ax_csi_wf.set_ylabel('frames ago', fontsize=9)

        pr3 = self.panel(f, [0.672, 0.625, 0.312, 0.260], 'Presence, Motion & Breathing', C_RAD)
        self.t_radar_big = pr3.text(0.5, 0.62, 'STILL', transform=pr3.transAxes, ha='center', va='center',
                                    fontsize=30, weight='bold', color='#2ec4b6')
        self.t_radar_sub = pr3.text(0.5, 0.24, 'Waiting for Wi-Fi CSI frames...', transform=pr3.transAxes,
                                    ha='center', va='center', fontsize=9.2, family=MONO, color='#cbd5e1')

        pr4 = self.panel(f, [0.672, 0.340, 0.312, 0.268], 'Motion Energy (Last 15s)', C_RAD)
        self.ax_mot = pr4.inset_axes([0.14, 0.17, 0.81, 0.66])
        self.ax_mot.set_facecolor('#07070c')
        self.l_mot, = self.ax_mot.plot([], [], color=C_RAD, lw=2.0)
        self.ax_mot.axhline(18, color=C_WARN, ls='--', lw=1.2, alpha=0.8)
        self.ax_mot.set_ylim(0, 80); self.ax_mot.set_xlim(-15, 0)
        self.ax_mot.set_xlabel('seconds ago', fontsize=8)

        pr5 = self.panel(f, [0.672, 0.055, 0.312, 0.268], 'Multipath Reflections (IFFT · Wall Bounce)', C_RAD)
        self.ax_cir = pr5.inset_axes([0.14, 0.18, 0.81, 0.64])
        self.ax_cir.set_facecolor('#07070c')
        self.cir_ns = np.arange(26) * 50.0     # 20 MHz OFDM -> 50 ns delay bin resolution (~15 m)
        self.b_cir = self.ax_cir.bar(self.cir_ns, np.zeros(26), width=36, color=C_MIX, alpha=0.85)
        self.ax_cir.set_ylim(0, 1.15); self.ax_cir.set_xlim(-25, 1275)
        self.ax_cir.tick_params(labelsize=7)
        self.ax_cir.set_xlabel('echo delay (ns · 0=direct, >50=walls)', fontsize=7.5)
        self.radar_axes = [pr1, self.ax_csi_line, pr2, self.ax_csi_wf, pr3, pr4, self.ax_mot, pr5, self.ax_cir]

        # ======================== VIEW 4: RF FOXHUNT ========================
        self.hunt_axes = []
        ph1 = self.panel(f, [0.038, 0.055, 0.350, 0.830], 'Select Target (Up / Down Arrows)', C_MIX)
        self.t_hunt_list = ph1.text(0.03, 0.90, 'Scanning targets...', transform=ph1.transAxes,
                                    va='top', fontsize=10.5, family=MONO, linespacing=1.65)

        ph2 = self.panel(f, [0.405, 0.055, 0.580, 0.830], 'RF Direction Finder / Foxhunt Meter', C_MIX)
        self.t_hunt_hdr = ph2.text(0.5, 0.86, 'Pick a device on the left', transform=ph2.transAxes,
                                   ha='center', va='top', fontsize=15, weight='bold', color='white')
        self.t_hunt_dbm = ph2.text(0.5, 0.72, '-- dBm', transform=ph2.transAxes,
                                   ha='center', va='center', fontsize=48, weight='bold', color=C_RAD)
        self.t_hunt_dist = ph2.text(0.5, 0.59, '', transform=ph2.transAxes,
                                    ha='center', va='center', fontsize=13, family=MONO, color='#ffd166')
        self.ax_hbar = ph2.inset_axes([0.07, 0.45, 0.86, 0.09])
        self.ax_hbar.set_facecolor('#161625'); self.ax_hbar.set_xlim(-100, -25); self.ax_hbar.set_yticks([])
        self.b_hunt = self.ax_hbar.barh([0], [0], left=-100, height=0.8, color=C_RAD)[0]
        self.l_hpeak = self.ax_hbar.axvline(-95, color='gold', lw=2.5)
        self.ax_hbar.set_xlabel('Signal Strength (dBm) — Rotate antenna or shield with hand to find peak!', fontsize=9)

        self.ax_hhist = ph2.inset_axes([0.09, 0.09, 0.84, 0.29])
        self.ax_hhist.set_facecolor('#07070c')
        self.l_hhist, = self.ax_hhist.plot([], [], color=C_MIX, lw=2.2)
        self.ax_hhist.set_ylim(-100, -25); self.ax_hhist.set_xlim(-20, 0)
        self.ax_hhist.set_ylabel('dBm', fontsize=9); self.ax_hhist.set_xlabel('seconds ago', fontsize=8.5)
        self.hunt_axes = [ph1, ph2, self.ax_hbar, self.ax_hhist]

        # ======================== VIEW 5: CW / PA+LNA LINK-BUDGET LAB ========================
        C_OK = '#46c26a'
        self.cw_axes = []
        # Top strip: 3 big readout cards (inspired by beamsteer_cw_simple.py)
        pc1 = self.panel(f, [0.038, 0.720, 0.305, 0.170], 'CW POWER  ·  nRF24 + PA/LNA', C_NRF)
        self.t_cw_pwr = pc1.text(0.5, 0.50, '-- dBm', transform=pc1.transAxes, ha='center', va='center',
                                 fontsize=32, weight='bold', color='white')
        self.t_cw_pwr_sub = pc1.text(0.5, 0.16, '2424 MHz · CW RX mode', transform=pc1.transAxes,
                                     ha='center', va='center', fontsize=9.2, family=MONO, color='#cbd5e1')

        pc2 = self.panel(f, [0.354, 0.720, 0.305, 0.170], 'PA+LNA GAIN  ·  WITH − WITHOUT', C_OK)
        self.t_cw_diff = pc2.text(0.5, 0.50, '+0.0 dB', transform=pc2.transAxes, ha='center', va='center',
                                  fontsize=32, weight='bold', color=C_OK)
        self.t_cw_diff_sub = pc2.text(0.5, 0.16, 'Press c=Cal · w=WITH · u=WITHOUT', transform=pc2.transAxes,
                                      ha='center', va='center', fontsize=9.2, family=MONO, color=C_OK)

        pc3 = self.panel(f, [0.670, 0.720, 0.315, 0.170], 'FRIIS LINK BUDGET & ESP32 RADIO', C_ESP)
        self.t_cw_rng = pc3.text(0.5, 0.52, '~-- m', transform=pc3.transAxes, ha='center', va='center',
                                 fontsize=30, weight='bold', color=C_RAD)
        self.t_cw_rng_sub = pc3.text(0.5, 0.16, 'Margin: -- dB · ESP32: -- dBm', transform=pc3.transAxes,
                                     ha='center', va='center', fontsize=8.8, family=MONO, color='#cbd5e1')

        # Top-Left: Polar Radiation / Walk-Around Pattern Diagram
        p_pol_box = self.panel(f, [0.038, 0.388, 0.460, 0.318], 'Radiation Diagram (Polar · WITH vs WITHOUT PA+LNA)', C_NRF)
        self.ax_pol = f.add_axes([0.105, 0.408, 0.275, 0.235], projection='polar')
        self.ax_pol.set_facecolor('#07070c')
        self.ax_pol.set_theta_zero_location('N')
        self.ax_pol.set_theta_direction(-1)
        self.ax_pol.set_ylim(-20, 28)
        self.ax_pol.set_yticks([-10, 0, 10, 20])
        self.ax_pol.tick_params(labelsize=7, colors='#9aa0b4')
        self.ax_pol.grid(color='#2a2a40', alpha=0.6)
        self.l_pol_with, = self.ax_pol.plot([], [], color=C_NRF, lw=2.4, marker='o', ms=4, label='WITH PA+LNA')
        self.l_pol_wo, = self.ax_pol.plot([], [], color=C_ESP, lw=2.0, ls='--', marker='s', ms=3.5, label='WITHOUT')
        self.l_pol_needle, = self.ax_pol.plot([0, 0], [-20, 24], color=C_WARN, lw=3.0)
        self.ax_pol.legend(loc='upper left', bbox_to_anchor=(1.08, 0.98), fontsize=7.8, framealpha=0.35)

        # Top-Right: Zoomed Narrowband CW Spectrum (fc +- 12 MHz)
        p_cws = self.panel(f, [0.515, 0.388, 0.470, 0.318], 'Narrowband CW Spectrum (fc ± 12 MHz · 16x Oversampled)', C_NRF)
        self.ax_cws = p_cws.inset_axes([0.10, 0.17, 0.86, 0.68])
        self.ax_cws.set_facecolor('#07070c')
        offs = np.arange(-12, 13)
        self.ax_cws.axvline(0, color='white', ls=':', lw=1.2, alpha=0.8)
        self.l_cws_wo, = self.ax_cws.plot(offs, np.zeros(25), color=C_ESP, lw=1.6, ls='--', label='WITHOUT ref')
        self.l_cws_pk, = self.ax_cws.plot(offs, np.zeros(25), color=C_NRF, lw=1.3, alpha=0.7, drawstyle='steps-mid', label='peak')
        self.l_cws_now, = self.ax_cws.plot(offs, np.zeros(25), color='white', lw=2.2, drawstyle='steps-mid', label='live')
        self.ax_cws.set_ylim(-2, 108); self.ax_cws.set_xlim(-12.5, 12.5)
        self.ax_cws.set_xlabel('Offset from CW frequency (MHz)  ·  ←/→ tune', fontsize=8)
        self.ax_cws.set_ylabel('RPD hit %', fontsize=8)
        self.ax_cws.tick_params(labelsize=7.5)
        self.ax_cws.legend(loc='upper right', fontsize=7, framealpha=0.3, ncol=3)

        # Bottom-Left: Walk-Around / Power History (with +-1 sigma band)
        p_cwh = self.panel(f, [0.038, 0.055, 0.460, 0.318], 'Walk-Around Power History (Calibrated dB · ±1σ band)', C_WARN)
        self.ax_cwh = p_cwh.inset_axes([0.11, 0.16, 0.85, 0.69])
        self.ax_cwh.set_facecolor('#07070c')
        self.ax_cwh.axhline(0, color='#3a4f66', lw=1.0)
        self.l_cwh_mean = self.ax_cwh.axhline(0, color='white', ls='--', lw=1.0, alpha=0.7)
        self.l_cwh_hi = self.ax_cwh.axhline(0, color=C_WARN, ls=':', lw=0.8, alpha=0.5)
        self.l_cwh_lo = self.ax_cwh.axhline(0, color=C_WARN, ls=':', lw=0.8, alpha=0.5)
        self.l_cwh, = self.ax_cwh.plot(np.arange(160), np.full(160, np.nan), color=C_WARN, lw=2.0)
        self.ax_cwh.set_ylim(-25, 30); self.ax_cwh.set_xlim(0, 159)
        self.ax_cwh.set_ylabel('Rel. Power (dB)', fontsize=8); self.ax_cwh.set_xlabel('samples (move around room!)', fontsize=8)
        self.ax_cwh.tick_params(labelsize=7.5)

        # Bottom-Right: WITH vs WITHOUT Bars + Friis Link Budget Breakdown
        p_cwb = self.panel(f, [0.515, 0.055, 0.470, 0.318], 'WITH vs WITHOUT PA+LNA & Friis Link Budget', C_MIX)
        self.ax_cwb = p_cwb.inset_axes([0.09, 0.16, 0.41, 0.68])
        self.ax_cwb.set_facecolor('#07070c')
        self.b_cw = self.ax_cwb.bar([0, 1, 2], [0.0, 0.0, 0.0], width=0.55, color=[C_ESP, '#64748b', C_NRF])
        self.ax_cwb.axhline(0, color='#3a4f66', lw=1.0)
        self.l_cwb_live = self.ax_cwb.axhline(0, color=C_WARN, ls='--', lw=1.8)
        self.ax_cwb.set_xticks([0, 1, 2]); self.ax_cwb.set_xticklabels(['WITHOUT', 'CAL 0', 'WITH'], fontsize=7.5)
        self.ax_cwb.set_ylim(-20, 28); self.ax_cwb.set_ylabel('dB (rel cal)', fontsize=7.5)
        self.ax_cwb.tick_params(labelsize=7.5)
        self.t_cw_budget = p_cwb.text(0.53, 0.84, '', transform=p_cwb.transAxes, va='top',
                                      fontsize=8.2, family=MONO, color='#e2e8f0', linespacing=1.42)

        self.cw_axes = [pc1, pc2, pc3, p_pol_box, self.ax_pol, p_cws, self.ax_cws, p_cwh, self.ax_cwh, p_cwb, self.ax_cwb]

        # Bottom persistent status + hotkeys bar
        self.t_status = f.text(0.015, 0.014, '', fontsize=8.5, color='#9aa0b4')
        self.t_keys = f.text(0.985, 0.014,
                             '1 Live  2 10m  3 CSI Radar  4 Foxhunt  5 CW Lab  s Audio  b Rate  o Scope  h Clear  r Rec  p Shot  f Full',
                             fontsize=8.1, color='#7c859e', ha='right')

    # ---------------- Update loop
    def update(self, _):
        self.pump()
        self.request_scope()
        st = self.st
        now = time.time()

        # Header telemetry strip
        prb_tot = sum(f['probers'] for f in st.frames.values())
        prb_rnd = sum(f['rand_p'] for f in st.frames.values())
        rnd_s = f' · RandMAC {100 * prb_rnd // prb_tot}%' if prb_tot else ''
        csi_s = 'CSI✓' if st.csi_ok else 'RSSI'
        self.t_telem.set_text(f"ESP32 {st.temp_c:4.1f}°C · TRNG {st.trng} · nRF {st.nrf_rate} · {csi_s}{rnd_s}")

        # Event ticker (alert = red, normal = gold)
        ev = next(((txt, al) for ts, txt, al in list(st.events)[:1] if now - ts < 50), None)
        if ev:
            self.t_ticker.set_text(ev[0][:92])
            self.t_ticker.set_color(C_WARN if ev[1] else 'gold')
        else:
            self.t_ticker.set_text('')

        if self.view in ('live', 'long'):
            self.l_live.set_ydata(st.wf[:3].mean(axis=0))
            self.l_peak.set_ydata(st.peak)
            self.im.set_data(st.wf if self.view == 'live' else st.lt)
            self.t_oob.set_text('OUT-OF-ISM!' if st.out_of_ism > 0.30 else 'ISM edge\n2483.5')
            self.draw_wifi_labels()
            self.draw_wifi_table()
            self.draw_channels()
            self.draw_census()
            self.draw_scope()
            self.draw_decoder()
        elif self.view == 'radar':
            self.draw_radar()
        elif self.view == 'hunt':
            self.draw_hunt()
        elif self.view == 'cw':
            self.draw_cw()

        if self.view == 'cw':
            self.t_keys.set_text('CW LAB: c Cal  w Log WITH  u Log WITHOUT  a Angle+30°  ←/→ Freq  t CW TX  ↑/↓ Pwr/Dist  e Export  1-5 Views')
        else:
            self.t_keys.set_text('1 Live  2 10m  3 CSI Radar  4 Foxhunt  5 CW Lab  s Audio  b Rate  o Scope  h Clear  r Rec  p Shot  f Full')

        rec = ' | ● REC' if self.rec else ''
        snd = ' | 🔊 AUDIO' if self.audio.enabled else ''
        self.t_status.set_text(f'{st.status} | {self.oui.state} | BT hops {st.hops:.0f}/s{snd}{rec}'
                               + (f' | {self.flash}' if self.flash else ''))

    def draw_wifi_labels(self):
        st = self.st
        # Draw Dark RF shaded overlays every few updates
        for a in self.dark_artists:
            a.remove()
        self.dark_artists = []
        for ch in st.dark_ch:
            lo, hi = wifi_idx(ch)
            self.dark_artists.append(self.a_spec.axvspan(F0 + lo, F0 + hi, color=C_WARN, alpha=0.14, hatch='//'))

        if self.wifi_drawn == st.wifi_ver:
            return
        self.wifi_drawn = st.wifi_ver
        for a in self.wifi_artists:
            a.remove()
        self.wifi_artists = []
        best = {}
        for n in st.wifi:
            if 1 <= n['ch'] <= 13:
                best.setdefault(n['ch'], []).append(n)
        top = sorted(best, key=lambda c: -best[c][0]['rssi'])[:5]
        levels = (1.46, 1.33, 1.20, 1.07)
        for i, ch in enumerate(sorted(top)):
            nets, col = best[ch], plt.cm.tab10(ch % 10)
            n0 = nets[0]
            half = n0['width'] / 2
            self.wifi_artists.append(self.a_spec.axvspan(n0['centre'] - half, n0['centre'] + half, color=col, alpha=0.09))
            more = f'+{len(nets) - 1}' if len(nets) > 1 else ''
            self.wifi_artists.append(self.a_spec.text(
                n0['centre'], levels[i % 4], f"ch{ch} {n0['name'][:11]} {n0['rssi']}{more}",
                ha='center', va='top', fontsize=8.2, color=col, weight='bold'))

    def draw_wifi_table(self):
        st = self.st
        if not st.wifi:
            return
        rows = [f"{'ch':>2} {'dBm':>4} {'SNR':>3} {'network':<13} {'std/W':<7} {'sec':<8} {'usr':>3} maker"]
        for n in st.wifi[:8]:
            nf = st.frames.get(n['ch'], {}).get('nf', -95)
            snr = max(0, n['rssi'] - nf)
            sec = n['sec'][:6]
            if n['pmf'] >= 1:
                sec += '+P'
            elif n['wps']:
                sec += '!W'
            usr = f"{n['sta']:>3}" if n['sta'] >= 0 else ' --'
            sw = f"{n['std'][:5]}/{n['width']//10}"
            rows.append(f"{n['ch']:>2} {n['rssi']:>4} {snr:>3} {n['name'][:13]:<13} {sw:<7} {sec:<8} {usr} {n['vendor'][:10]}")
        w6 = sum(n['std'] == 'WiFi6' for n in st.wifi)
        pmf = sum(n['pmf'] >= 1 for n in st.wifi)
        wps = sum(n['wps'] for n in st.wifi)
        cc = next((n['cc'] for n in st.wifi if n['cc'] not in ('--', '')), '--')
        rows.append(f"{len(st.wifi)} APs · {w6} WiFi6 · {pmf} PMF✓ · {wps} WPS! · CC:{cc}  (+P=deauth-safe)")
        self.t_wifi.set_text('\n'.join(rows))

    def draw_channels(self):
        st = self.st
        busy = 100 * st.channel_busy()
        self.l_busy.set_ydata(busy)
        if st.dark_ch:
            dch = sorted(st.dark_ch)
            self.l_dark.set_data(dch, [busy[c - 1] for c in dch])
        else:
            self.l_dark.set_data([], [])

        if st.frames:
            per_s = lambda c, k: st.frames.get(c, {}).get(k, 0) * 1000 / max(1, st.frames.get(c, {}).get('ms', 160))
            data = np.array([per_s(c, 'data') for c in WIFI_CH])
            bcn = np.array([per_s(c, 'beacon') for c in WIFI_CH])
            oth = np.array([per_s(c, 'ctrl') + per_s(c, 'other') + per_s(c, 'probe') + per_s(c, 'deauth') for c in WIFI_CH])
            for bars, h, b in ((self.b_data, data, 0), (self.b_bcn, bcn, data), (self.b_oth, oth, data + bcn)):
                for bar, hh, bb in zip(bars, h, np.broadcast_to(b, 13)):
                    bar.set_height(hh); bar.set_y(bb)
            self.ax_fr.set_ylim(0, max(12, 1.25 * (data + bcn + oth).max()))

            kbps = sum(f['bytes'] * 8.0 / max(1, f['ms']) for f in st.frames.values())
            rate_s = f'{kbps / 1000:.1f} Mbps' if kbps >= 1000 else f'{kbps:.0f} kbps'
            talk = sum(f['talkers'] for f in st.frames.values())
            eapol = sum(f['eapol'] for f in st.frames.values())
            leg_tot = sum(f['leg_b'] for f in st.frames.values())
            all_tot = max(1, sum(f['total'] for f in st.frames.values()))
            best = int(WIFI_CH[np.argmin(busy + 0.15 * (data + bcn + oth))])
            self.t_fr.set_text(f"{rate_s} · {talk} active · {100 * leg_tot // all_tot}% legacy 11b · {eapol} joins · best ch {best}")

    def draw_census(self):
        st = self.st
        n, brands = st.census()
        self.t_bcount.set_text(str(n) if st.occupancy else '--')
        top = brands.most_common(4)
        mx = max([c for _, c in top] + [1])
        self.t_brands.set_text('\n'.join(f'{b[:11]:<11}{c:>3} ' + '█' * max(1, round(7 * c / mx)) for b, c in top))
        if len(st.occupancy) > 1:
            t0 = st.occupancy[-1][0]
            occ = [(t - t0) / 60 for t, _ in st.occupancy if t0 - t < 1800], [c for t, c in st.occupancy if t0 - t < 1800]
            self.l_occ.set_data(*occ)
            self.ax_occ.set_xlim(min(-1, occ[0][0]), 0)
            self.ax_occ.set_ylim(0, max(5, 1.2 * max(occ[1])))
        devs = sorted((d for d in st.devs.values() if d.get('desc') and d['desc'][1]), key=lambda d: -d['rssi'])
        rows = []
        for d in devs[:8]:
            brand, kind, det, tx = d['desc']
            dist = distance_m(d['rssi'], tx)
            rows.append(f"{kind.rstrip('*')[:16]:<16} {det[:29]:<29} {d['rssi']:>4} ~{dist:3.1f}m")
        self.t_devs.set_text('\n'.join(rows) if devs else 'listening...')

    def draw_scope(self):
        sc = self.st.scope
        if not sc:
            return
        if sc['t'] != self._last_scope_t:
            self._last_scope_t = sc['t']
            self.audio.play_scope(sc['bits'], sc['dt'])
        ms = np.arange(len(sc['bits'])) * sc['dt'] * 1000
        m = ms < 320
        self.l_sc.set_data(ms[m], sc['bits'][m])
        age = int(time.time() - sc['t'])
        self.t_sc.set_text(f"{F0 + sc['idx']} MHz · busy {sc['duty']:.0%} · {sc['pinfo']} ({age}s)\n→ {sc['verdict']}")

    def draw_decoder(self):
        st = self.st
        tot, ok = st.sniff_rate()
        self.t_dec_hdr.set_text(f'BLE: {tot}/min ({ok} CRC✓) · GFSK Mice/IoT: {st.gfsk_cnt}')
        items = list(st.air_feed)
        for i, txt in enumerate(self.t_dec_rows):
            if i < len(items):
                txt.set_text(items[i][1])
                txt.set_color(items[i][2])
            else:
                txt.set_text('')

    def draw_radar(self):
        st = self.st
        self.l_csi_now.set_ydata(st.csi_latest)
        if st.csi_base is not None:
            self.l_csi_base.set_ydata(st.csi_base)
        self.im_csi.set_data(st.csi_hist)
        m = st.csi_meta
        mot = m['mot']
        if mot >= 25:
            self.t_radar_big.set_text('MOVEMENT!')
            self.t_radar_big.set_color(C_WARN)
        elif mot >= 15:
            self.t_radar_big.set_text('MOTION')
            self.t_radar_big.set_color(C_NRF)
        else:
            self.t_radar_big.set_text('STILL')
            self.t_radar_big.set_color('#2ec4b6')
        snr = max(0, m['rssi'] - m['nf'])
        bpm_s = f"Breathing: ~{st.csi_bpm:.0f} BPM" if st.csi_bpm else "Breathing: sit still..."
        self.t_radar_sub.set_text(f"{m['mode']} ch {m['ch']} · {m['rssi']} dBm · SNR {snr} dB\n"
                                  f"Motion: {mot:3d} (thr 18) · {bpm_s}")
        if len(st.csi_mot_hist) > 1:
            t0 = st.csi_mot_hist[-1][0]
            xs = [t - t0 for t, _ in st.csi_mot_hist if t0 - t < 15.0]
            ys = [v for t, v in st.csi_mot_hist if t0 - t < 15.0]
            self.l_mot.set_data(xs, ys)
            span = max(3.0, min(15.0, -xs[0] if xs else 3.0))
            self.ax_mot.set_xlim(-span, 0.2)
            self.ax_mot.set_ylim(0, max(45, max(ys) * 1.25))
        for bar, h in zip(self.b_cir, st.csi_cir):
            bar.set_height(float(h))

    def draw_hunt(self):
        st = self.st
        if not self.hunt_targets:
            self.refresh_hunt_targets()
            if self.hunt_targets:
                self.lock_hunt_target()
        lines = []
        for i, t in enumerate(self.hunt_targets):
            mark = '▶ ' if i == self.hunt_idx else '  '
            lines.append(f"{mark}{t['label'][:30]:<30} {t['rssi']:>4}")
        self.t_hunt_list.set_text('\n'.join(lines) if lines else 'No targets yet — switch to [1] Live briefly')

        if not self.hunt_locked:
            return
        t = self.hunt_locked
        rssi = st.hunt_rssi
        dist = distance_m(rssi, t.get('tx'))
        self.t_hunt_hdr.set_text(t['label'].strip())
        self.t_hunt_dbm.set_text(f'{rssi} dBm')
        col = C_RAD if rssi > -50 else (C_NRF if rssi > -68 else C_WARN)
        self.t_hunt_dbm.set_color(col)
        self.t_hunt_dist.set_text(f'Approx distance: ~{dist:.1f} m   ·   Peak hold: {st.hunt_peak} dBm   (h = reset)')
        self.b_hunt.set_width(max(1, min(75, rssi + 100)))
        self.b_hunt.set_color(col)
        self.l_hpeak.set_xdata([st.hunt_peak, st.hunt_peak])
        self.audio.play_foxhunt(rssi)
        if len(st.hunt_hist) > 1:
            t0 = st.hunt_hist[-1][0]
            xs = [ts - t0 for ts, _ in st.hunt_hist if t0 - ts < 20.0]
            ys = [r for ts, r in st.hunt_hist if t0 - ts < 20.0]
            self.l_hhist.set_data(xs, ys)

    def draw_cw(self):
        st = self.st
        freq_mhz = F0 + st.cw_ch
        # Friis Free-Space Path Loss at 2.4 GHz: FSPL(dB) = 20*log10(d_m) + 20*log10(f_MHz) - 27.55
        d_m = st.cw_dist_m
        fspl = 20.0 * math.log10(max(0.5, d_m)) + 20.0 * math.log10(freq_mhz) - 27.55
        chip_tx = (-18.0, -12.0, -6.0, 0.0)[st.cw_tx_pwr]
        rx_sens = {'250K': -94.0, '1M': -85.0, '2M': -82.0}.get(st.nrf_rate, -85.0)
        pa_gain, lna_gain, ant_gain = 20.0, 20.0, 3.0
        prx_with = chip_tx + pa_gain + ant_gain - fspl + ant_gain + lna_gain
        prx_wo = chip_tx + 0.0 - fspl + 0.0
        margin_with = prx_with - rx_sens
        margin_wo = prx_wo - rx_sens
        # Max free-space line-of-sight range (Friis) with 10 dB fade margin
        max_fspl_w = (chip_tx + pa_gain + 2 * ant_gain + lna_gain) - (rx_sens + 10.0)
        max_fspl_wo = chip_tx - (rx_sens + 10.0)
        rng_with = 10.0 ** ((max_fspl_w + 27.55 - 20.0 * math.log10(freq_mhz)) / 20.0)
        rng_wo = 10.0 ** ((max_fspl_wo + 27.55 - 20.0 * math.log10(freq_mhz)) / 20.0)

        # Card 1: Live CW Power (TX or RX)
        if st.cw_tx:
            pa_out = chip_tx + pa_gain
            self.t_cw_pwr.set_text(f'{pa_out:+.0f} dBm')
            self.t_cw_pwr.set_color(C_WARN)
            self.t_cw_pwr_sub.set_text(f'TX CW ON @ {freq_mhz} MHz (chip {chip_tx:.0f} + 20dB PA)')
        else:
            self.t_cw_pwr.set_text(f'{st.cw_dbm:.1f} dBm')
            self.t_cw_pwr.set_color('white')
            self.t_cw_pwr_sub.set_text(f'{freq_mhz} MHz · RPD {st.cw_pk_pct}% · BW ~{st.cw_bw} MHz')

        # Card 2: PA+LNA Delta (WITH - WITHOUT or rel calibrated)
        if st.cw_tx:
            delta = pa_gain
            sub = f'PA STEP {st.cw_tx_pwr + 1}/4 · ↑/↓ power · t=RX'
            col = C_WARN
        elif st.cw_logged_with is not None and st.cw_logged_without is not None:
            delta = st.cw_logged_with - st.cw_logged_without
            sub = f'Measured WITH − WITHOUT @ {freq_mhz} MHz'
            col = '#46c26a' if delta > 3 else C_NRF
        else:
            delta = st.cw_dbm - st.cw_cal_dbm
            sub = 'CALIBRATED REF (w=WITH · u=WITHOUT)' if st.cw_calibrated else 'Press c=Calibrate · w=WITH · u=WITHOUT'
            col = '#46c26a' if abs(delta) < 1.5 else (C_NRF if delta > 0 else C_ESP)
        self.t_cw_diff.set_text(f'{delta:+.1f} dB')
        self.t_cw_diff.set_color(col)
        self.t_cw_diff_sub.set_text(sub)
        self.t_cw_diff_sub.set_color(col)

        # Card 3: Link Budget & ESP32 live RF
        rng_txt = f'~{rng_with / 1000:.1f} km' if rng_with >= 1000 else f'~{rng_with:.0f} m'
        esp_snr = max(0, st.cw_esp_rssi - st.cw_esp_nf)
        self.t_cw_rng.set_text(rng_txt)
        self.t_cw_rng_sub.set_text(f'Bare: ~{rng_wo:.0f}m · ESP32: {st.cw_esp_rssi}dBm (SNR {esp_snr}dB)')

        # Polar Diagram: WITH vs WITHOUT PA+LNA + rotating needle
        if st.cw_polar_with:
            angs = sorted(st.cw_polar_with)
            th = np.deg2rad(angs + [angs[0]])
            rv = [st.cw_polar_with[a] for a in angs] + [st.cw_polar_with[angs[0]]]
            self.l_pol_with.set_data(th, rv)
        if st.cw_polar_without:
            angs = sorted(st.cw_polar_without)
            th = np.deg2rad(angs + [angs[0]])
            rv = [st.cw_polar_without[a] for a in angs] + [st.cw_polar_without[angs[0]]]
            self.l_pol_wo.set_data(th, rv)
        rad = math.radians(st.cw_angle_deg)
        cur_rel = max(-18.0, min(26.0, st.cw_dbm - st.cw_cal_dbm))
        self.l_pol_needle.set_data([rad, rad], [-20, cur_rel])

        # Zoomed CW Spectrum
        if st.cw_tx:
            # Show sharp synthetic TX carrier marker at 0 MHz offset while transmitting
            tx_curve = np.zeros(25)
            tx_curve[12] = 25.0 + 25.0 * st.cw_tx_pwr
            tx_curve[11] = tx_curve[13] = tx_curve[12] * 0.35
            self.l_cws_now.set_ydata(tx_curve)
            self.l_cws_pk.set_ydata(tx_curve)
        else:
            self.l_cws_now.set_ydata(st.cw_bins)
            self.l_cws_pk.set_ydata(st.cw_peak_bins)
        if st.cw_ref_bins is not None:
            self.l_cws_wo.set_ydata(st.cw_ref_bins)

        # Walk-around power history + +-1 sigma band
        self.l_cwh.set_ydata(st.cw_hist)
        valid = st.cw_hist[~np.isnan(st.cw_hist)]
        if valid.size > 3:
            recent = valid[-40:]
            mu, sd = float(np.mean(recent)), float(np.std(recent))
            self.l_cwh_mean.set_ydata([mu, mu])
            self.l_cwh_hi.set_ydata([mu + sd, mu + sd])
            self.l_cwh_lo.set_ydata([mu - sd, mu - sd])

        # Comparison bars + Friis Link Budget breakdown
        wo_v = st.cw_logged_without if st.cw_logged_without is not None else 0.0
        w_v = st.cw_logged_with if st.cw_logged_with is not None else 0.0
        for bar, val in zip(self.b_cw, (wo_v, 0.0, w_v)):
            bar.set_height(val)
        self.l_cwb_live.set_ydata([cur_rel, cur_rel])

        self.t_cw_budget.set_text(
            f"FRIIS LINK BUDGET @ {d_m:.0f} m\n"
            f"Freq:   {freq_mhz} MHz ({st.nrf_rate})\n"
            f"FSPL:  -{fspl:5.1f} dB\n"
            f"TX+PA:  {chip_tx:+.0f} + {pa_gain:.0f} dB\n"
            f"RX+LNA: {rx_sens:.0f} sens +{lna_gain:.0f} LNA\n"
            f"WITH:   {prx_with:+.1f} dBm ({margin_with:+.0f}dB)\n"
            f"BARE:   {prx_wo:+.1f} dBm ({margin_wo:+.0f}dB)\n"
            f"Angle:  {st.cw_angle_deg:3d}° · ESP {st.temp_c:.1f}°C"
        )


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--port', help='serial port of the ESP32 (omit to auto-detect!)')
    ap.add_argument('--baud', type=int, default=921600)
    ap.add_argument('--tcp', default=os.environ.get('RFXRAY_TCP', ''), help='host:port of bridge.py (e.g. host.docker.internal:7777)')
    ap.add_argument('--web', action='store_true', help='serve interactive GUI in browser (http://localhost:8988)')
    ap.add_argument('--sim', action='store_true', help='fake data exercising all features')
    ap.add_argument('--replay', help='play back a recording made with the r key')
    ap.add_argument('--speed', type=float, default=1.0, help='replay speed factor')
    a = ap.parse_args()

    if a.replay:
        radio = ReplayRadio(a.replay, a.speed)
    elif a.sim or os.environ.get('RFXRAY_SIM') == '1':
        print('Starting RF X-ray in simulation mode (--sim)...')
        radio = SimRadio()
    elif a.tcp:
        host, port = a.tcp.rsplit(':', 1)
        print(f'Connecting to ESP32 bridge at {host}:{port}...')
        radio = TcpRadio(host, int(port))
    elif a.port:
        print(f'Connecting to ESP32 on {a.port}...')
        radio = SerialRadio(a.port, a.baud)
    else:
        # 1. Try automatic ESP32 COM / ttyUSB port detection
        dev, desc = find_esp32_port(probe=True, baud=a.baud)
        if dev:
            print(f'Auto-detected ESP32 on {dev} ({desc})')
            radio = SerialRadio(dev, a.baud)
        else:
            # 2. Inside Docker (Windows/macOS), auto-check host.docker.internal:7777 (bridge.py)
            bridge_ok = False
            if os.environ.get('RFXRAY_WEB') == '1':
                try:
                    with socket.create_connection(('host.docker.internal', 7777), timeout=1.2):
                        bridge_ok = True
                except Exception:
                    bridge_ok = False
            if bridge_ok:
                print('Auto-detected ESP32 host bridge at host.docker.internal:7777')
                radio = TcpRadio('host.docker.internal', 7777)
            elif os.environ.get('RFXRAY_AUTO_SIM') == '1':
                print('No ESP32 USB port or host bridge detected — starting in --sim rehearsal mode.')
                print('  (On Windows/macOS: run "python bridge.py" on host, then restart container.)')
                radio = SimRadio()
            else:
                from serial.tools import list_ports
                print('No ESP32 serial port detected. Available ports:')
                for p in list_ports.comports():
                    print(f'  {p.device:10s} {p.description}')
                sys.exit('\nPlug in the ESP32 and run again, or pass --port <PORT> / --sim / --replay <file>')

    if _WEB_MODE:
        wport = plt.rcParams['webagg.port']
        print(f'\n>>> RF X-ray Web GUI running at: http://localhost:{wport} <<<\n', flush=True)
    app = Show(radio, Oui())
    plt.show()
    _ = app


if __name__ == '__main__':
    main()
