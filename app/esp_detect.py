"""Automatic ESP32 serial port discovery (Windows COM*, Linux /dev/ttyUSB*, macOS /dev/cu.*)."""
import time

# USB VIDs commonly used on ESP32 DevKit boards
ESP_VIDS = {
    0x10C4: 100,  # Silicon Labs CP2102 / CP2104 (most ESP32 DevKits)
    0x303A: 98,   # Espressif native USB JTAG/Serial
    0x1A86: 90,   # WCH CH340 / CH341 / CH9102
    0x0403: 75,   # FTDI FT232
}

GOOD_KEYWORDS = ('cp210', 'silicon labs', 'espressif', 'esp32', 'ch340', 'ch341', 'ch9102', 'usb-serial', 'uart')
BAD_KEYWORDS = ('bluetooth', 'modem', 'intel', 'amt', 'debug', 'nmea')
RFXRAY_PREFIXES = ('S:', 't:', 'b:', 'w:', 'p:', 'c:', 'a:', 'g:', 'o:', 'INFO ', 'ERR ', 'DIAG ')


def score_port(p):
    """Score a pyserial ListPortInfo object; higher = more likely to be an ESP32 DevKit."""
    desc = f'{p.description or ""} {p.manufacturer or ""} {p.hwid or ""}'.lower()
    if any(b in desc for b in BAD_KEYWORDS):
        return -100
    score = ESP_VIDS.get(p.vid, 0)
    if any(k in desc for k in GOOD_KEYWORDS):
        score += 40
    if 'usb' in desc or 'ttyusb' in (p.device or '').lower() or 'ttyacm' in (p.device or '').lower():
        score += 15
    return score


def list_candidates():
    """Return [(score, ListPortInfo), ...] sorted best-first, excluding virtual BT/modem ports."""
    from serial.tools import list_ports
    scored = [(score_port(p), p) for p in list_ports.comports()]
    scored = [(s, p) for s, p in scored if s > 0]
    scored.sort(key=lambda x: (-x[0], x[1].device))
    return scored


def probe_rfxray(port, baud=921600, timeout_s=0.65):
    """Check if an already-flashed RF X-ray ESP32 is speaking on `port` without resetting it."""
    import serial
    try:
        ser = serial.Serial()
        ser.port, ser.baudrate, ser.timeout, ser.write_timeout = port, baud, 0.15, 0.25
        ser.dtr = ser.rts = False
        ser.open()
    except Exception:
        return False
    try:
        ser.reset_input_buffer()
        try:
            ser.write(b'STATUS\n')
        except Exception:
            pass
        t0 = time.time()
        while time.time() - t0 < timeout_s:
            line = ser.readline().decode(errors='ignore').strip()
            if line and line.startswith(RFXRAY_PREFIXES):
                return True
    finally:
        try:
            ser.close()
        except Exception:
            pass
    return False


def find_esp32_port(probe=False, baud=921600):
    """Auto-detect the ESP32 serial port.

    Args:
        probe: When True (used by show.py / bridge.py), actively verify which port speaks
               the RF X-ray protocol before falling back to USB VID/description matching.
               Leave False when flashing a blank/unflashed ESP32.

    Returns:
        (device, description) or (None, None) if no ESP32-like USB serial port is found.
    """
    cands = list_candidates()
    if not cands:
        return None, None
    if probe:
        for _, p in cands:
            if probe_rfxray(p.device, baud=baud):
                return p.device, f'{p.description} (verified RF X-ray)'
    best = cands[0][1]
    return best.device, best.description


if __name__ == '__main__':
    dev, desc = find_esp32_port(probe=True)
    if dev:
        print(f'Detected ESP32: {dev} ({desc})')
    else:
        print('No ESP32 serial port detected.')
