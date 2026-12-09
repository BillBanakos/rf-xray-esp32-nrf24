#!/usr/bin/env python3
"""One-command ESP32 firmware flasher with automatic COM port detection.

Usage:
    python flash_esp32.py              # auto-detect ESP32 port and flash
    python flash_esp32.py COM10        # force a specific port
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'app'))

from esp_detect import find_esp32_port, list_candidates

FW_DIR = os.path.join(HERE, 'firmware', 'rx_esp32')


def main():
    port = sys.argv[1] if len(sys.argv) > 1 else None
    if not port:
        port, desc = find_esp32_port(probe=False)
        if not port:
            print('ERROR: No ESP32 USB-serial port found.')
            print('Make sure the ESP32 is plugged in (data USB cable, not charge-only) and drivers are installed.')
            sys.exit(1)
        print(f'Auto-detected ESP32 on {port} ({desc})')
        cands = list_candidates()
        if len(cands) > 1:
            others = ', '.join(f'{p.device} ({p.description})' for _, p in cands[1:])
            print(f'  Other USB-serial ports found: {others}')
            print(f'  (Pass a port explicitly to override: python flash_esp32.py <PORT>)')

    print('\nFlashing RF X-ray v4 firmware to ESP32...')
    print('(If upload stalls at "Connecting...", hold the BOOT button on the ESP32 for 2 seconds.)\n')
    cmd = [sys.executable, '-m', 'platformio', 'run', '-d', FW_DIR, '-e', 'esp32',
           '-t', 'upload', '--upload-port', port]
    rc = subprocess.call(cmd)
    if rc == 0:
        print(f'\nSUCCESS! ESP32 flashed on {port}.')
        print('Now start the app natively:  python app/show.py')
        print('Or via Docker (Windows):     python bridge.py   +   docker compose up')
    else:
        print(f'\nFAILED (exit code {rc}). Close any open serial monitor / show.py and retry.')
    sys.exit(rc)


if __name__ == '__main__':
    main()
