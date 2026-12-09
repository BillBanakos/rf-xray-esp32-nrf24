#!/usr/bin/env python3
"""Zero-config USB-Serial -> TCP bridge so the Docker container can talk to your ESP32 on Windows/macOS.

Auto-detects the ESP32 COM port and exposes it on TCP port 7777 so Docker can connect to
host.docker.internal:7777 with no usbipd drivers needed.

Usage:
    python bridge.py              # auto-detect ESP32 COM port -> TCP :7777
    python bridge.py COM10 7777   # explicit port & TCP port
"""
import os
import socket
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'app'))

import serial
from esp_detect import find_esp32_port

BAUD = 921600


def open_serial(port):
    ser = serial.Serial()
    ser.port, ser.baudrate, ser.timeout, ser.write_timeout = port, BAUD, 0.2, 0.5
    ser.dtr = ser.rts = False
    ser.open()
    return ser


def main():
    port = sys.argv[1] if len(sys.argv) > 1 else None
    tcp_port = int(sys.argv[2]) if len(sys.argv) > 2 else 7777

    if not port:
        print('Searching for ESP32 serial port...')
        port, desc = find_esp32_port(probe=True)
        if not port:
            sys.exit('ERROR: No ESP32 detected. Plug in the ESP32 or pass the port: python bridge.py COM10')
        print(f'Auto-detected ESP32: {port} ({desc})')

    ser = open_serial(port)
    clients = []
    lock = threading.Lock()

    def ser_to_tcp():
        while True:
            try:
                data = ser.readline()
            except Exception as e:
                print(f'Serial error: {e}')
                time.sleep(1.0)
                continue
            if not data:
                continue
            with lock:
                dead = []
                for c in clients:
                    try:
                        c.sendall(data)
                    except Exception:
                        dead.append(c)
                for c in dead:
                    clients.remove(c)
                    try:
                        c.close()
                    except Exception:
                        pass

    def handle_client(conn, addr):
        print(f'Docker client connected from {addr[0]}:{addr[1]}')
        with lock:
            clients.append(conn)
        try:
            while True:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                try:
                    ser.write(chunk)
                except Exception:
                    pass
        finally:
            with lock:
                if conn in clients:
                    clients.remove(conn)
            try:
                conn.close()
            except Exception:
                pass
            print(f'Client disconnected ({addr[0]}:{addr[1]})')

    threading.Thread(target=ser_to_tcp, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', tcp_port))
    srv.listen(4)
    print(f'Bridge ready: {port} ({BAUD} baud) <-> TCP :{tcp_port}')
    print('Now run:  docker compose up')
    print('Press Ctrl+C to stop.')
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print('\nStopping bridge.')
    finally:
        ser.close()
        srv.close()


if __name__ == '__main__':
    main()
