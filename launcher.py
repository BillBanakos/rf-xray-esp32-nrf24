#!/usr/bin/env python3
"""
2.4 GHz show - one window for everything: flash both boards, check them, start the show.
No Arduino IDE needed: firmware is compiled and uploaded with PlatformIO (a Python package).

    python launcher.py

First flash of each board downloads its toolchain (ESP32 is a few hundred MB) - do it once
with internet, before the event.
"""
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, scrolledtext

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'app'))
FW_ESP32 = os.path.join(HERE, 'firmware', 'rx_esp32')
FW_NANO = os.path.join(HERE, 'firmware', 'tx_nano')
SHOW = os.path.join(HERE, 'app', 'show.py')
PY = sys.executable
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)   # no console pop-ups on Windows


def have(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


class Launcher:
    def __init__(self, root):
        self.root = root
        self.log_q = queue.Queue()
        self.busy = False
        root.title('2.4 GHz show - launcher')
        root.geometry('820x560')

        top = ttk.Frame(root, padding=10)
        top.pack(fill='x')
        self.ports = []
        self.esp_var, self.nano_var = tk.StringVar(), tk.StringVar()
        for r, (label, var) in enumerate((('ESP32 receiver (board A)', self.esp_var),
                                          ('Nano transmitter (board B)', self.nano_var))):
            ttk.Label(top, text=label, width=26).grid(row=r, column=0, sticky='w', pady=3)
            cb = ttk.Combobox(top, textvariable=var, width=45, state='readonly')
            cb.grid(row=r, column=1, sticky='w')
            setattr(self, f'cb{r}', cb)
        ttk.Button(top, text='Refresh ports', command=self.refresh).grid(row=0, column=2, rowspan=2, padx=10)

        btns = ttk.Frame(root, padding=(10, 0))
        btns.pack(fill='x')
        actions = [
            ('1. Install Python packages', self.install),
            ('2a. Flash ESP32', self.flash_esp32),
            ('2b. Flash Nano', self.flash_nano),
            ('3a. Check ESP32', self.check_esp32),
            ('3b. Check Nano', self.check_nano),
            ('4. Start show', self.start_show),
            ('Rehearse (no hardware)', self.start_sim),
        ]
        for i, (t, fn) in enumerate(actions):
            ttk.Button(btns, text=t, command=fn).grid(row=i // 4, column=i % 4, sticky='ew', padx=3, pady=3)
        for c in range(4):
            btns.columnconfigure(c, weight=1)

        self.log = scrolledtext.ScrolledText(root, font=('Consolas', 9), bg='#111', fg='#ddd')
        self.log.pack(fill='both', expand=True, padx=10, pady=10)

        self.write('Steps: 1 once (needs internet) -> 2a / 2b flash -> 3a / 3b check -> 4 show.\n'
                   'Close the show window before flashing or checking (they share the port).\n\n')
        self.refresh()
        root.after(100, self.drain)

    # ---------------------------------------------------------------- helpers
    def write(self, text):
        self.log_q.put(text)

    def drain(self):
        while not self.log_q.empty():
            self.log.insert('end', self.log_q.get())
            self.log.see('end')
        self.root.after(100, self.drain)

    def refresh(self):
        if not have('serial'):
            self.write('pyserial missing - press "1. Install Python packages".\n')
            return
        from serial.tools import list_ports
        from esp_detect import find_esp32_port
        self.ports = list(list_ports.comports())
        items = [f'{p.device}  -  {p.description}' for p in self.ports]
        for cb, var in ((self.cb0, self.esp_var), (self.cb1, self.nano_var)):
            cb['values'] = items
            if var.get() not in items:
                var.set('')
        # Auto-select the ESP32 port automatically!
        esp_dev, esp_desc = find_esp32_port(probe=False)
        if esp_dev:
            match = next((it for it in items if it.startswith(esp_dev + ' ')), '')
            if match:
                self.esp_var.set(match)
                self.write(f'Auto-selected ESP32: {esp_dev} ({esp_desc})\n')
        self.write(f'Found {len(items)} port(s): {", ".join(p.device for p in self.ports) or "none"}\n')

    def port(self, var, name):
        p = var.get().split('  -  ')[0].strip()
        if not p:
            self.write(f'>> Pick the {name} port first.\n')
        return p

    def run_bg(self, title, fn):
        if self.busy:
            self.write('>> Busy - wait for the current job to finish.\n')
            return
        self.busy = True

        def job():
            self.write(f'\n===== {title} =====\n')
            try:
                fn()
            except Exception as e:
                self.write(f'ERROR: {e}\n')
            finally:
                self.busy = False
                self.write(f'===== {title}: done =====\n')
        threading.Thread(target=job, daemon=True).start()

    def sh(self, args, cwd=None):
        """Run a command, stream its output into the log, return the exit code."""
        p = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors='replace', creationflags=NO_WINDOW)
        for line in p.stdout:
            self.write(line)
        return p.wait()

    def ensure_pio(self):
        if not have('platformio'):
            self.write('Installing PlatformIO...\n')
            self.sh([PY, '-m', 'pip', 'install', 'platformio'])

    # ---------------------------------------------------------------- actions
    def install(self):
        def go():
            rc = self.sh([PY, '-m', 'pip', 'install', 'platformio', 'pyserial', 'numpy', 'matplotlib'])
            self.write('OK - packages installed.\n' if rc == 0 else f'pip failed (exit {rc}).\n')
            self.root.after(0, self.refresh)
        self.run_bg('Install', go)

    def pio_upload(self, fw_dir, env, port):
        return self.sh([PY, '-m', 'platformio', 'run', '-d', fw_dir, '-e', env,
                        '-t', 'upload', '--upload-port', port])

    def flash_esp32(self):
        port = self.port(self.esp_var, 'ESP32')
        if not port:
            return

        def go():
            self.ensure_pio()
            self.write('(First time: downloads the ESP32 toolchain, several minutes.\n'
                       ' If it sticks at "Connecting...", hold the BOOT button on the ESP32.)\n')
            rc = self.pio_upload(FW_ESP32, 'esp32', port)
            self.write('ESP32 flashed OK.\n' if rc == 0 else f'ESP32 flash FAILED (exit {rc}).\n')
        self.run_bg('Flash ESP32', go)

    def flash_nano(self):
        port = self.port(self.nano_var, 'Nano')
        if not port:
            return

        def go():
            self.ensure_pio()
            rc = self.pio_upload(FW_NANO, 'nano_new', port)
            if rc != 0:
                self.write('\nNew-bootloader upload failed - trying the old bootloader...\n')
                rc = self.pio_upload(FW_NANO, 'nano', port)
            self.write('Nano flashed OK.\n' if rc == 0 else f'Nano flash FAILED (exit {rc}).\n')
        self.run_bg('Flash Nano', go)

    def check_esp32(self):
        port = self.port(self.esp_var, 'ESP32')
        if not port:
            return

        def go():
            import serial
            s = serial.Serial()
            s.port, s.baudrate, s.timeout = port, 921600, 0.2
            s.dtr = s.rts = False
            s.open()
            time.sleep(0.5)
            s.reset_input_buffer()
            s.write(b'STATUS\nSCAN\n')
            t0, n_scan = time.time(), 0
            while time.time() - t0 < 2.5:
                line = s.readline().decode(errors='ignore').strip()
                if line.startswith('S:'):
                    n_scan += 1
                elif line:
                    self.write(line + '\n')
            s.write(b'IDLE\n')
            s.close()
            self.write(f'{n_scan} spectrum sweeps received in 2.5 s.\n')
            self.write('ESP32 looks GOOD.\n' if n_scan > 5 else
                       'No sweeps - check the "nrf24" line above, wiring and the 3V3 capacitor.\n')
        self.run_bg('Check ESP32', go)

    def check_nano(self):
        port = self.port(self.nano_var, 'Nano')
        if not port:
            return

        def go():
            import serial
            s = serial.Serial(port, 115200, timeout=0.2)   # opening the port resets the Nano
            t0, got = time.time(), []
            while time.time() - t0 < 4:
                line = s.readline().decode(errors='ignore').strip()
                if line:
                    got.append(line)
                    self.write(line + '\n')
            s.close()
            if any('nrf24 ok' in l for l in got):
                self.write('Nano looks GOOD - LED should be solid (beacon). '
                           'Scan with nRF Connect on your phone for "IEEE SB Patras".\n')
            else:
                self.write('No "nrf24 ok" - check wiring / 3V3. (LED blinking fast = nRF24 not found.)\n')
        self.run_bg('Check Nano', go)

    def start_show(self):
        port = self.port(self.esp_var, 'ESP32')
        if port:
            subprocess.Popen([PY, SHOW, '--port', port], cwd=os.path.dirname(SHOW))
            self.write(f'Show started on {port}. Keys: 1 Live, 2 10-min, 3 CSI Radar, 4 Foxhunt, b nRF rate, o scope, f fullscreen.\n')

    def start_sim(self):
        subprocess.Popen([PY, SHOW, '--sim'], cwd=os.path.dirname(SHOW))
        self.write('Rehearsal started with fake data.\n')


if __name__ == '__main__':
    root = tk.Tk()
    Launcher(root)
    root.mainloop()
