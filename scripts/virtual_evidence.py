"""Capture genuine Wireshark UI on a task-owned Xvfb, never Windows desktop.

Run with WSL python3; every GUI subprocess receives DISPLAY=:91 explicitly.
"""
import os
import subprocess
import time
from pathlib import Path
from PIL import ImageGrab

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / 'tmp' / 'virtual-evidence'
WORK.mkdir(parents=True, exist_ok=True)
env = os.environ.copy()
env.update(DISPLAY=':91', QT_QPA_PLATFORM='xcb',
           XDG_CONFIG_HOME=str(WORK / 'config'),
           XDG_RUNTIME_DIR=str(WORK / 'runtime'))
env.pop('WAYLAND_DISPLAY', None)
Path(env['XDG_RUNTIME_DIR']).mkdir(exist_ok=True)
Path(env['XDG_RUNTIME_DIR']).chmod(0o700)

def xdo(*args):
    return subprocess.check_output(['xdotool', *map(str, args)], env=env, text=True).strip()

def capture(name, source, display_filter, frame):
    log = open(WORK / (name + '.log'), 'w')
    proc = subprocess.Popen(['wireshark', '-n', '-r', str(ROOT / source),
                             '-Y', display_filter, '-g', str(frame)],
                            env=env, stdout=log, stderr=log)
    try:
        deadline = time.monotonic() + 60
        wid = None
        while time.monotonic() < deadline:
            time.sleep(1)
            try:
                ids = xdo('search', '--onlyvisible', '--pid', proc.pid).splitlines()
                for candidate in ids:
                    if Path(source).name in xdo('getwindowname', candidate):
                        wid = candidate
                        break
            except subprocess.CalledProcessError:
                pass
            if wid:
                break
        if wid is None:
            raise RuntimeError('Capture window did not finish loading on virtual display')
        xdo('windowmove', wid, 0, 0)
        xdo('windowsize', wid, 1800, 1200)
        xdo('windowfocus', wid)
        time.sleep(2)
        ImageGrab.grab(xdisplay=':91').save(WORK / (name + '-initial.png'))
        print(name, 'window', wid, flush=True)
        # Packet-details pane: expand all packet fields on this virtual display.
        xdo('mousemove', '--window', wid, 180, 696 if name.startswith('dns') else 668)
        xdo('click', 1)
        xdo('key', 'shift+Right')
        time.sleep(1)
        detail_y = 963 if name.startswith('dns') else (1004 if frame == 90 else 948)
        xdo('mousemove', '--window', wid, 125, detail_y)
        xdo('click', 1)
        if not name.startswith('dns'):
            xdo('key', 'shift+Right')
        time.sleep(1)
        ImageGrab.grab(xdisplay=':91').save(WORK / (name + '-expanded.png'))
    finally:
        proc.terminate()
        proc.wait(timeout=15)
        log.close()

if __name__ == '__main__':
    xvfb = subprocess.Popen(['Xvfb', ':91', '-screen', '0', '1800x1200x24', '-nolisten', 'tcp'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        capture('dns-root-qname', 'Package/dns_udp_tcp.pcapng', 'frame.number == 25', 25)
        capture('trace-echo-early', 'Package/traceroute.pcapng', 'frame.number == 90', 90)
        capture('trace-echo-late', 'Package/traceroute.pcapng', 'frame.number == 153', 153)
    finally:
        xvfb.terminate()
        xvfb.wait(timeout=10)
