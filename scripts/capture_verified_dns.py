"""Capture a prompt-driven nslookup DNS-over-UDP/TCP session in WSL.

Run from the project directory with ``python scripts/capture_verified_dns.py``.
The candidate capture is isolated under private-captures/ and tmp/; Package is
never overwritten. WSL must already have dumpcap, tshark and nslookup installed.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATE = "20261208"

# Executed by WSL's Python. Using a PTY lets us wait for nslookup's actual
# prompt after each query instead of racing commands through stdin.
WSL_RUNNER = r'''import os, pty, select, signal, subprocess, sys, time
from pathlib import Path

root = Path(sys.argv[1])
logs = root / "logs" / "verified-dns-20261208"
logs.mkdir(parents=True, exist_ok=True)
raw_capture = root / "private-captures" / "verified-dns-20261208.pcapng"
raw_capture.parent.mkdir(parents=True, exist_ok=True)
transcript = logs / "nslookup-session.txt"
runlog = logs / "capture-run.txt"

commands = [
    "set timeout=3",
    "set retry=2",
    "server 8.8.8.8",
    "tuoitre.vn",                    # UDP query
    "set vc",
    "tuoitre.vn",                    # explicitly forced TCP
    "set novc",
    "set type=ns",
    ".",                              # root NS query
    "set type=a",
    "a.root-servers.net",             # discover the root-server address
    "server 198.41.0.4",
    "tuoitre.vn",                    # root UDP response / automatic fallback
    "set debug",
    "tuoitre.vn",                    # same fallback with debug details
]

def logline(s):
    with runlog.open("a", encoding="utf-8") as f:
        f.write(s + "\n")

if runlog.exists():
    runlog.unlink()
logline("Capture interface: eth0; capture filter: none")
logline("Commands run sequentially after waiting for each nslookup prompt.")
cap = subprocess.Popen(["dumpcap", "-q", "-i", "eth0", "-w", str(raw_capture)],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
time.sleep(1)
if cap.poll() is not None:
    out = cap.stdout.read().decode("utf-8", "replace") if cap.stdout else ""
    logline("dumpcap failed to start: " + out)
    raise SystemExit("dumpcap failed to start: " + out)

master, slave = pty.openpty()
child = subprocess.Popen(["nslookup"], stdin=slave, stdout=slave, stderr=slave,
                         close_fds=True, start_new_session=True)
os.close(slave)
os.set_blocking(master, False)
deadline = time.monotonic() + 100
transcript.write_text("# Interactive nslookup transcript; commands are entered only after prompt.\n", encoding="utf-8")
buf = bytearray()

def read_until_prompt(timeout=12):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if child.poll() is not None:
            return False
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                data = os.read(master, 8192)
            except OSError:
                return False
            if data:
                transcript.open("ab").write(data)
                buf.extend(data)
                if b"> " in buf[-8:]:
                    buf.clear()
                    return True
        if time.monotonic() >= deadline:
            raise TimeoutError("overall session exceeded 100 seconds")
    return False

try:
    if not read_until_prompt(12):
        raise RuntimeError("nslookup did not show its initial prompt")
    for command in commands:
        if time.monotonic() >= deadline:
            raise TimeoutError("overall session exceeded 100 seconds")
        with transcript.open("ab") as f:
            f.write(("\n[INPUT] " + command + "\n").encode())
        os.write(master, command.encode() + b"\n")
        if not read_until_prompt(15):
            raise RuntimeError("no nslookup prompt after command: " + command)
    # Leave time for delayed fallback/debug replies to be captured.
    time.sleep(2)
    with transcript.open("ab") as f:
        f.write(b"\n[INPUT] exit\n")
    os.write(master, b"exit\n")
    child.wait(timeout=5)
except Exception as exc:
    logline("SESSION ERROR: " + repr(exc))
    try:
        child.terminate()
        child.wait(timeout=2)
    except Exception:
        child.kill()
finally:
    try:
        os.close(master)
    except OSError:
        pass
    if cap.poll() is None:
        cap.send_signal(signal.SIGINT)
        try:
            cap.wait(timeout=8)
        except subprocess.TimeoutExpired:
            cap.terminate()
            cap.wait(timeout=3)
    capout = cap.stdout.read().decode("utf-8", "replace") if cap.stdout else ""
    if capout:
        logline("dumpcap output: " + capout.strip().replace("\n", " | "))
logline("Raw capture: " + str(raw_capture))
logline("Transcript: " + str(transcript))
'''


def main() -> int:
    root_posix = subprocess.run(
        ["wsl", "-u", "root", "--", "wslpath", "-a", str(ROOT)],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    logs = ROOT / "logs" / f"verified-dns-{DATE}"
    logs.mkdir(parents=True, exist_ok=True)
    private_capture = ROOT / "private-captures" / f"verified-dns-{DATE}.pcapng"
    candidate = ROOT / "tmp" / "verified-session" / "dns_udp_tcp.pcapng"
    candidate.parent.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(
        ["wsl", "-u", "root", "--", "python3", "-", root_posix],
        input=WSL_RUNNER, text=True, capture_output=True, timeout=125,
    )
    (logs / "host-run.txt").write_text(
        f"exit={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}\n",
        encoding="utf-8",
    )
    if proc.returncode:
        print((logs / "host-run.txt").read_text(encoding="utf-8"))
        return proc.returncode

    root_wsl = root_posix
    raw_wsl = f"{root_wsl}/private-captures/verified-dns-{DATE}.pcapng"
    candidate_wsl = f"{root_wsl}/tmp/verified-session/dns_udp_tcp.pcapng"
    display_filter = "(udp.port == 53 || tcp.port == 53) && (ip.addr == 8.8.8.8 || ip.addr == 198.41.0.4)"
    filtered = subprocess.run(
        ["wsl", "-u", "root", "--", "tshark", "-r", raw_wsl,
         "-Y", display_filter, "-w", candidate_wsl],
        capture_output=True, text=True, timeout=20,
    )
    (logs / "filter-run.txt").write_text(
        f"display_filter={display_filter}\nexit={filtered.returncode}\nstderr:\n{filtered.stderr}\n",
        encoding="utf-8",
    )
    if filtered.returncode:
        print((logs / "filter-run.txt").read_text(encoding="utf-8"))
        return filtered.returncode

    fields = subprocess.run(
        ["wsl", "-u", "root", "--", "tshark", "-r", candidate_wsl,
         "-Y", "dns", "-T", "fields", "-E", "header=y", "-E", "separator=,",
         "-e", "frame.number", "-e", "frame.time_relative", "-e", "ip.src", "-e", "ip.dst",
         "-e", "udp.srcport", "-e", "udp.dstport", "-e", "tcp.srcport", "-e", "tcp.dstport",
         "-e", "dns.flags.response", "-e", "dns.flags.truncated", "-e", "dns.qry.name",
         "-e", "dns.count.answers", "-e", "dns.count.auth_rr", "-e", "dns.count.add_rr"],
        capture_output=True, text=True, timeout=20,
    )
    (logs / "dns-frame-index.csv").write_text(fields.stdout, encoding="utf-8")
    (logs / "dns-frame-index.stderr.txt").write_text(fields.stderr, encoding="utf-8")
    print(f"Raw capture: {private_capture}")
    print(f"Candidate DNS subset: {candidate}")
    print(f"Session logs: {logs}")
    print(f"tshark frame-index exit: {fields.returncode}")
    if fields.stdout:
        print(fields.stdout[:8000])
    return 0 if fields.returncode == 0 else fields.returncode


if __name__ == "__main__":
    raise SystemExit(main())
