#!/usr/bin/env bash
# Capture the complete interactive nslookup DNS exercise without a capture filter.
set -euo pipefail

command -v dumpcap >/dev/null || { echo "dumpcap not found (install Wireshark/tshark)." >&2; exit 1; }
command -v nslookup >/dev/null || { echo "nslookup not found (install dnsutils/bind-utils)." >&2; exit 1; }

echo "Available capture interfaces:"
dumpcap -D
read -r -p "Interface name/number (as listed above): " iface
[[ -n "$iface" ]] || { echo "An interface is required." >&2; exit 2; }
read -r -p "Output pcapng [dns_udp_tcp.pcapng]: " capture
capture=${capture:-dns_udp_tcp.pcapng}
log="${capture%.*}-nslookup-console.txt"

dumpcap -i "$iface" -w "$capture" &
capture_pid=$!
stop_capture() {
  kill -INT "$capture_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
}
trap stop_capture EXIT INT TERM
sleep 2
echo "Capture running: $capture (no capture filter)."
echo "Run the commands below one line at a time. The full terminal session is saved to: $log"
cat <<'COMMANDS'
nslookup
> server 8.8.8.8
> tuoitre.vn
> set vc
> tuoitre.vn
> set novc
> set type=ns
> .
> set type=a
> a.root-servers.net
> server 198.41.0.4
> tuoitre.vn
> set debug
> tuoitre.vn
> exit
COMMANDS
echo "If a.root-servers.net returned another IPv4, use that address in the server command."
command -v script >/dev/null || { echo "The 'script' utility (util-linux) is required to log interactive input and output." >&2; exit 1; }
script -q -c nslookup "$log"
echo "Capture stopped after nslookup exited. Verify the pcapng and console log before analysis."
