#!/usr/bin/env bash
set -Eeuo pipefail

# Capture both UDP and ICMP traceroute runs into a real pcapng file.
target="${1:-8.8.8.8}"
outdir="${2:-captures}"
mkdir -p "$outdir"
pcap="$outdir/traceroute.pcapng"

for cmd in ip dumpcap traceroute; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "Missing command: $cmd (install iproute2, wireshark/dumpcap, and traceroute)." >&2
    exit 1
  }
done

iface="$(ip route get "$target" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
if [[ -z "$iface" ]]; then
  echo "Could not determine the route interface for $target." >&2
  exit 1
fi

echo "Capturing on $iface to $pcap; you may be asked for sudo access."
sudo dumpcap -q -i "$iface" -w "$pcap" &
capture_pid=$!
stop_capture() {
  sudo kill -INT "$capture_pid" 2>/dev/null || true
  wait "$capture_pid" 2>/dev/null || true
}
trap stop_capture EXIT INT TERM

# Give dumpcap time to open the file before sending probes.
sleep 1
set +e
traceroute -n -p 53 "$target" 2>&1 | tee "$outdir/traceroute-udp.txt"
udp_status=${PIPESTATUS[0]}
sudo traceroute -n -I "$target" 2>&1 | tee "$outdir/traceroute-icmp.txt"
icmp_status=${PIPESTATUS[0]}
set -e

stop_capture
trap - EXIT INT TERM
echo "Capture saved: $pcap"
if (( udp_status != 0 || icmp_status != 0 )); then
  echo "One traceroute command returned nonzero (UDP=$udp_status, ICMP=$icmp_status); see logs above."
fi
