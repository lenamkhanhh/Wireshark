#!/bin/bash
set -u
cd '/mnt/d/Code/Code/OnThi/CK 4/MMT/Projects/Wireshark/Wireshark_Project'
mkdir -p Package logs
dumpcap -q -i eth0 -a duration:55 -w Package/dns_udp_tcp.pcapng >logs/dns-capture.txt 2>&1 &
dns_pid=$!
dumpcap -q -i eth0 -a duration:55 -w Package/traceroute.pcapng >logs/trace-capture.txt 2>&1 &
trace_pid=$!
sleep 2
{ printf 'OS: '; uname -a; printf '\nCommand: nslookup (interactive commands echoed below)\n';
  cat <<'EOF' | tee logs/nslookup-input.txt | nslookup
set timeout=2
set retry=1
server 8.8.8.8
tuoitre.vn
set vc
tuoitre.vn
set novc
set type=ns
.
set type=a
a.root-servers.net
server 198.41.0.4
tuoitre.vn
set debug
tuoitre.vn
exit
EOF
} >logs/nslookup-console.txt 2>&1 &
ns_pid=$!
{ uname -a; echo 'traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8'; traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8; } >logs/traceroute-udp.txt 2>&1
{ uname -a; echo 'traceroute -n -I -w 0.5 -m 20 8.8.8.8'; traceroute -n -I -w 0.5 -m 20 8.8.8.8; } >logs/traceroute-icmp.txt 2>&1
wait "$ns_pid"
kill -INT "$dns_pid" "$trace_pid" 2>/dev/null || true
wait "$dns_pid" "$trace_pid" 2>/dev/null || true
