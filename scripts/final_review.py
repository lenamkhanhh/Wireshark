"""Read-only audit of the primary captures' critical packet observations."""
from pathlib import Path
import csv, io, json, subprocess, struct, hashlib
from collections import defaultdict
from decimal import Decimal

ROOT = Path(__file__).resolve().parents[1]
TSHARK = r'C:\Program Files\Wireshark\tshark.exe'


def fields(file, display_filter, names):
    command = [TSHARK, '-n', '-2', '-r', str(ROOT / file), '-Y', display_filter, '-T', 'fields']
    for name in names:
        command += ['-e', name]
    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', check=True)
    return list(csv.reader(io.StringIO(result.stdout), delimiter='\t'))


def record_sizes(message):
    """Return DNS header/question bytes and per-section RR counts/encoded bytes."""
    def name_end(pos):
        while message[pos]:
            if message[pos] & 0xc0 == 0xc0:
                return pos + 2
            pos += 1 + message[pos]
        return pos + 1
    _, _, questions, answers, authority, additional = struct.unpack('!6H', message[:12])
    pos = 12
    for _ in range(questions):
        pos = name_end(pos) + 4
    overhead = pos
    totals = defaultdict(lambda: [0, 0])
    for section, count in [('Answer', answers), ('Authority', authority), ('Additional', additional)]:
        for _ in range(count):
            start = pos
            pos = name_end(pos)
            _, _, _, length = struct.unpack('!HHIH', message[pos:pos + 10])
            pos += 10 + length
            totals[(section, struct.unpack('!H', message[pos - length - 10:pos - length - 8])[0])][0] += 1
            kind = struct.unpack('!H', message[pos - length - 10:pos - length - 8])[0]
            totals[(section, kind)][1] += pos - start
    assert pos == len(message), (pos, len(message))
    return overhead, totals


def _packet_bytes(path):
    raw = path.read_bytes()
    offset, packets, endian = 0, [], '<'
    while offset < len(raw):
        if raw[offset:offset + 4] == b'\x0a\x0d\x0d\x0a':
            endian = '<' if raw[offset + 8:offset + 12] == b'\x4d\x3c\x2b\x1a' else '>'
        kind, size = struct.unpack_from(endian + 'II', raw, offset)
        if size < 12 or offset + size > len(raw):
            raise ValueError(f'malformed pcapng block at {offset}')
        if kind == 6:
            captured = struct.unpack_from(endian + 'I', raw, offset + 20)[0]
            packets.append(raw[offset + 28:offset + 28 + captured])
        offset += size
    return raw, packets


def main():
    dns, trace = 'Package/dns_udp_tcp.pcapng', 'Package/traceroute.pcapng'
    frame_count = len(fields(dns, 'frame.number', ['frame.number']))
    responses = fields(dns, 'dns.flags.response == 1', ['frame.number', 'dns.flags.truncated', 'dns.count.auth_rr', 'dns.count.add_rr'])
    truncated = fields(dns, 'dns.flags.response == 1 && dns.flags.truncated == 1', ['frame.number'])
    fallback_queries = fields(dns, 'frame.number == 36 || frame.number == 48', ['frame.number'])
    root_wire = bytes.fromhex(fields(dns, 'frame.number == 25', ['udp.payload'])[0][0])
    root_tcp = bytes.fromhex(fields(dns, 'frame.number == 49', ['tcp.payload'])[0][0])
    root_overhead, root_rrs = record_sizes(root_tcp[2:])
    times_rows = fields(dns, 'frame.number == 1 || frame.number == 2 || frame.number == 3 || frame.number == 4 || frame.number == 5 || frame.number == 6 || frame.number == 8 || frame.number == 11 || frame.number == 19 || frame.number == 22 || frame.number == 31 || frame.number == 32 || frame.number == 36 || frame.number == 37 || frame.number == 43 || frame.number == 44 || frame.number == 48 || frame.number == 49', ['frame.number', 'frame.time_relative'])
    ts = {int(row[0]): Decimal(row[1]) for row in times_rows}
    durations = {
        'udp_A_ms': float((ts[2] - ts[1]) * 1000),
        'udp_AAAA_ms': float((ts[4] - ts[3]) * 1000),
        'tcp_A_query_response_ms': float((ts[11] - ts[8]) * 1000),
        'tcp_AAAA_query_response_ms': float((ts[22] - ts[19]) * 1000),
        'root_fallback_1_udp_to_tcp_ms': float((ts[37] - ts[31]) * 1000),
        'root_fallback_2_udp_to_tcp_ms': float((ts[49] - ts[43]) * 1000),
    }
    echo = fields(trace, 'icmp.type == 8 && !(icmp.type == 11 || icmp.type == 3) && ip.dst == 8.8.8.8 && icmp.ident == 498', ['frame.number'])
    udp = fields(trace, 'udp && !icmp && ip.dst == 8.8.8.8', ['udp.payload'])
    udp_probes = [r for r in udp if r and r[0].replace(':', '') == bytes(range(0x40, 0x60)).hex()]
    raw, packets = _packet_bytes(ROOT / dns)
    audit = {
        'capture_scope': 'primary verified DNS run only',
        'dns_capture_frames': frame_count,
        'dns_response_frames': [int(r[0]) for r in responses],
        'dns_response_count': len(responses),
        'dns_truncated_udp_response_frames': [int(r[0]) for r in truncated],
        'dns_tcp_fallback_query_frames': [int(r[0]) for r in fallback_queries],
        'root_qname_wire_byte': root_wire[12:13].hex(),
        'root_tcp_dns_length': len(root_tcp) - 2,
        'root_tcp_header_question_bytes': root_overhead,
        'root_tcp_rr_breakdown': {f'{section}_{kind}': values for (section, kind), values in root_rrs.items()},
        'dns_durations_ms': durations,
        'traceroute_udp_probe_count': len(udp_probes),
        'traceroute_icmp_echo_count': len(echo),
        'dns_capture_sha256': hashlib.sha256(raw).hexdigest(),
        'dns_packet_wire_concat_sha256': hashlib.sha256(b''.join(packets)).hexdigest(),
    }
    output = ROOT / 'tmp' / 'final-review' / 'final-audit.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(audit, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(audit, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
