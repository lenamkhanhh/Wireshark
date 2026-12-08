"""Derive report numbers from the complete 54-frame verified DNS session.

This utility reads the capture and writes a JSON measurement artifact only.
It does not modify captures, report prose, screenshots, or packet timestamps.
"""
from __future__ import annotations

import csv
from decimal import Decimal
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CAPTURE = ROOT / 'Package/dns_udp_tcp.pcapng'
OUT = ROOT / 'docs/primary-dns-metrics.json'
FIELDS = [
    'frame.number', 'frame.time_relative', 'frame.time_epoch', 'frame.len',
    'ip.src', 'ip.dst', 'ip.hdr_len', 'tcp.stream', 'tcp.srcport',
    'tcp.dstport', 'tcp.hdr_len', 'tcp.flags', 'tcp.seq', 'tcp.ack',
    'tcp.len', 'udp.srcport', 'udp.dstport', 'udp.length', 'udp.payload',
    'tcp.payload', 'dns.id', 'dns.flags', 'dns.flags.response',
    'dns.flags.truncated', 'dns.flags.authoritative', 'dns.flags.recavail',
    'dns.flags.recdesired', 'dns.flags.rcode', 'dns.count.queries',
    'dns.count.answers', 'dns.count.auth_rr', 'dns.count.add_rr',
    'dns.qry.name', 'dns.qry.type', 'dns.qry.class', 'dns.a',
    'dns.resp.ttl', 'dns.length', 'dns.ns',
]


def tshark_path():
    value = shutil.which('tshark')
    if value:
        return value
    value = Path(r'C:\Program Files\Wireshark\tshark.exe')
    if value.is_file():
        return str(value)
    raise RuntimeError('TShark is required')


def read_rows():
    command = [tshark_path(), '-n', '-2', '-r', str(CAPTURE), '-T', 'fields']
    for name in FIELDS:
        command += ['-e', name]
    result = subprocess.run(command, capture_output=True, text=True,
                            encoding='utf-8', check=True)
    parsed = csv.reader(io.StringIO(result.stdout), delimiter='\t', quoting=csv.QUOTE_NONE)
    rows = []
    for values in parsed:
        values += [''] * (len(FIELDS) - len(values))
        rows.append(dict(zip(FIELDS, values)))
    if len(rows) != 54:
        raise ValueError(f'Expected verified-only DNS capture with 54 frames; found {len(rows)}')
    return rows


def record_sizes(message):
    """Parse actual compressed DNS wire records, counting their full size."""
    def name_end(pos):
        while message[pos]:
            if message[pos] & 0xc0 == 0xc0:
                return pos + 2
            pos += message[pos] + 1
        return pos + 1
    _, _, questions, answers, authority, additional = struct.unpack('!6H', message[:12])
    pos = 12
    for _ in range(questions):
        pos = name_end(pos) + 4
    overhead = pos
    records = []
    for section, count in [('Answer', answers), ('Authority', authority), ('Additional', additional)]:
        for _ in range(count):
            start = pos
            pos = name_end(pos)
            kind, cls, ttl, length = struct.unpack('!HHIH', message[pos:pos+10])
            pos += 10 + length
            records.append(dict(section=section, type=kind, class_=cls, ttl=ttl,
                                rdata_bytes=length, wire_bytes=pos-start))
    assert pos == len(message), (pos, len(message))
    totals = []
    for section, kind in dict.fromkeys((r['section'], r['type']) for r in records):
        selected = [r for r in records if r['section'] == section and r['type'] == kind]
        totals.append(dict(section=section, type=kind, count=len(selected),
                           wire_bytes=sum(r['wire_bytes'] for r in selected)))
    return dict(message_bytes=len(message), header_and_question_bytes=overhead,
                records=records, totals=totals)


def measure():
    rows = read_rows()
    by_number = {int(row['frame.number']): row for row in rows}
    def duration(first, last):
        return str((Decimal(by_number[last]['frame.time_relative']) -
                    Decimal(by_number[first]['frame.time_relative'])) * 1000)
    def total(frames):
        selected = [by_number[n] for n in frames]
        return dict(frames=frames, packet_count=len(frames),
                    wire_bytes=sum(int(r['frame.len']) for r in selected),
                    ip_transport_header_bytes=sum(int(r['ip.hdr_len']) +
                        (int(r['tcp.hdr_len']) if r['tcp.hdr_len'] else 8) for r in selected))
    exchanges = [
        ('udp_a', 1, 2), ('udp_aaaa', 3, 4), ('tcp_a', 8, 11),
        ('tcp_aaaa', 19, 22), ('root_ns', 25, 28), ('root_a', 29, 30),
        ('root_udp_1', 31, 32), ('root_tcp_1', 36, 37),
        ('root_udp_debug', 43, 44), ('root_tcp_debug', 48, 49),
    ]
    timing = {name: dict(query=q, response=r, rtt_ms=duration(q, r)) for name, q, r in exchanges}
    timing.update({name: dict(first=q, last=r, duration_ms=duration(q, r)) for name, q, r in [
        ('udp_a_aaaa', 1, 4), ('tcp_a_start_to_answer', 5, 11),
        ('tcp_a_aaaa_queries', 8, 22), ('tcp_a_aaaa_start_to_answer', 5, 22),
        ('root_fallback_1', 31, 37), ('root_fallback_debug', 43, 49),
    ]})
    stats = {
        'udp_a': total([1, 2]), 'udp_a_aaaa': total(list(range(1, 5))),
        'tcp_a_dns_only': total([8, 11]), 'tcp_a_aaaa_dns_only': total([8, 11, 19, 22]),
        'tcp_a_full': total([int(r['frame.number']) for r in rows if r['tcp.stream'] == '0']),
        'tcp_a_aaaa_full': total([int(r['frame.number']) for r in rows if r['tcp.stream'] in ['0', '1']]),
    }
    root = bytes.fromhex(by_number[37]['tcp.payload'].replace(':', ''))
    assert int.from_bytes(root[:2], 'big') == len(root) - 2 == 520
    answer = bytes.fromhex(by_number[2]['udp.payload'].replace(':', ''))
    root_query = bytes.fromhex(by_number[25]['udp.payload'].replace(':', ''))
    assert root_query[12:] == bytes.fromhex('00 00 02 00 01')
    debug_root = bytes.fromhex(by_number[49]['tcp.payload'].replace(':', ''))
    assert int.from_bytes(debug_root[:2], 'big') == len(debug_root) - 2 == 520
    comparisons = dict(
        full_extra_packets=stats['tcp_a_aaaa_full']['packet_count']-stats['udp_a_aaaa']['packet_count'],
        full_extra_wire_bytes=stats['tcp_a_aaaa_full']['wire_bytes']-stats['udp_a_aaaa']['wire_bytes'],
        full_extra_header_bytes=stats['tcp_a_aaaa_full']['ip_transport_header_bytes']-stats['udp_a_aaaa']['ip_transport_header_bytes'],
        full_extra_ms=str(Decimal(duration(5,22))-Decimal(duration(1,4))),
        a_only_extra_packets=stats['tcp_a_full']['packet_count']-stats['udp_a']['packet_count'],
        a_only_extra_wire_bytes=stats['tcp_a_full']['wire_bytes']-stats['udp_a']['wire_bytes'],
        a_only_extra_header_bytes=stats['tcp_a_full']['ip_transport_header_bytes']-stats['udp_a']['ip_transport_header_bytes'],
        a_only_tcp_minus_udp_ms=str(Decimal(duration(5,11))-Decimal(duration(1,2))),
        dns_a_only_extra_wire_bytes=stats['tcp_a_dns_only']['wire_bytes']-stats['udp_a']['wire_bytes'],
        dns_a_only_extra_header_bytes=stats['tcp_a_dns_only']['ip_transport_header_bytes']-stats['udp_a']['ip_transport_header_bytes'],
        dns_all_extra_wire_bytes=stats['tcp_a_aaaa_dns_only']['wire_bytes']-stats['udp_a_aaaa']['wire_bytes'],
        dns_all_extra_header_bytes=stats['tcp_a_aaaa_dns_only']['ip_transport_header_bytes']-stats['udp_a_aaaa']['ip_transport_header_bytes'],
        tcp_a_start_to_query_ms=duration(5,8),
        fallback_extra_vs_forced_tcp_a_ms=str(Decimal(duration(31,37))-Decimal(duration(5,11))),
        debug_fallback_extra_vs_forced_tcp_a_ms=str(Decimal(duration(43,49))-Decimal(duration(5,11))))
    result = dict(source='Package/dns_udp_tcp.pcapng',
                  sha256=hashlib.sha256(CAPTURE.read_bytes()).hexdigest(),
                  packet_count=len(rows),
                  first_epoch=by_number[1]['frame.time_epoch'],
                  duration_ms=duration(1, 54), frames=rows, timings=timing, totals=stats,
                  root_qname_query_hex=root_query.hex(' '),
                  comparisons=comparisons,
                  root_tcp_wire_breakdown=record_sizes(root[2:]),
                  root_debug_tcp_wire_breakdown=record_sizes(debug_root[2:]),
                  resolver_udp_wire_breakdown=record_sizes(answer))
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result


if __name__ == '__main__':
    result = measure()
    print(json.dumps({k: result[k] for k in ['packet_count', 'sha256', 'timings', 'totals']},
                     ensure_ascii=False, indent=2))
