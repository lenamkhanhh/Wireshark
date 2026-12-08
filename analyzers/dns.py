"""DNS capture analysis for packets decoded by ``tshark -T json``.

All measurements in ``observed`` are derived from the supplied capture. The
``reference`` section describes protocol semantics and is not a capture claim.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import re
from typing import Any, Iterable


def _first(value: Any, default: Any = None) -> Any:
    while isinstance(value, list):
        if not value:
            return default
        value = value[0]
    return default if value is None else value


def _get(layers: dict, *keys: str, default=None):
    for key in keys:
        if key in layers:
            return _first(layers[key], default)
        found = _nested_get(layers, key)
        if found is not None:
            return _first(found, default)
    return default


def _nested_get(value: Any, key: str):
    """Find a tshark field inside protocol subtrees such as dns.flags_tree."""
    if isinstance(value, dict):
        if key in value:
            return value[key]
        for child in value.values():
            found = _nested_get(child, key)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _nested_get(child, key)
            if found is not None:
                return found
    return None


def _integer(value: Any, default=0) -> int:
    try:
        if isinstance(value, str):
            return int(value, 0)
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else ([] if value is None else [value])


def _dns_records(dns: dict) -> dict:
    """Preserve tshark's RR fields, including repetitions and nested lists."""
    out = {}
    # tshark -T json groups RR fields under section objects rather than emitting
    # each dns.resp.* field at the DNS object's top level.
    for section in ("Queries", "Answers", "Authoritative nameservers", "Additional records"):
        value = dns.get(section)
        if isinstance(value, dict) and value:
            out[section] = value
    for section in ("dns.resp", "dns.auth", "dns.add"):  # answer, authority, additional
        selected = {}
        for key, value in dns.items():
            if key.startswith(section + "."):
                selected[key[len(section) + 1:]] = value
        if selected:
            out[section] = selected
    return out


def _questions(dns: dict) -> list[dict]:
    nested = dns.get("Queries")
    if isinstance(nested, dict):
        questions = []
        for item in nested.values():
            if not isinstance(item, dict):
                continue
            questions.append({
                "name": _get(item, "dns.qry.name"),
                "type": _get(item, "dns.qry.type"),
                "class": _get(item, "dns.qry.class"),
            })
        if questions:
            return questions
    names = _as_list(dns.get("dns.qry.name"))
    types = _as_list(dns.get("dns.qry.type"))
    classes = _as_list(dns.get("dns.qry.class"))
    n = max(len(names), len(types), len(classes), 1 if names or types else 0)
    return [{"name": _first(names[i]) if i < len(names) else None,
             "type": _first(types[i]) if i < len(types) else None,
             "class": _first(classes[i]) if i < len(classes) else None}
            for i in range(n)]


def _flag(dns: dict, suffix: str) -> bool:
    value = _get(dns, "dns.flags." + suffix, default=0)
    if isinstance(value, str):
        return value.lower() in ("1", "true", "set", "yes") or bool(_integer(value))
    return bool(value)


def _timestamp(value: Any):
    """Parse tshark epoch seconds in numeric or ISO-8601 form."""
    value = _first(value)
    if value is None:
        return None
    try:
        return Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError):
        pass
    if isinstance(value, str):
        try:
            fraction = re.search(r"\.(\d+)(?=(?:Z|[+-]\d{2}:\d{2})?$)", value)
            fractional_seconds = Decimal("0." + fraction.group(1)) if fraction else Decimal(0)
            base_text = re.sub(r"\.\d+(?=(?:Z|[+-]\d{2}:\d{2})?$)", "", value)
            parsed = datetime.fromisoformat(base_text.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
            delta = parsed.astimezone(timezone.utc) - epoch
            return Decimal(delta.days * 86400 + delta.seconds) + fractional_seconds
        except ValueError:
            return None
    return None


def analyze(packets: Iterable[dict]) -> dict:
    """Summarize tshark JSON packets; works on an empty iterable without a capture."""
    rows = []
    for ordinal, packet in enumerate(packets, 1):
        root = packet.get("_source", packet) if isinstance(packet, dict) else {}
        layers = root.get("layers", {}) if isinstance(root, dict) else {}
        if not isinstance(layers, dict):
            continue
        dns = layers.get("dns")
        if isinstance(dns, list):
            dns = _first(dns, {})
        dns = dns if isinstance(dns, dict) else {}
        ip4, ip6 = layers.get("ip", {}), layers.get("ipv6", {})
        ip4 = _first(ip4, {}) if isinstance(ip4, list) else ip4
        ip6 = _first(ip6, {}) if isinstance(ip6, list) else ip6
        ip = ip4 if isinstance(ip4, dict) and ip4 else (ip6 if isinstance(ip6, dict) else {})
        udp = _first(layers.get("udp", {}), {})
        tcp = _first(layers.get("tcp", {}), {})
        udp = udp if isinstance(udp, dict) else {}
        tcp = tcp if isinstance(tcp, dict) else {}
        transport = "udp" if udp else ("tcp" if tcp else None)
        tr = udp if transport == "udp" else tcp
        src = _get(ip, "ip.src", "ipv6.src")
        dst = _get(ip, "ip.dst", "ipv6.dst")
        sport = _integer(_get(tr, transport + ".srcport", default=0)) if transport else 0
        dport = _integer(_get(tr, transport + ".dstport", default=0)) if transport else 0
        frame = _first(layers.get("frame", {}), {})
        frame = frame if isinstance(frame, dict) else {}
        frame_no = _integer(_get(frame, "frame.number", default=ordinal), ordinal)
        timestamp = _timestamp(_get(frame, "frame.time_relative"))
        if timestamp is None:
            timestamp = _timestamp(_get(frame, "frame.time_epoch"))
        is_dns = bool(dns)
        flags = _integer(_get(tcp, "tcp.flags", default=0))
        rows.append({
            "frame": frame_no, "time": float(timestamp) if timestamp is not None else None,
            "_time_exact": timestamp,
            "wire_bytes": _integer(_get(frame, "frame.len", default=0)),
            "ip": {"src": src, "dst": dst,
                   "version": 4 if ip4 else (6 if ip6 else None),
                   "header_bytes": _integer(_get(ip, "ip.hdr_len", "ipv6.hdr_len", default=40 if ip6 else 0))},
            "transport": transport, "src_port": sport, "dst_port": dport,
            "transport_header_bytes": (_integer(_get(udp, "udp.hdr_len", default=8)) if transport == "udp"
                                       else _integer(_get(tcp, "tcp.hdr_len", default=0)) if transport == "tcp" else 0),
            "dns": is_dns,
            "dns_detail": ({"id": _get(dns, "dns.id"), "response": _flag(dns, "response"),
                "truncated": _flag(dns, "truncated"), "opcode": _get(dns, "dns.flags.opcode"),
                "rcode": _get(dns, "dns.flags.rcode"), "questions": _questions(dns),
                "counts": {k: _get(dns, "dns.count." + field) for k, field in
                           (("queries", "queries"), ("answers", "answers"),
                            ("auth_rr", "auth_rr"), ("additional", "add_rr"))},
                "records": _dns_records(dns),
                "tcp_payload_bytes": _integer(_get(tcp, "tcp.len", default=0)) if transport == "tcp" else None,
                "dns_length": _get(dns, "dns.length")}) if is_dns else None,
            "tcp_flags": {"syn": bool(flags & 0x02), "ack": bool(flags & 0x10),
                          "fin": bool(flags & 0x01), "rst": bool(flags & 0x04)} if transport == "tcp" else None,
        })

    counts = Counter(r["transport"] for r in rows if r["transport"])
    tcp_rows = [r for r in rows if r["transport"] == "tcp"]
    tcp_streams = {(r["ip"]["src"], r["src_port"], r["ip"]["dst"], r["dst_port"])
                   if (str(r["ip"]["src"]), r["src_port"]) <= (str(r["ip"]["dst"]), r["dst_port"])
                   else (r["ip"]["dst"], r["dst_port"], r["ip"]["src"], r["src_port"]) for r in tcp_rows}
    dns_rows = [r for r in rows if r["dns"]]
    dns_counts = Counter((r["transport"], "response" if r["dns_detail"]["response"] else "request") for r in dns_rows)
    exchanges = defaultdict(list)
    pending = defaultdict(list)
    ordered = sorted(dns_rows, key=lambda r: (r["time"] is None, r["time"] or 0, r["frame"]))
    for r in ordered:
        d = r["dns_detail"]
        key = (r["transport"], d["id"], r["ip"]["src"], r["src_port"], r["ip"]["dst"], r["dst_port"])
        reverse = (r["transport"], d["id"], r["ip"]["dst"], r["dst_port"], r["ip"]["src"], r["src_port"])
        if d["response"]:
            reqs = pending.get(reverse, [])
            if reqs:
                req = reqs.pop(0)
                exchanges[r["transport"]].append({"request_frame": req["frame"], "response_frame": r["frame"],
                    "transaction_id": d["id"], "response_ms": round(float((r["_time_exact"] - req["_time_exact"]) * 1000), 3)
                    if r["_time_exact"] is not None and req["_time_exact"] is not None else None})
        else:
            pending[key].append(r)

    # A candidate is evidence of the conventional retry pattern only; timing/window are heuristic.
    fallback = []
    udp_tc = [r for r in dns_rows if r["transport"] == "udp" and r["dns_detail"]["response"] and r["dns_detail"]["truncated"]]
    for tc in udp_tc:
        server = (tc["ip"]["src"], tc["src_port"])
        qnames = {str(q["name"]).rstrip(".").lower() for q in tc["dns_detail"]["questions"] if q["name"]}
        for q in dns_rows:
            if q["transport"] != "tcp" or q["dns_detail"]["response"] or q["frame"] <= tc["frame"]:
                continue
            qname2 = {str(x["name"]).rstrip(".").lower() for x in q["dns_detail"]["questions"] if x["name"]}
            dt = q["_time_exact"] - tc["_time_exact"] if q["_time_exact"] is not None and tc["_time_exact"] is not None else None
            if (q["ip"]["dst"], q["dst_port"]) == server and qnames & qname2 and (dt is None or 0 <= dt <= 10):
                fallback.append({"udp_truncated_response_frame": tc["frame"], "tcp_query_frame": q["frame"],
                    "qname": sorted(qnames & qname2)[0], "delay_ms": round(float(dt * 1000), 3) if dt is not None else None,
                    "classification": "candidate_same_qname_server_within_10s"})
                break

    return {"observed": {
        "packet_count": len(rows), "transport_packet_counts": dict(counts),
        "tcp_summary": {"bidirectional_endpoint_stream_count": len(tcp_streams),
            "syn_packets": sum(bool(r["tcp_flags"]["syn"]) for r in tcp_rows),
            "syn_ack_packets": sum(bool(r["tcp_flags"]["syn"] and r["tcp_flags"]["ack"]) for r in tcp_rows),
            "fin_packets": sum(bool(r["tcp_flags"]["fin"]) for r in tcp_rows),
            "rst_packets": sum(bool(r["tcp_flags"]["rst"]) for r in tcp_rows)},
        "dns_messages": {"udp_requests": dns_counts[("udp", "request")], "udp_responses": dns_counts[("udp", "response")],
                          "tcp_requests": dns_counts[("tcp", "request")], "tcp_responses": dns_counts[("tcp", "response")]},
        "dns_exchanges": dict(exchanges),
        "tcp_dns_frames": [{"frame": r["frame"], "flags": r["tcp_flags"],
            "dns_length_prefix": r["dns_detail"]["dns_length"], "tcp_payload_bytes": r["dns_detail"]["tcp_payload_bytes"]}
            for r in dns_rows if r["transport"] == "tcp"],
        "dns_truncated_udp_response_frames": [r["frame"] for r in udp_tc],
        "udp_to_tcp_fallback_candidates": fallback,
        "traffic_totals": {"scope": "all decoded packets; wire bytes are frame.len; header bytes sum IP header + UDP header or TCP data-offset header where decoded",
            "frame_wire_bytes": sum(r["wire_bytes"] for r in rows),
            "decoded_ip_transport_header_bytes": sum(r["ip"]["header_bytes"] + r["transport_header_bytes"] for r in rows)},
        "frames": [{key: value for key, value in row.items() if key != "_time_exact"} for row in rows],
    }, "reference": {
        "dns_over_udp": "DNS commonly uses UDP; the transaction ID associates a response with its query.",
        "truncation": "The TC bit indicates a truncated DNS response; clients may retry over TCP.",
        "dns_over_tcp": "DNS over TCP prefixes each message with a two-byte length; a TCP segment need not contain exactly one complete DNS message.",
        "caveat": "UDP-to-TCP entries are heuristic candidates based on same qname/server and a 10-second window, not proof of causation. Header totals count decoded per-frame headers and can double-count retransmissions."
    }}
