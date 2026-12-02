"""Summarize traceroute probes and responses from ``tshark -T json`` output."""

from __future__ import annotations

from typing import Any


TARGET = "8.8.8.8"


def _one(value: Any) -> Any:
    return value[0] if isinstance(value, list) and value else value


def _layers(packet: dict[str, Any]) -> dict[str, Any]:
    return packet.get("_source", {}).get("layers", {})


def _field(layer: dict[str, Any], *names: str) -> Any:
    for name in names:
        if name in layer:
            return _one(layer[name])
    return None


def _num(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        try:
            return int(str(value))
        except (TypeError, ValueError):
            return None


def _nested_layers(value: Any) -> dict[str, Any]:
    """Find decoded protocol layers recursively in ICMP quoted packet data."""
    if isinstance(value, list):
        for item in value:
            found = _nested_layers(item)
            if found:
                return found
    elif isinstance(value, dict):
        if any(k in value for k in ("ip", "ip.src", "udp", "icmp", "ipv6")):
            return value
        for item in value.values():
            found = _nested_layers(item)
            if found:
                return found
    return {}


def analyze(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Return observed UDP/ICMP probes, matched responses, and hop summaries.

    No unanswered probe is represented as a fabricated console ``*``; it is
    explicitly marked ``missing``. Ambiguous ICMP quotations are not guessed.
    """
    probes: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    hops: dict[int, dict[str, Any]] = {}
    udp_packets = icmp_packets = 0

    for index, packet in enumerate(packets):
        layers = _layers(packet)
        frame = layers.get("frame", {})
        ts = _field(frame, "frame.time_epoch")
        try:
            ts = float(ts) if ts is not None else None
        except (TypeError, ValueError):
            ts = None
        ip = layers.get("ip", {})
        ipv4_src = _field(ip, "ip.src")
        ipv4_dst = _field(ip, "ip.dst")
        udp = layers.get("udp", {})
        icmp = layers.get("icmp", {})
        ttl = _num(_field(ip, "ip.ttl"))

        # Outbound UDP traceroute probes are identified by their destination;
        # quoted UDP nested under ICMP is deliberately handled below.
        if udp and ipv4_dst == TARGET and ttl is not None and ipv4_src:
            udp_packets += 1
            probes.append({
                "packet_index": index, "protocol": "UDP", "ttl": ttl,
                "src": ipv4_src, "dst": ipv4_dst,
                "src_port": _num(_field(udp, "udp.srcport")),
                "dst_port": _num(_field(udp, "udp.dstport")),
                "payload_len": (max(0, _num(_field(udp, "udp.length")) - 8)
                                if _num(_field(udp, "udp.length")) is not None else None),
                "time": ts, "status": "pending", "response": None,
            })
        # Echo requests are probes; only type 8 (request) is counted.
        if icmp and _num(_field(icmp, "icmp.type")) == 8 and ipv4_dst == TARGET:
            icmp_packets += 1
            probes.append({
                "packet_index": index, "protocol": "ICMP", "ttl": ttl,
                "src": ipv4_src, "dst": ipv4_dst,
                "id": _num(_field(icmp, "icmp.ident")),
                "seq": _num(_field(icmp, "icmp.seq")),
                "time": ts, "status": "pending", "response": None,
            })

        # Direct echo replies match only the ICMP identifier and sequence of
        # an earlier request; they are never counted as outbound probes.
        if icmp and _num(_field(icmp, "icmp.type")) == 0:
            reply_id = _num(_field(icmp, "icmp.ident"))
            reply_seq = _num(_field(icmp, "icmp.seq"))
            matches = [p for p in probes if p["protocol"] == "ICMP" and
                       p["id"] == reply_id and p["seq"] == reply_seq and p["status"] == "pending"]
            response = {"packet_index": index, "src": ipv4_src, "dst": ipv4_dst,
                        "type": 0, "code": _num(_field(icmp, "icmp.code"))}
            if len(matches) == 1:
                probe = matches[0]
                probe["status"] = "responded"
                if ts is not None and probe["time"] is not None:
                    response["rtt_ms"] = round((ts - probe["time"]) * 1000, 3)
                probe["response"] = response
                responses.append(response)
            elif len(matches) > 1:
                responses.append({**response, "match": "ambiguous", "candidate_count": len(matches)})

        # ICMP time exceeded / unreachable: match using quoted original packet,
        # never treating the outer ICMP packet as a probe.
        if icmp and _num(_field(icmp, "icmp.type")) in (3, 11):
            quoted = _nested_layers(icmp)
            qip = quoted.get("ip", {})
            qudp = quoted.get("udp", {})
            qicmp = quoted.get("icmp", {})
            qdst = _field(qip, "ip.dst")
            matches = []
            if qudp and qdst == TARGET:
                qsp = _num(_field(qudp, "udp.srcport"))
                qdp = _num(_field(qudp, "udp.dstport"))
                matches = [p for p in probes if p["protocol"] == "UDP" and
                           p["src"] == _field(qip, "ip.src") and p["src_port"] == qsp and p["dst_port"] == qdp and p["status"] == "pending"]
            elif qicmp and qdst == TARGET:
                qid, qseq = _num(_field(qicmp, "icmp.ident")), _num(_field(qicmp, "icmp.seq"))
                matches = [p for p in probes if p["protocol"] == "ICMP" and p["id"] == qid and p["seq"] == qseq and p["status"] == "pending"]
            response = {"packet_index": index, "src": ipv4_src, "dst": ipv4_dst,
                        "type": _num(_field(icmp, "icmp.type")), "code": _num(_field(icmp, "icmp.code"))}
            if len(matches) == 1:
                probe = matches[0]
                probe["status"] = "responded"
                if ts is not None and probe["time"] is not None:
                    response["rtt_ms"] = round((ts - probe["time"]) * 1000, 3)
                probe["response"] = response
                responses.append(response)
                if probe["ttl"] is not None:
                    hop = hops.setdefault(probe["ttl"], {"ttl": probe["ttl"], "responders": [], "probes": 0})
                    if ipv4_src not in hop["responders"]:
                        hop["responders"].append(ipv4_src)
            elif len(matches) > 1:
                responses.append({**response, "match": "ambiguous", "candidate_count": len(matches)})

    for probe in probes:
        if probe["status"] == "pending":
            probe["status"] = "missing"
        if probe["ttl"] is not None:
            hop = hops.setdefault(probe["ttl"], {"ttl": probe["ttl"], "responders": [], "probes": 0})
            hop["probes"] += 1
    return {
        "target": TARGET,
        "summary": {"packets": len(packets), "udp_probes": udp_packets,
                    "icmp_echo_probes": icmp_packets, "responses_matched": len(responses),
                    "hops_observed": len(hops)},
        "hops": [hops[k] for k in sorted(hops)],
        "probes": probes,
        "responses": responses,
    }
