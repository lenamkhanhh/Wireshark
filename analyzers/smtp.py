"""Evidence-oriented SMTP/TCP analysis for packets exported by tshark -T json.

The analyzer keeps packet numbers and values as captured. Missing fields are
reported as ``None`` rather than inferred from conversation context.
"""
from __future__ import annotations

from typing import Any, Iterable


def _values(obj: Any) -> Iterable[Any]:
    """Yield scalar leaves from tshark's occasionally nested/list-valued data."""
    if isinstance(obj, dict):
        for value in obj.values():
            yield from _values(value)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            yield from _values(value)
    elif obj is not None:
        yield obj


def _field(layer: Any, *names: str) -> Any:
    if not isinstance(layer, dict):
        return None
    for name in names:
        if name in layer:
            vals = list(_values(layer[name]))
            return vals[0] if len(vals) == 1 else vals if vals else None
    return None


def _packet_layers(packet: Any) -> dict:
    try:
        return packet["_source"]["layers"]
    except (TypeError, KeyError):
        return {}


def _num(value: Any) -> int | float | None:
    if value is None or isinstance(value, (list, dict)):
        return None
    try:
        return int(str(value), 0)
    except (ValueError, TypeError):
        try:
            return float(value)
        except (ValueError, TypeError):
            return None


def analyze(packets: list[dict]) -> dict:
    """Summarize SMTP packets, TCP setup/sequence/close evidence and dialogue."""
    rows = []
    transcript = []
    retransmissions = []
    duplicate_acks = []
    syn_rows = []
    fin_rows = []
    mss_rows = []
    for index, packet in enumerate(packets, 1):
        layers = _packet_layers(packet)
        frame = layers.get("frame", {})
        ip = layers.get("ip", {})
        tcp = layers.get("tcp", {})
        smtp = layers.get("smtp", {})
        imf = layers.get("imf", {})
        number = _field(frame, "frame.number") or index
        row = {
            "frame": number,
            "time_epoch": _field(frame, "frame.time_epoch"),
            "frame_len": _field(frame, "frame.len"),
            "src": _field(ip, "ip.src"), "dst": _field(ip, "ip.dst"),
            "srcport": _field(tcp, "tcp.srcport"), "dstport": _field(tcp, "tcp.dstport"),
            "seq": _field(tcp, "tcp.seq"), "ack": _field(tcp, "tcp.ack"),
            "tcp_len": _field(tcp, "tcp.len"),
            "syn": _field(tcp, "tcp.flags.syn"), "ack_flag": _field(tcp, "tcp.flags.ack"),
            "fin": _field(tcp, "tcp.flags.fin"),
            "mss": _field(tcp, "tcp.options.mss_val"),
            "timestamp_tsecr": _field(tcp, "tcp.options.timestamp.tsecr"),
            "retransmission": _field(layers.get("tcp.analysis", {}), "tcp.analysis.retransmission")
                or _field(tcp, "tcp.analysis.retransmission"),
            "duplicate_ack": _field(layers.get("tcp.analysis", {}), "tcp.analysis.duplicate_ack")
                or _field(tcp, "tcp.analysis.duplicate_ack"),
        }
        rows.append(row)
        if str(row["syn"]) == "1":
            syn_rows.append(row)
        if str(row["fin"]) == "1":
            fin_rows.append(row)
        if row["mss"] is not None:
            mss_rows.append({"frame": number, "src": row["src"], "dst": row["dst"],
                             "srcport": row["srcport"], "dstport": row["dstport"], "mss": row["mss"]})
        if row["retransmission"] is not None:
            retransmissions.append(row)
        if row["duplicate_ack"] is not None:
            duplicate_acks.append(row)

        # Keep tshark's decoded command/reply text verbatim when available.
        for proto, layer in (("smtp", smtp), ("imf", imf)):
            for key, value in (layer.items() if isinstance(layer, dict) else []):
                vals = list(_values(value))
                if not vals:
                    continue
                k = str(key).lower()
                if proto == "smtp" and any(s in k for s in ("req.command", "command", "resp.code", "response", "req.parameter", "data")):
                    for val in vals:
                        transcript.append({"frame": number, "time_epoch": row["time_epoch"],
                                           "src": row["src"], "srcport": row["srcport"],
                                           "kind": "smtp", "field": key, "value": val})
                elif proto == "imf" and any(s in k for s in ("from", "to", "subject", "date", "message_id")):
                    for val in vals:
                        transcript.append({"frame": number, "time_epoch": row["time_epoch"],
                                           "src": row["src"], "srcport": row["srcport"],
                                           "kind": "imf", "field": key, "value": val})

    # Order by observed frame and test data-segment end against next ACK in reverse direction.
    def asint(x):
        return _num(x)
    sequence_checks = []
    greeting_ack = []
    for sent_index, sent in enumerate(rows):
        seq, length = asint(sent["seq"]), asint(sent["tcp_len"])
        if seq is None or length is None or length <= 0:
            continue
        expected = seq + length
        layers = _packet_layers(packets[sent_index])
        smtp_values = " ".join(str(v) for v in _values(layers.get("smtp", {})))
        is_220 = "220" in smtp_values and ("220 " in smtp_values or "220-" in smtp_values)
        for response in rows:
            if response["src"] == sent["dst"] and response["dst"] == sent["src"] and asint(response["ack"]) == expected:
                check = {"data_frame": sent["frame"], "ack_frame": response["frame"],
                                        "direction": f"{sent['src']}:{sent['srcport']} -> {sent['dst']}:{sent['dstport']}",
                                        "seq": sent["seq"], "tcp_len": sent["tcp_len"],
                                        "expected_ack": expected, "observed_ack": response["ack"], "matches": True}
                sequence_checks.append(check)
                if is_220:
                    greeting_ack.append(check)
                break
    handshake = []
    for row in syn_rows:
        handshake.append({"frame": row["frame"], "src": row["src"], "dst": row["dst"],
                          "srcport": row["srcport"], "dstport": row["dstport"],
                          "syn": row["syn"], "ack_flag": row["ack_flag"], "seq": row["seq"],
                          "ack_number": row["ack"], "mss": row["mss"]})
    return {
        "packet_count": len(rows), "packets": rows, "handshake": handshake, "mss": mss_rows,
        "sequence_ack_checks": sequence_checks,
        "ack_of_server_greeting_220": greeting_ack,
        "transcript": transcript,
        "retransmissions": retransmissions, "duplicate_acks": duplicate_acks,
        "close_evidence": [{"frame": r["frame"], "src": r["src"], "dst": r["dst"],
                             "srcport": r["srcport"], "dstport": r["dstport"],
                             "seq": r["seq"], "ack": r["ack"], "fin": r["fin"], "ack_flag": r["ack_flag"]}
                            for r in fin_rows],
    }
