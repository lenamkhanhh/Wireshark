"""Render a self-contained, printable draft report for the Wireshark project."""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


TITLE = "Wireshark — DNS, SMTP & Traceroute Analysis"
DEFAULT_STUDENT_IDS = ["25120355", "25120362", "25120341"]

# Questions follow the supplied Project2_Wireshark_HK1_2627.docx. Keep them as
# prompts: answers and observations must come from the group's actual captures.
CHECKLIST = [
    ("Part 1 — DNS", [
        ("Experiment 1 — DNS over UDP", [
            "Give query and response packet numbers; transport, source/destination ports, DNS service port and client ephemeral port; say whether a connection setup packet precedes the query.",
            "List the query header fields (Transaction ID, Flags, Questions, Answer RRs, Authority RRs, Additional RRs), their purpose, and how the response is matched to the query.",
            "Give Question name, type and class; show the length-prefixed wire encoding of tuoitre.vn.",
            "Report QR, Opcode, AA, TC, RD, RA and RCODE; explain who requested recursion and whether it was offered.",
            "List answer RR name, type, class, TTL and data; explain TTL; report query/response UDP lengths and response time.",
        ]),
        ("Experiment 2 — Forced DNS over TCP", [
            "Give packet numbers for SYN, SYN-ACK, ACK, DNS query/response and close; identify which side closed first.",
            "Give the two-byte TCP DNS length prefixes for query and response and explain why TCP needs them but UDP does not.",
            "Compare TCP DNS port and message fields/flags/question/answers with Experiment 1; explain application/transport separation.",
        ]),
        ("Experiment 3 — UDP vs TCP", [
            "Compare packet count, total on-wire bytes, IP plus UDP/TCP header bytes, and query-to-answer time for Steps 2 and 3.",
            "State which transport costs less and by how much; explain TCP overhead and compare the nslookup output.",
        ]),
        ("Experiment 4 — Truncation and fallback", [
            "For root discovery, give query type/name, encoding of '.', selected root server and returned IP.",
            "Give packet numbers and timestamps for UDP query/response, TCP handshake and TCP query/response in Step 5.",
            "Compare UDP response TC/AA/RA, UDP length and record count with the TCP response.",
            "Use RD/RA to explain recursive resolution at 8.8.8.8 versus the root server referral.",
            "Explain who selected TCP in forced TCP and fallback, what triggered each, and fallback delay versus Step 3.",
        ]),
        ("Experiment 5 — Why the reply was too large", [
            "Explain the nslookup 'No answer' message despite a response; give Answer, Authority and Additional counts.",
            "Identify the referred zone and Authority/Additional RR types; explain glue records.",
            "Use observed record count/size to explain the 512-byte UDP truncation versus the 8.8.8.8 answer.",
            "Discuss DNS privacy and how DNS over TLS/HTTPS changes visibility; give their ports.",
        ]),
    ]),
    ("Part 2 — SMTP", [
        ("Experiment 6 — Connection and ports", [
            "Give SMTP server/client ports and transport; identify connection request, SYN flag, three-way handshake packets, each MSS, and packet with server 220 greeting; say who speaks first at application level.",
        ]),
        ("Experiment 7 — Sequence and acknowledgments", [
            "Give the packet/ACK number acknowledging the server's 220 reply; explain why SYN consumes one sequence number.",
            "Verify sequence + payload length against acknowledgment in both directions using packet evidence.",
        ]),
        ("Experiment 8 — SMTP dialogue", [
            "With tcp.len > 0, report packet count and list every client command/server reply code in order; explain 2xx, 3xx, 4xx and 5xx classes.",
            "Distinguish SMTP envelope commands from message headers; identify end-of-data marker and packet containing the IMF message.",
            "Explain what an eavesdropper can read and how STARTTLS/authenticated submission change this; give ports.",
        ]),
        ("Experiment 9 — Retransmission and teardown", [
            "Identify retransmission and duplicate ACK packets and explain why they occurred.",
            "State which side sends first FIN, after which SMTP reply, and give FIN/ACK packet numbers closing the connection.",
        ]),
    ]),
    ("Part 3 — Traceroute", [
        ("Experiment 10 — UDP probes", [
            "For first six probes give TTL, source/destination ports and payload length; explain observed port pattern and compare with this OS's traceroute -p documentation.",
            "Give host source IP, probes per TTL, probes before first reply and TTL of last probe before first reply.",
            "With display filter dns, report which probes decode as DNS and explain whether they are real DNS messages.",
        ]),
        ("Experiment 11 — Time Exceeded replies", [
            "For hop 1 and hop 3 give reply source IP and ICMP type/code; identify copied probe fields.",
            "Match one reply to its probe, calculate RTT from timestamps, and compare with traceroute output.",
            "For a * * * hop inspect probes and ICMP types 3 and 11, match quoted probe fields, and explain whether a reply arrived before timeout; include marked evidence or a marked no-match filter screenshot.",
            "Check for a hop with multiple responding IPs; match replies to probes and explain load balancing, or state none was observed.",
        ]),
        ("Experiment 12 — ICMP Echo probes", [
            "Give probe ICMP type/code and changing TTL, identifier and sequence fields.",
            "Explain how the trace ends, the destination reply and TTL, and hop count to 8.8.8.8.",
            "For Windows, relate tracert to the two methods and explain why it cannot reproduce UDP Step 1.",
        ]),
        ("Experiment 13 — UDP vs ICMP", [
            "Compare hops shown, last responding hop, number of * lines, probe count and ending for Steps 1 and 2.",
            "Say whether UDP reached 8.8.8.8, expected versus observed destination response, and which probes reached its DNS service.",
            "Explain differing router/firewall treatment and recommend a method for tracing a DNS server with reasons.",
        ]),
    ]),
]


def _flatten(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten arbitrary JSON-like data into readable key/value rows."""
    rows: list[tuple[str, str]] = []
    if isinstance(value, dict):
        if not value:
            return [(prefix or "value", "{}")]
        for key, child in value.items():
            label = f"{prefix}.{key}" if prefix else str(key)
            rows.extend(_flatten(child, label))
    elif isinstance(value, (list, tuple)):
        if not value:
            return [(prefix or "value", "[]")]
        for index, child in enumerate(value):
            rows.extend(_flatten(child, f"{prefix}[{index}]"))
    else:
        if isinstance(value, (str, int, float, bool)) or value is None:
            rendered = "(empty)" if value is None or value == "" else str(value)
        else:
            rendered = json.dumps(value, ensure_ascii=False, default=str)
        rows.append((prefix or "value", rendered))
    return rows


def render_report(results: dict, output_path, student_ids=None):
    """Write UTF-8 self-contained HTML suitable for printing to A4 PDF.

    Missing result sections are explicitly marked as missing captures/data; no
    network facts or packet answers are synthesized.
    """
    ids = DEFAULT_STUDENT_IDS if student_ids is None else list(student_ids)
    esc = lambda x: html.escape(str(x), quote=True)
    parts = []
    for key, heading in (("dns", "DNS capture analysis"), ("smtp", "SMTP capture analysis"), ("traceroute", "Traceroute capture analysis")):
        if key not in results or results[key] is None:
            parts.append(f'<section><h2>{heading}</h2><p class="missing">Capture/data not provided.</p></section>')
            continue
        entries = _flatten(results[key])
        rows = "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k, v in entries)
        parts.append(f"<section><h2>{heading}</h2><table><tbody>{rows}</tbody></table></section>")

    checklist_html = []
    for part_title, experiments in CHECKLIST:
        chunks = [f"<section><h2>{esc(part_title)}</h2>"]
        for exp_title, prompts in experiments:
            qs = "".join(f'<li><label><input type="checkbox"> {esc(prompt)} <span class="answer">Answer / evidence:</span><div class="write-space"></div></label></li>' for prompt in prompts)
            chunks.append(f"<h3>{esc(exp_title)}</h3><ol>{qs}</ol>")
        chunks.append("</section>")
        checklist_html.extend(chunks)
    html_doc = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(TITLE)}</title><style>
@page{{size:A4;margin:18mm 17mm}}*{{box-sizing:border-box}}body{{font:10.5pt/1.48 Arial,sans-serif;color:#18212b;margin:0}}
h1{{font-size:23pt;margin:0 0 8px}}h2{{font-size:16pt;border-bottom:1px solid #94a3b8;padding-bottom:4px;margin:24px 0 10px}}
h3{{font-size:12pt;margin:17px 0 6px;color:#17365d}}.meta{{color:#475569}}.draft{{border:1px solid #9a6700;background:#fff8db;padding:8px 10px;margin:14px 0}}
table{{border-collapse:collapse;width:100%;table-layout:fixed}}th,td{{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th{{width:28%;background:#f1f5f9;font-weight:600}}.missing{{color:#8a4b00;font-weight:600}}ol{{padding-left:24px}}li{{margin:8px 0;break-inside:avoid}}input[type=checkbox]{{margin-right:6px}}
.answer{{font-weight:bold;color:#334155}}.write-space{{height:18px;border-bottom:1px dotted #cbd5e1}}.evidence-note{{padding:8px;background:#f1f5f9}}
section{{break-inside:auto}}@media print{{a{{color:inherit}}}}
</style></head><body><header><h1>{esc(TITLE)}</h1><div class="meta">Computer Networking · HK1 / 2026–2027<br>Students: {esc(', '.join(map(str, ids)))}</div>
<p class="draft"><strong>WORKING DRAFT — NOT SUBMISSION READY.</strong> Populate answers from the actual captures and console logs. For every packet screenshot, visibly highlight/circle/box the exact field or value supporting the answer. Include the matching console excerpt and packet numbers beside each capture.</p></header>
<section><h2>Capture results</h2>{''.join(parts)}</section>
<section><h2>Evidence and completion checklist</h2><p class="evidence-note">Mark each question after answering it. Attach packet numbers, console excerpts, and screenshots with the relevant fields visibly marked. Keep unanswered items open; this template does not infer capture results.</p></section>
{''.join(checklist_html)}
</body></html>'''
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_doc, encoding="utf-8")
    return target
