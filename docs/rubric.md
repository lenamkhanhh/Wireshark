# Project 2 grading rubric and evidence map

This table reproduces the 100-point rubric in `Project2_Wireshark_HK1_2627.docx`. The evidence notes are a working map to the assigned report sections, not a claim that those artifacts have been collected.

| Criterion | Full rubric description | Points | Report evidence to prepare |
|---|---|---:|---|
| P1 · Packet Capture & Console Log | `Package/dns_udp_tcp.pcapng` with the UDP query, the forced TCP query, the truncated reply and the TCP retry; complete console session in the report. | 6 | DNS capture; whole Steps 1–5 interactive `nslookup` transcript, including debug output. |
| P1 · DNS over UDP (Exp. 1) | Correct service port and client/server roles, header fields, name encoding, flags, resource-record fields, sizes and response time. | 7 | Experiment 1 answers, packet numbers, DNS tree/bytes/UDP-length/timestamp screenshots. |
| P1 · Forced DNS over TCP (Exp. 2) | Correct handshake, server port, length prefix, teardown and comparison of the DNS message with Exp. 1. | 7 | Experiment 2 stream and marked SYN/ACK, DNS length prefix, DNS fields and close screenshots. |
| P1 · UDP vs. TCP Comparison (Exp. 3) | Accurate table of packets, bytes and time, with a sound explanation of the overhead. | 6 | Experiment 3 table with explicit frame scope and calculations. |
| P1 · Truncation & Fallback (Exp. 4) | Correct root-server query, packet sequence and timing, TC/AA/RA analysis, recursive vs. iterative resolution, and contrast between forced TCP and fallback. | 6 | Experiment 4 command transcript, ordered frame/timestamp table, flags, counts and latency comparison. |
| P1 · Referral & Reflection (Exp. 5) | Correct reading of the referral, record types and glue records, reason for truncation, and DNS privacy discussion. | 4 | Experiment 5 debug output, section counts/RRs/length evidence and privacy answer. |
| P2 · Connection & Ports (Exp. 6) | Correct ports, transport protocol, handshake packets, MSS values, and who speaks first. | 6 | SMTP connection endpoints, SYN handshake/MSS and server greeting packet. |
| P2 · Sequence & ACK Numbers (Exp. 7) | Correct ACK of the 220 reply, explanation of the SYN byte, and seq + len check in both directions. | 6 | SMTP packet table showing relative sequence, payload length and acknowledgment arithmetic. |
| P2 · SMTP Dialogue & Security (Exp. 8) | Correct packet count, command/reply table, reply classes, envelope vs. header, end-of-data marker, IMF packet, and security discussion. | 9 | Ordered SMTP command/reply table and marked stream/IMF evidence. |
| P2 · Retransmission & Teardown (Exp. 9) | Correct identification of the retransmission and duplicate ACK, explanation of why they occurred, and FIN sequence. | 6 | TCP analysis flags and close sequence with packet numbers. |
| P3 · Packet Capture & Console Log | `Package/traceroute.pcapng` with both traces; console output with OS and command for each step in the report. | 5 | Traceroute capture and both exact command outputs with OS named. |
| P3 · UDP Probes (Exp. 10) | Correct host IP, TTL/port table, probe count and TTL before the first reply, observed port behavior compared with the man page, and the DNS-decoded probes explained. | 6 | First six UDP probe rows, host address, probe/reply counts, OS traceroute documentation and DNS filter evidence. |
| P3 · Time Exceeded Replies (Exp. 11) | Correct ICMP type/code, probe–reply matching, RTT check, `*` lines explained with screenshot evidence of ICMP Destination Unreachable packets (or of their absence), and multipath hops explained. | 6 | Matched quoted probes/replies, timestamp RTT, marked Type 3/11 evidence or no-match filter screenshot, multi-address hop analysis. |
| P3 · ICMP Probes (Exp. 12) | Correct ICMP fields, end of trace, hop count, and tracert comparison. | 5 | ICMP Echo TTL/id/sequence evidence and destination response; Windows-specific tracert explanation if applicable. |
| P3 · UDP vs. ICMP Comparison (Exp. 13) | Accurate table and sound explanation of the different results. | 5 | Side-by-side trace summary and DNS-service reachability explanation. |
| Report Quality & Submission Format | Clear organization, correct terminology, labeled and marked screenshots; ZIP, folder and file names follow the required structure. | 10 | Structured PDF; screenshots visibly marked; exact folder/ZIP naming and required Package contents. |
| **Total** |  | **100** |  |

## Point totals by section

| Section | Rubric rows | Points |
|---|---|---:|
| Part 1 — DNS | Capture/log + Experiments 1–5 | 36 |
| Part 2 — SMTP | Experiments 6–9 | 27 |
| Part 3 — Traceroute | Capture/log + Experiments 10–13 | 27 |
| Report quality and submission | Cross-project | 10 |
| **Total** |  | **100** |

## Submission requirements recorded in the assignment

The group submits exactly one ZIP named with all student IDs joined by underscores, containing one same-named folder. That folder contains a `Package` directory with the Part 1 DNS and Part 3 traceroute captures, plus the report PDF named with the same IDs. The provided SMTP capture is analyzed for Part 2 and is not resubmitted. The report must cover all three parts with console output, answers, requested tables, and screenshots whose exact supporting fields are highlighted, circled, or boxed. Every cited packet number must refer to the capture files in `Package`.

## Current evidence boundary

At the time this rubric map was written, the supplied project directory contained `smtp-2026.pcapng` but not the required DNS or traceroute capture. This document therefore records grading requirements only. It does not assert a score, completion, capture result, or screenshot evidence.
