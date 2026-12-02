# Part 1 — DNS over UDP and TCP

> **Evidence status:** `logs/nslookup-console.txt` is now available and reviewed. `Package/dns_udp_tcp.pcapng` exists, but packet-level values below remain pending capture inspection and screenshot evidence. Console-only observations are labeled as such; they do not substitute for packet evidence. Do not submit until all bracketed capture fields are completed and screenshots are marked.

## Objective and protocol background

DNS is an application-layer query/response protocol. A stub resolver (here, `nslookup`) sends a question to a DNS server. The well-known DNS port is UDP/53 or TCP/53 at the server. The client normally selects a temporary ephemeral source port; the server's reply reverses the endpoint tuple. UDP requires no connection setup. TCP is used when requested by the client (the `nslookup` `set vc` setting), after a truncated UDP response when the client retries, and for zone transfers. TCP DNS messages are framed by a two-byte unsigned length before each DNS message. TCP itself is a byte stream, so segment boundaries do not define DNS message boundaries.

A DNS message has a 12-byte header followed by four optional sections: Question, Answer, Authority, and Additional. The header contains a 16-bit Transaction ID; flags (QR, Opcode, AA, TC, RD, RA, Z/AD/CD as applicable, and RCODE); and four 16-bit section counts (QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT). The ID and endpoint tuple, together with request/response direction, are used to associate responses with outstanding queries. IDs can be reused, so the ID alone is not a globally unique identifier.

A Question contains QNAME, QTYPE, and QCLASS. For the name `tuoitre.vn`, the DNS label encoding is `07 74 75 6f 69 74 72 65 02 76 6e 00`: a one-byte length before each label and a zero-length root terminator. QTYPE selects the record type; QCLASS is normally IN (Internet). A resource record contains NAME, TYPE, CLASS, TTL, RDLENGTH, and RDATA. TTL is the cache lifetime, in seconds, for a resolver that stores the record; it is not a guarantee that an address remains valid for that entire time.

Flag meanings: QR distinguishes query (0) from response (1); Opcode identifies the operation (0 is a standard query); AA says the responding server is authoritative for the answer; TC says the message was truncated; RD is the client's request for recursion; RA says the server supports recursion; and RCODE reports success or an error (0 is NoError). In recursive resolution the contacted recursive resolver pursues the answer and returns it to the client. In iterative resolution a server returns the best information it has, often a referral to another server. Root servers do not perform recursion for ordinary public DNS lookups; a root reply for an unrelated name is a referral.

Plain DNS over UDP and TCP is not encrypted. TCP alone does not add DNS confidentiality. DNS over TLS (DoT) commonly uses TCP port 853; DNS over HTTPS (DoH) uses HTTPS, commonly port 443. These encrypt the DNS message in transit, while an observer can still see network endpoints, timing, and traffic volume (and other metadata depending on the connection and deployment).

## Evidence and measurement convention

Use packet numbers from `Package/dns_udp_tcp.pcapng`. Include the complete interactive `nslookup` session, including `set debug`, and place a marked Wireshark screenshot next to each answer. Mark the exact field/value. The reviewed console log shows the Step 4 selection of `a.root-servers.net` at `198.41.0.4` and, in Step 5, the explicit `Truncated, retrying in TCP mode` message. Packet sequence, TC bit, and latency still require confirmation in the capture. A matching qname/server pattern is not by itself proof that the TCP query was caused by the truncated response.

### Console observations (from `logs/nslookup-console.txt`)

- Step 2, UDP lookup via 8.8.8.8 printed three A addresses: `14.225.199.147`, `123.30.151.125`, and `14.225.10.24`.
- Step 3, after `set vc`, printed `communications error to 8.8.8.8#53: timed out` and `no servers could be reached`. Therefore there is no successful Step 3 answer in the console to compare with Step 2; confirm whether the capture contains a complete TCP exchange or only an attempt.
- Step 4 resolved `a.root-servers.net` to `198.41.0.4`.
- Step 5 printed `Truncated, retrying in TCP mode` and `Can't find tuoitre.vn: No answer`. The subsequent debug output shows question `tuoitre.vn`, type A, class IN; an empty ANSWERS section; eight AUTHORITY entries for zone `vn`, each an NS RR with TTL 172800; and 16 ADDITIONAL entries (A and AAAA address data for the listed name servers). This is console output; confirm the corresponding counts, flags, RRs, and lengths from the capture.

### Packet results from `Package/dns_udp_tcp.pcapng`

Frame numbers below are from the final, filtered capture. Times are relative to its first frame. The capture records client IP `172.27.85.97` and Google DNS `8.8.8.8`; the root server contacted is `198.41.0.4`. Marked screenshots are still required for submission.

**Experiment 1, Step 2.** A query/response are frames 3 and 4: UDP from `172.27.85.97:44185` to `8.8.8.8:53`, then reversed. ID `0x92ee`; QNAME `tuoitre.vn`, QTYPE A (1), QCLASS IN (1); query RD=1. Query/response UDP lengths are 36/84 bytes; frame wire lengths are 70/118 bytes. Response time is 61.516 ms. The response has QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=0, and three Answer RRs, each A/IN, TTL 300: `14.225.199.147`, `123.30.151.125`, `14.225.10.24`. The transaction ID and reversed endpoints match the exchange. The `tuoitre.vn` QNAME bytes are `07 74 75 6f 69 74 72 65 02 76 6e 00` (length-prefixed `tuoitre`, `vn`, root terminator).

**Experiment 2, Step 3.** The successful TCP A exchange is stream 0: SYN/SYN-ACK/ACK frames 7/8/9; DNS query/response frames 10/12; client first sends FIN at frame 15, followed by server FIN frame 16 and client ACK frame 17. Endpoints are client `172.27.85.97:33827` and server `8.8.8.8:53`. ID `0x1d2e`; query and response length prefixes are 28 and 76 bytes (Wireshark `dns.length`, visible as the two bytes before the DNS header); the corresponding TCP payloads are 30 and 78 bytes including those prefixes. Response latency is 52.880 ms. DNS flags and three A/IN answers with TTL 300 match the UDP A exchange, with answer order differing. A further TCP AAAA exchange is frames 20/22 (ID `0xe882`, query/response DNS lengths 28/93); the response has one SOA authority RR, TTL 1026, and no AAAA answer. The console log reports a timeout during the forced-TCP step, which conflicts with these captured successful A and AAAA exchanges; retain both records and explain the discrepancy as an evidence mismatch rather than claiming the console was successful.

**Experiment 3 table.** For the two queries in each step (A and AAAA), DNS-only frames are 3–6 for UDP and 10, 12, 20, 22 for TCP. Full Step 3 connection scope includes frames 7–27 (handshakes, DNS exchanges, and teardown); frame 1 is an unrelated/incomplete leading DNS frame and is excluded.

| Measure | Step 2 UDP (frames 3–6) | Step 3 TCP (DNS frames only) | Step 3 TCP (full frames 7–27) |
|---|---:|---:|---:|
| Frame count | 4 | 4 | 21 |
| Sum of frame wire bytes | 393 | 497 | 1,644 |
| IP + UDP/TCP header bytes | 112 | 208 | 1,100 |
| First query to final answer | 113.992 ms (A+AAAA sequence) | 153.673 ms (A+AAAA sequence) | 205.901 ms (SYN through last DNS response) |

For a like-for-like DNS-frame sum, TCP adds 104 wire bytes and 96 IP+transport header bytes for the two DNS exchanges. Including TCP connection management raises the measured total to 1,644 bytes over 21 frames; this is the connection cost in this capture. The A-only query-to-response times are 61.516 ms UDP (frames 3–4) and 52.880 ms TCP (frames 10–12). Thus this sample does not show TCP adding answer latency, though it does add connection packets and bytes. The nslookup text is not fully consistent with the packet exchange; see the Step 3 console note above.

**Experiment 4, Steps 4–5.** Root discovery's `.` NS query appears at frame 25 (QNAME root, QTYPE NS); `a.root-servers.net` A query/response are frames 28/29, returning `198.41.0.4` (TTL 259190). Step 5 first attempt: UDP A query/TC response frames 30/31; TCP handshake 32/33/34; TCP A query/response 35/36. Relative timestamps (seconds) are 2.428285, 2.695132, 2.696357, 2.965585, 2.965684, 2.965793, and 3.234483. The UDP response delay is 266.848 ms and the TCP query-to-response delay is 268.690 ms. The UDP response has TC=1, AA=0, RA=0, RCODE=0, Answer=0, Authority=8, Additional=15, UDP length=500, frame length=534. The TCP response has TC=0, AA=0, RA=0, RCODE=0, Answer=0, Authority=8, Additional=16; DNS message length=520 and TCP payload=522 including the two-byte prefix. Frames 38/42/43 show TCP teardown.

The debug repeat is also present: UDP query/TC response frames 39/40 at 3.235271/3.491827 s (256.556 ms), followed by a second TCP handshake frames 41/44/45 and query frame 46. The capture ends without that query's response. Thus frame 31's fallback completed at frame 36; the later debug retry is incomplete in the saved capture. Do not assign a response time to that second retry.

The end-to-end Step 5 time from first UDP query (frame 30) to completed TCP answer (frame 36) is 806.199 ms. Compared with the forced-TCP A response time of 52.880 ms, this fallback path takes 753.319 ms longer in this capture; most of that is waiting on the UDP response before opening TCP. The root's TC response contains a referral for zone `vn`: eight NS records and only 15 of the 16 Additional address records present in the full TCP response. The Additional section includes A and AAAA glue for the referred name servers. The complete DNS message is 520 bytes, above the traditional 512-byte UDP DNS limit; the captured truncated UDP datagram has UDP length 500 (DNS body 492 bytes). This evidence supports truncation of the fuller referral, while showing that this particular truncated datagram itself is below 512 bytes. Step 2's recursive 8.8.8.8 answer sets RA=1 and returns the requested A records; the root response sets RA=0 and returns a referral instead. The root does not guarantee a particular size or fallback behavior in general; this capture specifically shows TC and nslookup's retry message.

For totals, state the exact frame set and byte layer used. Use `frame.len` for captured on-wire frame bytes, and sum the decoded IP and UDP/TCP header lengths over the same frames for header-byte totals. This per-frame sum includes retransmissions if present. For response time, subtract the query frame timestamp from the matched response frame timestamp. Do not mix TCP handshake/close frames into DNS payload-only totals without stating the scope.

## Experiment 1 — DNS message over UDP (Step 2)

**Packet evidence.** Query frame: `[packet number]`; response frame: `[packet number]`. Console result: three A addresses were printed (listed above). Transport: `[UDP / verify]`. Query endpoints: `[client IP:ephemeral port] → [server IP:53]`; response endpoints: `[server IP:53] → [client IP:ephemeral port]`. The server port identifies DNS service; the client ephemeral port distinguishes this client's socket/exchange. UDP has no handshake, so there should be no TCP-style setup packet before the query.

**Header and question.** Record the query Transaction ID `[hex]`, flags `[decoded values]`, QDCOUNT `[value]`, ANCOUNT `[value]`, NSCOUNT `[value]`, and ARCOUNT `[value]`. Explain that the ID associates the response with the request and the counts delimit the four sections. Query fields: QNAME `[name]`, QTYPE `[type/name]`, QCLASS `[class/name]`. The expected wire encoding of `tuoitre.vn` is shown above; confirm it in the selected packet's bytes pane.

**Response.** Transaction ID `[hex]`; QR `[value/meaning]`; Opcode `[value/meaning]`; AA `[value/meaning]`; TC `[value/meaning]`; RD `[value/meaning]`; RA `[value/meaning]`; RCODE `[value/meaning]`. The client sets RD when it asks a recursive resolver to recurse; RA reports that the server offers recursion. Answer records (copy each observed RR):

| Name | Type | Class | TTL (s) | Data |
|---|---|---|---:|---|
| `[observed]` | `[observed]` | `[observed]` | `[observed]` | `[observed]` |

Query UDP length `[bytes]`; response UDP length `[bytes]`; response latency `[milliseconds]` from the two capture timestamps. Cite the packet numbers and screenshot fields that support each value.

## Experiment 2 — Forced DNS over TCP (Step 3)

Record packet numbers from the same TCP stream: SYN `[ ]`, SYN-ACK `[ ]`, final ACK `[ ]`, DNS query `[ ]`, DNS response `[ ]`, and teardown `[FIN/ACK or RST packet numbers]`. First closer `[client/server; establish from first FIN]`. Console outcome: the forced-TCP lookup timed out at 8.8.8.8; inspect the capture before deciding whether the handshake/query/response completed. The DNS service port is normally 53 over TCP as over UDP; verify the capture.

The two-byte length prefix before the TCP DNS message is `[query length]` for the query and `[response length]` for the response. The prefix gives the message size so the receiver can delimit messages on TCP's continuous byte stream. UDP datagrams already provide message boundaries. Compare the application message in Experiments 1 and 2: Transaction ID, flags, question, and answer records `[same/differences observed]`. With the same name and options, the DNS question semantics should be the same; answer values/timing can differ because DNS data and cache state can change. Differences in transport handshake, framing, segmentation, and teardown belong to the transport layer, not a change in DNS's role as the application protocol.

## Experiment 3 — UDP and TCP side by side (Steps 2–3)

Use an explicitly stated frame scope. For a DNS exchange-only comparison, count the query and response frames in each step. If comparing complete TCP connection cost, include handshake and close frames and label that wider scope. Compute wire bytes by summing `frame.len`; compute header bytes by summing IP header plus UDP header or TCP data-offset header on those same frames. Time is the first query timestamp to its matched response timestamp.

| Measure | Step 2: UDP | Step 3: forced TCP |
|---|---:|---:|
| Packet/frame count (scope: `[state scope]`) | `[measure]` | `[measure]` |
| Total frame bytes on wire | `[measure]` | `[measure]` |
| IP + UDP/TCP header bytes | `[measure]` | `[measure]` |
| Query-to-answer time | `[measure]` | `[measure]` |
| `nslookup` result text | `[paste/quote from transcript]` | `[paste/quote from transcript]` |

Cost difference (TCP minus UDP): packets `[ ]`, wire bytes `[ ]`, header bytes `[ ]`, response time `[ ]`. TCP commonly adds handshake and teardown packets and a larger transport header; retransmission or segmentation may also affect observed totals. UDP often needs only a query and response. Report the measured result even if an individual capture does not follow that simple pattern. If the returned lookup text is the same, it illustrates that the transport can change while the user-facing application result remains the same.

## Experiment 4 — Truncated UDP response and automatic fallback (Steps 4–5)

In Step 4, the root discovery question is `[observed QTYPE] [observed QNAME]`; for the root name `.`, QNAME consists of the zero-length root label (`00`). Console-observed selection: `a.root-servers.net`, address `198.41.0.4`. Confirm the corresponding query/answer packet fields in the capture.

| Step 5 event | Frame | Timestamp |
|---|---:|---|
| UDP query to root server | `[ ]` | `[ ]` |
| UDP response | `[ ]` | `[ ]` |
| TCP SYN | `[ ]` | `[ ]` |
| TCP SYN-ACK | `[ ]` | `[ ]` |
| TCP ACK | `[ ]` | `[ ]` |
| TCP DNS query | `[ ]` | `[ ]` |
| TCP DNS response | `[ ]` | `[ ]` |
| TCP close | `[ ]` | `[ ]` |

UDP response: TC `[ ]`, AA `[ ]`, RA `[ ]`, UDP length `[ ]`, Answer/Authority/Additional counts `[ ]/[ ]/[ ]`. TCP response: TC `[ ]`, AA `[ ]`, RA `[ ]`, DNS length `[ ]`, Answer/Authority/Additional counts `[ ]/[ ]/[ ]`. Console confirms `Truncated, retrying in TCP mode` and reports the root referral as `No answer`; debug output reports zero answers, eight Authority NS entries, and sixteen Additional A/AAAA entries. Explain only what the observed flags and records support. In Step 2, 8.8.8.8 is used as a recursive resolver (RD request and RA response should be checked); in Step 5 the root server normally gives a referral rather than recursively resolving `tuoitre.vn`. Step 3 is TCP because the client was instructed to use `set vc`; Step 5's console reports automatic retry after truncation. Confirm TC and the packet sequence in the capture. Fallback delay `[ ] ms`; forced-TCP Step 3 query-to-answer time `[not available in console; inspect capture]`; difference `[ ] ms`, with the chosen start/end events stated.

## Experiment 5 — Why the reply was too large? (`set debug`)

The assignment expects `nslookup` to print a truncated-retry message and then `No answer` when the root server returns a referral that this lookup does not follow to a final answer. A DNS response may still be valid and informative even when its Answer section is empty: referral data can appear in Authority and Additional. Verify the actual debug text and the message sections; do not infer them from this explanation.

Console-observed section counts: Answer `0`, Authority `8`, Additional `16`. Referred zone: `vn`. Authority contains NS records naming `c.dns-servers.vn`, `a.dns-servers.vn`, `e.dns-servers.vn`, `g.dns-servers.vn`, `b.dns-servers.vn`, `d.dns-servers.vn`, `f.dns-servers.vn`, and `h.dns-servers.vn`. Additional contains A and AAAA addresses for those name servers. Confirm these counts and all record details against the captured DNS message. Glue address records let the resolver contact referred name servers without first needing another lookup for their addresses; whether records are glue must be judged from owner names and referral context.

Traditional DNS over UDP has a 512-byte message limit unless EDNS advertises a larger UDP payload size. Compare the observed message/UDP lengths, record counts, and EDNS fields (if present) in the truncated root reply and the 8.8.8.8 answer. Explain truncation only if the packet shows TC and the observed size/context supports it. The root referral can contain multiple NS records plus address data, while a recursive answer may contain only the requested RRset, but actual sizes vary. UDP DNS can be read by a passive observer; TCP DNS is also readable. DoT (commonly TCP/853) and DoH (commonly HTTPS/443) encrypt DNS content in transit but do not hide all traffic metadata.

### Evidence still required before submission

- Packet-level inspection of `Package/dns_udp_tcp.pcapng` containing all five steps and packet numbers.
- Complete interactive console transcript, including `set debug` output.
- Filled measured values/tables above and answers tied to those packet numbers.
- Wireshark screenshots with exact supporting fields visibly highlighted/circled/boxed.
