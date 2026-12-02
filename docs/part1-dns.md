# Part 1 — DNS over UDP and TCP

> **Evidence status:** `logs/nslookup-console.txt` and the final filtered `Package/dns_udp_tcp.pcapng` are reviewed. Packet-level results below use the final capture's frame numbers; marked Wireshark screenshots are linked from the `evidence/` folder.

## Objective and protocol background

DNS is an application-layer query/response protocol. A stub resolver (here, `nslookup`) sends a question to a DNS server. The well-known DNS port is UDP/53 or TCP/53 at the server. The client normally selects a temporary ephemeral source port; the server's reply reverses the endpoint tuple. UDP requires no connection setup. TCP is used when requested by the client (the `nslookup` `set vc` setting), after a truncated UDP response when the client retries, and for zone transfers. TCP DNS messages are framed by a two-byte unsigned length before each DNS message. TCP itself is a byte stream, so segment boundaries do not define DNS message boundaries.

A DNS message has a 12-byte header followed by four optional sections: Question, Answer, Authority, and Additional. The header contains a 16-bit Transaction ID; flags (QR, Opcode, AA, TC, RD, RA, Z/AD/CD as applicable, and RCODE); and four 16-bit section counts (QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT). The ID and endpoint tuple, together with request/response direction, are used to associate responses with outstanding queries. IDs can be reused, so the ID alone is not a globally unique identifier.

A Question contains QNAME, QTYPE, and QCLASS. For the name `tuoitre.vn`, the DNS label encoding is `07 74 75 6f 69 74 72 65 02 76 6e 00`: a one-byte length before each label and a zero-length root terminator. QTYPE selects the record type; QCLASS is normally IN (Internet). A resource record contains NAME, TYPE, CLASS, TTL, RDLENGTH, and RDATA. TTL is the cache lifetime, in seconds, for a resolver that stores the record; it is not a guarantee that an address remains valid for that entire time.

Flag meanings: QR distinguishes query (0) from response (1); Opcode identifies the operation (0 is a standard query); AA says the responding server is authoritative for the answer; TC says the message was truncated; RD is the client's request for recursion; RA says the server supports recursion; and RCODE reports success or an error (0 is NoError). In recursive resolution the contacted recursive resolver pursues the answer and returns it to the client. In iterative resolution a server returns the best information it has, often a referral to another server. Root servers do not perform recursion for ordinary public DNS lookups; a root reply for an unrelated name is a referral.

Plain DNS over UDP and TCP is not encrypted. TCP alone does not add DNS confidentiality. DNS over TLS (DoT) commonly uses TCP port 853; DNS over HTTPS (DoH) uses HTTPS, commonly port 443. These encrypt the DNS message in transit, while an observer can still see network endpoints, timing, and traffic volume (and other metadata depending on the connection and deployment).

## Evidence and measurement convention

Packet numbers refer to `Package/dns_udp_tcp.pcapng`; marked screenshots are linked in the experiment results. The capture confirms TC=1 at frames 31 and 40 and TCP retries; the first retry response is frame 36, while the second retry's response is not present before capture end. The root's response behavior is a measurement from this capture, not a guarantee for every root query.

### Console observations (from `logs/nslookup-console.txt`)

- Step 2, UDP lookup via 8.8.8.8 printed three A addresses: `14.225.199.147`, `123.30.151.125`, and `14.225.10.24`.
- Step 3, after `set vc`, printed `communications error to 8.8.8.8#53: timed out` and `no servers could be reached`. This conflicts with the successful TCP A and AAAA responses visible in frames 10/12 and 20/22. Keep the console and capture observations distinct.
- Step 4 resolved `a.root-servers.net` to `198.41.0.4`.
- Step 5 printed `Truncated, retrying in TCP mode` and `Can't find tuoitre.vn: No answer`. The subsequent debug output shows question `tuoitre.vn`, type A, class IN; an empty ANSWERS section; eight AUTHORITY entries for zone `vn`, each an NS RR with TTL 172800; and 16 ADDITIONAL entries (A and AAAA address data for the listed name servers). The capture independently confirms the referral; its truncated UDP reply has 15 Additional records and its full TCP reply has 16.

### Packet results from `Package/dns_udp_tcp.pcapng`

Frame numbers below are from the final, filtered capture. Times are relative to its first frame. The capture records client IP `172.27.85.97` and Google DNS `8.8.8.8`; the root server contacted is `198.41.0.4`.

**Experiment 1, Step 2.** A query/response are frames 3 and 4: UDP from `172.27.85.97:44185` to `8.8.8.8:53`, then reversed. ID `0x92ee`; QNAME `tuoitre.vn`, QTYPE A (1), QCLASS IN (1); query RD=1. Query/response UDP lengths are 36/84 bytes; frame wire lengths are 70/118 bytes. Response time is 61.516 ms. The response has QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=0, and three Answer RRs, each A/IN, TTL 300: `14.225.199.147`, `123.30.151.125`, `14.225.10.24`. The transaction ID and reversed endpoints match the exchange. The `tuoitre.vn` QNAME bytes are `07 74 75 6f 69 74 72 65 02 76 6e 00` (length-prefixed `tuoitre`, `vn`, root terminator). Evidence: [DNS flags and UDP endpoints](../evidence/dns-udp-flags.png), [answer RR and TTL](../evidence/dns-udp-record.png), [question name encoding](../evidence/dns-question-encoding.png).

**Experiment 2, Step 3.** The successful TCP A exchange is stream 0: SYN/SYN-ACK/ACK frames 7/8/9; DNS query/response frames 10/12; client first sends FIN at frame 15, followed by server FIN frame 16 and client ACK frame 17. Endpoints are client `172.27.85.97:33827` and server `8.8.8.8:53`. ID `0x1d2e`; query and response length prefixes are 28 and 76 bytes (Wireshark `dns.length`, visible as the two bytes before the DNS header); the corresponding TCP payloads are 30 and 78 bytes including those prefixes. Response latency is 52.880 ms. DNS flags and three A/IN answers with TTL 300 match the UDP A exchange, with answer order differing. A further TCP AAAA exchange is frames 20/22 (ID `0xe882`, query/response DNS lengths 28/93); the response has one SOA authority RR, TTL 1026, and no AAAA answer. The console log reports a timeout during the forced-TCP step, which conflicts with these captured successful A and AAAA exchanges; retain both records and explain the discrepancy as an evidence mismatch rather than claiming the console was successful. Evidence: [TCP session and close](../evidence/dns-tcp-session.png), [two-byte length prefix](../evidence/dns-tcp-length28.png), [DNS question encoding](../evidence/dns-question-encoding.png).

**Experiment 3 table.** For the two queries in each step (A and AAAA), DNS-only frames are 3–6 for UDP and 10, 12, 20, 22 for TCP. The full Step 3 scope includes TCP frames 7–27 only; interleaved UDP frame 25 (the Step 4 root NS query) is excluded. Frame 1 is an unrelated/incomplete leading DNS frame and is excluded.

| Measure | Step 2 UDP (frames 3–6) | Step 3 TCP (DNS frames only) | Step 3 TCP (full frames 7–27) |
|---|---:|---:|---:|
| Frame count | 4 | 4 | 20 TCP frames |
| Sum of frame wire bytes | 393 | 497 | 1,585 |
| IP + UDP/TCP header bytes | 112 | 208 | 1,072 |
| First query to final answer | 113.992 ms (A+AAAA sequence) | 153.673 ms (A+AAAA sequence) | 205.901 ms (SYN through last DNS response) |

For a like-for-like DNS-frame sum, TCP adds 104 wire bytes and 96 IP+transport header bytes for the two DNS exchanges. Including TCP connection management raises the measured total to 1,585 bytes over 20 TCP frames; this excludes the interleaved UDP frame 25. The A-only query-to-response times are 61.516 ms UDP (frames 3–4) and 52.880 ms TCP (frames 10–12). Thus this sample does not show TCP adding answer latency, though it does add connection packets and bytes. The nslookup text is not fully consistent with the packet exchange; see the Step 3 console note above. Evidence: [UDP flags](../evidence/dns-udp-flags.png), [TCP session](../evidence/dns-tcp-session.png).

**Experiment 4, Steps 4–5.** Root discovery's `.` NS query appears at frame 25 (QNAME root, QTYPE NS); `a.root-servers.net` A query/response are frames 28/29, returning `198.41.0.4` (TTL 259190). Step 5 first attempt: UDP A query/TC response frames 30/31; TCP handshake 32/33/34; TCP A query/response 35/36. Relative timestamps (seconds) are 2.428285, 2.695132, 2.696357, 2.965585, 2.965684, 2.965793, and 3.234483. The UDP response delay is 266.848 ms and the TCP query-to-response delay is 268.690 ms. The UDP response has TC=1, AA=0, RA=0, RCODE=0, Answer=0, Authority=8, Additional=15, UDP length=500, frame length=534. The TCP response has TC=0, AA=0, RA=0, RCODE=0, Answer=0, Authority=8, Additional=16; DNS message length=520 and TCP payload=522 including the two-byte prefix. Frames 38/42/43 show TCP teardown.

The debug repeat is also present: UDP query/TC response frames 39/40 at 3.235271/3.491827 s (256.556 ms), followed by a second TCP handshake frames 41/44/45 and query frame 46. The capture ends without that query's response. Thus frame 31's fallback completed at frame 36; the later debug retry is incomplete in the saved capture. Evidence: [truncation flags/counts](../evidence/dns-31-truncated.png), [first UDP-to-TCP fallback sequence](../evidence/dns-root-fallback-sequence.png).

The end-to-end Step 5 time from first UDP query (frame 30) to completed TCP answer (frame 36) is 806.199 ms. Compared with the forced-TCP A response time of 52.880 ms, this fallback path takes 753.319 ms longer in this capture; most of that is waiting on the UDP response before opening TCP. The root's TC response contains a referral for zone `vn`: eight NS records and only 15 of the 16 Additional address records present in the full TCP response. The Additional section includes A and AAAA glue for the referred name servers. The complete DNS message is 520 bytes, above the traditional 512-byte UDP DNS limit; the captured truncated UDP datagram has UDP length 500 (DNS body 492 bytes). This evidence supports truncation of the fuller referral, while showing that this particular truncated datagram itself is below 512 bytes. Step 2's recursive 8.8.8.8 answer sets RA=1 and returns the requested A records; the root response sets RA=0 and returns a referral instead. The root does not guarantee a particular size or fallback behavior in general; this capture specifically shows TC and nslookup's retry message. Evidence: [complete TCP referral](../evidence/dns-root-referral.png).

For totals, state the exact frame set and byte layer used. Use `frame.len` for captured on-wire frame bytes, and sum the decoded IP and UDP/TCP header lengths over the same frames for header-byte totals. This per-frame sum includes retransmissions if present. For response time, subtract the query frame timestamp from the matched response frame timestamp. Do not mix TCP handshake/close frames into DNS payload-only totals without stating the scope.

## Evidence and remaining report note

- The complete interactive console transcript is preserved in `logs/nslookup-console.txt`.
- The forced-TCP console timeout conflicts with successful TCP DNS exchanges in frames 10/12 and 20/22; both observations are reported separately above.
