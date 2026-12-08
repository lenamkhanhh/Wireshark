# Dữ liệu đối chiếu bổ sung

Các bảng dưới đây được xuất trực tiếp bằng TShark từ capture nộp. Root QNAME và ICMP ở trên chỉ trích frames của capture legacy ban đầu. Bảng kiểm chứng cuối phân biệt rõ frame toàn cục của capture đã ghép với frame trong lần chạy xác minh.

## Root QNAME (DNS frame 25)

| Thành phần | Offset trong DNS message (từ 0) | Byte trên dây | Ý nghĩa |
|---|---:|---|---|
| Header | 0–11 | `be c1 01 00 00 01 00 00 00 00 00 00` | ID, flags và bốn section counts |
| QNAME | 12 | `00` | Nhãn gốc rỗng; tên `.` |
| QTYPE | 13–14 | `00 02` | NS |
| QCLASS | 15–16 | `00 01` | IN |

## ICMP: probe đã phát và dòng console

| Frame | Thời gian (s) | IP TTL | Type | Code | Identifier | Sequence |
|---:|---:|---:|---:|---:|---:|---:|
| 90 | 1.555911879 | 1 | 8 | 0 | 498 | 1 |
| 153 | 1.601117066 | 13 | 8 | 0 | 498 | 39 |
| 154 | 1.601137049 | 14 | 8 | 0 | 498 | 40 |
| 176 | 1.652232770 | 113 | 0 | 0 | 498 | 39 |

Frame 154 (TTL 14/sequence 40) được gửi trước Echo Reply frame 176 cho sequence 39 ở TTL 13. Vì vậy số dòng in ra không phải tổng số probe đã được phát. Flow có 50 Echo Request, còn console chỉ in 13 hop (39 vị trí probe).

## Kết quả kiểm tra thời gian

| Mốc đo | ms |
|---|---:|
| udp_A_ms | 61.516264 |
| udp_A_AAAA_ms | 114.190239 |
| forced_TCP_start_to_A_ms | 105.107730 |
| forced_TCP_start_to_last_ms | 205.900992 |
| fallback_start_to_answer_ms | 806.198598 |

## Kích thước RR sau nén tên trên dây

| Message / thành phần | Số RR | Tổng byte trên dây |
|---|---:|---:|
| Root frame 36: header + Question | — | 28 |
| Root Authority: NS | 8 | 140 |
| Root Additional: A | 8 | 128 |
| Root Additional: AAAA | 8 | 224 |
| Tổng DNS root frame 36 | 24 | 520 |
| Google frame 4: header + Question | — | 28 |
| Google Answer: A | 3 | 48 |
| Tổng DNS Google frame 4 | 3 | 76 |

Số byte RR gồm NAME đã nén, TYPE, CLASS, TTL, RDLENGTH và RDATA; không chỉ RDATA. Hai byte tiền tố TCP nằm ngoài DNS message 520 byte.

## Lần chạy DNS xác minh (2026-12-08; frames toàn cục 47–100)

Raw capture không lọc của lần chạy có 80 frame. Bản ghép trong `Package/dns_udp_tcp.pcapng` nối 54 DNS frame đã lọc thành frames 47–100, sau 46 frame legacy. Frame toàn cục bằng frame nội bộ của bản lọc cộng 46. Thời gian dưới đây là tương đối với frame toàn cục 47.

| Trao đổi | Frames toàn cục | Protocol / Length | ID | Kết quả |
|---|---:|---|---|---|
| UDP A tới resolver | 47/48 | UDP 36/84 | `6de3` | Answer=3 A, TTL 300; RTT 136.952499 ms |
| UDP AAAA tới resolver | 49/50 | UDP 36/101 | `01d4` | Answer/Authority/Additional 0/1/0; SOA TTL 343; RTT 95.963294 ms |
| TCP A tới resolver | 54/57 | DNS Length 28/76; TCP payload 30/78 | `fafd` | Stream 4; Answer=3 A, TTL 300; RTT 46.830341 ms |
| TCP AAAA tới resolver | 65/68 | DNS Length 28/93; TCP payload 30/95 | `f0a0` | Stream 5; Answer/Authority/Additional 0/1/0; SOA TTL 476; RTT 104.514997 ms |
| Root referral #1 | UDP 77/78; TCP 82/83 | UDP response length 500; TCP DNS length 520 | `8d8f` / `f3fb` | TC=1 UDP, retry TCP; RTTs 151.184/112.977 ms; end-to-end 408.853 ms |
| Root referral #2 (`set debug`) | UDP 89/90; TCP 94/95 | UDP response length 500; TCP DNS length 520 | `97ad` / `103b` | TC=1 UDP, retry TCP; RTTs 250.389/101.523 ms; end-to-end 491.526 ms |

Root discovery nằm tại frames 71/74 (query NS cho `.`; response có 13 NS records) và 75/76 (A cho `a.root-servers.net`, địa chỉ `198.41.0.4`, TTL 259181). Frame 71 DNS header/QNAME bắt đầu bằng `78 fb 01 00 00 01 00 00 00 00 00 00 00 00 02 00 01`: QNAME là byte `00`, QTYPE NS `00 02`, QCLASS IN `00 01`.

Ở hai fallback response UDP (frames 78 và 90), cờ là TC=1, AA=0, RA=0; Answer/Authority/Additional là 0/8/15. TCP frames 83 và 95 trả đủ referral với TC=0, AA=0, RA=0; counts 0/8/16. Phân rã DNS message của cả hai TCP response: header + Question 28 byte, 8 NS RR 140 byte, 8 A glue RR 128 byte, 8 AAAA glue RR 224 byte, tổng 520 byte; TCP prefix hai byte tạo payload 522 byte.

`logs/verified-dns-20261208/nslookup-session.txt` là transcript của lần chạy xác minh; `dns-frame-index.csv` đánh số lại 1–54 trong bản lọc trước khi ghép. Khi đối chiếu với `Package/dns_udp_tcp.pcapng`, cộng 46 vào frame nội bộ đó. Transcript cho thấy cả hai lần in `Truncated, retrying in TCP mode`; TCP frames 83/95 đều có response referral trước khi `nslookup` báo `No answer` vì phần Answer không chứa bản ghi A cho `tuoitre.vn`.
